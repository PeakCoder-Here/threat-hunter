"""
Threat Hunter API Server
=========================
FastAPI backend serving the dashboard and all data endpoints.
"""
import asyncio
import json
import sys
from pathlib import Path
from datetime import datetime
from contextlib import asynccontextmanager

import pandas as pd
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from config import API_HOST, API_PORT, ANOMALY_THRESHOLD, FEATURE_COLUMNS
from db import database, logs_table, alerts_table, init_db, shutdown_db, metadata
from ml.anomaly_detector import detector
from ingestion.log_ingestor import (
    generate_synthetic_logs, ingest_dataframe,
    get_unprocessed_logs, mark_logs_processed,
)
from agents.threat_agents import investigate_anomaly


# ── App Lifecycle ──────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield
    await shutdown_db()

app = FastAPI(
    title="Threat Hunter",
    description="Autonomous AI-Driven Threat Hunting Agent",
    version="1.0.0",
    lifespan=lifespan,
)

# Serve static files (dashboard)
static_dir = Path(__file__).parent.parent / "static"
static_dir.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


# ── Data Models ────────────────────────────────────────

class SystemStatus(BaseModel):
    total_logs: int
    processed_logs: int
    unprocessed_logs: int
    total_alerts: int
    open_alerts: int
    investigated_alerts: int
    model_trained: bool
    llm_provider: str

class TrainResponse(BaseModel):
    status: str
    metrics: dict

class DetectionResponse(BaseModel):
    processed: int
    flagged: int
    new_alerts: int


# ── Dashboard ──────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    dashboard_path = static_dir / "dashboard.html"
    if dashboard_path.exists():
        return FileResponse(str(dashboard_path))
    return HTMLResponse("<h1>Dashboard not found. Place dashboard.html in /static/</h1>")


# ── System Status ──────────────────────────────────────

@app.get("/api/status", response_model=SystemStatus)
async def get_status():
    from config import LLM_PROVIDER
    total = await database.fetch_val("SELECT COUNT(*) FROM logs")
    processed = await database.fetch_val("SELECT COUNT(*) FROM logs WHERE processed = 1")
    total_alerts = await database.fetch_val("SELECT COUNT(*) FROM alerts")
    open_alerts = await database.fetch_val("SELECT COUNT(*) FROM alerts WHERE status = 'open'")
    investigated = await database.fetch_val("SELECT COUNT(*) FROM alerts WHERE status = 'investigated'")

    return SystemStatus(
        total_logs=total or 0,
        processed_logs=processed or 0,
        unprocessed_logs=(total or 0) - (processed or 0),
        total_alerts=total_alerts or 0,
        open_alerts=open_alerts or 0,
        investigated_alerts=investigated or 0,
        model_trained=detector.is_trained,
        llm_provider=LLM_PROVIDER,
    )


# ── Data Ingestion ─────────────────────────────────────

@app.post("/api/ingest/synthetic")
async def ingest_synthetic(n: int = 5000):
    """Generate and ingest synthetic network logs."""
    df = generate_synthetic_logs(n)
    count = await ingest_dataframe(df)
    return {"status": "ok", "ingested": count}


@app.post("/api/ingest/simulate-live")
async def simulate_live_batch(batch_size: int = 50):
    """Simulate a small batch of live incoming logs."""
    df = generate_synthetic_logs(batch_size)
    # Override timestamps to "now"
    df["timestamp"] = datetime.now()
    df["processed"] = False
    count = await ingest_dataframe(df)
    return {"status": "ok", "ingested": count}


# ── ML Training ───────────────────────────────────────

@app.post("/api/ml/train", response_model=TrainResponse)
async def train_model():
    """Train the Isolation Forest on all ingested logs."""
    rows = await database.fetch_all(logs_table.select().limit(50000))
    if not rows:
        raise HTTPException(400, "No logs in database. Ingest data first.")

    df = pd.DataFrame([dict(r._mapping) for r in rows])
    metrics = detector.train(df, save=True)
    return TrainResponse(status="trained", metrics=metrics)


@app.get("/api/ml/metrics")
async def get_model_metrics():
    """Get the latest model training metrics."""
    if not detector.is_trained:
        raise HTTPException(400, "Model not trained yet.")
    # Re-evaluate on current data
    rows = await database.fetch_all(logs_table.select().limit(10000))
    df = pd.DataFrame([dict(r._mapping) for r in rows])
    scores = detector.score(df)
    return {
        "total_scored": len(scores),
        "mean_score": float(scores.mean()),
        "std_score": float(scores.std()),
        "flagged_count": int((scores < ANOMALY_THRESHOLD).sum()),
        "threshold": ANOMALY_THRESHOLD,
    }


# ── Anomaly Detection ─────────────────────────────────

@app.post("/api/detect", response_model=DetectionResponse)
async def run_detection(background_tasks: BackgroundTasks):
    """Score unprocessed logs and create alerts for anomalies."""
    if not detector.is_trained:
        raise HTTPException(400, "Train the model first.")

    unprocessed = await get_unprocessed_logs(limit=1000)
    if not unprocessed:
        return DetectionResponse(processed=0, flagged=0, new_alerts=0)

    df = pd.DataFrame(unprocessed)
    scores = detector.score(df)

    log_ids = [r["id"] for r in unprocessed]
    await mark_logs_processed(log_ids, scores.tolist(), ANOMALY_THRESHOLD)

    # Create alerts for flagged entries
    new_alerts = 0
    for i, (score, row) in enumerate(zip(scores, unprocessed)):
        if score < ANOMALY_THRESHOLD:
            severity = "critical" if score < -0.5 else "high" if score < -0.4 else "medium"
            await database.execute(alerts_table.insert().values(
                log_id=row["id"],
                src_ip=row["src_ip"],
                dst_ip=row["dst_ip"],
                anomaly_score=float(score),
                severity=severity,
                status="open",
            ))
            new_alerts += 1

    return DetectionResponse(
        processed=len(unprocessed),
        flagged=new_alerts,
        new_alerts=new_alerts,
    )


# ── Alerts ─────────────────────────────────────────────

@app.get("/api/alerts")
async def get_alerts(status: str = None, limit: int = 50):
    """Fetch alerts, optionally filtered by status."""
    query = alerts_table.select().order_by(alerts_table.c.created_at.desc()).limit(limit)
    if status:
        query = query.where(alerts_table.c.status == status)
    rows = await database.fetch_all(query)
    alerts = []
    for r in rows:
        d = dict(r._mapping)
        # Parse stored JSON
        if d.get("threat_intel"):
            try:
                d["threat_intel"] = json.loads(d["threat_intel"])
            except (json.JSONDecodeError, TypeError):
                pass
        d["created_at"] = str(d["created_at"]) if d.get("created_at") else None
        alerts.append(d)
    return alerts


@app.get("/api/alerts/{alert_id}")
async def get_alert(alert_id: int):
    """Get a single alert with full details."""
    row = await database.fetch_one(alerts_table.select().where(alerts_table.c.id == alert_id))
    if not row:
        raise HTTPException(404, "Alert not found")
    d = dict(row._mapping)
    if d.get("threat_intel"):
        try:
            d["threat_intel"] = json.loads(d["threat_intel"])
        except (json.JSONDecodeError, TypeError):
            pass
    d["created_at"] = str(d["created_at"]) if d.get("created_at") else None
    return d


@app.post("/api/alerts/{alert_id}/investigate")
async def investigate_alert(alert_id: int):
    """Trigger the multi-agent AI investigation for an alert."""
    alert = await database.fetch_one(
        alerts_table.select().where(alerts_table.c.id == alert_id)
    )
    if not alert:
        raise HTTPException(404, "Alert not found")

    alert_dict = dict(alert._mapping)

    # Fetch the original log entry
    log_row = await database.fetch_one(
        logs_table.select().where(logs_table.c.id == alert_dict["log_id"])
    )
    if not log_row:
        raise HTTPException(404, "Original log entry not found")

    log_entry = dict(log_row._mapping)
    log_entry["anomaly_score"] = alert_dict["anomaly_score"]
    # Convert timestamp for JSON serialization
    if log_entry.get("timestamp"):
        log_entry["timestamp"] = str(log_entry["timestamp"])

    # Run investigation
    result = await investigate_anomaly(log_entry, alert_id)

    return {
        "status": "investigated",
        "alert_id": alert_id,
        "severity": result.severity,
        "report": result.report_markdown,
        "threat_intel": {
            "researcher": result.researcher_output,
            "forensics": result.forensics_output,
        },
        "remediation_cmd": result.remediation_cmd,
    }


@app.post("/api/alerts/investigate-all")
async def investigate_all_open():
    """Investigate all open alerts (batch operation)."""
    open_alerts = await database.fetch_all(
        alerts_table.select().where(alerts_table.c.status == "open").limit(10)
    )
    results = []
    for alert_row in open_alerts:
        alert_dict = dict(alert_row._mapping)
        try:
            log_row = await database.fetch_one(
                logs_table.select().where(logs_table.c.id == alert_dict["log_id"])
            )
            if log_row:
                log_entry = dict(log_row._mapping)
                log_entry["anomaly_score"] = alert_dict["anomaly_score"]
                if log_entry.get("timestamp"):
                    log_entry["timestamp"] = str(log_entry["timestamp"])
                result = await investigate_anomaly(log_entry, alert_dict["id"])
                results.append({"alert_id": alert_dict["id"], "severity": result.severity, "status": "investigated"})
        except Exception as e:
            results.append({"alert_id": alert_dict["id"], "error": str(e)})

    return {"investigated": len(results), "results": results}


# ── Log Viewer ─────────────────────────────────────────

@app.get("/api/logs")
async def get_logs(flagged_only: bool = False, limit: int = 100):
    """Fetch recent logs."""
    query = logs_table.select().order_by(logs_table.c.id.desc()).limit(limit)
    if flagged_only:
        query = query.where(logs_table.c.is_flagged == True)
    rows = await database.fetch_all(query)
    results = []
    for r in rows:
        d = dict(r._mapping)
        d["timestamp"] = str(d["timestamp"]) if d.get("timestamp") else None
        results.append(d)
    return results


@app.get("/api/logs/stats")
async def get_log_stats():
    """Get aggregate log statistics for the dashboard."""
    total = await database.fetch_val("SELECT COUNT(*) FROM logs")
    flagged = await database.fetch_val("SELECT COUNT(*) FROM logs WHERE is_flagged = 1")
    processed = await database.fetch_val("SELECT COUNT(*) FROM logs WHERE processed = 1")

    # Protocol distribution
    proto_rows = await database.fetch_all(
        "SELECT protocol, COUNT(*) as cnt FROM logs GROUP BY protocol ORDER BY cnt DESC LIMIT 10"
    )
    protocols = {r["protocol"]: r["cnt"] for r in proto_rows}

    # Top source IPs in flagged logs
    top_src = await database.fetch_all(
        "SELECT src_ip, COUNT(*) as cnt FROM logs WHERE is_flagged = 1 GROUP BY src_ip ORDER BY cnt DESC LIMIT 10"
    )

    # Severity distribution from alerts
    sev_rows = await database.fetch_all(
        "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
    )
    severities = {r["severity"]: r["cnt"] for r in sev_rows}

    return {
        "total_logs": total or 0,
        "flagged_logs": flagged or 0,
        "processed_logs": processed or 0,
        "protocols": protocols,
        "top_suspicious_ips": [{"ip": r["src_ip"], "count": r["cnt"]} for r in top_src],
        "severity_distribution": severities,
    }


# ── Run Server ─────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=API_HOST, port=API_PORT)


# ── STIX 2.1 Bundle ────────────────────────────────────

@app.get("/api/alerts/{alert_id}/stix")
async def get_stix_bundle(alert_id: int):
    """Get STIX 2.1 bundle for an investigated alert."""
    row = await database.fetch_one(alerts_table.select().where(alerts_table.c.id == alert_id))
    if not row:
        raise HTTPException(404, "Alert not found")
    d = dict(row._mapping)
    if d.get("threat_intel"):
        try:
            intel = json.loads(d["threat_intel"])
            stix = intel.get("stix_bundle")
            if stix:
                return stix
        except (json.JSONDecodeError, TypeError):
            pass
    raise HTTPException(404, "STIX bundle not yet generated — investigate this alert first")


# ── Forensic Timeline ──────────────────────────────────

@app.get("/api/alerts/{alert_id}/timeline")
async def get_timeline(alert_id: int):
    """Get structured forensic timeline for an investigated alert."""
    row = await database.fetch_one(alerts_table.select().where(alerts_table.c.id == alert_id))
    if not row:
        raise HTTPException(404, "Alert not found")
    d = dict(row._mapping)
    if d.get("threat_intel"):
        try:
            intel = json.loads(d["threat_intel"])
            timeline = intel.get("forensic_timeline")
            if timeline:
                return {"alert_id": alert_id, "timeline": timeline, "event_count": len(timeline)}
        except (json.JSONDecodeError, TypeError):
            pass
    raise HTTPException(404, "Timeline not yet generated — investigate this alert first")


# ── Active Defense Scripts ─────────────────────────────

@app.get("/api/alerts/{alert_id}/defense")
async def get_defense_script(alert_id: int, os: str = "both"):
    """Get active defense scripts for an investigated alert."""
    row = await database.fetch_one(alerts_table.select().where(alerts_table.c.id == alert_id))
    if not row:
        raise HTTPException(404, "Alert not found")
    d = dict(row._mapping)
    if d.get("threat_intel"):
        try:
            intel = json.loads(d["threat_intel"])
            defense = intel.get("defense_script")
            if defense:
                if os != "both":
                    scripts = defense.get("scripts", {})
                    return {
                        "alert_id": alert_id,
                        "attacker_ip": defense.get("attacker_ip"),
                        "mitigation_strategy": defense.get("mitigation_strategy"),
                        "attack_type": defense.get("attack_type"),
                        "script": scripts.get(os, "OS not found"),
                        "verification": defense.get("verification_commands", {}).get(os),
                        "rollback": defense.get("rollback_commands", {}).get(os),
                        "checklist": defense.get("containment_checklist", []),
                    }
                return defense
        except (json.JSONDecodeError, TypeError):
            pass
    raise HTTPException(404, "Defense script not yet generated — investigate this alert first")

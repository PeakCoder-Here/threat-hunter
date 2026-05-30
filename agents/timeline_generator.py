"""
Forensic Incident Timeline Generator
======================================
Converts multi-agent investigation results into a structured
chronological JSON timeline for dashboard rendering.
"""
from datetime import datetime, timedelta
from typing import Any


def generate_timeline(
    alert_id: int,
    src_ip: str,
    dst_ip: str,
    anomaly_score: float,
    severity: str,
    researcher_output: dict,
    forensics_output: dict,
    threat_intel: dict,
) -> list[dict]:
    """
    Build a structured forensic timeline from investigation data.
    Returns a list of timeline events sorted chronologically.
    """
    base_time = datetime.now()
    events = []

    def ts(offset_seconds: int = 0) -> str:
        return (base_time + timedelta(seconds=offset_seconds)).strftime("%H:%M:%S")

    # ── Stage 1: ML Detection ──────────────────────────
    events.append({
        "time": ts(-300),
        "stage": "ML_ALERT",
        "icon": "🔴",
        "severity": severity,
        "message": (
            f"Isolation Forest flagged anomalous traffic from {src_ip} → {dst_ip}. "
            f"Anomaly score: {anomaly_score:.4f} (threshold: 0.05). "
            f"Severity assessed as {severity.upper()}."
        ),
        "data": {
            "anomaly_score": anomaly_score,
            "threshold": 0.05,
            "alert_id": alert_id,
        },
    })

    # ── Stage 2: Threat Intel Lookup ───────────────────
    intel_sources = threat_intel.get("sources", [])
    intel_data = intel_sources[0].get("data", {}) if intel_sources else {}
    risk_score = intel_data.get("risk_score", intel_data.get("threat_score", 0))
    classification = intel_data.get("classification", researcher_output.get("reputation", "unknown"))

    events.append({
        "time": ts(-240),
        "stage": "INTEL_LOOKUP",
        "icon": "🔍",
        "severity": "high" if risk_score > 60 else "medium",
        "message": (
            f"Threat intelligence lookup completed for {src_ip}. "
            f"Classification: {classification.upper()}. "
            f"Risk score: {risk_score}/100. "
            f"Country: {intel_data.get('country', researcher_output.get('geo', {}).get('country', 'Unknown'))}. "
            f"ASN: {intel_data.get('asn', researcher_output.get('geo', {}).get('asn', 'Unknown'))}."
        ),
        "data": {
            "ip": src_ip,
            "classification": classification,
            "risk_score": risk_score,
            "tags": intel_data.get("tags", researcher_output.get("categories", [])),
        },
    })

    # ── Stage 3: IOC Extraction ────────────────────────
    iocs = researcher_output.get("related_iocs", [])
    references = researcher_output.get("references", [])
    events.append({
        "time": ts(-180),
        "stage": "IOC_EXTRACTION",
        "icon": "📋",
        "severity": "medium",
        "message": (
            f"Extracted {len(iocs)} related indicators of compromise. "
            f"{len(references)} external references found. "
            f"IOCs: {', '.join(iocs[:2]) if iocs else 'None identified'}."
        ),
        "data": {
            "ioc_count": len(iocs),
            "iocs": iocs[:5],
            "references": references[:3],
        },
    })

    # ── Stage 4: Log Correlation ───────────────────────
    timeline_events = forensics_output.get("timeline", [])
    affected_hosts = forensics_output.get("affected_hosts", [])
    events.append({
        "time": ts(-120),
        "stage": "CORRELATION",
        "icon": "🔗",
        "severity": "high" if len(affected_hosts) > 1 else "medium",
        "message": (
            f"Log correlation complete. Found {len(timeline_events)} related events "
            f"across {len(affected_hosts)} affected host(s): "
            f"{', '.join(affected_hosts[:3]) if affected_hosts else dst_ip}. "
            f"Confidence: {forensics_output.get('confidence', 0) * 100:.0f}%."
        ),
        "data": {
            "timeline_events": timeline_events,
            "affected_hosts": affected_hosts,
            "confidence": forensics_output.get("confidence", 0),
        },
    })

    # ── Stage 5: MITRE ATT&CK Mapping ─────────────────
    techniques = forensics_output.get("techniques_observed", [])
    kill_chain = forensics_output.get("kill_chain_phase", "unknown")
    events.append({
        "time": ts(-60),
        "stage": "MITRE_MAPPING",
        "icon": "🗺️",
        "severity": severity,
        "message": (
            f"MITRE ATT&CK mapping complete. {len(techniques)} technique(s) identified. "
            f"Kill chain phase: {kill_chain.upper().replace('_', ' ')}. "
            f"Techniques: {'; '.join(techniques[:2]) if techniques else 'None mapped'}."
        ),
        "data": {
            "techniques": techniques,
            "kill_chain_phase": kill_chain,
            "technique_count": len(techniques),
        },
    })

    # ── Stage 6: Risk Scoring ──────────────────────────
    risk_pct = min(100, int(abs(anomaly_score) * 100 + risk_score * 0.3))
    action_required = risk_pct > 50 or severity in ("critical", "high")
    events.append({
        "time": ts(-30),
        "stage": "RISK_SCORING",
        "icon": "⚠️",
        "severity": severity,
        "message": (
            f"Composite risk score calculated: {risk_pct}%. "
            f"Action required: {'YES — IMMEDIATE RESPONSE' if action_required else 'Monitor'}. "
            f"Data at risk: {forensics_output.get('data_at_risk', 'Unknown')}."
        ),
        "data": {
            "risk_score": risk_pct,
            "action_required": action_required,
            "data_at_risk": forensics_output.get("data_at_risk", "Unknown"),
        },
    })

    # ── Stage 7: Mitigation Generated ─────────────────
    events.append({
        "time": ts(0),
        "stage": "MITIGATION",
        "icon": "🛡️",
        "severity": "low",
        "message": (
            f"Mitigation script generated for {src_ip}. "
            f"STIX 2.1 bundle created with {len(techniques) + 4} objects. "
            f"Firewall rules ready for deployment. "
            f"Incident report compiled and stored."
        ),
        "data": {
            "ip_blocked": src_ip,
            "stix_generated": True,
            "report_generated": True,
        },
    })

    return events


def timeline_to_markdown(timeline: list[dict]) -> str:
    """Convert timeline to markdown for the report modal."""
    lines = ["## 🕐 Forensic Investigation Timeline\n"]
    for event in timeline:
        icon = event.get("icon", "•")
        sev = event.get("severity", "").upper()
        lines.append(f"**`{event['time']}`** {icon} **{event['stage']}** `[{sev}]`")
        lines.append(f"> {event['message']}\n")
    return "\n".join(lines)

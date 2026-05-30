"""
Multi-Agent Threat Investigation System
=========================================
Orchestrates three specialized AI agents to investigate anomalies:
  1. Researcher   — queries threat intel, enriches IOCs
  2. Forensics    — correlates logs, builds attack timeline
  3. Reporter     — compiles findings into incident report + remediation
"""
import json
import asyncio
from datetime import datetime
from dataclasses import dataclass, field

from agents.llm_provider import llm_complete
from agents.threat_intel import lookup_ip
from agents.stix_generator import generate_stix_bundle, validate_stix_bundle
from agents.timeline_generator import generate_timeline, timeline_to_markdown
from agents.defense_generator import generate_defense_script
from db import database, logs_table, alerts_table


# ── Agent Definitions ──────────────────────────────────

RESEARCHER_SYSTEM = """You are a Cyber Threat Intelligence Researcher.
Your role: Given a suspicious IP address and connection metadata, analyze threat intelligence
data and provide a structured assessment.

You MUST respond with valid JSON only. No markdown, no explanation outside JSON.

Output schema:
{
  "ip": "<the IP>",
  "reputation": "malicious|suspicious|clean",
  "threat_score": <0-100>,
  "categories": ["list", "of", "threat", "categories"],
  "geo": {"country": "XX", "city": "name", "asn": "ASXXXX"},
  "references": ["list of evidence/references"],
  "related_iocs": ["associated indicators of compromise"],
  "assessment": "1-2 sentence summary"
}"""

FORENSICS_SYSTEM = """You are a Digital Forensics Analyst specializing in network intrusion analysis.
Your role: Given log data around a suspicious event, reconstruct the attack timeline using
MITRE ATT&CK framework references.

You MUST respond with valid JSON only. No markdown, no explanation outside JSON.

Output schema:
{
  "timeline": [{"time": "relative offset", "event": "description"}],
  "affected_hosts": ["list of IPs"],
  "techniques_observed": ["TXXXX.XXX — Technique Name"],
  "confidence": <0.0-1.0>,
  "data_at_risk": "assessment of potential data exposure",
  "kill_chain_phase": "reconnaissance|weaponization|delivery|exploitation|installation|c2|actions_on_objectives"
}"""

REPORTER_SYSTEM = """You are a Senior Incident Response Reporter.
Your role: Compile threat intelligence and forensic analysis into a professional
incident report with actionable remediation steps.

Write in clear, professional Markdown format. Include:
1. Executive Summary (2-3 sentences)
2. Threat Assessment (severity, confidence, attack type)
3. Attack Timeline (from forensics data)
4. Indicators of Compromise (from researcher data)
5. Impact Assessment
6. Recommended Actions (prioritized)
7. Firewall/Blocking Commands (iptables and PowerShell)

Be specific, actionable, and concise. No filler text."""


@dataclass
class InvestigationResult:
    """Container for a complete multi-agent investigation."""
    alert_id: int
    src_ip: str
    dst_ip: str
    anomaly_score: float
    threat_intel: dict = field(default_factory=dict)
    researcher_output: dict = field(default_factory=dict)
    forensics_output: dict = field(default_factory=dict)
    report_markdown: str = ""
    remediation_cmd: str = ""
    severity: str = "medium"
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    stix_bundle: dict = field(default_factory=dict)
    forensic_timeline: list = field(default_factory=list)
    defense_script: dict = field(default_factory=dict)


async def investigate_anomaly(log_entry: dict, alert_id: int) -> InvestigationResult:
    """
    Run the full multi-agent investigation pipeline.
    
    Flow:
      1. Lookup threat intel for source IP
      2. Agent 1 (Researcher): Analyze threat intel data
      3. Agent 2 (Forensics): Correlate with surrounding logs
      4. Agent 3 (Reporter): Compile final report
    """
    result = InvestigationResult(
        alert_id=alert_id,
        src_ip=log_entry.get("src_ip", "unknown"),
        dst_ip=log_entry.get("dst_ip", "unknown"),
        anomaly_score=log_entry.get("anomaly_score", 0),
    )

    # ── Step 1: Gather threat intelligence ─────────────
    result.threat_intel = await lookup_ip(result.src_ip)

    # ── Step 2: Fetch correlated logs ──────────────────
    correlated_logs = await _fetch_correlated_logs(result.src_ip, log_entry.get("timestamp"))

    # ── Step 3: Agent 1 — Researcher ──────────────────
    researcher_prompt = f"""Analyze this suspicious IP and threat intelligence data:

Source IP: {result.src_ip}
Destination IP: {result.dst_ip}
Connection metadata: port={log_entry.get('dst_port')}, protocol={log_entry.get('protocol')}, 
  service={log_entry.get('service')}, duration={log_entry.get('dur'):.2f}s,
  src_bytes={log_entry.get('sbytes')}, dst_bytes={log_entry.get('dbytes')},
  src_packets={log_entry.get('spkts')}, dst_packets={log_entry.get('dpkts')}

Threat Intel Data:
{json.dumps(result.threat_intel, indent=2)}

Provide your threat assessment as JSON."""

    try:
        researcher_raw = await llm_complete(RESEARCHER_SYSTEM, researcher_prompt)
        result.researcher_output = _safe_parse_json(researcher_raw)
    except Exception as e:
        result.researcher_output = {"error": str(e), "raw": researcher_raw if 'researcher_raw' in dir() else ""}

    # ── Step 4: Agent 2 — Forensics ───────────────────
    forensics_prompt = f"""Analyze these correlated network logs around a detected anomaly.
Build an attack timeline using MITRE ATT&CK framework.

Anomaly trigger log:
  Source: {result.src_ip}:{log_entry.get('src_port')} → Dest: {result.dst_ip}:{log_entry.get('dst_port')}
  Protocol: {log_entry.get('protocol')} | Service: {log_entry.get('service')}
  Duration: {log_entry.get('dur'):.2f}s | Bytes: {log_entry.get('sbytes')}→/{log_entry.get('dbytes')}←
  Anomaly Score: {log_entry.get('anomaly_score'):.4f}

Surrounding logs from same source IP (last 50):
{json.dumps(correlated_logs[:50], indent=2, default=str)}

Researcher assessment:
{json.dumps(result.researcher_output, indent=2)}

Provide your forensic analysis as JSON."""

    try:
        forensics_raw = await llm_complete(FORENSICS_SYSTEM, forensics_prompt)
        result.forensics_output = _safe_parse_json(forensics_raw)
    except Exception as e:
        result.forensics_output = {"error": str(e)}

    # ── Step 5: Agent 3 — Reporter ────────────────────
    reporter_prompt = f"""Compile the following investigation data into a professional incident report.

ALERT METADATA:
- Alert ID: {alert_id}
- Timestamp: {result.timestamp}
- Source IP: {result.src_ip}
- Destination IP: {result.dst_ip}
- Anomaly Score: {result.anomaly_score:.4f}

THREAT INTELLIGENCE (Agent 1 — Researcher):
{json.dumps(result.researcher_output, indent=2)}

FORENSIC ANALYSIS (Agent 2 — Forensics Analyst):
{json.dumps(result.forensics_output, indent=2)}

Generate:
1. Complete Markdown incident report
2. Include iptables AND PowerShell commands to block the source IP
3. Assign severity: critical/high/medium/low based on the evidence"""

    try:
        result.report_markdown = await llm_complete(REPORTER_SYSTEM, reporter_prompt)
    except Exception as e:
        result.report_markdown = f"# Report Generation Error\n\n{str(e)}"

    # Generate blocking commands
    result.remediation_cmd = _generate_block_commands(result.src_ip)

    # Determine severity
    result.severity = _determine_severity(result)

    # ── Step 6: Generate STIX 2.1 Bundle ─────────────
    result.stix_bundle = generate_stix_bundle(
        src_ip=result.src_ip,
        dst_ip=result.dst_ip,
        alert_id=alert_id,
        anomaly_score=result.anomaly_score,
        researcher_output=result.researcher_output,
        forensics_output=result.forensics_output,
        severity=result.severity,
    )

    # ── Step 7: Generate Forensic Timeline ────────────
    result.forensic_timeline = generate_timeline(
        alert_id=alert_id,
        src_ip=result.src_ip,
        dst_ip=result.dst_ip,
        anomaly_score=result.anomaly_score,
        severity=result.severity,
        researcher_output=result.researcher_output,
        forensics_output=result.forensics_output,
        threat_intel=result.threat_intel,
    )
    timeline_md = timeline_to_markdown(result.forensic_timeline)
    result.report_markdown = timeline_md + "\n\n---\n\n" + result.report_markdown

    # ── Step 8: Generate Active Defense Scripts ────────
    techniques = result.forensics_output.get("techniques_observed", [])
    affected_hosts = result.forensics_output.get("affected_hosts", [result.dst_ip])
    kill_chain = result.forensics_output.get("kill_chain_phase", "unknown")
    result.defense_script = generate_defense_script(
        src_ip=result.src_ip,
        dst_ip=result.dst_ip,
        severity=result.severity,
        techniques=techniques,
        affected_hosts=affected_hosts,
        kill_chain_phase=kill_chain,
    )

    # ── Step 9: Persist to database ───────────────────
    await _save_alert_report(alert_id, result)

    return result


async def _fetch_correlated_logs(src_ip: str, timestamp=None, window_minutes: int = 30) -> list[dict]:
    """Fetch logs from the same source IP within a time window."""
    query = logs_table.select().where(
        logs_table.c.src_ip == src_ip
    ).order_by(logs_table.c.timestamp.desc()).limit(50)

    rows = await database.fetch_all(query)
    return [
        {k: v for k, v in dict(r._mapping).items()
         if k in ("timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
                   "protocol", "service", "dur", "spkts", "dpkts",
                   "sbytes", "dbytes", "anomaly_score")}
        for r in rows
    ]


async def _save_alert_report(alert_id: int, result: InvestigationResult):
    """Update alert record with investigation results."""
    await database.execute(
        alerts_table.update().where(alerts_table.c.id == alert_id).values(
            agent_report=result.report_markdown,
            threat_intel=json.dumps({
                "researcher": result.researcher_output,
                "forensics": result.forensics_output,
                "stix_bundle": result.stix_bundle,
                "forensic_timeline": result.forensic_timeline,
                "defense_script": result.defense_script,
            }),
            remediation_cmd=result.remediation_cmd,
            severity=result.severity,
            status="investigated",
        )
    )


def _generate_block_commands(ip: str) -> str:
    """Generate firewall blocking commands for the malicious IP."""
    return f"""# ── Linux (iptables) ──
iptables -I INPUT -s {ip} -j DROP
iptables -I OUTPUT -d {ip} -j DROP
iptables -I FORWARD -s {ip} -j DROP

# ── Linux (nftables) ──
nft add rule inet filter input ip saddr {ip} drop
nft add rule inet filter output ip daddr {ip} drop

# ── Windows (PowerShell) ──
New-NetFirewallRule -DisplayName "Block {ip}" -Direction Inbound -Action Block -RemoteAddress {ip}
New-NetFirewallRule -DisplayName "Block {ip} Out" -Direction Outbound -Action Block -RemoteAddress {ip}

# ── pfSense / FreeBSD ──
pfctl -t blocklist -T add {ip}"""


def _determine_severity(result: InvestigationResult) -> str:
    """Determine alert severity from combined agent outputs."""
    score = abs(result.anomaly_score) if result.anomaly_score else 0

    # Check researcher threat score
    threat_score = result.researcher_output.get("threat_score", 50)
    reputation = result.researcher_output.get("reputation", "unknown")

    combined = (score * 100) + threat_score
    if reputation == "malicious" or combined > 130:
        return "critical"
    elif combined > 100:
        return "high"
    elif combined > 60:
        return "medium"
    return "low"


def _safe_parse_json(text: str) -> dict:
    """Parse JSON from LLM output, handling markdown code fences."""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else text[3:]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()
        if text.startswith("json"):
            text = text[4:].strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw_response": text, "parse_error": True}

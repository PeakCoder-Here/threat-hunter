"""
STIX 2.1 Threat Intel Payload Generator
=========================================
Converts investigation results into industry-standard
STIX 2.1 bundles for sharing with enterprise SIEM/SOAR systems.
"""
import uuid
import json
from datetime import datetime, timezone


def generate_stix_bundle(
    src_ip: str,
    dst_ip: str,
    alert_id: int,
    anomaly_score: float,
    researcher_output: dict,
    forensics_output: dict,
    severity: str,
) -> dict:
    """
    Generate a fully compliant STIX 2.1 bundle from investigation data.
    Returns a dict ready for JSON serialization.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    bundle_id = f"bundle--{uuid.uuid4()}"
    indicator_id = f"indicator--{uuid.uuid4()}"
    observed_id = f"observed-data--{uuid.uuid4()}"
    threat_actor_id = f"threat-actor--{uuid.uuid4()}"
    attack_pattern_id = f"attack-pattern--{uuid.uuid4()}"
    relationship_id = f"relationship--{uuid.uuid4()}"
    course_of_action_id = f"course-of-action--{uuid.uuid4()}"

    # ── Extract enrichment data ────────────────────────
    geo = researcher_output.get("geo", {})
    categories = researcher_output.get("categories", [])
    threat_score = researcher_output.get("threat_score", 50)
    reputation = researcher_output.get("reputation", "unknown")
    techniques = forensics_output.get("techniques_observed", [])
    kill_chain_phase = forensics_output.get("kill_chain_phase", "unknown")
    affected_hosts = forensics_output.get("affected_hosts", [dst_ip])

    # Map severity to STIX confidence (0-100)
    confidence_map = {"critical": 95, "high": 80, "medium": 60, "low": 40}
    confidence = confidence_map.get(severity, 60)

    # ── Build STIX objects ─────────────────────────────
    objects = []

    # 1. Indicator — malicious IP
    indicator = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id,
        "created": now,
        "modified": now,
        "name": f"Malicious IP Detected by ML Pipeline — Alert #{alert_id}",
        "description": (
            f"IP {src_ip} flagged by Isolation Forest anomaly detection "
            f"(score: {anomaly_score:.4f}). Reputation: {reputation}. "
            f"Threat score: {threat_score}/100. "
            f"Categories: {', '.join(categories) if categories else 'unknown'}."
        ),
        "pattern": f"[ipv4-addr:value = '{src_ip}']",
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": now,
        "confidence": confidence,
        "labels": categories if categories else ["malicious-activity"],
        "external_references": [
            {
                "source_name": "ThreatHunter ML Pipeline",
                "description": f"Anomaly score: {anomaly_score:.4f}",
            }
        ],
        "granular_markings": [],
        "extensions": {
            "geo_location": {
                "country": geo.get("country", "Unknown"),
                "asn": geo.get("asn", "Unknown"),
            }
        } if geo else {},
    }
    objects.append(indicator)

    # 2. Observed Data — the network event
    observed_data = {
        "type": "observed-data",
        "spec_version": "2.1",
        "id": observed_id,
        "created": now,
        "modified": now,
        "first_observed": now,
        "last_observed": now,
        "number_observed": 1,
        "object_refs": [indicator_id],
        "confidence": confidence,
        "object_marking_refs": [],
        "extensions": {
            "network-traffic": {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "anomaly_score": anomaly_score,
                "severity": severity,
                "affected_hosts": affected_hosts,
            }
        },
    }
    objects.append(observed_data)

    # 3. Threat Actor
    threat_actor = {
        "type": "threat-actor",
        "spec_version": "2.1",
        "id": threat_actor_id,
        "created": now,
        "modified": now,
        "name": f"Unknown Actor — {src_ip}",
        "description": (
            f"Threat actor originating from {src_ip} "
            f"({geo.get('country', 'Unknown')}, {geo.get('asn', 'Unknown')}). "
            f"Kill chain phase: {kill_chain_phase}."
        ),
        "threat_actor_types": ["criminal"] if reputation == "malicious" else ["unknown"],
        "sophistication": "intermediate" if threat_score > 70 else "minimal",
        "resource_level": "individual",
        "primary_motivation": "unknown",
        "confidence": confidence,
    }
    objects.append(threat_actor)

    # 4. Attack Patterns (MITRE ATT&CK techniques)
    for technique in techniques[:5]:  # max 5
        parts = technique.split(" — ")
        tech_id = parts[0].strip() if parts else "T0000"
        tech_name = parts[1].strip() if len(parts) > 1 else technique

        attack_pattern = {
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": f"attack-pattern--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "name": tech_name,
            "description": f"MITRE ATT&CK technique observed during incident #{alert_id}",
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": tech_id,
                    "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}",
                }
            ],
            "kill_chain_phases": [
                {
                    "kill_chain_name": "mitre-attack",
                    "phase_name": kill_chain_phase,
                }
            ],
        }
        objects.append(attack_pattern)

    # 5. Relationship — threat actor uses indicator
    relationship = {
        "type": "relationship",
        "spec_version": "2.1",
        "id": relationship_id,
        "created": now,
        "modified": now,
        "relationship_type": "uses",
        "source_ref": threat_actor_id,
        "target_ref": indicator_id,
        "description": f"Threat actor used IP {src_ip} in attack against {dst_ip}",
        "confidence": confidence,
    }
    objects.append(relationship)

    # 6. Course of Action — remediation
    course_of_action = {
        "type": "course-of-action",
        "spec_version": "2.1",
        "id": course_of_action_id,
        "created": now,
        "modified": now,
        "name": f"Block IP {src_ip}",
        "description": (
            f"Immediately block {src_ip} at perimeter firewall. "
            f"Isolate affected hosts: {', '.join(affected_hosts[:3])}. "
            f"Reset credentials on compromised systems. "
            f"Conduct forensic imaging of affected endpoints."
        ),
        "action_type": "textual:text/plain",
    }
    objects.append(course_of_action)

    # ── Final bundle ───────────────────────────────────
    return {
        "type": "bundle",
        "id": bundle_id,
        "spec_version": "2.1",
        "objects": objects,
    }


def validate_stix_bundle(bundle: dict) -> dict:
    """
    Basic STIX 2.1 validation.
    Returns {"valid": bool, "errors": list, "object_count": int}
    """
    errors = []
    required_fields = ["type", "id", "spec_version", "objects"]

    for field in required_fields:
        if field not in bundle:
            errors.append(f"Missing required field: {field}")

    if bundle.get("type") != "bundle":
        errors.append("Bundle type must be 'bundle'")

    if bundle.get("spec_version") != "2.1":
        errors.append("spec_version must be '2.1'")

    objects = bundle.get("objects", [])
    for i, obj in enumerate(objects):
        if "type" not in obj:
            errors.append(f"Object {i} missing 'type'")
        if "id" not in obj:
            errors.append(f"Object {i} missing 'id'")
        if "spec_version" not in obj:
            errors.append(f"Object {i} missing 'spec_version'")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "object_count": len(objects),
        "object_types": [o.get("type") for o in objects],
    }

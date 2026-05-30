"""
LLM Provider Abstraction
==========================
Unified interface for multiple LLM backends:
  - Mock (demo mode, no API key needed)
  - Groq (fast inference, free tier available)
  - Ollama (fully local, privacy-first)
"""
import json
import httpx
from config import (
    LLM_PROVIDER, GROQ_API_KEY, GROQ_MODEL,
    OLLAMA_BASE_URL, OLLAMA_MODEL,
)


async def llm_complete(system_prompt: str, user_prompt: str) -> str:
    """
    Send a completion request to the configured LLM provider.
    Returns the assistant's text response.
    """
    provider = LLM_PROVIDER.lower()

    if provider == "groq":
        return await _groq_complete(system_prompt, user_prompt)
    elif provider == "ollama":
        return await _ollama_complete(system_prompt, user_prompt)
    else:
        return _mock_complete(system_prompt, user_prompt)


async def _groq_complete(system: str, user: str) -> str:
    """Groq Cloud API — fast Llama/Mixtral inference."""
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {GROQ_API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": GROQ_MODEL,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "temperature": 0.3,
                "max_tokens": 2000,
            },
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]


async def _ollama_complete(system: str, user: str) -> str:
    """Ollama local API — runs models on your own hardware."""
    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": OLLAMA_MODEL,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "stream": False,
                "options": {"temperature": 0.3},
            },
        )
        resp.raise_for_status()
        return resp.json()["message"]["content"]


def _mock_complete(system: str, user: str) -> str:
    """
    Deterministic mock responses for demo/testing.
    Parses the agent role from the system prompt and generates
    appropriate structured output.
    """
    system_lower = system.lower()

    if "researcher" in system_lower or "threat intel" in system_lower:
        return _mock_researcher(user)
    elif "forensic" in system_lower or "analyst" in system_lower:
        return _mock_forensics(user)
    elif "reporter" in system_lower or "report" in system_lower:
        return _mock_reporter(user)
    else:
        return "Analysis complete. No significant findings."


def _mock_researcher(prompt: str) -> str:
    # Extract IP if present
    import re
    ips = re.findall(r'\d+\.\d+\.\d+\.\d+', prompt)
    ip = ips[0] if ips else "unknown"

    return json.dumps({
        "ip": ip,
        "reputation": "malicious",
        "threat_score": 85,
        "categories": ["scanner", "brute-force", "known-attacker"],
        "geo": {"country": "RU", "city": "Moscow", "asn": "AS12389"},
        "first_seen": "2024-08-15",
        "last_seen": "2026-05-27",
        "references": [
            "Listed on AbuseIPDB with 142 reports",
            "Associated with Cobalt Strike C2 infrastructure",
            "Flagged by AlienVault OTX pulse: APT-29 scanning activity",
        ],
        "related_iocs": [
            f"{ip.rsplit('.', 1)[0]}.0/24 (entire subnet flagged)",
            "Domain: malware-c2.evil.example.com",
        ],
    }, indent=2)


def _mock_forensics(prompt: str) -> str:
    return json.dumps({
        "timeline": [
            {"time": "-00:15:00", "event": "Initial SYN scan on ports 22, 80, 443, 445, 3389"},
            {"time": "-00:12:30", "event": "Targeted SSH brute-force attempts (47 failed logins)"},
            {"time": "-00:08:00", "event": "Successful SSH auth — possible credential stuffing"},
            {"time": "-00:06:20", "event": "Lateral movement: internal RDP connections to 10.0.0.12, 10.0.0.34"},
            {"time": "-00:03:00", "event": "Large outbound data transfer (2.3 GB) to external IP"},
            {"time": "-00:00:30", "event": "Anomalous DNS query to known C2 domain"},
        ],
        "affected_hosts": ["10.0.0.5 (initial target)", "10.0.0.12", "10.0.0.34"],
        "techniques_observed": [
            "T1110.001 — Brute Force: Password Guessing",
            "T1021.001 — Remote Services: RDP",
            "T1048 — Exfiltration Over Alternative Protocol",
            "T1071.004 — Application Layer Protocol: DNS",
        ],
        "confidence": 0.89,
        "data_at_risk": "Potential exfiltration of 2.3 GB — likely database dump or file archive",
    }, indent=2)


def _mock_reporter(prompt: str) -> str:
    # This returns a full markdown report — the reporter agent generates the final output
    return """Based on the investigation findings, this incident represents a coordinated attack chain beginning with reconnaissance, followed by credential-based initial access, lateral movement, and data exfiltration. The attack pattern is consistent with APT-level threat actors using commodity tools (SSH brute-force + RDP pivoting). Immediate containment recommended: block source IP at perimeter firewall, isolate affected hosts, reset all credentials on compromised systems, and conduct full forensic imaging of affected endpoints."""

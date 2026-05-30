"""
Threat Intelligence Client
============================
Queries external threat intel APIs for IP reputation data.
Falls back to mock data when API keys aren't configured.
"""
import json
import httpx
from config import ALIENVAULT_OTX_KEY, VIRUSTOTAL_API_KEY


async def lookup_ip(ip: str) -> dict:
    """
    Query threat intel sources for an IP address.
    Returns consolidated reputation data.
    """
    results = {"ip": ip, "sources": []}

    # Try AlienVault OTX
    if ALIENVAULT_OTX_KEY:
        try:
            otx = await _query_otx(ip)
            results["sources"].append({"name": "AlienVault OTX", "data": otx})
        except Exception as e:
            results["sources"].append({"name": "AlienVault OTX", "error": str(e)})

    # Try VirusTotal
    if VIRUSTOTAL_API_KEY:
        try:
            vt = await _query_virustotal(ip)
            results["sources"].append({"name": "VirusTotal", "data": vt})
        except Exception as e:
            results["sources"].append({"name": "VirusTotal", "error": str(e)})

    # If no APIs configured, use mock
    if not results["sources"]:
        results["sources"].append({
            "name": "MockIntel",
            "data": _mock_threat_intel(ip),
        })

    return results


async def _query_otx(ip: str) -> dict:
    """Query AlienVault OTX for IP reputation."""
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers={"X-OTX-API-KEY": ALIENVAULT_OTX_KEY},
        )
        resp.raise_for_status()
        data = resp.json()
        return {
            "pulse_count": data.get("pulse_info", {}).get("count", 0),
            "reputation": data.get("reputation", 0),
            "country": data.get("country_code", "Unknown"),
            "asn": data.get("asn", "Unknown"),
        }


async def _query_virustotal(ip: str) -> dict:
    """Query VirusTotal for IP analysis."""
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": VIRUSTOTAL_API_KEY},
        )
        resp.raise_for_status()
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "malicious_detections": stats.get("malicious", 0),
            "suspicious_detections": stats.get("suspicious", 0),
            "harmless_detections": stats.get("harmless", 0),
            "country": attrs.get("country", "Unknown"),
            "as_owner": attrs.get("as_owner", "Unknown"),
            "reputation": attrs.get("reputation", 0),
        }


def _mock_threat_intel(ip: str) -> dict:
    """Generate plausible mock threat intel for demo purposes."""
    import hashlib
    # Use IP hash to generate deterministic but varied results
    h = int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)
    is_internal = ip.startswith(("10.", "192.168.", "172."))

    if is_internal:
        return {
            "classification": "internal",
            "risk_score": 0,
            "notes": "Internal/private IP address — not externally routable",
        }

    risk = (h % 100)
    countries = ["RU", "CN", "KP", "IR", "BR", "US", "DE", "NL", "UA", "RO"]
    tags_pool = [
        "scanner", "brute-force", "botnet", "c2-server",
        "spam", "phishing", "tor-exit", "proxy", "vpn",
    ]

    return {
        "classification": "malicious" if risk > 60 else "suspicious" if risk > 30 else "clean",
        "risk_score": risk,
        "country": countries[h % len(countries)],
        "asn": f"AS{10000 + (h % 50000)}",
        "tags": [tags_pool[i] for i in range(len(tags_pool)) if (h >> i) & 1][:3],
        "abuse_reports": (h % 200),
        "first_seen": "2024-03-15",
        "last_seen": "2026-05-27",
    }

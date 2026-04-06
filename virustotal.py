import os
from typing import Dict

import requests

VT_BASE = "https://www.virustotal.com/api/v3"


def check_url_virustotal(url: str) -> Dict[str, int]:
    """Return VirusTotal stats for a URL. Gracefully degrades when key/rate is missing."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {"malicious": 0, "suspicious": 0, "harmless": 0, "error": 1}

    headers = {"x-apikey": api_key}

    try:
        submit = requests.post(f"{VT_BASE}/urls", headers=headers, data={"url": url}, timeout=10)
        submit.raise_for_status()
        analysis_id = submit.json()["data"]["id"]

        report = requests.get(f"{VT_BASE}/analyses/{analysis_id}", headers=headers, timeout=10)
        report.raise_for_status()

        stats = report.json().get("data", {}).get("attributes", {}).get("stats", {})
        return {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "error": 0,
        }
    except Exception:
        return {"malicious": 0, "suspicious": 0, "harmless": 0, "error": 1}

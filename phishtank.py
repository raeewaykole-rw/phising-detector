from typing import Dict
from urllib.parse import quote

import requests


def check_url_phishtank(url: str) -> Dict[str, int]:
    """Lightweight PhishTank check using public endpoint behavior."""
    endpoint = f"https://checkurl.phishtank.com/checkurl/?url={quote(url, safe='')}"
    try:
        # XML response; we keep this dependency-light by string checks.
        response = requests.get(endpoint, timeout=10, headers={"User-Agent": "phishtank/PhishingDetector"})
        response.raise_for_status()
        content = response.text.lower()
        is_in_db = "<in_database>true</in_database>" in content
        is_valid = "<valid>true</valid>" in content
        return {
            "in_database": int(is_in_db),
            "verified_phish": int(is_in_db and is_valid),
            "error": 0,
        }
    except Exception:
        return {"in_database": 0, "verified_phish": 0, "error": 1}

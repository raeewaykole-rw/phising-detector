from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup


SUSPICIOUS_JS_PATTERNS = [
    "eval(",
    "unescape(",
    "fromCharCode(",
    "document.write(",
    "setTimeout(",
    "atob(",
]


def analyze_content(url: str, timeout: int = 6) -> dict:
    """Fetch target URL and extract lightweight content-based signals."""
    features = {
        "forms_count": 0,
        "external_scripts": 0,
        "suspicious_js": False,
        "password_inputs": 0,
        "hidden_inputs": 0,
        "fetch_error": False,
    }

    try:
        response = requests.get(
            url,
            timeout=timeout,
            headers={"User-Agent": "PhishingDetector/1.0"},
        )
        html = response.text
        soup = BeautifulSoup(html, "html.parser")

        forms = soup.find_all("form")
        scripts = soup.find_all("script")

        features["forms_count"] = len(forms)
        features["external_scripts"] = sum(1 for s in scripts if s.get("src"))

        suspicious_js = any(pattern in html for pattern in SUSPICIOUS_JS_PATTERNS)
        features["suspicious_js"] = suspicious_js

        password_inputs = soup.find_all("input", {"type": "password"})
        hidden_inputs = soup.find_all("input", {"type": "hidden"})
        features["password_inputs"] = len(password_inputs)
        features["hidden_inputs"] = len(hidden_inputs)

        parsed_origin = urlparse(url)
        origin = f"{parsed_origin.scheme}://{parsed_origin.netloc}"
        external_action_forms = 0
        for form in forms:
            action = form.get("action", "").strip()
            if not action:
                continue
            full_action = urljoin(origin, action)
            if urlparse(full_action).netloc != parsed_origin.netloc:
                external_action_forms += 1

        features["external_form_actions"] = external_action_forms
    except Exception:
        features["fetch_error"] = True
        features["external_form_actions"] = 0

    return features

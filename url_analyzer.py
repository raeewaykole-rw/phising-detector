import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "bank",
    "secure",
    "update",
    "account",
    "password",
]


def analyze_url(url: str) -> dict:
    """Extract static lexical URL features."""
    parsed = urlparse(url)
    hostname = parsed.netloc or ""

    features = {
        "length": len(url),
        "has_ip": bool(re.search(r"\d+\.\d+\.\d+\.\d+", hostname)),
        "suspicious_words": any(word in url.lower() for word in SUSPICIOUS_WORDS),
        "url_depth": len([p for p in parsed.path.split("/") if p]),
        "uses_https": parsed.scheme.lower() == "https",
        "has_at_symbol": "@" in url,
        "has_double_slash_redirect": "//" in parsed.path,
        "subdomain_count": max(0, len([p for p in hostname.split(".") if p]) - 2),
    }

    return features

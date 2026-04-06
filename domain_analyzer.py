from datetime import datetime, timezone

import whois


def _normalize_creation_date(creation_date):
    if isinstance(creation_date, list):
        return creation_date[0]
    return creation_date


def domain_age(domain: str) -> int:
    """Return domain age in days, or -1 when unavailable."""
    try:
        data = whois.whois(domain)
        creation_date = _normalize_creation_date(data.creation_date)
        if creation_date is None:
            return -1

        # Normalize naive datetime to UTC assumption.
        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        return max((now - creation_date).days, 0)
    except Exception:
        return -1

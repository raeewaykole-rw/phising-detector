def calculate_risk(features: dict) -> int:
    """Deterministic explainable score in range [0, 100]."""
    score = 0

    if features.get("has_ip"):
        score += 30
    if features.get("suspicious_words"):
        score += 20
    if features.get("domain_age", 3650) != -1 and features.get("domain_age", 3650) < 10:
        score += 30
    if features.get("suspicious_js"):
        score += 20
    if features.get("external_form_actions", 0) > 0:
        score += 20
    if features.get("password_inputs", 0) > 0 and not features.get("uses_https", True):
        score += 20
    if features.get("has_at_symbol"):
        score += 15
    if features.get("has_double_slash_redirect"):
        score += 10

    # Threat intelligence boost.
    if features.get("vt_malicious", 0) > 0:
        score += 50
    if features.get("vt_suspicious", 0) > 0:
        score += 20
    if features.get("pt_verified_phish", 0) > 0:
        score += 50

    return min(score, 100)


def risk_label(score: int) -> str:
    if score >= 80:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    return "LOW"

def extract_features(all_data: dict) -> list:
    """Feature order aligned with training dataset columns."""
    return [
        int(all_data.get("length", 0)),
        int(bool(all_data.get("has_ip", False))),
        int(bool(all_data.get("suspicious_words", False))),
        int(all_data.get("domain_age", -1)),
        int(bool(all_data.get("suspicious_js", False))),
        int(all_data.get("forms_count", 0)),
        int(all_data.get("external_scripts", 0)),
        int(all_data.get("password_inputs", 0)),
        int(bool(all_data.get("uses_https", True))),
        int(all_data.get("vt_malicious", 0)),
        int(all_data.get("vt_suspicious", 0)),
        int(all_data.get("pt_verified_phish", 0)),
    ]


def feature_names() -> list:
    return [
        "length",
        "has_ip",
        "suspicious_words",
        "domain_age",
        "suspicious_js",
        "forms_count",
        "external_scripts",
        "password_inputs",
        "uses_https",
        "vt_malicious",
        "vt_suspicious",
        "pt_verified_phish",
    ]

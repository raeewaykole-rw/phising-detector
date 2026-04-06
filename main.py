from typing import Iterable, List
from urllib.parse import urlparse

from app.analyzer.content_analyzer import analyze_content
from app.analyzer.domain_analyzer import domain_age
from app.analyzer.url_analyzer import analyze_url
from app.intelligence.phishtank import check_url_phishtank
from app.intelligence.virustotal import check_url_virustotal
from app.ml.feature_extractor import extract_features
from app.ml.model import MODEL_PATH, predict
from app.utils.report import save_report
from app.utils.risk_score import calculate_risk, risk_label


def run_analysis(url: str, save_output: bool = True) -> dict:
    features = analyze_url(url)

    domain = urlparse(url).netloc
    features["domain_age"] = domain_age(domain)

    content_features = analyze_content(url)
    features.update(content_features)

    vt = check_url_virustotal(url)
    features["vt_malicious"] = vt.get("malicious", 0)
    features["vt_suspicious"] = vt.get("suspicious", 0)
    features["vt_error"] = vt.get("error", 0)

    pt = check_url_phishtank(url)
    features["pt_in_database"] = pt.get("in_database", 0)
    features["pt_verified_phish"] = pt.get("verified_phish", 0)
    features["pt_error"] = pt.get("error", 0)

    score = calculate_risk(features)

    ml_prediction = None
    if MODEL_PATH.exists():
        row = extract_features(features)
        ml_prediction = int(predict(row))

    result = {
        "url": url,
        "score": score,
        "risk": risk_label(score),
        "ml_prediction": ml_prediction,
        "details": features,
    }

    if save_output:
        save_report(result)

    return result


def run_batch_analysis(urls: Iterable[str], save_output: bool = True) -> dict:
    cleaned: List[str] = [u.strip() for u in urls if u and u.strip()]
    results = [run_analysis(url, save_output=False) for url in cleaned]

    payload = {
        "total": len(results),
        "high_risk": sum(1 for r in results if r.get("risk") == "HIGH"),
        "medium_risk": sum(1 for r in results if r.get("risk") == "MEDIUM"),
        "low_risk": sum(1 for r in results if r.get("risk") == "LOW"),
        "results": results,
    }

    if save_output:
        save_report(payload, output_path="batch_report.json")

    return payload

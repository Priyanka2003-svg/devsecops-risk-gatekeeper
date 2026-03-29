"""
risk_engine/feature_extractor.py
In CI mode: fetch metrics from SonarQube + Trivy + TruffleHog reports.
In LOCAL / DEMO mode: calls code_analyzer directly (no external tools needed).
"""

import json
import os
import requests


SONAR_URL   = os.getenv("SONAR_HOST_URL")
SONAR_TOKEN = os.getenv("SONAR_TOKEN")


def get_sonar_metrics(project_key: str = "my_project") -> dict:
    """Fetch security metrics from a running SonarQube instance."""
    if not SONAR_URL or not SONAR_TOKEN:
        raise EnvironmentError("SONAR_HOST_URL and SONAR_TOKEN env vars are required.")
    url    = f"{SONAR_URL}/api/measures/component"
    params = {
        "component": project_key,
        "metricKeys": "complexity,vulnerabilities,security_hotspots",
    }
    response = requests.get(url, params=params, auth=(SONAR_TOKEN, ""), timeout=10)
    response.raise_for_status()
    data    = response.json()
    metrics = {
        m["metric"]: float(m["value"])
        for m in data["component"]["measures"]
    }
    return metrics


def parse_trivy(report_path: str = "trivy-report.json") -> dict:
    with open(report_path) as f:
        report = json.load(f)
    total_cvss = 0
    cve_count  = 0
    for result in report.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            cve_count += 1
            total_cvss += (
                vuln.get("CVSS", {}).get("nvd", {}).get("V3Score", 0)
            )
    avg_cvss = total_cvss / cve_count if cve_count else 0
    return {"cve_count": cve_count, "avg_cvss": avg_cvss}


def parse_secrets(report_path: str = "secrets-report.json") -> dict:
    with open(report_path) as f:
        lines = f.readlines()
    return {"secret_findings": len(lines)}


def extract_features_ci(project_key: str = "my_project") -> dict:
    """
    Full CI pipeline extraction (requires SonarQube + scan output files).
    """
    features = {}
    features.update(get_sonar_metrics(project_key))
    features.update(parse_trivy())
    features.update(parse_secrets())
    return features


def extract_features_local(source_code: str) -> dict:
    """
    Local / demo extraction — no external tools required.
    Delegates entirely to the static code_analyzer.
    """
    from risk_engine.code_analyzer import analyse_code
    result = analyse_code(source_code)
    return result.to_feature_dict()

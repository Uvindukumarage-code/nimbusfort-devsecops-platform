from pathlib import Path
from typing import Any, Dict, List
import yaml

DEFAULT_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
    "INFO": 0,
}


def load_risk_weights(rules_path: str = "config/risk_rules.yaml") -> Dict[str, int]:
    path = Path(rules_path)
    if not path.exists():
        return DEFAULT_WEIGHTS.copy()
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("severity_weights", DEFAULT_WEIGHTS.copy())


def calculate_risk(findings: List[Dict[str, Any]], rules_path: str = "config/risk_rules.yaml") -> Dict[str, Any]:
    weights = load_risk_weights(rules_path)
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    scanner_counts = {"checkov": 0, "trivy": 0, "gitleaks": 0}
    total_score = 0

    for finding in findings:
        sev = finding.get("severity", "LOW").upper()
        if sev not in counts:
            counts[sev] = 0
        counts[sev] += 1

        points = int(weights.get(sev, 1))
        finding["risk_points"] = points
        total_score += points

        scanner = finding.get("scanner", "unknown")
        scanner_counts[scanner] = scanner_counts.get(scanner, 0) + 1

    if total_score >= 50 or counts["CRITICAL"] > 0:
        risk_rating = "CRITICAL"
    elif total_score >= 25 or counts["HIGH"] > 0:
        risk_rating = "HIGH"
    elif total_score >= 10 or counts["MEDIUM"] > 0:
        risk_rating = "MEDIUM"
    elif total_score > 0:
        risk_rating = "LOW"
    else:
        risk_rating = "CLEAN"

    return {
        "total_findings": len(findings),
        "severity_counts": counts,
        "scanner_counts": scanner_counts,
        "total_risk_score": total_score,
        "risk_rating": risk_rating,
    }

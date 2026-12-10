from engine.risk_engine import calculate_risk


def test_calculate_risk_weights():
    findings = [
        {"scanner": "gitleaks", "severity": "CRITICAL"},
        {"scanner": "checkov", "severity": "HIGH"},
        {"scanner": "trivy", "severity": "MEDIUM"},
        {"scanner": "trivy", "severity": "LOW"},
    ]
    summary = calculate_risk(findings)
    assert summary["total_findings"] == 4
    assert summary["total_risk_score"] == 22
    assert summary["risk_rating"] == "CRITICAL"
    assert summary["severity_counts"]["CRITICAL"] == 1
    assert summary["severity_counts"]["HIGH"] == 1

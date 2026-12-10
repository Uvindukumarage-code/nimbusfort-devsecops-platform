from engine.policy_engine import evaluate_policy


def test_policy_fails_on_critical_or_secret():
    findings = [{"category": "Exposed Secret", "severity": "CRITICAL"}]
    risk_summary = {
        "severity_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        "total_risk_score": 10,
    }
    res = evaluate_policy(findings, risk_summary)
    assert res["passed"] is False
    assert res["status"] == "FAILED"
    assert len(res["violations"]) >= 2


def test_policy_passes_when_within_thresholds():
    findings = [{"category": "Container / Config Misconfiguration", "severity": "LOW"}]
    risk_summary = {
        "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 1},
        "total_risk_score": 1,
    }
    res = evaluate_policy(findings, risk_summary)
    assert res["passed"] is True
    assert res["status"] == "PASSED"
    assert res["violations"] == []

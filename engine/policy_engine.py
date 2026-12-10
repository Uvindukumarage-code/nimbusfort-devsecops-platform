from pathlib import Path
from typing import Any, Dict, List
import yaml


def load_policy(policy_path: str = "config/policies.yaml") -> Dict[str, Any]:
    path = Path(policy_path)
    if not path.exists():
        return {
            "policy_name": "Default Fallback Policy",
            "rules": {
                "max_critical": 0,
                "max_high": 2,
                "max_medium": 15,
                "max_total_risk_score": 50,
                "fail_on_secrets": True,
            },
        }
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def evaluate_policy(
    findings: List[Dict[str, Any]],
    risk_summary: Dict[str, Any],
    policy_path: str = "config/policies.yaml",
) -> Dict[str, Any]:
    policy = load_policy(policy_path)
    rules = policy.get("rules", {})
    counts = risk_summary.get("severity_counts", {})
    total_score = risk_summary.get("total_risk_score", 0)
    violations = []

    max_critical = rules.get("max_critical")
    if max_critical is not None and counts.get("CRITICAL", 0) > max_critical:
        violations.append(
            f"Critical findings ({counts.get('CRITICAL', 0)}) exceed allowed maximum ({max_critical})."
        )

    max_high = rules.get("max_high")
    if max_high is not None and counts.get("HIGH", 0) > max_high:
        violations.append(
            f"High findings ({counts.get('HIGH', 0)}) exceed allowed maximum ({max_high})."
        )

    max_medium = rules.get("max_medium")
    if max_medium is not None and counts.get("MEDIUM", 0) > max_medium:
        violations.append(
            f"Medium findings ({counts.get('MEDIUM', 0)}) exceed allowed maximum ({max_medium})."
        )

    max_score = rules.get("max_total_risk_score")
    if max_score is not None and total_score > max_score:
        violations.append(
            f"Total risk score ({total_score}) exceeds allowed maximum ({max_score})."
        )

    if rules.get("fail_on_secrets", True):
        secret_count = sum(1 for f in findings if f.get("category") == "Exposed Secret")
        if secret_count > 0:
            violations.append(f"Exposed secrets detected ({secret_count}); zero secrets allowed.")

    passed = len(violations) == 0
    return {
        "policy_name": policy.get("policy_name", "NimbusFort Policy"),
        "passed": passed,
        "status": "PASSED" if passed else "FAILED",
        "violations": violations,
    }

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from scanners.checkov_scanner import run_checkov
from scanners.trivy_scanner import run_trivy_config, run_trivy_image
from scanners.gitleaks_scanner import run_gitleaks
from engine.normalizer import normalize_checkov, normalize_trivy, normalize_gitleaks
from engine.deduplicator import deduplicate_findings
from engine.risk_engine import calculate_risk
from engine.policy_engine import evaluate_policy


def run_security_scan(
    target_dir: str = "testdata",
    container_image: Optional[str] = None,
    no_git: bool = True,
    rules_path: str = "config/risk_rules.yaml",
    policy_path: str = "config/policies.yaml",
) -> Dict[str, Any]:
    """Execute all configured scanners, normalize, deduplicate, score, and evaluate policy."""
    raw_checkov = run_checkov(target_dir)
    raw_trivy_cfg = run_trivy_config(target_dir)
    raw_gitleaks = run_gitleaks(target_dir, no_git=no_git)

    all_findings = []
    all_findings.extend(normalize_checkov(raw_checkov))
    all_findings.extend(normalize_trivy(raw_trivy_cfg))
    all_findings.extend(normalize_gitleaks(raw_gitleaks))

    if container_image:
        raw_trivy_img = run_trivy_image(container_image)
        all_findings.extend(normalize_trivy(raw_trivy_img))

    unique_findings = deduplicate_findings(all_findings)

    # Sort findings by severity priority
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    unique_findings.sort(key=lambda x: severity_order.get(x.get("severity", "INFO"), 5))

    risk_summary = calculate_risk(unique_findings, rules_path=rules_path)
    policy_result = evaluate_policy(unique_findings, risk_summary, policy_path=policy_path)

    return {
        "platform": "NimbusFort",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": target_dir,
        "container_image": container_image,
        "summary": risk_summary,
        "policy": policy_result,
        "findings": unique_findings,
    }

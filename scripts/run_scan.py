import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from engine.orchestrator import run_security_scan
from reporting.json_report import write_json_report
from reporting.html_report import write_html_report


def main() -> int:
    parser = argparse.ArgumentParser(description="NimbusFort Security Assurance & DevSecOps CLI")
    parser.add_argument("--target", default="testdata", help="Directory to scan (default: testdata)")
    parser.add_argument("--image", default=None, help="Optional container image to scan with Trivy")
    parser.add_argument("--git-history", action="store_true", help="Scan full Git commit history with Gitleaks")
    parser.add_argument("--json-out", default="reports/nimbusfort-report.json", help="JSON report output path")
    parser.add_argument("--html-out", default="reports/nimbusfort-report.html", help="HTML report output path")
    parser.add_argument("--soft-fail", action="store_true", help="Always exit with code 0 even if policy fails")
    args = parser.parse_args()

    print(f"=== NimbusFort Security Scan Started (Target: {args.target}) ===")
    result = run_security_scan(
        target_dir=args.target,
        container_image=args.image,
        no_git=not args.git_history,
    )

    json_path = write_json_report(result, output_path=args.json_out)
    html_path = write_html_report(result, output_path=args.html_out)

    summary = result["summary"]
    policy = result["policy"]
    sev = summary["severity_counts"]

    print(f"Total Findings : {summary['total_findings']} "
          f"(Critical: {sev['CRITICAL']}, High: {sev['HIGH']}, Medium: {sev['MEDIUM']}, Low: {sev['LOW']})")
    print(f"Total Risk Score: {summary['total_risk_score']} ({summary['risk_rating']})")
    print(f"JSON Report    : {json_path}")
    print(f"HTML Report    : {html_path}")
    print(f"Policy Decision: {policy['status']} ({policy['policy_name']})")

    if policy["violations"]:
        print("\nPolicy Violations:")
        for violation in policy["violations"]:
            print(f"  - {violation}")

    if not policy["passed"] and not args.soft_fail:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

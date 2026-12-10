import json
from reporting.json_report import write_json_report
from reporting.html_report import write_html_report


def test_write_reports(tmp_path):
    sample_scan = {
        "platform": "NimbusFort",
        "timestamp": "2026-12-10T00:00:00Z",
        "target": "testdata",
        "summary": {
            "total_findings": 1,
            "severity_counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "scanner_counts": {"checkov": 1, "trivy": 0, "gitleaks": 0},
            "total_risk_score": 7,
            "risk_rating": "HIGH",
        },
        "policy": {
            "policy_name": "Test Policy",
            "passed": True,
            "status": "PASSED",
            "violations": [],
        },
        "findings": [
            {
                "id": "CKV_AWS_24",
                "scanner": "checkov",
                "severity": "HIGH",
                "title": "Open SSH port 22",
                "file_path": "vulnerable.tf",
                "line": 5,
                "remediation": "Restrict CIDR block",
                "risk_points": 7,
            }
        ],
    }

    json_file = tmp_path / "report.json"
    html_file = tmp_path / "report.html"

    write_json_report(sample_scan, str(json_file))
    write_html_report(sample_scan, str(html_file))

    assert json_file.exists()
    loaded = json.loads(json_file.read_text(encoding="utf-8"))
    assert loaded["platform"] == "NimbusFort"

    assert html_file.exists()
    html_text = html_file.read_text(encoding="utf-8")
    assert "NimbusFort Security Assessment" in html_text
    assert "CKV_AWS_24" in html_text

from engine.normalizer import normalize_checkov, normalize_trivy, normalize_gitleaks


def test_normalize_checkov():
    raw = {
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_24",
                    "check_name": "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
                    "file_path": "/testdata/terraform/vulnerable.tf",
                    "file_line_range": [1, 10],
                    "guideline": "Restrict SSH CIDR",
                }
            ]
        }
    }
    findings = normalize_checkov(raw)
    assert len(findings) == 1
    assert findings[0]["scanner"] == "checkov"
    assert findings[0]["id"] == "CKV_AWS_24"
    assert findings[0]["file_path"] == "testdata/terraform/vulnerable.tf"
    assert findings[0]["line"] == 1


def test_normalize_trivy_misconfig():
    raw = {
        "Results": [
            {
                "Target": "vulnerable.Dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS-0002",
                        "Title": "Image user should not be 'root'",
                        "Severity": "HIGH",
                        "Resolution": "Add USER non-root",
                        "CauseMetadata": {"StartLine": 2},
                    }
                ],
            }
        ]
    }
    findings = normalize_trivy(raw)
    assert len(findings) == 1
    assert findings[0]["scanner"] == "trivy"
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["line"] == 2


def test_normalize_gitleaks():
    raw = [
        {
            "RuleID": "aws-access-token",
            "Description": "AWS key detected",
            "File": "testdata/secrets/sample_credentials.txt",
            "StartLine": 1,
        }
    ]
    findings = normalize_gitleaks(raw)
    assert len(findings) == 1
    assert findings[0]["scanner"] == "gitleaks"
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["category"] == "Exposed Secret"

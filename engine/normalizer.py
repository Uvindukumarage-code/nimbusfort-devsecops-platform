import hashlib
from typing import Any, Dict, List


def _make_fingerprint(scanner: str, rule_id: str, file_path: str, line: int) -> str:
    raw = f"{scanner}:{rule_id}:{file_path}:{line}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _normalize_severity(raw_sev: Any, fallback: str = "MEDIUM") -> str:
    if not raw_sev:
        return fallback
    sev = str(raw_sev).strip().upper()
    mapping = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM",
        "LOW": "LOW",
        "INFO": "INFO",
        "INFORMATIONAL": "INFO",
        "UNKNOWN": fallback,
    }
    return mapping.get(sev, fallback)


def normalize_checkov(raw_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = []
    failed = raw_data.get("results", {}).get("failed_checks", [])
    for item in failed:
        rule_id = item.get("check_id", "CKV_UNKNOWN")
        file_path = item.get("file_path", "").lstrip("/")
        line_range = item.get("file_line_range") or [0, 0]
        line = int(line_range[0]) if line_range else 0
        # Checkov open-source JSON often omits severity; default to HIGH for public/encryption rules or MEDIUM
        severity = _normalize_severity(item.get("severity"), fallback="HIGH")
        title = item.get("check_name", "Terraform Misconfiguration")
        guideline = item.get("guideline") or "Review Terraform resource configuration and restrict access or enable encryption."

        findings.append({
            "id": rule_id,
            "scanner": "checkov",
            "category": "IaC Misconfiguration",
            "severity": severity,
            "title": title,
            "description": f"{title} in {file_path} (lines {line_range[0]}-{line_range[-1]}).",
            "file_path": file_path,
            "line": line,
            "remediation": guideline,
            "fingerprint": _make_fingerprint("checkov", rule_id, file_path, line),
        })
    return findings


def normalize_trivy(raw_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = []
    for result in raw_data.get("Results", []):
        target = result.get("Target", "unknown")
        # 1. Misconfigurations (Dockerfiles, IaC)
        for misconf in result.get("Misconfigurations", []) or []:
            rule_id = misconf.get("ID", "TRIVY_MISCONF")
            severity = _normalize_severity(misconf.get("Severity"), fallback="MEDIUM")
            cause = misconf.get("CauseMetadata", {})
            line = int(cause.get("StartLine", 0) or 0)
            title = misconf.get("Title", "Container/Config Misconfiguration")
            desc = misconf.get("Description") or misconf.get("Message") or title
            remediation = misconf.get("Resolution") or "Update configuration according to Trivy security guidance."

            findings.append({
                "id": rule_id,
                "scanner": "trivy",
                "category": "Container / Config Misconfiguration",
                "severity": severity,
                "title": title,
                "description": desc,
                "file_path": target,
                "line": line,
                "remediation": remediation,
                "fingerprint": _make_fingerprint("trivy", rule_id, target, line),
            })

        # 2. Package Vulnerabilities (CVEs)
        for vuln in result.get("Vulnerabilities", []) or []:
            vuln_id = vuln.get("VulnerabilityID", "CVE_UNKNOWN")
            pkg = vuln.get("PkgName", "unknown-package")
            severity = _normalize_severity(vuln.get("Severity"), fallback="MEDIUM")
            fixed_ver = vuln.get("FixedVersion")
            remediation = (
                f"Upgrade {pkg} from {vuln.get('InstalledVersion')} to {fixed_ver}."
                if fixed_ver
                else f"No fixed version available yet for {pkg}; consider minimal base image."
            )

            findings.append({
                "id": vuln_id,
                "scanner": "trivy",
                "category": "Vulnerability (CVE)",
                "severity": severity,
                "title": f"{vuln_id} in {pkg}",
                "description": vuln.get("Title") or vuln.get("Description") or f"Vulnerable package {pkg}",
                "file_path": target,
                "line": 0,
                "remediation": remediation,
                "fingerprint": _make_fingerprint("trivy", f"{vuln_id}:{pkg}", target, 0),
            })
    return findings


def normalize_gitleaks(raw_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings = []
    for item in raw_findings:
        rule_id = item.get("RuleID", "secret-leak")
        file_path = item.get("File", "unknown")
        line = int(item.get("StartLine", 0) or 0)
        desc = item.get("Description", "Exposed credential or secret detected.")

        findings.append({
            "id": rule_id,
            "scanner": "gitleaks",
            "category": "Exposed Secret",
            "severity": "CRITICAL",
            "title": f"Exposed Secret ({rule_id})",
            "description": f"{desc} Detected in {file_path} at line {line}.",
            "file_path": file_path,
            "line": line,
            "remediation": "Revoke and rotate the exposed credential immediately, remove it from Git history, and use environment variables or a secret manager.",
            "fingerprint": _make_fingerprint("gitleaks", rule_id, file_path, line),
        })
    return findings

from typing import Any, Dict, List


def deduplicate_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Remove duplicate findings based on deterministic fingerprint while preserving order."""
    seen = set()
    unique_findings = []
    for finding in findings:
        fp = finding.get("fingerprint")
        if fp and fp in seen:
            continue
        if fp:
            seen.add(fp)
        unique_findings.append(finding)
    return unique_findings

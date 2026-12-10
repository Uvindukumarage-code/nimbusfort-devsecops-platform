import json
from pathlib import Path
from typing import Any, Dict


def write_json_report(scan_result: Dict[str, Any], output_path: str = "reports/nimbusfort-report.json") -> str:
    """Write standardized scan results to a formatted JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(scan_result, f, indent=2)
    return str(path)

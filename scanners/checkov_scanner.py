import json
import subprocess
from pathlib import Path


def run_checkov(target_path: str) -> dict:
    """Run Checkov against a directory and return parsed JSON output."""
    path = Path(target_path)
    if not path.exists():
        return {"error": f"Target path not found: {target_path}", "results": {"failed_checks": []}}

    cmd = [
        "checkov",
        "-d", str(path),
        "--framework", "terraform",
        "-o", "json",
        "--soft-fail",
        "--quiet",
    ]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        stdout = proc.stdout.strip()
        if not stdout:
            return {"results": {"failed_checks": []}}

        data = json.loads(stdout)
        # Checkov returns a list if multiple frameworks ran, or a dict for a single framework
        if isinstance(data, list):
            merged_failed = []
            for item in data:
                merged_failed.extend(item.get("results", {}).get("failed_checks", []))
            return {"results": {"failed_checks": merged_failed}}
        return data

    except FileNotFoundError:
        return {"error": "checkov binary not found in PATH", "results": {"failed_checks": []}}
    except json.JSONDecodeError as exc:
        return {"error": f"Failed to parse Checkov JSON: {exc}", "results": {"failed_checks": []}}

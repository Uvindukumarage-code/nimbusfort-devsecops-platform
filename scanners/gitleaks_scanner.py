import json
import os
import subprocess
import tempfile
from pathlib import Path


def run_gitleaks(target_path: str, no_git: bool = True) -> list:
    """Run Gitleaks secret detection on a target path and return raw finding dicts."""
    path = Path(target_path)
    if not path.exists():
        return []

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_file = tmp.name

    cmd = [
        "gitleaks",
        "detect",
        "--source", str(path),
        "--report-format", "json",
        "--report-path", report_file,
        "--exit-code", "0",
        "--no-banner",
        "--log-level", "error",
    ]
    if no_git:
        cmd.append("--no-git")

    try:
        subprocess.run(cmd, capture_output=True, text=True, check=False)
        if not os.path.exists(report_file) or os.path.getsize(report_file) == 0:
            return []
        with open(report_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except (FileNotFoundError, json.JSONDecodeError):
        return []
    finally:
        if os.path.exists(report_file):
            os.remove(report_file)

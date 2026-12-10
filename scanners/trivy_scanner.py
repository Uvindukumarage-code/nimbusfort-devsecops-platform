import json
import subprocess
from pathlib import Path


def run_trivy_config(target_path: str) -> dict:
    """Run Trivy misconfiguration/IaC scan on a target directory or file."""
    path = Path(target_path)
    if not path.exists():
        return {"error": f"Target path not found: {target_path}", "Results": []}

    cmd = [
        "trivy",
        "config",
        str(path),
        "--format", "json",
        "--quiet",
    ]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        stdout = proc.stdout.strip()
        if not stdout:
            return {"Results": []}
        return json.loads(stdout)

    except FileNotFoundError:
        return {"error": "trivy binary not found in PATH", "Results": []}
    except json.JSONDecodeError as exc:
        return {"error": f"Failed to parse Trivy JSON: {exc}", "Results": []}


def run_trivy_image(image_name: str) -> dict:
    """Run Trivy vulnerability scan on a container image."""
    cmd = [
        "trivy",
        "image",
        image_name,
        "--format", "json",
        "--quiet",
    ]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        stdout = proc.stdout.strip()
        if not stdout:
            return {"Results": []}
        return json.loads(stdout)

    except FileNotFoundError:
        return {"error": "trivy binary not found in PATH", "Results": []}
    except json.JSONDecodeError as exc:
        return {"error": f"Failed to parse Trivy image JSON: {exc}", "Results": []}

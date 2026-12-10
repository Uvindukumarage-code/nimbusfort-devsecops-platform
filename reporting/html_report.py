from pathlib import Path
from typing import Any, Dict
from jinja2 import Environment, FileSystemLoader, select_autoescape


def write_html_report(
    scan_result: Dict[str, Any],
    output_path: str = "reports/nimbusfort-report.html",
    template_dir: str = "reporting/templates",
) -> str:
    """Render scan results into a standalone HTML report."""
    env = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")
    rendered = template.render(report=scan_result)

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(rendered)
    return str(path)

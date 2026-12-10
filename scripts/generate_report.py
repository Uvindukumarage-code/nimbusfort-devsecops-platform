import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from reporting.html_report import write_html_report


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate HTML report from an existing NimbusFort JSON report.")
    parser.add_argument("--input", default="reports/nimbusfort-report.json", help="Path to input JSON report")
    parser.add_argument("--output", default="reports/nimbusfort-report.html", help="Path to output HTML report")
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"[ERROR] JSON report not found: {input_path}")
        return 1

    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    html_file = write_html_report(data, output_path=args.output)
    print(f"[OK] HTML report generated: {html_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())


# NimbusFort - Security Assurance & DevSecOps Automation Platform

[![NimbusFort Security Gate](https://github.com/Uvindukumarage-code/nimbusfort/actions/workflows/security-pipeline.yml/badge.svg)](https://github.com/Uvindukumarage-code/nimbusfort/actions/workflows/security-pipeline.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Security](https://img.shields.io/badge/DevSecOps-Checkov%20%7C%20Trivy%20%7C%20Gitleaks-1904DA?logo=aquasecurity&logoColor=white)

An automated DevSecOps security assurance platform and CI/CD policy gate built with **Python**, **Checkov**, **Trivy**, and **Gitleaks**, automated through **GitHub Actions**[cite: 1].

---

## Project Overview

NimbusFort provides a centralized security assessment engine that orchestrates multiple open-source static analysis and vulnerability scanners across Infrastructure-as-Code (Terraform), container configurations, and source repositories[cite: 1].

It normalizes raw scanner outputs into a unified finding schema, deduplicates overlapping alerts, calculates project-defined risk scores, enforces configurable pass/fail security policies, and generates machine-readable JSON alongside interactive HTML reports[cite: 1].

The repository includes controlled vulnerable and hardened test fixtures (`testdata/`) to validate scanner detection, risk scoring, and automated build blocking[cite: 1].

---

## Key Features

- **Multi-Scanner Orchestration:** Executes Checkov (Terraform IaC), Trivy (Dockerfiles, configs, and container images), and Gitleaks (hardcoded secrets and credentials) via Python subprocess wrappers[cite: 1].
- **Finding Normalization:** Standardizes disparate scanner schemas into a consistent internal data structure with severity levels, file paths, line numbers, and remediation guidance[cite: 1].
- **Deterministic Deduplication:** Generates SHA-256 fingerprints per finding to eliminate duplicate alerts across scan runs[cite: 1].
- **Custom Risk Scoring Engine:** Applies configurable severity weights (`CRITICAL=10`, `HIGH=7`, `MEDIUM=4`, `LOW=1`) from `config/risk_rules.yaml` to compute aggregate repository risk scores[cite: 1].
- **Configurable Policy Gate:** Evaluates findings against thresholds in `config/policies.yaml` and returns exit code `1` to block non-compliant builds in CI/CD[cite: 1].
- **Dual Report Generation:** Outputs structured JSON reports (`nimbusfort-report.json`) and standalone interactive HTML dashboards (`nimbusfort-report.html`) with live severity filtering and search[cite: 1].
- **Automated CI/CD Security Gate:** Runs unit tests, enforces strict security checks on production source code, and archives demo scan artifacts on every push or pull request[cite: 1].

---

## Report Preview

<!-- Add your actual HTML report screenshot here -->

![NimbusFort Security Assessment Report](screenshots/report.png)

---

## Architecture & CI/CD Pipeline

The project uses an automated GitHub Actions pipeline triggered by pushes and pull requests targeting the `main` branch[cite: 1].

```text
              Developer
                  |
                  v
             GitHub Push
                  |
                  v
          Pytest Unit Suite
                  |
                  v
       NimbusFort Orchestrator
       (Checkov + Trivy + Gitleaks)
                  |
                  v
        Normalize & Deduplicate
                  |
                  v
       Risk & Policy Evaluation
                  |
           +------+------+
           |             |
         Failed        Passed
           |             |
           v             v
      Block Build   Archive Reports
                    (JSON & HTML)

```

### Pipeline Stages

**1. Unit Testing**

The GitHub Actions workflow executes `python -m pytest -v` to verify:

* Multi-scanner finding normalization.


* SHA-256 fingerprint deduplication.


* Risk weight calculation and severity aggregation.


* Policy gate pass/fail threshold evaluation.


* JSON and Jinja2 HTML report generation.



**2. Scanner Execution & Normalization**

Python wrappers invoke `checkov`, `trivy`, and `gitleaks` in JSON output mode and map all findings into a unified schema.

**3. Risk Scoring & Policy Gate Enforcement**

The analysis engine computes the total risk score and checks `config/policies.yaml` rules (maximum allowed Critical, High, Medium findings, total risk score ceiling, and zero-tolerance secret detection).

* **Production Scan:** Runs strictly against `engine/` and fails the build if any policy rule is breached.


* **Demo Assessment Scan:** Runs against `testdata/` with `--soft-fail` to generate full demonstration reports without breaking the main branch status.



**4. Report Artifact Archival**

Using `if: always()`, GitHub Actions uploads both JSON and interactive HTML assessment reports (`prod-report` and `nimbusfort-demo-report`) as downloadable workflow artifacts.

---

## Technology Stack

| Technology | Purpose |
| --- | --- |
| Python 3.11+ | Core orchestration, normalization, risk scoring, and policy engine |
| Checkov | Terraform and Infrastructure-as-Code static security analysis |
| Trivy | Container image, Dockerfile, and configuration vulnerability scanning |
| Gitleaks | Hardcoded secret and credential detection |
| PyYAML | Externalized risk weight and policy threshold configuration |
| Jinja2 | Interactive HTML security report templating |
| Pytest | Automated unit testing |
| GitHub Actions | Automated CI/CD security pipeline and artifact archival |

---

## Project Structure

```text
nimbusfort/
├── .github/
│   └── workflows/
│       └── security-pipeline.yml
│
├── config/
│   ├── policies.yaml
│   └── risk_rules.yaml
│
├── engine/
│   ├── __init__.py
│   ├── orchestrator.py
│   ├── normalizer.py
│   ├── deduplicator.py
│   ├── risk_engine.py
│   └── policy_engine.py
│
├── reporting/
│   ├── __init__.py
│   ├── json_report.py
│   ├── html_report.py
│   └── templates/
│       └── report.html
│
├── scanners/
│   ├── __init__.py
│   ├── checkov_scanner.py
│   ├── trivy_scanner.py
│   └── gitleaks_scanner.py
│
├── scripts/
│   ├── run_scan.py
│   └── generate_report.py
│
├── testdata/
│   ├── terraform/
│   │   ├── vulnerable.tf
│   │   └── secure.tf
│   ├── docker/
│   │   ├── vulnerable.Dockerfile
│   │   └── secure.Dockerfile
│   └── secrets/
│       └── sample_credentials.txt
│
├── tests/
│   ├── test_normalizer.py
│   ├── test_deduplicator.py
│   ├── test_risk_engine.py
│   ├── test_policy_engine.py
│   └── test_reporting.py
│
├── reports/
│   └── .gitkeep
│
├── config.example.yaml
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md

```

---

## Installation & Local Setup

### Prerequisites

* Git
* Python 3.11+
* Checkov, Trivy, and Gitleaks installed in your system `PATH`



### 1. Clone the Repository

```bash
git clone [https://github.com/Uvindukumarage-code/nimbusfort.git](https://github.com/Uvindukumarage-code/nimbusfort.git)

cd nimbusfort

```

### 2. Install Python Dependencies

```bash
pip install -r requirements.txt

```

### 3. Run a Security Scan

```bash
python scripts/run_scan.py --target testdata

```

### 4. View the Interactive HTML Report

Open the generated report in your browser:

```text
reports/nimbusfort-report.html

```

Or serve the `reports/` directory locally:

```bash
python3 -m http.server 8080 --directory reports

```

### 5. Optional CLI Flags

```bash
# Scan a container image alongside a directory
python scripts/run_scan.py --target testdata --image alpine:3.20

# Scan full Git commit history for leaked secrets
python scripts/run_scan.py --target . --git-history

# Run in audit mode (always exit 0 even if policy thresholds fail)
python scripts/run_scan.py --target testdata --soft-fail

# Regenerate HTML report from an existing JSON report
python scripts/generate_report.py --input reports/nimbusfort-report.json --output reports/nimbusfort-report.html

```

---

## Running Automated Tests Locally

Execute the Pytest unit test suite:

```bash
python -m pytest -v

```

The test suite validates scanner normalization, SHA-256 fingerprint deduplication, custom risk weight scoring, policy gate rule evaluation, and JSON/HTML report generation.

---

## Risk Scoring & Policy Configuration

NimbusFort separates scanner execution from organizational risk tolerance using two YAML configuration files:

* **`config/risk_rules.yaml`:** Defines project-specific severity weights (`CRITICAL: 10`, `HIGH: 7`, `MEDIUM: 4`, `LOW: 1`, `INFO: 0`), distinct from raw CVSS base scores.


* **`config/policies.yaml`:** Defines release gate thresholds (`max_critical: 0`, `max_high: 2`, `max_medium: 15`, `max_total_risk_score: 50`, `fail_on_secrets: true`).



When any policy rule is violated, `scripts/run_scan.py` prints the exact policy violations and exits with code `1` to halt CI/CD deployment.

---

## Current Limitations

* Checkov integration currently targets Terraform configurations (`--framework terraform`) rather than all supported IaC frameworks.


* Deduplication relies on exact `(scanner, rule_id, file_path, line)` fingerprints rather than cross-scanner semantic correlation.


* Reports are generated as static local files and CI artifacts rather than stored in a persistent historical database.


* Secrets scanning defaults to working-tree files unless `--git-history` is explicitly passed.



---

## Future Improvements

* Add a lightweight interactive Streamlit dashboard (`app.py`) to visualize historical scan trends across commits.


* Expand Checkov support to scan Kubernetes manifests, CloudFormation, and Helm charts.


* Implement cross-scanner finding correlation to group related Dockerfile and image CVE alerts.


* Add SARIF output export for native GitHub Code Scanning Security tab integration.
* Package NimbusFort itself as a containerized CLI image for drop-in CI/CD usage.

---

## Author

**Uvindu Kumarage**

Software Engineering Undergraduate

GitHub: [@UvinduKumarage-code](https://github.com/Uvindukumarage-code)

---

*NimbusFort is a learning and portfolio project focused on DevSecOps automation, security policy enforcement, and cloud infrastructure assurance.*

```

```

# 🛡 ChainGuard

![Python](https://img.shields.io/badge/Python-3.10%2B-blue) ![Security](https://img.shields.io/badge/DevSecOps-OSV-green) ![License](https://img.shields.io/badge/License-MIT-yellow) ![CI](https://img.shields.io/badge/GitHub_Actions-enabled-2088FF)

**Automated Software Supply Chain & Dependency Vulnerability Scanner.** A lightweight Python CLI for CI/CD dependency auditing, using the [OSV API](https://osv.dev/) without an API key.

## Features

- PyPI `requirements.txt` and npm `package.json` manifest parsing.
- OSV batch vulnerability lookup, severity, summary, and fixed-version extraction.
- Rich terminal table, JSON findings, CycloneDX-style component inventory (SBOM), and **one-click CSV export**.
- **Modern, self-contained offline HTML security dashboard** featuring:
  - Dark/light theme toggle with `localStorage` persistence and automatic **PASS / POLICY RISK** status badge.
  - Color-accented KPI summary cards and inline offline analytics (**Severity Distribution** stacked bar & **Ecosystem Breakdown**).
  - Live search (package, CVE/OSV ID, version, summary), clickable **severity filter pills**, and ecosystem dropdown.
  - Expandable finding rows with full advisory summaries, direct links to [OSV.dev](https://osv.dev/), and suggested remediation commands (`pip install` / `npm install`).
- Configurable `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` failure gate for CI/CD pipelines.
- Offline unit tests with mocked OSV API calls.

## Demo

### Video Walkthrough

https://github.com/user-attachments/assets/70466dbe-26ab-4680-8f9f-f8e1161aea43

### Screenshots

| | |
| :---: | :---: |
| ![ChainGuard Screenshot 1](screenshots/Screenshot%202026-12-31%20205236.png) | ![ChainGuard Screenshot 2](screenshots/Screenshot%202026-12-31%20205259.png) |
| ![ChainGuard Screenshot 3](screenshots/Screenshot%202026-12-31%20205325.png) | ![ChainGuard Screenshot 4](screenshots/Screenshot%202026-12-31%20205349.png) |

## Install

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e '.[dev]'
```

## Run

```bash
chainguard scan samples --fail-on HIGH --json findings.json --html dashboard.html --sbom sbom.json
pytest -q
```

Open `dashboard.html` locally in any modern browser. The dashboard works offline after the scan completes.

### CLI output (illustrative)

```text
ChainGuard  Packages: 6  Vulnerable: 6
Package   Version   Ecosystem  CVE / ID        Severity  Fixed
requests  2.19.1    PyPI       CVE-2018-18074  HIGH      2.20.0
```

Exit codes: **0** no findings at/above threshold; **1** policy failure; **2** scan/configuration/API error. Unknown severity is reported but does not trigger a threshold.

## GitHub Actions

`.github/workflows/chainguard.yml` installs the package, runs offline tests, scans `samples/`, and fails on HIGH/CRITICAL findings. Reports (`findings.json`, `dashboard.html`, `sbom.json`) are uploaded as artifacts even when the scan step fails. For production, change the scan target to your actual dependency manifests.

## Scope and limitations

- Exact `==` pins for PyPI and exact semver for npm are supported. Unpinned/ranged dependencies are warned about and skipped; this scanner does not resolve dependency trees or lockfiles.
- Severity is derived from OSV database-specific labels or numeric severity scores where present; CVSS vector-only advisories are marked `UNKNOWN`. No guessing.
- API errors fail closed with exit code `2`; internet access is required for live scans.
- SBOM output is a **basic CycloneDX-style inventory**, not a fully validated CycloneDX SBOM or signed attestation.
- This is an educational DevSecOps portfolio tool, not a substitute for production SCA and dependency resolution.

## License

This project is licensed under the [MIT License](License).

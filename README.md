# 🛡 ChainGuard

![Python](https://img.shields.io/badge/Python-3.10%2B-blue) ![Security](https://img.shields.io/badge/DevSecOps-OSV-green) ![License](https://img.shields.io/badge/License-MIT-yellow) ![CI](https://img.shields.io/badge/GitHub_Actions-enabled-2088FF)

**Automated Software Supply Chain & Dependency Vulnerability Scanner.** A lightweight Python CLI for CI/CD dependency auditing, using the [OSV API](https://osv.dev/) without an API key.

## Features

- PyPI `requirements.txt` and npm `package.json` manifest parsing.
- OSV batch vulnerability lookup, severity and fixed-version extraction.
- Rich terminal table, JSON findings, CycloneDX-style component inventory, and **interactive, self-contained HTML security dashboard**.
- Dashboard includes severity KPIs, live search, severity filter and dark/light theme.
- Configurable HIGH/CRITICAL/MEDIUM/LOW failure gate; offline unit tests with mocked OSV calls.

## Install

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -e '.[dev]'
```

## Run

```bash
chainguard scan samples --fail-on HIGH --json findings.json --html dashboard.html --sbom sbom.json
chainguard scan samples --no-fail --json findings.json --html dashboard.html --sbom sbom.json
pytest -q
```

Open `dashboard.html` locally in any modern browser. The dashboard works offline after the scan completes.

### CLI output (illustrative)

```text
ChainGuard  Packages: 6  Vulnerable: 4
Package   Version   Ecosystem  CVE / ID        Severity  Fixed
requests  2.19.1    PyPI       CVE-...         HIGH      ...
```

Exit codes: **0** no findings at/above threshold; **1** policy failure; **2** scan/configuration/API error. Unknown severity is reported but does not trigger a threshold.

## GitHub Actions

`.github/workflows/chainguard.yml` installs the package, runs offline tests, and scans the intentionally vulnerable `samples/` in report-only mode. Reports are uploaded as artifacts. By default, scans fail on HIGH or greater findings; use `--no-fail` to generate reports without applying that severity gate. For production, change the scan target to your actual dependency manifests.

## Scope and limitations

- Exact `==` pins for PyPI and exact semver for npm are supported. Unpinned/ranged dependencies are warned about and skipped; this scanner does not resolve dependency trees or lockfiles.
- Severity is derived from OSV database-specific labels or numeric severity scores where present; CVSS vector-only advisories are marked UNKNOWN. No guessing.
- API errors fail closed with exit code 2; internet access is required for live scans.
- SBOM output is a **basic CycloneDX-style inventory**, not a fully validated CycloneDX SBOM or signed attestation.
- This is an educational DevSecOps portfolio tool, not a substitute for production SCA and dependency resolution.

## License

MIT License. Copyright (c) 2026 ChainGuard contributors. Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to inclusion of this notice. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

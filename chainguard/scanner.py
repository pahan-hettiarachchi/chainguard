"""Scanning coordination and risk accounting."""
from pathlib import Path
import requests
from .parsers import parse_manifest
from .osv_client import query_batch

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')


def scan(path):
    path = Path(path)
    if path.is_dir():
        manifests = sorted([*path.rglob('*requirements.txt'), *path.rglob('*package.json')])
        manifests = [p for p in manifests if not any(x in p.parts for x in ('node_modules', '.venv', 'venv', '.git'))]
    else:
        manifests = [path]
    if not manifests:
        raise ValueError('No supported manifests found')
    packages = []
    for manifest in manifests:
        packages.extend(parse_manifest(manifest))
    packages = list({(p['ecosystem'], p['name'], p['version']): p for p in packages}.values())
    try:
        findings, warnings = query_batch(packages)
    except (requests.RequestException, ValueError) as exc:
        raise RuntimeError(f'OSV scan failed: {exc}') from exc
    counts = {severity: sum(f['severity'] == severity for f in findings) for severity in SEVERITIES}
    return {'packages': packages, 'findings': findings, 'warnings': warnings, 'summary': {'total_packages': len(packages), 'vulnerable_packages': len({(f['ecosystem'], f['name'], f['version']) for f in findings}), 'severity_counts': counts}}


def exceeds_threshold(findings, threshold):
    ranks = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}
    return any(ranks.get(f['severity'], 0) >= ranks[threshold] for f in findings)

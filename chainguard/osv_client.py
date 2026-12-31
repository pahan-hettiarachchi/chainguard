"""OSV batch API client. No authentication required."""
import requests

URL = 'https://api.osv.dev/v1/querybatch'
DETAIL_URL = 'https://api.osv.dev/v1/vulns/'


def _severity(vuln):
    # OSV severity is often CVSS vector; prefer database_specific severity if available.
    value = (vuln.get('database_specific') or {}).get('severity', '')
    if value.upper() in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
        return value.upper()
    for item in vuln.get('severity', []):
        score = item.get('score', '')
        try:
            number = float(score)
            return 'CRITICAL' if number >= 9 else 'HIGH' if number >= 7 else 'MEDIUM' if number >= 4 else 'LOW'
        except (ValueError, TypeError):
            pass
    return 'UNKNOWN'


def _fixed(vuln, package):
    for affected in vuln.get('affected', []):
        pkg = affected.get('package', {})
        if pkg.get('name', '').lower() != package['name'].lower() or pkg.get('ecosystem') != package['ecosystem']:
            continue
        for entry in affected.get('ranges', []):
            for event in entry.get('events', []):
                if event.get('fixed'):
                    return event['fixed']
    return None


def query_batch(packages, timeout=12, session=None):
    """Return (findings, warnings); network errors raise requests.RequestException."""
    session = session or requests.Session()
    findings, warnings = [], []
    pinned = []
    for pkg in packages:
        if pkg['version']:
            pinned.append(pkg)
        else:
            warnings.append(f"Skipped unpinned dependency: {pkg['name']} ({pkg['ecosystem']})")
    for start in range(0, len(pinned), 100):
        batch = pinned[start:start + 100]
        payload = {'queries': [{'package': {'name': p['name'], 'ecosystem': p['ecosystem']}, 'version': p['version']} for p in batch]}
        response = session.post(URL, json=payload, timeout=timeout)
        response.raise_for_status()
        results = response.json().get('results', [])
        if len(results) != len(batch):
            raise ValueError('OSV returned an unexpected number of results')
        cache = {}
        for pkg, item in zip(batch, results):
            for brief in item.get('vulns', []):
                vid = brief['id']
                if vid not in cache:
                    detail = session.get(DETAIL_URL + vid, timeout=timeout)
                    detail.raise_for_status()
                    cache[vid] = detail.json()
                vuln = cache[vid]
                aliases = vuln.get('aliases', [])
                identifier = next((a for a in aliases if a.startswith('CVE-')), next((a for a in aliases if a.startswith('GHSA-')), vid))
                findings.append({**pkg, 'id': identifier, 'osv_id': vid, 'severity': _severity(vuln), 'summary': vuln.get('summary') or vuln.get('details', '')[:240], 'fixed_version': _fixed(vuln, pkg)})
    return findings, warnings

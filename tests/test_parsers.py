import json
from unittest.mock import patch
from chainguard.parsers import parse_requirements, parse_package_json
from chainguard.scanner import exceeds_threshold
from chainguard.cli import main


def test_requirements(tmp_path):
    p = tmp_path / 'requirements.txt'
    p.write_text('requests==2.19.1\nFlask>=2\n# comment\nPyYAML==5.3.1 # note\n')
    result = parse_requirements(p)
    assert result == [{'name': 'requests', 'version': '2.19.1', 'ecosystem': 'PyPI'}, {'name': 'flask', 'version': None, 'ecosystem': 'PyPI'}, {'name': 'pyyaml', 'version': '5.3.1', 'ecosystem': 'PyPI'}]


def test_npm(tmp_path):
    p = tmp_path / 'package.json'
    p.write_text(json.dumps({'dependencies': {'lodash': '4.17.15', 'express': '^4.18.0'}, 'devDependencies': {'jest': '29.0.0'}}))
    result = parse_package_json(p)
    assert len(result) == 3
    assert result[1]['version'] is None
    assert result[2]['version'] == '29.0.0'


def test_threshold():
    findings = [{'severity': 'MEDIUM'}]
    assert exceeds_threshold(findings, 'LOW')
    assert not exceeds_threshold(findings, 'HIGH')


def test_cli_exit_codes(tmp_path):
    report = {'packages': [], 'findings': [{'name': 'foo', 'version': '1.0.0', 'ecosystem': 'PyPI', 'id': 'CVE-TEST', 'severity': 'HIGH', 'fixed_version': '2.0.0'}], 'warnings': [], 'summary': {'total_packages': 1, 'vulnerable_packages': 1, 'severity_counts': {'HIGH': 1}}}
    with patch('chainguard.cli.scan', return_value=report):
        assert main(['scan', str(tmp_path), '--fail-on', 'HIGH']) == 1
        assert main(['scan', str(tmp_path), '--fail-on', 'CRITICAL']) == 0
        assert main(['scan', str(tmp_path)]) == 1
        assert main(['scan', str(tmp_path), '--no-fail']) == 0


def test_osv_mock():
    from chainguard.osv_client import query_batch
    from unittest.mock import Mock
    session = Mock()
    batch = Mock()
    batch.json.return_value = {'results': [{'vulns': [{'id': 'GHSA-test'}]}]}
    detail = Mock()
    detail.json.return_value = {'id': 'GHSA-test', 'aliases': ['CVE-2020-0001'], 'database_specific': {'severity': 'HIGH'}, 'summary': 'Test', 'affected': [{'package': {'name': 'demo', 'ecosystem': 'PyPI'}, 'ranges': [{'events': [{'fixed': '2.0.0'}]}]}]}
    session.post.return_value = batch
    session.get.return_value = detail
    findings, warnings = query_batch([{'name': 'demo', 'version': '1.0.0', 'ecosystem': 'PyPI'}, {'name': 'unpinned', 'version': None, 'ecosystem': 'PyPI'}], session=session)
    assert findings[0]['id'] == 'CVE-2020-0001'
    assert findings[0]['fixed_version'] == '2.0.0'
    assert len(warnings) == 1
    assert session.post.call_args.kwargs['timeout'] == 12

"""Dependency manifest parsers. Unpinned packages retain version=None."""
import json
import re
from pathlib import Path


def parse_requirements(path):
    result = []
    for raw in Path(path).read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith(('-', 'git+', 'http:','https:')):
            continue
        line = line.split(' #', 1)[0].strip()
        match = re.match(r'^([A-Za-z0-9][\w.-]*)(?:\[[^]]+\])?\s*(?:==\s*([^\s;,]+))?', line)
        if match:
            name, version = match.groups()
            result.append({'name': name.lower().replace('_', '-'), 'version': version, 'ecosystem': 'PyPI'})
    return result


def parse_package_json(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    result = []
    for section in ('dependencies', 'devDependencies'):
        for name, spec in data.get(section, {}).items():
            version = spec if re.fullmatch(r'\d+\.\d+\.\d+(?:-[\w.-]+)?', str(spec)) else None
            result.append({'name': name, 'version': version, 'ecosystem': 'npm'})
    return result


def parse_manifest(path):
    path = Path(path)
    if path.name.endswith('package.json'):
        return parse_package_json(path)
    if path.name.endswith('.txt'):
        return parse_requirements(path)
    raise ValueError(f'Unsupported manifest: {path}')

"""Console, machine-readable and standalone HTML reporting."""
import json
from pathlib import Path
from rich.console import Console
from rich.table import Table


def terminal(report):
    summary = report['summary']
    console = Console()
    console.print(f"[bold cyan]ChainGuard[/]  Packages: {summary['total_packages']}  Vulnerable: {summary['vulnerable_packages']}")
    table = Table(title='Dependency findings')
    for col in ('Package', 'Version', 'Ecosystem', 'CVE / ID', 'Severity', 'Fixed'):
        table.add_column(col)
    for f in report['findings']:
        table.add_row(f['name'], f['version'] or '-', f['ecosystem'], f['id'], f['severity'], f['fixed_version'] or 'Unknown')
    console.print(table)
    for warning in report['warnings']:
        console.print(f'[yellow]Warning: {warning}[/]')


def write_json(report, path):
    Path(path).write_text(json.dumps(report, indent=2), encoding='utf-8')


def write_sbom(report, path):
    components = [{'type': 'library', 'name': p['name'], 'version': p['version'], 'purl': f"pkg:{'pypi' if p['ecosystem'] == 'PyPI' else 'npm'}/{p['name']}@{p['version']}" if p['version'] else None} for p in report['packages']]
    sbom = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1, 'components': components}
    Path(path).write_text(json.dumps(sbom, indent=2), encoding='utf-8')


def write_html(report, path):
    # JSON is embedded as text, not executable JS, to prevent HTML/script injection.
    data = json.dumps(report).replace('&', '\\u0026').replace('<', '\\u003c').replace('>', '\\u003e')
    html = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ChainGuard | Security Dashboard</title>
<style>
  :root {
    --font-sans: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    color-scheme: dark;
    --bg: #0b0f19;
    --bg-elevated: #111827;
    --panel: #131b2e;
    --panel-hover: #182238;
    --border: #243047;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-soft: rgba(56, 189, 248, 0.12);
    --crit: #f43f5e;
    --crit-bg: rgba(244, 63, 94, 0.16);
    --crit-text: #fda4af;
    --high: #f97316;
    --high-bg: rgba(249, 115, 22, 0.16);
    --high-text: #fdba74;
    --med: #eab308;
    --med-bg: rgba(234, 179, 8, 0.16);
    --med-text: #fde047;
    --low: #22c55e;
    --low-bg: rgba(34, 197, 94, 0.16);
    --low-text: #86efac;
    --unk: #64748b;
    --unk-bg: rgba(100, 116, 139, 0.22);
    --unk-text: #cbd5e1;
    --shadow: 0 10px 30px rgba(0, 0, 0, 0.28);
  }

  body.light {
    color-scheme: light;
    --bg: #f4f7fb;
    --bg-elevated: #ffffff;
    --panel: #ffffff;
    --panel-hover: #f8fafc;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #475569;
    --accent: #0284c7;
    --accent-soft: rgba(2, 132, 199, 0.1);
    --crit-bg: #ffe4e6;
    --crit-text: #be123c;
    --high-bg: #ffedd5;
    --high-text: #c2410c;
    --med-bg: #fef9c3;
    --med-text: #a16207;
    --low-bg: #dcfce7;
    --low-text: #15803d;
    --unk-bg: #e2e8f0;
    --unk-text: #334155;
    --shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
  }

  * { box-sizing: border-box; }

  body {
    margin: 0;
    font-family: var(--font-sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }

  main {
    max-width: 1280px;
    margin: 0 auto;
    padding: 28px 20px 48px;
  }

  /* Header */
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
    padding-bottom: 22px;
    border-bottom: 1px solid var(--border);
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 14px;
  }

  .logo {
    width: 44px;
    height: 44px;
    border-radius: 12px;
    background: linear-gradient(135deg, #0ea5e9, #6366f1);
    display: grid;
    place-items: center;
    font-size: 1.35rem;
    box-shadow: 0 6px 18px rgba(14, 165, 233, 0.35);
  }

  h1 {
    margin: 0;
    font-size: 1.55rem;
    letter-spacing: -0.02em;
    font-weight: 800;
  }

  .subtitle {
    margin: 2px 0 0;
    color: var(--muted);
    font-size: 0.9rem;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }

  .status-pill.pass { background: var(--low-bg); color: var(--low-text); }
  .status-pill.fail { background: var(--crit-bg); color: var(--crit-text); }

  button, input, select {
    font: inherit;
    color: var(--text);
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 9px 14px;
    transition: border-color 0.15s, background 0.15s, transform 0.1s;
  }

  button {
    cursor: pointer;
    font-weight: 600;
    font-size: 0.875rem;
  }

  button:hover { border-color: var(--accent); background: var(--panel-hover); }
  button:active { transform: translateY(1px); }

  /* KPI Cards */
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 14px;
    margin: 24px 0;
  }

  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-top: 3px solid var(--border);
    border-radius: 14px;
    padding: 16px 18px;
    box-shadow: var(--shadow);
  }

  .card.accent-total { border-top-color: var(--accent); }
  .card.accent-vuln { border-top-color: #8b5cf6; }
  .card.accent-CRITICAL { border-top-color: var(--crit); }
  .card.accent-HIGH { border-top-color: var(--high); }
  .card.accent-MEDIUM { border-top-color: var(--med); }
  .card.accent-LOW { border-top-color: var(--low); }
  .card.accent-UNKNOWN { border-top-color: var(--unk); }

  .card span {
    display: block;
    font-size: 0.76rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }

  .card strong {
    display: block;
    margin-top: 8px;
    font-size: 1.9rem;
    font-weight: 800;
    letter-spacing: -0.02em;
    font-family: var(--font-mono);
  }

  /* Analytics Row */
  .analytics {
    display: grid;
    grid-template-columns: 1.4fr 1fr;
    gap: 16px;
    margin-bottom: 24px;
  }

  @media (max-width: 820px) {
    .analytics { grid-template-columns: 1fr; }
  }

  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 20px;
    box-shadow: var(--shadow);
  }

  .panel h2 {
    margin: 0 0 14px;
    font-size: 1rem;
    font-weight: 700;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }

  .stacked-bar {
    display: flex;
    height: 16px;
    width: 100%;
    border-radius: 999px;
    overflow: hidden;
    background: var(--bg);
    border: 1px solid var(--border);
    margin: 10px 0 14px;
  }

  .bar-seg { height: 100%; transition: width 0.3s ease; }
  .bar-CRITICAL { background: var(--crit); }
  .bar-HIGH { background: var(--high); }
  .bar-MEDIUM { background: var(--med); }
  .bar-LOW { background: var(--low); }
  .bar-UNKNOWN { background: var(--unk); }

  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 12px 18px;
    font-size: 0.82rem;
    color: var(--muted);
  }

  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    cursor: pointer;
  }

  .legend-item:hover { color: var(--text); }

  .dot {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    display: inline-block;
  }

  .eco-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .eco-row {
    display: grid;
    grid-template-columns: 64px 1fr 48px;
    align-items: center;
    gap: 12px;
    font-size: 0.86rem;
  }

  .eco-track {
    height: 10px;
    background: var(--bg);
    border-radius: 999px;
    overflow: hidden;
    border: 1px solid var(--border);
  }

  .eco-fill {
    height: 100%;
    border-radius: 999px;
    background: linear-gradient(90deg, #38bdf8, #6366f1);
  }

  .eco-count {
    text-align: right;
    font-family: var(--font-mono);
    font-weight: 700;
    color: var(--muted);
  }

  /* Toolbar */
  .toolbar {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-bottom: 16px;
  }

  .controls {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    align-items: center;
  }

  .controls input[type="search"] {
    flex: 1;
    min-width: 240px;
    padding-left: 14px;
  }

  .controls input[type="search"]:focus,
  .controls select:focus {
    outline: none;
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-soft);
  }

  .pills {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    align-items: center;
  }

  .pill {
    padding: 6px 12px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 700;
    border: 1px solid var(--border);
    background: var(--bg-elevated);
    color: var(--muted);
    cursor: pointer;
  }

  .pill:hover { color: var(--text); border-color: var(--accent); }
  .pill.active { background: var(--accent-soft); color: var(--accent); border-color: var(--accent); }

  /* Table */
  .scroll {
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 12px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    text-align: left;
    min-width: 780px;
  }

  th {
    background: var(--bg-elevated);
    color: var(--muted);
    font-size: 0.75rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    padding: 13px 14px;
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
  }

  td {
    padding: 13px 14px;
    border-bottom: 1px solid var(--border);
    font-size: 0.9rem;
    vertical-align: middle;
  }

  tr.finding-row { cursor: pointer; transition: background 0.12s; }
  tr.finding-row:hover { background: var(--panel-hover); }
  tr.detail-row td {
    background: var(--bg-elevated);
    padding: 14px 18px;
    font-size: 0.87rem;
  }

  .mono { font-family: var(--font-mono); font-size: 0.84rem; }

  .pkg-name { font-weight: 700; color: var(--text); }

  .eco-tag {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 6px;
    font-size: 0.75rem;
    font-weight: 700;
    background: var(--accent-soft);
    color: var(--accent);
  }

  .cve-link {
    color: var(--accent);
    text-decoration: none;
    font-weight: 600;
  }

  .cve-link:hover { text-decoration: underline; }

  .badge {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 800;
    letter-spacing: 0.03em;
  }

  .CRITICAL { background: var(--crit-bg); color: var(--crit-text); }
  .HIGH { background: var(--high-bg); color: var(--high-text); }
  .MEDIUM { background: var(--med-bg); color: var(--med-text); }
  .LOW { background: var(--low-bg); color: var(--low-text); }
  .UNKNOWN { background: var(--unk-bg); color: var(--unk-text); }

  .fix-pill {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 6px;
    font-family: var(--font-mono);
    font-size: 0.78rem;
    font-weight: 700;
    background: var(--low-bg);
    color: var(--low-text);
  }

  .detail-grid {
    display: grid;
    grid-template-columns: 1.5fr 1fr;
    gap: 16px;
    align-items: start;
  }

  @media (max-width: 720px) {
    .detail-grid { grid-template-columns: 1fr; }
  }

  .detail-label {
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    font-weight: 700;
    margin-bottom: 4px;
  }

  .cmd-box {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 9px 12px;
    font-family: var(--font-mono);
    font-size: 0.8rem;
    color: var(--low-text);
    overflow-x: auto;
  }

  .empty {
    text-align: center;
    color: var(--muted);
    padding: 36px 16px;
    font-size: 0.95rem;
  }

  .table-meta {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-top: 12px;
    color: var(--muted);
    font-size: 0.83rem;
    flex-wrap: wrap;
    gap: 8px;
  }

  .warnings-box {
    margin-top: 16px;
    padding: 14px 16px;
    border-radius: 12px;
    background: var(--med-bg);
    color: var(--med-text);
    font-size: 0.85rem;
    display: none;
  }

  footer {
    margin-top: 26px;
    text-align: center;
    color: var(--muted);
    font-size: 0.82rem;
  }
</style>
</head>
<body>
<main>
  <header>
    <div class="brand">
      <div class="logo" aria-hidden="true">🛡</div>
      <div>
        <h1>ChainGuard</h1>
        <p class="subtitle">Software Supply Chain &amp; Dependency Vulnerability Dashboard</p>
      </div>
    </div>
    <div class="header-actions">
      <span id="status-badge" class="status-pill pass">● PASS</span>
      <button id="export-csv" type="button">⬇ Export CSV</button>
      <button id="theme" type="button" aria-label="Toggle color theme">☀ Light mode</button>
    </div>
  </header>

  <section class="cards" id="cards"></section>

  <section class="analytics">
    <div class="panel">
      <h2>Severity Distribution <span id="total-findings-label" class="mono" style="color:var(--muted);font-size:0.82rem;"></span></h2>
      <div class="stacked-bar" id="sev-bar"></div>
      <div class="legend" id="sev-legend"></div>
    </div>
    <div class="panel">
      <h2>Ecosystem Breakdown</h2>
      <div class="eco-list" id="eco-list"></div>
    </div>
  </section>

  <section class="panel">
    <h2>Vulnerability Findings <span style="font-size:0.78rem;color:var(--muted);font-weight:500;">Click any row for summary &amp; fix command</span></h2>

    <div class="toolbar">
      <div class="controls">
        <input id="search" type="search" placeholder="Search package, CVE / OSV ID, version, or summary..." aria-label="Search findings">
        <select id="ecosystem" aria-label="Filter ecosystem">
          <option value="">All ecosystems</option>
        </select>
      </div>
      <div class="pills" id="sev-pills"></div>
    </div>

    <div class="scroll">
      <table>
        <thead>
          <tr>
            <th>Package</th>
            <th>Version</th>
            <th>Ecosystem</th>
            <th>CVE / ID</th>
            <th>Severity</th>
            <th>Fixed version</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>

    <div class="table-meta">
      <span id="count" aria-live="polite"></span>
      <span>Tip: click a CVE ID to open its full OSV advisory</span>
    </div>

    <div id="warnings" class="warnings-box"></div>
  </section>

  <footer>ChainGuard • OSV vulnerability intelligence • Self-contained offline report</footer>
</main>

<script id="data" type="application/json">__DATA__</script>
<script>
const root = document;
const report = JSON.parse(root.getElementById('data').textContent);
const summary = report.summary || {};
const counts = summary.severity_counts || {};
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
let activeSeverity = '';
let expandedKey = null;

const el = (tag, text, cls) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = text;
  return n;
};

// Theme persistence
const themeBtn = root.getElementById('theme');
const applyTheme = (isLight) => {
  document.body.classList.toggle('light', isLight);
  themeBtn.textContent = isLight ? '🌙 Dark mode' : '☀ Light mode';
};
const savedTheme = localStorage.getItem('chainguard-theme');
if (savedTheme === 'light') applyTheme(true);
themeBtn.addEventListener('click', () => {
  const isLight = !document.body.classList.contains('light');
  localStorage.setItem('chainguard-theme', isLight ? 'light' : 'dark');
  applyTheme(isLight);
});

// Status badge
const statusBadge = root.getElementById('status-badge');
const highOrCrit = (counts.CRITICAL || 0) + (counts.HIGH || 0);
if (highOrCrit > 0) {
  statusBadge.className = 'status-pill fail';
  statusBadge.textContent = `● POLICY RISK (${highOrCrit} HIGH/CRIT)`;
} else {
  statusBadge.className = 'status-pill pass';
  statusBadge.textContent = '● NO HIGH/CRIT';
}

// KPI Cards
const cardData = [
  ['Packages', summary.total_packages || 0, 'total'],
  ['Vulnerable', summary.vulnerable_packages || 0, 'vuln'],
  ...SEVERITIES.map(s => [s, counts[s] || 0, s])
];
const cardBox = root.getElementById('cards');
cardData.forEach(([label, value, key]) => {
  const c = el('div', '', `card accent-${key}`);
  c.append(el('span', label), el('strong', value));
  cardBox.append(c);
});

// Severity Stacked Bar + Legend
const totalFindings = report.findings.length;
root.getElementById('total-findings-label').textContent = `${totalFindings} total`;
const sevBar = root.getElementById('sev-bar');
const sevLegend = root.getElementById('sev-legend');
SEVERITIES.forEach(s => {
  const val = counts[s] || 0;
  const pct = totalFindings ? (val / totalFindings) * 100 : 0;
  if (val > 0) {
    const seg = el('div', '', `bar-seg bar-${s}`);
    seg.style.width = `${pct}%`;
    seg.title = `${s}: ${val} (${pct.toFixed(1)}%)`;
    sevBar.append(seg);
  }
  const item = el('span', '', 'legend-item');
  const dot = el('span', '', `dot bar-${s}`);
  item.append(dot, el('span', `${s}: ${val}`));
  item.addEventListener('click', () => setSeverity(activeSeverity === s ? '' : s));
  sevLegend.append(item);
});

// Ecosystem Breakdown + Dropdown
const ecoCounts = {};
report.findings.forEach(f => {
  const eco = f.ecosystem || 'Other';
  ecoCounts[eco] = (ecoCounts[eco] || 0) + 1;
});
const ecoSelect = root.getElementById('ecosystem');
const ecoList = root.getElementById('eco-list');
const ecoEntries = Object.entries(ecoCounts).sort((a, b) => b[1] - a[1]);
const maxEco = ecoEntries.length ? ecoEntries[0][1] : 1;

ecoEntries.forEach(([eco, count]) => {
  const opt = el('option', eco);
  opt.value = eco;
  ecoSelect.append(opt);

  const row = el('div', '', 'eco-row');
  const track = el('div', '', 'eco-track');
  const fill = el('div', '', 'eco-fill');
  fill.style.width = `${(count / maxEco) * 100}%`;
  track.append(fill);
  row.append(el('strong', eco), track, el('span', `${count}`, 'eco-count'));
  ecoList.append(row);
});

// Severity Filter Pills
const pillBox = root.getElementById('sev-pills');
const setSeverity = (sev) => {
  activeSeverity = sev;
  pillBox.querySelectorAll('.pill').forEach(p => {
    p.classList.toggle('active', p.dataset.sev === sev);
  });
  render();
};

['', ...SEVERITIES].forEach(sev => {
  const label = sev === '' ? `All (${totalFindings})` : `${sev} (${counts[sev] || 0})`;
  const btn = el('button', label, 'pill' + (sev === '' ? ' active' : ''));
  btn.type = 'button';
  btn.dataset.sev = sev;
  btn.addEventListener('click', () => setSeverity(sev));
  pillBox.append(btn);
});

// Warnings
if (report.warnings && report.warnings.length) {
  const wb = root.getElementById('warnings');
  wb.style.display = 'block';
  wb.textContent = `Warnings (${report.warnings.length}): ` + report.warnings.join(' | ');
}

// Render Table
let currentFiltered = [];
function render() {
  const q = root.getElementById('search').value.trim().toLowerCase();
  const eco = ecoSelect.value;
  const body = root.getElementById('rows');
  body.replaceChildren();

  currentFiltered = report.findings.filter(f => {
    if (activeSeverity && f.severity !== activeSeverity) return false;
    if (eco && f.ecosystem !== eco) return false;
    if (!q) return true;
    return [f.name, f.id, f.osv_id, f.ecosystem, f.version, f.summary]
      .some(v => String(v || '').toLowerCase().includes(q));
  });

  currentFiltered.forEach((f, idx) => {
    const rowKey = `${f.ecosystem}:${f.name}:${f.id}:${idx}`;
    const tr = el('tr', '', 'finding-row');

    const tdName = el('td', f.name || '—', 'pkg-name');
    const tdVer = el('td', f.version || '—', 'mono');
    const tdEco = el('td');
    tdEco.append(el('span', f.ecosystem || '—', 'eco-tag'));

    const tdId = el('td', '', 'mono');
    const link = el('a', f.id || f.osv_id || '—', 'cve-link');
    const targetId = f.osv_id || f.id;
    if (targetId) {
      link.href = `https://osv.dev/vulnerability/${encodeURIComponent(targetId)}`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.addEventListener('click', e => e.stopPropagation());
    }
    tdId.append(link);

    const tdSev = el('td');
    const sevClass = SEVERITIES.includes(f.severity) ? f.severity : 'UNKNOWN';
    tdSev.append(el('span', f.severity || 'UNKNOWN', `badge ${sevClass}`));

    const tdFix = el('td');
    if (f.fixed_version) {
      tdFix.append(el('span', `→ ${f.fixed_version}`, 'fix-pill'));
    } else {
      tdFix.textContent = 'Unknown';
      tdFix.style.color = 'var(--muted)';
    }

    tr.append(tdName, tdVer, tdEco, tdId, tdSev, tdFix);
    tr.addEventListener('click', () => {
      expandedKey = expandedKey === rowKey ? null : rowKey;
      render();
    });
    body.append(tr);

    if (expandedKey === rowKey) {
      const dr = el('tr', '', 'detail-row');
      const dtd = el('td');
      dtd.colSpan = 6;
      const grid = el('div', '', 'detail-grid');

      const left = el('div');
      left.append(
        el('div', 'Advisory Summary', 'detail-label'),
        el('div', f.summary || 'No summary provided by OSV.')
      );
      if (f.osv_id && f.osv_id !== f.id) {
        const osvNote = el('div', `OSV ID: ${f.osv_id}`, 'mono');
        osvNote.style.marginTop = '8px';
        osvNote.style.color = 'var(--muted)';
        left.append(osvNote);
      }

      const right = el('div');
      right.append(el('div', 'Suggested Remediation', 'detail-label'));
      let cmdText = 'Check OSV advisory for manual remediation guidance.';
      if (f.fixed_version) {
        cmdText = f.ecosystem === 'PyPI'
          ? `pip install "${f.name}==${f.fixed_version}"`
          : `npm install ${f.name}@${f.fixed_version}`;
      }
      right.append(el('div', cmdText, 'cmd-box'));

      grid.append(left, right);
      dtd.append(grid);
      dr.append(dtd);
      body.append(dr);
    }
  });

  if (!currentFiltered.length) {
    const tr = el('tr');
    const td = el('td', 'No matching findings for your current filters.', 'empty');
    td.colSpan = 6;
    tr.append(td);
    body.append(tr);
  }

  root.getElementById('count').textContent =
    `Showing ${currentFiltered.length} of ${report.findings.length} findings`;
}

// Export CSV
root.getElementById('export-csv').addEventListener('click', () => {
  const headers = ['name', 'version', 'ecosystem', 'id', 'osv_id', 'severity', 'fixed_version', 'summary'];
  const esc = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const csv = [
    headers.join(','),
    ...currentFiltered.map(f => headers.map(h => esc(f[h])).join(','))
  ].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'chainguard-findings.csv';
  a.click();
  URL.revokeObjectURL(url);
});

root.getElementById('search').addEventListener('input', render);
ecoSelect.addEventListener('change', render);
render();
</script>
</body>
</html>'''
    Path(path).write_text(html.replace('__DATA__', data), encoding='utf-8')
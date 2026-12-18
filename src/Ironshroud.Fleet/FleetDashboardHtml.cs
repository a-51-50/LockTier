// SPDX-License-Identifier: LicenseRef-Commercial
// Copyright (c) 2026 a-51-50. All rights reserved. Commercial Enterprise module — see LICENSE-COMMERCIAL.md.
namespace Ironshroud.Fleet;

/// <summary>
/// Self-contained luxury Enterprise Fleet Console HTML/CSS/SVG UI.
/// Styled in IronShroud's Italian Quiet Luxury aesthetic (matte obsidian, warm alabaster-platinum,
/// hairline architectural seams, Mineral Emerald &amp; Venetian Ruby status jewels) with multi-section
/// navigation, live SVG compliance &amp; block telemetry graphs, endpoint inspection, and 1-click
/// SOC2 / ISO 27001 / GDPR Compliance Evidence export.
/// </summary>
internal static class FleetDashboardHtml
{
    public const string Page = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>IronShroud — Enterprise Fleet Console</title>
<style>
  :root {
    --canvas: #09090B;
    --rail: #0B0B0E;
    --surface: #111115;
    --surface-alt: #16161C;
    --card-bg: linear-gradient(180deg, #121216 0%, #0E0E12 100%);
    --status-bg: #08080A;
    --hairline: rgba(236, 234, 228, 0.11);
    --hairline-strong: rgba(236, 234, 228, 0.24);
    --ink: #ECEAE4;
    --ink-sec: #A6A39B;
    --ink-muted: #6F6C66;
    --cta: #ECEAE4;
    --cta-ink: #0A0A0D;
    --emerald: #2D9B70;
    --emerald-soft: rgba(45, 155, 112, 0.14);
    --ruby: #C8414B;
    --ruby-soft: rgba(200, 65, 75, 0.15);
    --amber: #C9A25B;
    --amber-soft: rgba(201, 162, 91, 0.14);
    --serif: Georgia, 'Bodoni MT', 'Times New Roman', serif;
    --sans: 'Segoe UI Variable', 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
    --mono: ui-monospace, 'Cascadia Mono', Consolas, monospace;
  }
  [data-theme="warm"] {
    --canvas: #EAE5DB;
    --rail: #E3DDD1;
    --surface: #F5F1E9;
    --surface-alt: #EBE5D9;
    --card-bg: linear-gradient(180deg, #F6F2EA 0%, #EFEAE0 100%);
    --status-bg: #DFD8CB;
    --hairline: rgba(28, 26, 23, 0.12);
    --hairline-strong: rgba(28, 26, 23, 0.25);
    --ink: #1C1A17;
    --ink-sec: #524D45;
    --ink-muted: #7D776C;
    --cta: #1F1D1A;
    --cta-ink: #F5F1E9;
    --emerald: #1F7A56;
    --emerald-soft: rgba(31, 122, 86, 0.13);
    --ruby: #B03540;
    --ruby-soft: rgba(176, 53, 64, 0.12);
    --amber: #A6792E;
    --amber-soft: rgba(166, 121, 46, 0.13);
  }
  [data-theme="bright"] {
    --canvas: #F6F7F9;
    --rail: #EFF1F4;
    --surface: #FFFFFF;
    --surface-alt: #F1F3F6;
    --card-bg: linear-gradient(180deg, #FFFFFF 0%, #FAFBFD 100%);
    --status-bg: #E9ECF0;
    --hairline: rgba(17, 19, 24, 0.10);
    --hairline-strong: rgba(17, 19, 24, 0.22);
    --ink: #111318;
    --ink-sec: #4B5260;
    --ink-muted: #7A8291;
    --cta: #111318;
    --cta-ink: #FFFFFF;
    --emerald: #187954;
    --emerald-soft: rgba(24, 121, 84, 0.11);
    --ruby: #B82E3A;
    --ruby-soft: rgba(184, 46, 58, 0.11);
    --amber: #A87620;
    --amber-soft: rgba(168, 118, 32, 0.11);
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    height: 100%;
    background: var(--canvas);
    color: var(--ink);
    font-family: var(--sans);
    font-size: 13px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .shell {
    display: grid;
    grid-template-rows: 54px 1fr 28px;
    grid-template-columns: 248px 1fr;
    min-height: 100vh;
    background: radial-gradient(circle at 80% 0%, rgba(236,234,228,0.03), transparent 45%), var(--canvas);
  }
  .topbar {
    grid-column: 1 / -1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 24px;
    background: var(--rail);
    border-bottom: 1px solid var(--hairline);
    gap: 16px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .brand-mark {
    width: 10px;
    height: 10px;
    border: 1.5px solid var(--ink);
    transform: rotate(45deg);
    display: inline-block;
  }
  .brand-title {
    font-family: var(--serif);
    font-size: 20px;
    font-weight: 400;
    letter-spacing: 0.03em;
  }
  .brand-sep { width: 1px; height: 14px; background: var(--hairline-strong); }
  .brand-sub {
    font-size: 9.5px;
    letter-spacing: 0.18em;
    text-transform: uppercase;
    color: var(--ink-muted);
  }
  .auth-bar {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  input[type=password], input[type=text] {
    background: var(--canvas);
    border: 1px solid var(--hairline-strong);
    color: var(--ink);
    border-radius: 2px;
    padding: 7px 11px;
    font-size: 12px;
    font-family: var(--sans);
    outline: none;
  }
  input:focus { border-color: var(--ink); }
  .btn {
    border: 1px solid var(--hairline-strong);
    background: var(--surface-alt);
    color: var(--ink);
    border-radius: 2px;
    padding: 7px 14px;
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    cursor: pointer;
    transition: all 0.2s ease;
  }
  .btn:hover { border-color: var(--ink); background: #1E1E26; }
  .btn-primary {
    background: var(--cta);
    border-color: var(--cta);
    color: var(--cta-ink);
  }
  .btn-primary:hover { background: #F7F5F0; border-color: #F7F5F0; color: var(--cta-ink); }
  .btn.active {
    background: var(--cta);
    border-color: var(--cta);
    color: var(--cta-ink);
  }

  /* SIDEBAR */
  .sidebar {
    background: var(--rail);
    border-right: 1px solid var(--hairline);
    padding: 22px 0;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  .nav-group {
    padding: 0 22px 6px;
    font-size: 9px;
    font-weight: 600;
    letter-spacing: 0.2em;
    text-transform: uppercase;
    color: var(--ink-muted);
  }
  .nav-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 9px 22px;
    color: var(--ink-sec);
    border-left: 2px solid transparent;
    cursor: pointer;
    font-family: var(--serif);
    font-size: 15.5px;
    letter-spacing: 0.02em;
    transition: all 0.18s ease;
  }
  .nav-item:hover {
    color: var(--ink);
    background: rgba(236, 234, 228, 0.03);
    border-left-color: rgba(236, 234, 228, 0.3);
  }
  .nav-item.active {
    color: var(--ink);
    background: rgba(236, 234, 228, 0.06);
    border-left-color: var(--ink);
  }
  .nav-pill {
    font-family: var(--sans);
    font-size: 10px;
    color: var(--ink-muted);
    font-variant-numeric: tabular-nums;
  }

  /* STAGE */
  .stage {
    padding: 30px 38px 44px;
    overflow-y: auto;
  }
  .container {
    max-width: 1180px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 22px;
  }
  .section-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--hairline);
  }
  .page-title {
    font-family: var(--serif);
    font-size: 28px;
    font-weight: 400;
    letter-spacing: 0.01em;
  }
  .kicker {
    font-size: 9.5px;
    letter-spacing: 0.18em;
    text-transform: uppercase;
    color: var(--ink-muted);
  }
  .grid-5 {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 14px;
  }
  .grid-2 {
    display: grid;
    grid-template-columns: 1.25fr 1fr;
    gap: 18px;
  }
  .card {
    background: var(--card-bg);
    border: 1px solid var(--hairline);
    border-radius: 3px;
    padding: 20px 22px;
  }
  .kpi-label {
    font-size: 9px;
    font-weight: 600;
    letter-spacing: 0.18em;
    text-transform: uppercase;
    color: var(--ink-muted);
    margin-bottom: 8px;
  }
  .kpi-val {
    font-family: var(--serif);
    font-size: 32px;
    font-weight: 400;
    line-height: 1.05;
    font-variant-numeric: tabular-nums;
  }
  .kpi-sub { font-size: 11px; color: var(--ink-sec); margin-top: 6px; }
  .val-ok { color: #6AD2A6; }
  .val-bad { color: #E8A2A8; }
  .val-warn { color: #DEC082; }

  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .toolbar-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  table { width: 100%; border-collapse: collapse; }
  th {
    text-align: left;
    padding: 10px 12px;
    font-size: 9px;
    font-weight: 600;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: var(--ink-muted);
    border-bottom: 1px solid var(--hairline-strong);
  }
  td {
    padding: 12px;
    border-bottom: 1px solid var(--hairline);
    font-size: 12.5px;
    color: var(--ink);
  }
  tr:hover td { background: rgba(236, 234, 228, 0.025); }
  .mono { font-family: var(--mono); font-size: 11.5px; color: var(--ink-sec); }

  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    border-radius: 2px;
    font-size: 9.5px;
    font-weight: 600;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    border: 1px solid var(--hairline-strong);
  }
  .b-ok { background: var(--emerald-soft); border-color: rgba(45,155,112,0.45); color: #6AD2A6; }
  .b-bad { background: var(--ruby-soft); border-color: rgba(200,65,75,0.5); color: #E8A2A8; }
  .b-off { background: rgba(236,234,228,0.06); color: var(--ink-muted); }
  .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }

  .code-block {
    background: var(--canvas);
    border: 1px solid var(--hairline);
    border-radius: 2px;
    padding: 12px 14px;
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--ink-sec);
    overflow-x: auto;
    white-space: pre-wrap;
    margin-top: 8px;
  }
  .statusbar {
    grid-column: 1 / -1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 24px;
    background: var(--status-bg);
    border-top: 1px solid var(--hairline);
    font-size: 10px;
    letter-spacing: 0.08em;
    color: var(--ink-muted);
  }
  .err { color: #E8A2A8; font-size: 12px; min-height: 18px; }
  .hidden { display: none !important; }
  @media (max-width: 980px) {
    .shell { grid-template-columns: 1fr; }
    .sidebar { display: none; }
    .grid-5 { grid-template-columns: repeat(2, 1fr); }
    .grid-2 { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <span class="brand-mark"></span>
      <span class="brand-title">IronShroud</span>
      <span class="brand-sep"></span>
      <span class="brand-sub">Enterprise Fleet Console · Self-Hosted Client VPC</span>
    </div>
    <div class="auth-bar">
      <div style="display:inline-flex;border:1px solid var(--hairline-strong);border-radius:2px;overflow:hidden;">
        <button id="tDark" class="btn" style="border:none;border-radius:0;padding:6px 10px;" type="button" onclick="applyTheme('dark')">Dark</button>
        <button id="tWarm" class="btn" style="border:none;border-radius:0;padding:6px 10px;" type="button" onclick="applyTheme('warm')">Sovereign Light</button>
        <button id="tBright" class="btn" style="border:none;border-radius:0;padding:6px 10px;" type="button" onclick="applyTheme('bright')">Bright</button>
      </div>
      <input id="token" type="password" placeholder="Fleet Bearer Token" style="width:210px" />
      <button class="btn btn-primary" onclick="saveAndLoad()">Connect</button>
    </div>
  </header>

  <aside class="sidebar">
    <div>
      <div class="nav-group">Fleet Operations</div>
      <div class="nav-item active" data-view="overview" onclick="openView('overview', this)"><span>Fleet Overview</span><span id="navTotal" class="nav-pill">0</span></div>
      <div class="nav-item" data-view="endpoints" onclick="openView('endpoints', this)"><span>Endpoints &amp; Health</span><span id="navBad" class="nav-pill">0</span></div>
      <div class="nav-item" data-view="compliance" onclick="openView('compliance', this)"><span>Compliance &amp; SOC2</span><span class="nav-pill">SHA-256</span></div>
    </div>
    <div>
      <div class="nav-group">Private Infrastructure</div>
      <div class="nav-item" data-view="infra" onclick="openView('infra', this)"><span>Sovereign Architecture</span><span class="nav-pill">VPC</span></div>
    </div>
  </aside>

  <main class="stage">
    <!-- OVERVIEW VIEW -->
    <div class="container" id="view-overview">
      <div class="section-head">
        <div>
          <div class="kicker">Zero-Cloud Enterprise Visibility</div>
          <h1 class="page-title">Fleet Compliance Overview</h1>
        </div>
        <div class="toolbar-group">
          <button class="btn" onclick="loadFleet()">Refresh</button>
          <button class="btn btn-primary" onclick="exportCompliance()">Export SOC2 / ISO27001</button>
        </div>
      </div>

      <div id="err" class="err"></div>

      <div class="grid-5">
        <div class="card"><div class="kpi-label">Total Endpoints</div><div class="kpi-val" id="kTotal">0</div><div class="kpi-sub">Registered workstations</div></div>
        <div class="card"><div class="kpi-label">All Defenses Active</div><div class="kpi-val val-ok" id="kOk">0</div><div class="kpi-sub">9/9 layers verified</div></div>
        <div class="card"><div class="kpi-label">Degraded / Off</div><div class="kpi-val val-bad" id="kBad">0</div><div class="kpi-sub">Action required</div></div>
        <div class="card"><div class="kpi-label">Offline (&gt;5m)</div><div class="kpi-val val-warn" id="kOff">0</div><div class="kpi-sub">No recent heartbeat</div></div>
        <div class="card"><div class="kpi-label">Blocks (24h)</div><div class="kpi-val" id="kBlocks">0</div><div class="kpi-sub">Firewall + DNS + AI DLP</div></div>
      </div>

      <!-- ARCHITECTURAL SVG GRAPHS -->
      <div class="grid-2">
        <div class="card">
          <div class="section-head" style="margin-bottom:14px;">
            <span style="font-family:var(--serif);font-size:18px;">Layer Enforcement Coverage</span>
            <span class="kicker">Live Fleet Ratio</span>
          </div>
          <svg id="coverageChart" viewBox="0 0 520 175" width="100%" height="175" style="display:block;"></svg>
        </div>
        <div class="card">
          <div class="section-head" style="margin-bottom:14px;">
            <span style="font-family:var(--serif);font-size:18px;">Compliance Posture Breakdown</span>
            <span class="kicker">Compliant vs Degraded</span>
          </div>
          <svg id="postureChart" viewBox="0 0 420 175" width="100%" height="175" style="display:block;"></svg>
        </div>
      </div>

      <!-- LIVE ENDPOINT PREVIEW TABLE -->
      <div class="card">
        <div class="toolbar" style="margin-bottom:14px;">
          <div>
            <div class="kicker">Live Heartbeat Telemetry</div>
            <div style="font-family:var(--serif);font-size:19px;">Managed Workstations</div>
          </div>
          <div class="toolbar-group">
            <input id="q" type="text" placeholder="Filter hostname or OS..." oninput="render()" style="width:200px" />
            <button class="btn active" id="fAll" onclick="setFilter('all')">All</button>
            <button class="btn" id="fOk" onclick="setFilter('compliant')">Compliant</button>
            <button class="btn" id="fBad" onclick="setFilter('degraded')">Degraded</button>
            <button class="btn" id="fOff" onclick="setFilter('offline')">Offline</button>
          </div>
        </div>
        <table>
          <thead>
            <tr>
              <th>Status</th><th>Hostname</th><th>Organization</th><th>OS</th><th>Version</th>
              <th>Firewall</th><th>Privacy DNS</th><th>Threat Block</th><th>PII DLP</th><th>Blocks (24h)</th><th>Last Seen (UTC)</th>
            </tr>
          </thead>
          <tbody id="rows"><tr><td colspan="11" style="color:var(--ink-muted)">Connect with your Fleet Bearer Token or send a test heartbeat from IronShroud Enterprise.</td></tr></tbody>
        </table>
      </div>
    </div>

    <!-- ENDPOINTS VIEW -->
    <div class="container hidden" id="view-endpoints">
      <div class="section-head">
        <div><div class="kicker">Endpoint Directory</div><h1 class="page-title">Connected Workstations &amp; Policy Drift</h1></div>
        <button class="btn" onclick="loadFleet()">Refresh Now</button>
      </div>
      <div class="card">
        <p style="color:var(--ink-sec);margin-bottom:12px;">Workstations report lightweight health metadata every 60 seconds via authenticated <span class="mono">POST /api/v1/heartbeat</span>. Zero prompts, zero user files, and zero browsing history ever leave the device.</p>
        <div class="code-block">POST /api/v1/heartbeat
Authorization: Bearer &lt;IRONSHROUD_FLEET_TOKEN&gt;
Content-Type: application/json</div>
      </div>
    </div>

    <!-- COMPLIANCE VIEW -->
    <div class="container hidden" id="view-compliance">
      <div class="section-head">
        <div><div class="kicker">Audit-Ready Evidence</div><h1 class="page-title">SOC2 · ISO 27001 · GDPR Evidence Export</h1></div>
        <button class="btn btn-primary" onclick="exportCompliance()">Download Signed JSON Evidence</button>
      </div>
      <div class="card">
        <p style="color:var(--ink-sec);margin-bottom:12px;">Generates a deterministic compliance bundle containing fleet-wide OS firewall status, DoH encryption status, 2-way PII DLP enforcement, and a SHA-256 integrity hash for external auditors.</p>
        <div class="code-block">Controls attested:
- CC6.1 / ISO 27001 A.8.20 — Endpoint OS Firewall &amp; Egress Enforcement
- CC6.6 / ISO 27001 A.8.22 — Encrypted DoH Privacy DNS (VPN-Safe)
- CC6.7 / ISO 27001 A.8.12 — 2-Way AI Gateway PII/Secrets DLP &amp; MCP Pinning
- CC7.2 / ISO 27001 A.8.16 — Local AI Agent Runtime Guard &amp; Denial Circuit Breaker</div>
      </div>
    </div>

    <!-- SOVEREIGN PRIVATE INFRA VIEW -->
    <div class="container hidden" id="view-infra">
      <div class="section-head">
        <div><div class="kicker">Air-Gapped &amp; Client-VPC Architecture</div><h1 class="page-title">Private ThreatBridge, ThinRelay &amp; DKG Topology</h1></div>
      </div>
      <div class="card">
        <p style="color:var(--ink-sec);margin-bottom:10px;">High-security organizations can run IronShroud in <strong>Strict Air-Gapped</strong> mode (zero external traffic) or <strong>Private VPC Mirror</strong> mode (one-way signed ThreatBridge Bloom pull into the corporate DMZ, zero outbound disclosure from developer workstations).</p>
        <div class="code-block"># Self-hosted Fleet Console container
docker run -d --name ironshroud-fleet -p 8443:8443 \
  -v ironshroud_fleet:/data \
  -e IRONSHROUD_FLEET_TOKEN="&lt;strong-32-char-secret&gt;" \
  ironshroud-fleet:latest</div>
      </div>
    </div>
  </main>

  <footer class="statusbar">
    <span>IronShroud Enterprise Fleet Console · Zero-Cloud SQLite WAL</span>
    <span id="statusFoot">Ready · Waiting for connection</span>
  </footer>
</div>

<script>
let allNodes = [];
let activeFilter = 'all';
const tokInput = document.getElementById('token');
tokInput.value = sessionStorage.getItem('is_fleet_tok') || '';

function applyTheme(theme) {
  const valid = (theme === 'warm' || theme === 'bright') ? theme : 'dark';
  document.documentElement.setAttribute('data-theme', valid);
  localStorage.setItem('is_fleet_theme', valid);
  ['tDark','tWarm','tBright'].forEach(id => {
    const b = document.getElementById(id);
    if (b) b.classList.remove('active');
  });
  const map = { dark: 'tDark', warm: 'tWarm', bright: 'tBright' };
  const activeBtn = document.getElementById(map[valid]);
  if (activeBtn) activeBtn.classList.add('active');
  if (typeof render === 'function') render();
}
applyTheme(localStorage.getItem('is_fleet_theme') || 'dark');

function openView(name, el) {
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  if (el) el.classList.add('active');
  ['overview', 'endpoints', 'compliance', 'infra'].forEach(v => {
    document.getElementById('view-' + v).classList.toggle('hidden', v !== name);
  });
}

function saveAndLoad() {
  sessionStorage.setItem('is_fleet_tok', tokInput.value.trim());
  loadFleet();
}

function setFilter(f) {
  activeFilter = f;
  ['fAll','fOk','fBad','fOff'].forEach(id => document.getElementById(id).classList.remove('active'));
  const map = { all: 'fAll', compliant: 'fOk', degraded: 'fBad', offline: 'fOff' };
  document.getElementById(map[f]).classList.add('active');
  render();
}

async function loadFleet() {
  const err = document.getElementById('err');
  err.textContent = '';
  const tok = tokInput.value.trim();
  if (!tok) { err.textContent = 'Enter your Fleet Bearer Token to load live endpoints.'; return; }
  try {
    const res = await fetch('/api/v1/fleet', { headers: { 'Authorization': 'Bearer ' + tok } });
    if (!res.ok) { err.textContent = 'Unauthorized or error (' + res.status + '). Check Fleet Bearer Token.'; return; }
    const data = await res.json();
    allNodes = data.nodes || [];
    document.getElementById('statusFoot').textContent = 'Connected · ' + allNodes.length + ' endpoint(s) synced at ' + new Date().toISOString().slice(11,19) + ' UTC';
    render();
  } catch (e) {
    err.textContent = 'Connection error: ' + e.message;
  }
}

async function exportCompliance() {
  const err = document.getElementById('err');
  err.textContent = '';
  const tok = tokInput.value.trim();
  if (!tok) { err.textContent = 'Connect with your Fleet Bearer Token first.'; return; }
  try {
    const res = await fetch('/api/v1/compliance-export', { headers: { 'Authorization': 'Bearer ' + tok } });
    if (!res.ok) { err.textContent = 'Export failed (' + res.status + ').'; return; }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ironshroud-compliance-evidence.json';
    a.click();
    URL.revokeObjectURL(url);
  } catch (e) {
    err.textContent = 'Export error: ' + e.message;
  }
}

function drawGraphs(nodes, ok, bad, off) {
  const t = document.documentElement.getAttribute('data-theme') || 'dark';
  const isLight = t === 'warm' || t === 'bright';
  const ink = t === 'warm' ? '#1C1A17' : (t === 'bright' ? '#111318' : '#ECEAE4');
  const inkSec = t === 'warm' ? '#524D45' : (t === 'bright' ? '#4B5260' : '#A6A39B');
  const track = isLight ? 'rgba(28,26,23,0.10)' : 'rgba(236,234,228,0.10)';
  const axis = isLight ? 'rgba(28,26,23,0.22)' : 'rgba(236,234,228,0.18)';
  const dlpColor = ink;

  const total = Math.max(1, nodes.length);
  const layers = [
    { label: 'OS Firewall Shield', count: nodes.filter(n => n.firewallOn).length, color: '#2D9B70' },
    { label: 'Privacy DNS (DoH)', count: nodes.filter(n => n.privacyOn).length, color: '#2D9B70' },
    { label: 'ThreatShield Block', count: nodes.filter(n => n.threatBlockOn).length, color: '#C9A25B' },
    { label: '2-Way AI PII DLP', count: nodes.filter(n => n.dlpOn).length, color: dlpColor },
  ];
  let svg = '';
  layers.forEach((l, i) => {
    const y = 14 + i * 38;
    const pct = nodes.length ? Math.round((l.count * 100) / total) : 0;
    const w = Math.max(4, Math.round((pct / 100) * 280));
    svg += `<text x="0" y="${y + 12}" fill="${inkSec}" font-size="11.5" font-family="Segoe UI, sans-serif">${l.label}</text>`;
    svg += `<rect x="155" y="${y + 5}" width="280" height="5" rx="1" fill="${track}" />`;
    if (pct > 0) svg += `<rect x="155" y="${y + 5}" width="${w}" height="5" rx="1" fill="${l.color}" />`;
    svg += `<text x="515" y="${y + 12}" text-anchor="end" fill="${ink}" font-size="11.5" font-weight="600">${pct}% (${l.count}/${nodes.length})</text>`;
  });
  document.getElementById('coverageChart').innerHTML = svg;

  // Posture bar breakdown
  const maxP = Math.max(1, ok, bad, off);
  const cols = [
    { name: 'Compliant', val: ok, color: '#2D9B70' },
    { name: 'Degraded', val: bad, color: '#C8414B' },
    { name: 'Offline', val: off, color: '#C9A25B' },
  ];
  let pSvg = `<line x1="20" y1="138" x2="400" y2="138" stroke="${axis}" stroke-width="1" />`;
  cols.forEach((c, i) => {
    const x = 58 + i * 124;
    const h = c.val > 0 ? Math.max(10, Math.round((c.val / maxP) * 96)) : 4;
    const y = 138 - h;
    pSvg += `<rect x="${x}" y="${y}" width="54" height="${h}" rx="2" fill="${c.val > 0 ? c.color : track}" />`;
    pSvg += `<text x="${x + 27}" y="${y - 8}" text-anchor="middle" fill="${ink}" font-size="13" font-family="Georgia, serif">${c.val}</text>`;
    pSvg += `<text x="${x + 27}" y="158" text-anchor="middle" fill="${inkSec}" font-size="10.5" letter-spacing="1">${c.name.toUpperCase()}</text>`;
  });
  document.getElementById('postureChart').innerHTML = pSvg;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function render() {
  const q = (document.getElementById('q').value || '').toLowerCase();
  let ok = 0, bad = 0, off = 0, blocks = 0;
  for (const n of allNodes) {
    if (n.complianceStatus === 'compliant') ok++;
    else if (n.complianceStatus === 'degraded') bad++;
    else off++;
    blocks += (n.blocks24h || 0);
  }
  document.getElementById('kTotal').textContent = allNodes.length;
  document.getElementById('kOk').textContent = ok;
  document.getElementById('kBad').textContent = bad;
  document.getElementById('kOff').textContent = off;
  document.getElementById('kBlocks').textContent = blocks;
  document.getElementById('navTotal').textContent = allNodes.length;
  document.getElementById('navBad').textContent = bad;

  drawGraphs(allNodes, ok, bad, off);

  const filtered = allNodes.filter(n => {
    if (activeFilter !== 'all' && n.complianceStatus !== activeFilter) return false;
    if (q && !(n.hostname || '').toLowerCase().includes(q) && !(n.os || '').toLowerCase().includes(q)) return false;
    return true;
  });

  const tb = document.getElementById('rows');
  if (!filtered.length) {
    tb.innerHTML = '<tr><td colspan="11" style="color:var(--ink-muted)">No matching endpoints. Click "Send Test Heartbeat" in IronShroud Desktop &rarr; Enterprise &rarr; License &amp; Admin to register this workstation live.</td></tr>';
    return;
  }
  const flag = (v) => v ? '<span style="color:#6AD2A6">ON</span>' : '<span style="color:#E8A2A8">OFF</span>';
  tb.innerHTML = filtered.map(n => {
    const cls = n.complianceStatus === 'compliant' ? 'b-ok' : (n.complianceStatus === 'degraded' ? 'b-bad' : 'b-off');
    return `<tr>
      <td><span class="badge ${cls}"><span class="dot"></span>${esc(n.complianceStatus)}</span></td>
      <td><strong>${esc(n.hostname)}</strong></td>
      <td>${esc(n.organization || '—')}</td>
      <td>${esc(n.os)}</td>
      <td class="mono">${esc(n.version)}</td>
      <td>${flag(n.firewallOn)}</td>
      <td>${flag(n.privacyOn)}</td>
      <td>${flag(n.threatBlockOn)}</td>
      <td>${flag(n.dlpOn)}</td>
      <td class="mono">${n.blocks24h || 0}</td>
      <td class="mono">${esc((n.lastSeenUtc || '').replace('T',' ').slice(0,19))}</td>
    </tr>`;
  }).join('');
}

drawGraphs([], 0, 0, 0);
if (tokInput.value) loadFleet();
setInterval(() => { if (tokInput.value) loadFleet(); }, 15000);
</script>
</body>
</html>
""";
}

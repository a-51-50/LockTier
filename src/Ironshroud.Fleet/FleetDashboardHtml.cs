// SPDX-License-Identifier: LicenseRef-Commercial
// Copyright (c) 2026 a-51-50. All rights reserved. Commercial Enterprise module — see LICENSE-COMMERCIAL.md.
namespace Ironshroud.Fleet;

internal static class FleetDashboardHtml
{
    public const string Page = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>IronShroud Enterprise Fleet Console</title>
          <style>
            :root { --bg:#080c12; --card:#101722; --border:#1e293b; --text:#f1f5f9; --muted:#94a3b8; --green:#10b981; --red:#ef4444; --amber:#f59e0b; --accent:#38bdf8; }
            * { box-sizing:border-box; margin:0; padding:0; }
            body { font-family:Inter,'Segoe UI',system-ui,sans-serif; background:var(--bg); color:var(--text); padding:28px; }
            .wrap { max-width:1240px; margin:0 auto; }
            header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:14px; margin-bottom:24px; border-bottom:1px solid var(--border); padding-bottom:16px; }
            .brand { display:flex; align-items:center; gap:12px; }
            .dot { width:12px; height:12px; border-radius:50%; background:var(--green); box-shadow:0 0 12px var(--green); }
            .dot.warn { background:var(--red); box-shadow:0 0 12px var(--red); }
            h1 { font-size:20px; letter-spacing:0.3px; }
            .sub { color:var(--muted); font-size:12px; margin-top:2px; }
            .auth-bar { display:flex; gap:8px; align-items:center; }
            input, button { background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 12px; font-size:13px; }
            button { cursor:pointer; font-weight:600; }
            button.primary { background:#0ea5e9; border-color:#0ea5e9; color:#020617; }
            .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; margin-bottom:22px; }
            .kpi { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }
            .kpi-label { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.7px; }
            .kpi-val { font-size:28px; font-weight:700; margin-top:6px; }
            .green { color:var(--green); } .red { color:var(--red); } .amber { color:var(--amber); }
            .toolbar { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; align-items:center; }
            .pill { display:inline-block; padding:3px 9px; border-radius:999px; font-size:11px; font-weight:700; letter-spacing:0.3px; }
            .pill.on { background:rgba(16,185,129,0.16); color:#34d399; border:1px solid rgba(16,185,129,0.4); }
            .pill.off { background:rgba(239,68,68,0.16); color:#f87171; border:1px solid rgba(239,68,68,0.4); }
            .pill.offline { background:rgba(245,158,11,0.16); color:#fbbf24; border:1px solid rgba(245,158,11,0.4); }
            .table-wrap { background:var(--card); border:1px solid var(--border); border-radius:12px; overflow-x:auto; }
            table { width:100%; border-collapse:collapse; font-size:13px; }
            th, td { padding:12px 14px; text-align:left; border-bottom:1px solid var(--border); white-space:nowrap; }
            th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.6px; background:#0d1420; }
            .empty { text-align:center; padding:42px; color:var(--muted); }
          </style>
        </head>
        <body>
          <div class="wrap">
            <header>
              <div class="brand">
                <div id="fleetDot" class="dot"></div>
                <div>
                  <h1>IronShroud Enterprise Fleet Console</h1>
                  <div class="sub">Self-Hosted Zero-Cloud Compliance Monitor · Client VPC Only</div>
                </div>
              </div>
              <div class="auth-bar">
                <input id="tokenInput" type="password" placeholder="Fleet Bearer Token" />
                <button class="primary" onclick="saveTokenAndLoad()">Connect</button>
              </div>
            </header>

            <section class="kpis">
              <div class="kpi"><div class="kpi-label">Total Endpoints</div><div id="kTotal" class="kpi-val">0</div></div>
              <div class="kpi"><div class="kpi-label">All Defenses Active</div><div id="kCompliant" class="kpi-val green">0</div></div>
              <div class="kpi"><div class="kpi-label">Degraded / Defense Off</div><div id="kDegraded" class="kpi-val red">0</div></div>
              <div class="kpi"><div class="kpi-label">Offline (&gt;5 min)</div><div id="kOffline" class="kpi-val amber">0</div></div>
              <div class="kpi"><div class="kpi-label">Blocks (24h)</div><div id="kBlocks" class="kpi-val">0</div></div>
            </section>

            <div class="toolbar">
              <input id="searchBox" type="text" placeholder="Filter hostname / OS..." oninput="render()" />
              <button onclick="setFilter('all')">All</button>
              <button onclick="setFilter('compliant')">Compliant</button>
              <button onclick="setFilter('degraded')">Degraded</button>
              <button onclick="setFilter('offline')">Offline</button>
              <button onclick="loadFleet()">Refresh</button>
              <button class="primary" onclick="exportCompliance()">Export Compliance Evidence (SOC2 / ISO 27001)</button>
            </div>

            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Status</th><th>Hostname</th><th>OS</th><th>Version</th>
                    <th>Firewall</th><th>Privacy DNS</th><th>Threat Block</th><th>PII DLP</th>
                    <th>Blocks (24h)</th><th>Last Seen (UTC)</th>
                  </tr>
                </thead>
                <tbody id="rows">
                  <tr><td colspan="10" class="empty">Enter your Fleet Bearer Token and click Connect to view endpoints.</td></tr>
                </tbody>
              </table>
            </div>
          </div>
          <script>
            let fleetData = [];
            let activeFilter = 'all';
            const saved = sessionStorage.getItem('ironshroud_fleet_token') || '';
            document.getElementById('tokenInput').value = saved;
            function saveTokenAndLoad() {
              sessionStorage.setItem('ironshroud_fleet_token', document.getElementById('tokenInput').value.trim());
              loadFleet();
            }
            function setFilter(f) { activeFilter = f; render(); }
            async function exportCompliance() {
              const tok = sessionStorage.getItem('ironshroud_fleet_token') || '';
              if (!tok) return;
              const res = await fetch('/api/v1/compliance-export', { headers: { 'Authorization': 'Bearer ' + tok } });
              if (!res.ok) return;
              const blob = await res.blob();
              const url = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = url;
              a.download = 'ironshroud-compliance-evidence.json';
              a.click();
              URL.revokeObjectURL(url);
            }
            function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
            function pill(on, labelOn='ON', labelOff='OFF') {
              return `<span class="pill ${on ? 'on' : 'off'}">${on ? labelOn : labelOff}</span>`;
            }
            async function loadFleet() {
              const tok = sessionStorage.getItem('ironshroud_fleet_token') || '';
              if (!tok) return;
              try {
                const res = await fetch('/api/v1/fleet', { headers: { 'Authorization': 'Bearer ' + tok } });
                if (!res.ok) {
                  document.getElementById('rows').innerHTML = `<tr><td colspan="10" class="empty">Auth failed (HTTP ${res.status}). Check IRONSHROUD_FLEET_TOKEN.</td></tr>`;
                  return;
                }
                const json = await res.json();
                fleetData = json.nodes || [];
                render();
              } catch (e) {
                document.getElementById('rows').innerHTML = `<tr><td colspan="10" class="empty">Connection error: ${esc(e.message)}</td></tr>`;
              }
            }
            function render() {
              const q = (document.getElementById('searchBox').value || '').toLowerCase();
              let comp = 0, deg = 0, off = 0, blk = 0;
              fleetData.forEach(n => {
                if (n.complianceStatus === 'compliant') comp++;
                else if (n.complianceStatus === 'degraded') deg++;
                else off++;
                blk += (n.blocks24h || 0);
              });
              document.getElementById('kTotal').textContent = fleetData.length;
              document.getElementById('kCompliant').textContent = comp;
              document.getElementById('kDegraded').textContent = deg;
              document.getElementById('kOffline').textContent = off;
              document.getElementById('kBlocks').textContent = blk;
              document.getElementById('fleetDot').className = 'dot' + (deg > 0 ? ' warn' : '');

              const filtered = fleetData.filter(n => {
                if (activeFilter !== 'all' && n.complianceStatus !== activeFilter) return false;
                if (q && !(n.hostname + ' ' + n.os + ' ' + n.version).toLowerCase().includes(q)) return false;
                return true;
              });
              if (!filtered.length) {
                document.getElementById('rows').innerHTML = '<tr><td colspan="10" class="empty">No matching endpoints.</td></tr>';
                return;
              }
              document.getElementById('rows').innerHTML = filtered.map(n => {
                const st = n.complianceStatus === 'compliant'
                  ? '<span class="pill on">COMPLIANT</span>'
                  : n.complianceStatus === 'degraded'
                    ? '<span class="pill off">DEGRADED</span>'
                    : '<span class="pill offline">OFFLINE</span>';
                return `<tr>
                  <td>${st}</td><td><strong>${esc(n.hostname)}</strong></td><td>${esc(n.os)}</td><td>${esc(n.version)}</td>
                  <td>${pill(n.firewallOn)}</td><td>${pill(n.privacyOn)}</td><td>${pill(n.threatBlockOn, 'BLOCK', 'AUDIT')}</td><td>${pill(n.dlpOn)}</td>
                  <td>${n.blocks24h}</td><td>${esc(n.lastSeenUtc)}</td>
                </tr>`;
              }).join('');
            }
            if (saved) loadFleet();
            setInterval(loadFleet, 15000);
          </script>
        </body>
        </html>
        """;
}

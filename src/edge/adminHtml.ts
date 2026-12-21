export function escapeHtml(str: string): string {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function renderDecoyHtml(host: string): string {
  const safeHost = escapeHtml(host);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${safeHost}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    background: #F4F5F7;
    color: #0F172A;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    padding: 24px;
  }
  main {
    width: 100%;
    max-width: 480px;
    background: #FFFFFF;
    border: 1px solid #D5DCE4;
    padding: 28px 32px;
  }
  h1 { margin: 0 0 8px; font-size: 18px; font-weight: 600; letter-spacing: -0.02em; }
  p { margin: 0; font-size: 14px; color: #475569; line-height: 1.55; }
  dl {
    margin: 20px 0 0;
    padding-top: 16px;
    border-top: 1px solid #E2E8F0;
    display: grid;
    grid-template-columns: 110px 1fr;
    gap: 8px 12px;
    font-size: 13px;
  }
  dt { color: #64748B; }
  dd { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #0F172A; }
</style>
</head>
<body>
  <main>
    <h1>Edge Relay Standby</h1>
    <p>HTTP/3 and TLS 1.3 edge transport runtime is active on this host.</p>
    <dl>
      <dt>Hostname</dt><dd>${safeHost}</dd>
      <dt>Protocol</dt><dd>TLS 1.3 / HTTP/3</dd>
      <dt>Status</dt><dd>200 OK</dd>
    </dl>
  </main>
</body>
</html>`;
}

export function renderAdminHtml(host: string): string {
  const safeHost = escapeHtml(host);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="robots" content="noindex,nofollow" />
<title>cfcat Edge Admin (${safeHost})</title>
<style>
  :root {
    --bg: #F4F5F7;
    --surface: #FFFFFF;
    --recessed: #EBEEF2;
    --ink: #0F172A;
    --muted: #475569;
    --line: #D5DCE4;
    --accent: #0047AB;
    --accent-hover: #003580;
    --ok: #0D7A50;
    --err: #C81E1E;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Segoe UI", sans-serif;
    font-size: 15px;
    line-height: 1.5;
  }
  header {
    background: var(--surface);
    border-bottom: 1px solid var(--line);
    padding: 0 24px;
    height: 54px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .brand { font-size: 18px; font-weight: 700; letter-spacing: -0.03em; display: flex; align-items: center; gap: 10px; }
  .host { font-size: 13px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  main { max-width: 820px; margin: 28px auto; padding: 0 20px 48px; }
  .sheet {
    background: var(--surface);
    border: 1px solid var(--line);
    padding: 28px;
  }
  h1 { margin: 0 0 6px; font-size: 18px; font-weight: 600; letter-spacing: -0.02em; }
  h2 {
    margin: 24px 0 14px;
    padding-top: 20px;
    border-top: 1px solid var(--line);
    font-size: 15px;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--ink);
  }
  p.desc { margin: 0 0 22px; font-size: 14px; color: var(--muted); }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  @media (max-width: 640px) { .grid { grid-template-columns: 1fr; } }
  .field { margin-bottom: 16px; }
  label { display: block; font-size: 13px; font-weight: 500; color: var(--ink); margin-bottom: 6px; }
  .hint { display: block; font-size: 12px; color: var(--muted); margin-top: 4px; }
  .input-row { display: flex; gap: 8px; align-items: stretch; }
  .input-row input { flex: 1; min-width: 0; }
  input[type="text"], input[type="password"], textarea {
    width: 100%;
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--ink);
    padding: 9px 12px;
    font-size: 14px;
    border-radius: 2px;
    outline: none;
    transition: border-color 160ms ease-out;
  }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
  input:focus, textarea:focus { border-color: var(--accent); }
  textarea { min-height: 140px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; resize: vertical; }
  .checks { display: grid; gap: 8px; margin: 4px 0 18px; }
  .check { display: flex; align-items: center; gap: 8px; font-size: 14px; margin: 0; cursor: pointer; }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 9px 18px;
    font-size: 14px;
    font-weight: 600;
    border-radius: 2px;
    border: 1px solid var(--accent);
    background: var(--accent);
    color: #FFFFFF;
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 160ms ease-out;
  }
  .btn:hover { background: var(--accent-hover); }
  .btn-sub {
    background: var(--surface);
    color: var(--ink);
    border-color: var(--line);
    padding: 8px 12px;
    font-size: 13px;
  }
  .btn-sub:hover { background: var(--recessed); }
  .ledger {
    background: var(--recessed);
    padding: 14px 16px;
    margin-bottom: 18px;
    font-size: 13px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    word-break: break-all;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .status { margin-top: 12px; font-size: 13px; min-height: 20px; }
  .ok { color: var(--ok); }
  .err { color: var(--err); }
  .hidden { display: none; }
</style>
</head>
<body>
  <header>
    <div class="brand">cfcat Edge Console</div>
    <div class="host">${safeHost}</div>
  </header>
  <main>
    <section id="loginSheet" class="sheet">
      <h1>Sign in to live KV controls</h1>
      <p class="desc">Changes write directly to Workers KV and take effect without redeploying the Worker.</p>
      <div class="field">
        <label for="pwd">Admin password</label>
        <input id="pwd" type="password" autocomplete="current-password" placeholder="Enter your deployment admin password" />
      </div>
      <button id="loginBtn" class="btn" type="button">Sign in</button>
      <div id="loginStatus" class="status err"></div>
    </section>

    <section id="panelSheet" class="sheet hidden">
      <h1>Live owner protection &amp; KV configuration</h1>
      <p class="desc">In-isolate cache invalidates immediately on save. Subscription links use the independent subscription token when configured.</p>
      <div class="ledger">
        <span id="subUrlText">-</span>
        <button id="copySubBtn" class="btn btn-sub" type="button">Copy sub</button>
      </div>

      <h2>Owner Protection &amp; Access Policy</h2>
      <div class="checks">
        <label class="check"><input id="tunnelEnabled" type="checkbox" /> Tunnel enabled (master kill-switch for all WebSocket upgrades)</label>
        <label class="check"><input id="subEnabled" type="checkbox" /> Subscription endpoint enabled (disable /sub after importing to devices)</label>
        <label class="check"><input id="strictWsPath" type="checkbox" /> Enforce strict WebSocket path match</label>
      </div>

      <div class="grid">
        <div class="field">
          <label for="subToken">Revocable subscription token</label>
          <div class="input-row">
            <input id="subToken" class="mono" type="text" placeholder="Leave blank to fall back to VLESS UUID" />
            <button id="genSubTokenBtn" class="btn btn-sub" type="button">Rotate</button>
          </div>
          <span class="hint">Decouples /sub URLs from your VLESS tunnel UUID.</span>
        </div>
        <div class="field">
          <label for="adminPath">Secret admin console path</label>
          <input id="adminPath" class="mono" type="text" placeholder="/ctl-a1b2c3d4" />
          <span class="hint">When customized, /admin serves the decoy page.</span>
        </div>
      </div>

      <div class="grid">
        <div class="field">
          <label for="allowedCountries">Allowed countries (ISO 2-letter, optional)</label>
          <input id="allowedCountries" class="mono" type="text" placeholder="CN, HK, SG (blank = any)" />
        </div>
        <div class="field">
          <label for="allowedIps">Allowed client IPs / CIDRs (optional)</label>
          <input id="allowedIps" class="mono" type="text" placeholder="203.0.113.10, 203.0.113.0/24 (blank = any)" />
        </div>
      </div>

      <h2>Routing &amp; Transport</h2>
      <div class="grid">
        <div class="field">
          <label for="outboundProxy">Full-traffic outbound (SOCKS5 / HTTP)</label>
          <input id="outboundProxy" class="mono" type="text" placeholder="socks5://user:pass@host:1080" />
        </div>
        <div class="field">
          <label for="proxyIp">ProxyIP fallback pool (comma separated)</label>
          <input id="proxyIp" class="mono" type="text" placeholder="1.2.3.4:443, 5.6.7.8:443" />
        </div>
      </div>

      <div class="grid">
        <div class="field">
          <label for="wsPath">WebSocket path</label>
          <input id="wsPath" class="mono" type="text" placeholder="/ws-secret" />
        </div>
        <div class="field">
          <label for="nodePrefix">Node prefix</label>
          <input id="nodePrefix" type="text" placeholder="CFcat" />
        </div>
      </div>

      <div class="grid">
        <div class="field">
          <label for="disguiseUrl">Camouflage reverse-proxy URL (https:// only, optional)</label>
          <input id="disguiseUrl" class="mono" type="text" placeholder="https://example.com" />
        </div>
        <div class="field">
          <label for="newPwd">Rotate admin password (optional)</label>
          <input id="newPwd" type="password" placeholder="Leave blank to keep current" />
        </div>
      </div>

      <div class="checks">
        <label class="check"><input id="echEnabled" type="checkbox" /> Enable ECH fields in Clash / sing-box subscriptions</label>
      </div>

      <div class="field">
        <label for="endpointsText">Preferred endpoints (host:port#label per line)</label>
        <textarea id="endpointsText"></textarea>
      </div>

      <button id="saveBtn" class="btn" type="button">Write to Workers KV</button>
      <div id="saveStatus" class="status"></div>
    </section>
  </main>
<script>
const API_URL = location.pathname.replace(/\\/+$/, '') + '/api';
let sessionToken = '';
let currentSubUrl = '';
let currentUuid = '';

document.getElementById('loginBtn').addEventListener('click', doLogin);
document.getElementById('pwd').addEventListener('keydown', (e) => { if (e.key === 'Enter') doLogin(); });
document.getElementById('saveBtn').addEventListener('click', doSave);
document.getElementById('genSubTokenBtn').addEventListener('click', () => {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  const token = 'sub_' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  document.getElementById('subToken').value = token;
});
document.getElementById('copySubBtn').addEventListener('click', async () => {
  if (!currentSubUrl) return;
  await navigator.clipboard.writeText(currentSubUrl);
  document.getElementById('copySubBtn').textContent = 'Copied';
  setTimeout(() => { document.getElementById('copySubBtn').textContent = 'Copy sub'; }, 1500);
});

function updateSubLedger(token, enabled) {
  const effective = (token || '').trim() || currentUuid;
  currentSubUrl = location.origin + '/sub?token=' + encodeURIComponent(effective);
  const el = document.getElementById('subUrlText');
  el.textContent = enabled ? currentSubUrl : currentSubUrl + ' (disabled)';
}

async function doLogin() {
  const status = document.getElementById('loginStatus');
  status.textContent = '';
  const password = document.getElementById('pwd').value.trim();
  const r = await fetch(API_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ action: 'login', password }),
  });
  let d = { ok: false, error: 'Authentication failed' };
  try { d = await r.json(); } catch {}
  if (!r.ok || !d.ok) {
    status.textContent = d.error || ('HTTP ' + r.status);
    return;
  }
  sessionToken = d.session_token || '';
  document.getElementById('loginSheet').classList.add('hidden');
  document.getElementById('panelSheet').classList.remove('hidden');
  const c = d.config;
  currentUuid = c.uuid || '';
  document.getElementById('tunnelEnabled').checked = c.tunnel_enabled !== false;
  document.getElementById('subEnabled').checked = c.sub_enabled !== false;
  document.getElementById('strictWsPath').checked = Boolean(c.strict_ws_path);
  document.getElementById('subToken').value = c.sub_token || '';
  document.getElementById('adminPath').value = c.admin_path || '/admin';
  document.getElementById('allowedCountries').value = Array.isArray(c.allowed_countries) ? c.allowed_countries.join(', ') : '';
  document.getElementById('allowedIps').value = Array.isArray(c.allowed_ips) ? c.allowed_ips.join(', ') : '';
  document.getElementById('outboundProxy').value = c.outbound_proxy || '';
  document.getElementById('proxyIp').value = c.proxy_ip || '';
  document.getElementById('wsPath').value = c.ws_path || '/';
  document.getElementById('nodePrefix').value = c.node_prefix || 'CFcat';
  document.getElementById('disguiseUrl').value = c.disguise_url || '';
  document.getElementById('echEnabled').checked = Boolean(c.ech && c.ech.enabled !== false);
  document.getElementById('endpointsText').value = (c.endpoints || [])
    .map((e) => e.host + ':' + (e.port || 443) + '#' + (e.label || ''))
    .join('\\n');
  updateSubLedger(c.effective_sub_token || c.sub_token || c.uuid, c.sub_enabled !== false);
}

async function doSave() {
  const status = document.getElementById('saveStatus');
  status.className = 'status';
  status.textContent = 'Saving to KV...';
  const r = await fetch(API_URL, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      Authorization: 'Bearer ' + sessionToken,
    },
    body: JSON.stringify({
      action: 'save',
      tunnel_enabled: document.getElementById('tunnelEnabled').checked,
      sub_enabled: document.getElementById('subEnabled').checked,
      sub_token: document.getElementById('subToken').value,
      admin_path: document.getElementById('adminPath').value,
      allowed_countries: document.getElementById('allowedCountries').value,
      allowed_ips: document.getElementById('allowedIps').value,
      outbound_proxy: document.getElementById('outboundProxy').value,
      proxy_ip: document.getElementById('proxyIp').value,
      ws_path: document.getElementById('wsPath').value,
      node_prefix: document.getElementById('nodePrefix').value,
      disguise_url: document.getElementById('disguiseUrl').value,
      ech_enabled: document.getElementById('echEnabled').checked,
      strict_ws_path: document.getElementById('strictWsPath').checked,
      endpoints_text: document.getElementById('endpointsText').value,
      new_password: document.getElementById('newPwd').value,
    }),
  });
  let d = { ok: false, error: 'Save failed' };
  try { d = await r.json(); } catch {}
  if (!r.ok || !d.ok) {
    status.className = 'status err';
    status.textContent = d.error || ('HTTP ' + r.status);
    return;
  }
  if (d.session_token) sessionToken = d.session_token;
  document.getElementById('newPwd').value = '';
  const savedSubToken = document.getElementById('subToken').value.trim();
  const savedSubEnabled = document.getElementById('subEnabled').checked;
  updateSubLedger(d.effective_sub_token || savedSubToken, savedSubEnabled);
  status.className = 'status ok';
  const curPath = location.pathname.replace(/\\/+$/, '') || '/admin';
  if (d.admin_path && d.admin_path !== curPath) {
    status.textContent = (d.message || 'Saved to KV.') + ' New admin console URL: ' + location.origin + d.admin_path;
  } else {
    status.textContent = d.message || 'Saved to KV.';
  }
}
</script>
</body>
</html>`;
}

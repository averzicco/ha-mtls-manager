/**
 * Home Assistant Sidebar Panel for mTLS Client CA Manager.
 * Zero-build native Web Component styled with Home Assistant CSS variables.
 */

const STYLES = `
  :host {
    display: block;
    background: var(--primary-background-color, #11161c);
    color: var(--primary-text-color, #e6edf3);
    min-height: 100vh;
    font-family: var(--paper-font-body1_-_font-family, Roboto, system-ui, sans-serif);
    box-sizing: border-box;
  }
  * { box-sizing: border-box; }
  .toolbar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 16px;
    height: 56px;
    background: var(--app-header-background-color, var(--primary-color, #03a9f4));
    color: var(--app-header-text-color, #fff);
    font-size: 20px;
    font-weight: 500;
  }
  .toolbar ha-menu-button {
    color: var(--app-header-text-color, #fff);
  }
  .container {
    max-width: 1040px;
    margin: 0 auto;
    padding: 20px 16px 48px;
  }
  .badges { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    background: var(--secondary-background-color, rgba(127,127,127,0.2));
    color: var(--secondary-text-color, #9aa7b8);
  }
  .badge-ok { background: rgba(46, 160, 67, 0.2); color: #3fb950; }
  .badge-warn { background: rgba(210, 153, 34, 0.22); color: #d29922; }
  .badge-danger { background: rgba(248, 81, 73, 0.2); color: #f85149; }
  .badge-info { background: rgba(56, 139, 253, 0.2); color: #58a6ff; }
  .badge-local { background: rgba(46, 160, 67, 0.18); color: #3fb950; }
  .badge-cf { background: rgba(243, 128, 32, 0.2); color: #f38020; }

  .mode-banner {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 12px 16px;
    border-radius: 10px;
    margin-bottom: 16px;
    background: var(--card-background-color, #1b222c);
    border: 1px solid var(--divider-color, rgba(127,127,127,0.3));
    font-size: 13px;
  }

  .card {
    background: var(--card-background-color, #1b222c);
    border: 1px solid var(--divider-color, rgba(127,127,127,0.25));
    border-radius: var(--ha-card-border-radius, 12px);
    padding: 18px;
    margin-bottom: 16px;
  }
  .card-header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin-bottom: 14px;
  }
  h2 { margin: 0; font-size: 17px; font-weight: 600; }
  .muted { color: var(--secondary-text-color, #9aa7b8); font-size: 13px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .small { font-size: 12px; }

  .alert {
    padding: 10px 14px;
    border-radius: 8px;
    margin-bottom: 14px;
    font-size: 14px;
  }
  .alert-ok { background: rgba(46, 160, 67, 0.16); border: 1px solid #3fb950; color: #3fb950; }
  .alert-err { background: rgba(248, 81, 73, 0.16); border: 1px solid #f85149; color: #f85149; }

  .secret-banner {
    background: rgba(56, 139, 253, 0.12);
    border: 1px solid #58a6ff;
    border-radius: 10px;
    padding: 14px 16px;
    margin-bottom: 16px;
  }
  .secret-banner-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    margin-bottom: 8px;
  }
  .secret-pw-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    margin: 8px 0;
  }
  .secret-pw-box {
    background: var(--secondary-background-color, rgba(127,127,127,0.18));
    border: 1px solid var(--divider-color, rgba(127,127,127,0.35));
    border-radius: 6px;
    padding: 6px 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 15px;
    font-weight: 600;
    user-select: all;
  }

  .steps {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 10px;
    margin: 12px 0 16px;
  }
  .step {
    background: var(--secondary-background-color, rgba(127,127,127,0.1));
    border: 1px solid var(--divider-color, rgba(127,127,127,0.22));
    border-radius: 8px;
    padding: 10px 12px;
    font-size: 13px;
  }
  .step strong { display: block; margin-bottom: 2px; }

  .meta-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px 16px;
    margin: 0;
  }
  .meta-grid dt { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--secondary-text-color, #9aa7b8); }
  .meta-grid dd { margin: 2px 0 0; font-size: 14px; word-break: break-all; }
  .span-full { grid-column: 1 / -1; }

  .form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px;
    align-items: end;
  }
  .ca-switcher {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 12px;
  }
  .ca-choice {
    flex: 1;
    min-width: 220px;
    text-align: left;
    padding: 10px 14px;
    border-radius: 8px;
    border: 2px solid var(--divider-color, rgba(127,127,127,0.35));
    background: var(--secondary-background-color, rgba(127,127,127,0.08));
    color: var(--primary-text-color, #e6edf3);
    cursor: pointer;
  }
  .ca-choice strong { display: block; font-size: 14px; margin-bottom: 2px; }
  .ca-choice span { font-size: 12px; color: var(--secondary-text-color, #9aa7b8); }
  .ca-choice.active-local {
    border-color: #3fb950;
    background: rgba(46, 160, 67, 0.14);
  }
  .ca-choice.active-cf {
    border-color: #f38020;
    background: rgba(243, 128, 32, 0.14);
  }
  .form-row { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 10px; }
  label { display: flex; flex-direction: column; gap: 5px; font-size: 13px; }
  label.checkbox { flex-direction: row; align-items: center; gap: 8px; }

  input[type="text"], input[type="number"], select {
    background: var(--secondary-background-color, rgba(127,127,127,0.12));
    color: var(--primary-text-color, #e6edf3);
    border: 1px solid var(--divider-color, rgba(127,127,127,0.35));
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 14px;
  }
  .input-with-btn { display: flex; gap: 6px; }
  .input-with-btn input { flex: 1; min-width: 0; }

  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-sm { padding: 4px 10px; font-size: 12px; }
  .btn-xs { padding: 2px 7px; font-size: 11px; }
  .btn-primary { background: var(--primary-color, #03a9f4); color: #fff; }
  .btn-secondary {
    background: var(--secondary-background-color, rgba(127,127,127,0.15));
    color: var(--primary-text-color, #e6edf3);
    border-color: var(--divider-color, rgba(127,127,127,0.35));
  }
  .btn-danger { background: var(--error-color, #db4437); color: #fff; }
  .inline-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

  .filter-pills { display: flex; gap: 6px; margin-bottom: 12px; flex-wrap: wrap; }
  .pill {
    background: var(--secondary-background-color, rgba(127,127,127,0.12));
    color: var(--secondary-text-color, #9aa7b8);
    border: 1px solid var(--divider-color, rgba(127,127,127,0.3));
    border-radius: 999px;
    padding: 4px 12px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .pill.active { background: var(--primary-color, #03a9f4); color: #fff; border-color: transparent; }

  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--divider-color, rgba(127,127,127,0.22)); }
  th { font-size: 11px; text-transform: uppercase; color: var(--secondary-text-color, #9aa7b8); }
  .row-revoked { opacity: 0.6; }
  .nowrap { white-space: nowrap; }
  .fp-row { display: flex; align-items: center; gap: 6px; margin-top: 2px; }

  .danger-zone {
    margin-top: 16px;
    padding-top: 10px;
    border-top: 1px solid var(--divider-color, rgba(127,127,127,0.25));
  }
  .danger-zone summary { cursor: pointer; color: var(--error-color, #f85149); font-weight: 600; font-size: 13px; }

  .tabs { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0; }
  .tab {
    background: var(--secondary-background-color, rgba(127,127,127,0.15));
    color: var(--secondary-text-color, #9aa7b8);
    border: 1px solid var(--divider-color, rgba(127,127,127,0.3));
    border-radius: 6px;
    padding: 6px 12px;
    cursor: pointer;
    font-size: 13px;
    font-weight: 600;
  }
  .tab.active { background: var(--primary-color, #03a9f4); color: #fff; border-color: transparent; }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  .code-block {
    position: relative;
    background: var(--secondary-background-color, rgba(127,127,127,0.12));
    border: 1px solid var(--divider-color, rgba(127,127,127,0.25));
    border-radius: 8px;
    padding: 10px 72px 10px 12px;
    margin: 8px 0;
    overflow-x: auto;
  }
  .code-block pre { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
  .code-block .copy-btn { position: absolute; top: 8px; right: 8px; }

  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.6);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
    z-index: 100;
  }
  .modal {
    background: var(--card-background-color, #1b222c);
    border: 1px solid var(--divider-color, rgba(127,127,127,0.35));
    border-radius: 12px;
    max-width: 480px;
    width: 100%;
    padding: 20px;
    box-shadow: 0 12px 36px rgba(0, 0, 0, 0.45);
  }
  .modal h3 { margin: 0 0 8px; font-size: 17px; }
  .modal p { margin: 0 0 12px; font-size: 14px; line-height: 1.5; }
  .modal-note {
    background: rgba(210, 153, 34, 0.14);
    border: 1px solid #d29922;
    border-radius: 8px;
    padding: 10px 12px;
    font-size: 13px;
    margin-bottom: 14px;
  }
  .modal-actions { display: flex; justify-content: flex-end; gap: 8px; }
  .disclaimer {
    margin-top: 20px;
    padding: 12px 16px;
    border-radius: 10px;
    background: var(--secondary-background-color, rgba(127,127,127,0.08));
    border: 1px solid var(--divider-color, rgba(127,127,127,0.22));
    color: var(--secondary-text-color, #9aa7b8);
    font-size: 12.5px;
    line-height: 1.5;
  }
  .optional-local summary {
    cursor: pointer;
    font-weight: 600;
    font-size: 14px;
    color: var(--primary-text-color, #e6edf3);
  }
  a.btn { text-decoration: none; }
`;

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function generatePassword() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const limit = 256 - (256 % alphabet.length); // 228: avoids modulo bias
  const chars = [];
  const buf = new Uint8Array(32);
  while (chars.length < 18) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && chars.length < 18; i++) {
      if (buf[i] < limit) {
        chars.push(alphabet[buf[i] % alphabet.length]);
      }
    }
  }
  const pw = chars.join("");
  return `${pw.slice(0, 6)}-${pw.slice(6, 12)}-${pw.slice(12, 18)}`;
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      const orig = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = orig; }, 1200);
    }
  } catch {
    if (btn) btn.textContent = "Copy failed";
  }
}

class MtlsManagerPanel extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._hass = null;
    this._narrow = false;
    this._state = null;
    this._notice = null;
    this._error = null;
    this._activeTab = "ha-link";
    this._tabChosen = false;
    this._selectedBackend = null;
    this._deviceFilter = "active";
    this._lastIssued = null; // { name, filename, password } kept in memory until dismissed
    this._pendingRevoke = null; // { id, name, backend }
    this._unsubEvents = null;
    this._subscribing = false;
  }

  connectedCallback() {
    if (this._hass) {
      this._subscribeUpdates();
      this._refresh();
    }
  }

  disconnectedCallback() {
    if (typeof this._unsubEvents === "function") {
      this._unsubEvents();
      this._unsubEvents = null;
    }
  }

  set hass(hass) {
    const firstHass = !this._hass && Boolean(hass);
    this._hass = hass;
    const menuBtn = this.shadowRoot?.querySelector("ha-menu-button");
    if (menuBtn) menuBtn.hass = hass;
    if (firstHass && this.isConnected !== false) {
      this._subscribeUpdates();
      this._refresh();
    }
  }

  async _subscribeUpdates() {
    if (this._unsubEvents || this._subscribing) return;
    const conn = this._hass?.connection;
    if (!conn || typeof conn.subscribeEvents !== "function") return;
    this._subscribing = true;
    try {
      this._unsubEvents = await conn.subscribeEvents(() => {
        // Avoid interrupting typing inside an input field
        const active = this.shadowRoot?.activeElement;
        if (active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA")) {
          return;
        }
        this._refresh();
      }, "mtls_manager_updated");
    } catch {
      // Non-fatal if websocket subscription is unavailable
    } finally {
      this._subscribing = false;
    }
  }

  set narrow(val) {
    this._narrow = Boolean(val);
    const menuBtn = this.shadowRoot?.querySelector("ha-menu-button");
    if (menuBtn) menuBtn.narrow = this._narrow;
  }

  async _fetchAuth(url, opts = {}) {
    if (typeof this._hass?.fetchWithAuth === "function") {
      return this._hass.fetchWithAuth(url, opts);
    }
    const token = this._hass?.auth?.data?.access_token;
    const headers = { ...(opts.headers || {}) };
    if (token) headers.Authorization = `Bearer ${token}`;
    return fetch(url, { ...opts, headers });
  }

  async _apiJson(method, path, body = undefined) {
    const opts = {
      method,
      headers: { "Content-Type": "application/json" },
    };
    if (body !== undefined) opts.body = JSON.stringify(body);
    const resp = await this._fetchAuth(`/api/mtls_manager/${path}`, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  async _download(path, fallbackFilename, method = "GET", jsonBody = undefined) {
    const opts = { method, headers: {} };
    if (jsonBody !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(jsonBody);
    }
    const resp = await this._fetchAuth(`/api/mtls_manager/${path}`, opts);
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.error || `Download failed (HTTP ${resp.status})`);
    }
    const blob = await resp.blob();
    const cd = resp.headers.get("Content-Disposition") || "";
    const match = cd.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : fallbackFilename;

    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    return filename;
  }

  async _refresh() {
    try {
      this._state = await this._apiJson("GET", "status");
      if (!this._tabChosen && this._state?.cloudflare_enabled && !this._state?.ca) {
        this._activeTab = "cloudflare";
      }
      this._render();
    } catch (err) {
      this._error = err.message;
      this._render();
    }
  }

  _render() {
    const s = this._state;
    const localEnabled = s ? s.local_ca_enabled !== false : true;
    const ca = localEnabled ? s?.ca : null;
    const devices = s?.devices || [];
    const visibleDevices = devices.filter(
      (d) =>
        (d.backend === "local" && localEnabled) ||
        (d.backend === "cloudflare" && s?.cloudflare_enabled)
    );
    const activeDevices = visibleDevices.filter((d) => d.status === "active");
    const revokedDevices = visibleDevices.filter((d) => d.status === "revoked");
    const filteredDevices =
      this._deviceFilter === "active"
        ? activeDevices
        : this._deviceFilter === "revoked"
          ? revokedDevices
          : visibleDevices;

    const caPath = s?.ssl_ca_path || "/config/ssl/client-ca.pem";
    const crlPath = s?.ssl_crl_path || "/config/ssl/client-crl.pem";
    const hasBackend = Boolean(ca || s?.cloudflare_enabled);
    const localActiveCount = activeDevices.filter((d) => d.backend === "local").length;
    const cfActiveCount = activeDevices.filter((d) => d.backend === "cloudflare").length;
    const cfTotalCount = visibleDevices.filter((d) => d.backend === "cloudflare").length;
    const activeBackend =
      this._selectedBackend === "cloudflare" && s?.cloudflare_enabled
        ? "cloudflare"
        : this._selectedBackend === "local" && ca
          ? "local"
          : ca
            ? "local"
            : "cloudflare";
    this._selectedBackend = activeBackend;
    const modeSummary =
      localEnabled && ca && s?.cloudflare_enabled
        ? "Both <strong>Local CA</strong> (HA Link / Nginx / Caddy) and <strong>Cloudflare Managed CA</strong> (Cloudflare WAF) are active — choose which CA signs each device below."
        : localEnabled && ca
          ? "Using <strong>Local CA</strong> (<code>client-ca.pem</code>) — for Home Assistant Link, Nginx, and Caddy."
          : s?.cloudflare_enabled
            ? "Using <strong>Cloudflare Managed CA</strong> — certificates are signed &amp; revoked via Cloudflare's API."
            : "No CA configured yet. Initialize a <strong>Local Client CA</strong> below or configure Cloudflare in <strong>Options</strong>.";

    this.shadowRoot.innerHTML = `
      <style>${STYLES}</style>
      <div class="toolbar">
        <ha-menu-button></ha-menu-button>
        <span>mTLS Client CA Manager</span>
      </div>
      <div class="container">
        <div class="mode-banner">
          <div>${modeSummary}</div>
          <div class="badges">
            ${localEnabled ? `<span class="badge ${ca ? "badge-local" : "badge-warn"}">Local CA: ${ca ? `Active (${localActiveCount})` : "Not Initialized"}</span>` : ""}
            ${s?.cloudflare_enabled ? `<span class="badge badge-cf">Cloudflare CA: Connected (${cfActiveCount})</span>` : ""}
            <a class="btn btn-xs btn-secondary" href="/config/integrations/integration/mtls_manager">Options</a>
          </div>
        </div>

        ${this._notice ? `<div class="alert alert-ok" role="status">${esc(this._notice)}</div>` : ""}
        ${this._error ? `<div class="alert alert-err" role="alert">${esc(this._error)}</div>` : ""}

        ${this._lastIssued ? `
          <div class="secret-banner" role="status">
            <div class="secret-banner-header">
              <strong>One-Time Import Password for "${esc(this._lastIssued.name)}"</strong>
              <button type="button" id="btn-dismiss-secret" class="btn btn-xs btn-secondary">Dismiss</button>
            </div>
            <div class="muted">File downloaded: <code>${esc(this._lastIssued.filename)}</code>. This password is kept in browser memory only and will disappear when you dismiss this notice.</div>
            <div class="secret-pw-row">
              <span class="secret-pw-box">${esc(this._lastIssued.password)}</span>
              <button type="button" id="btn-copy-secret" class="btn btn-sm btn-primary">Copy Password</button>
            </div>
            <div class="muted">Import <code>${esc(this._lastIssued.filename)}</code> into the iOS Companion App, Android system credentials, or your browser using this password.</div>
          </div>
        ` : ""}

        ${!s ? '<div class="card">Loading…</div>' : `
          <!-- Cloudflare Managed CA first when Cloudflare-only or Local CA uninitialized -->
          ${s.cloudflare_enabled && !ca ? `
            <div class="card">
              <div class="card-header">
                <h2>Cloudflare Managed CA <span class="badge badge-cf">Edge Revocation</span></h2>
                <div class="inline-actions">
                  <button type="button" id="btn-issue-cf" class="btn btn-primary">Issue Cloudflare .p12</button>
                  <button type="button" id="btn-sync-cf" class="btn btn-secondary">Sync from Cloudflare</button>
                </div>
              </div>
              <dl class="meta-grid">
                <div><dt>Status</dt><dd>Connected</dd></div>
                <div><dt>Active Cloudflare Certs</dt><dd>${cfActiveCount} active / ${cfTotalCount} total</dd></div>
                <div><dt>Usage</dt><dd>Cloudflare Free-plan mTLS + WAF rule</dd></div>
              </dl>
            </div>

            ${localEnabled ? `
              <div class="card">
                <details class="optional-local">
                  <summary>Optional: Set up a Local Client CA (for Home Assistant Link, Nginx, or Caddy)</summary>
                  <p class="muted" style="margin-top:10px">Not required when using Cloudflare Managed CA. Initialize a 20-year ECDSA P-256 Local CA only if you also use HA Link or a self-hosted reverse proxy.</p>
                  <form id="form-init-ca" class="form-row">
                    <label>
                      <span>CA Common Name (CN)</span>
                      <input type="text" name="common_name" value="${esc(s.ca_common_name)}" required />
                    </label>
                    <button type="submit" class="btn btn-primary">Initialize Local CA</button>
                  </form>
                </details>
              </div>
            ` : ""}
          ` : `
            <!-- 1. Local CA -->
            <div class="card">
              <div class="card-header">
                <h2>Local Client CA</h2>
                ${ca ? `
                  <div class="inline-actions">
                    <button type="button" id="btn-dl-ca" class="btn btn-secondary">Download client-ca.pem</button>
                    <button type="button" id="btn-refresh-crl" class="btn btn-secondary">Refresh CRL Now</button>
                  </div>
                ` : ""}
              </div>
              ${!ca ? `
                <div class="steps">
                  <div class="step"><strong>1. Initialize Client CA</strong>Generates a 20-year ECDSA P-256 CA and writes <code>${esc(caPath)}</code>.</div>
                  <div class="step"><strong>2. Configure HA or Proxy</strong>Point HA Network settings, Nginx, or Caddy to <code>${esc(caPath)}</code>.</div>
                  <div class="step"><strong>3. Issue Device .p12s</strong>Generate one-time password-protected bundles for each phone or laptop.</div>
                </div>
                <form id="form-init-ca" class="form-row">
                  <label>
                    <span>CA Common Name (CN)</span>
                    <input type="text" name="common_name" value="${esc(s.ca_common_name)}" required />
                  </label>
                  <button type="submit" class="btn btn-primary">Initialize Client CA</button>
                </form>
              ` : `
                <dl class="meta-grid">
                  <div><dt>Common Name</dt><dd>${esc(ca.subject_cn)}</dd></div>
                  <div><dt>Expires</dt><dd>${esc(ca.not_after.slice(0, 10))}</dd></div>
                  <div><dt>CRL Next Update</dt><dd>${ca.crl_next_update ? esc(ca.crl_next_update.slice(0, 16).replace("T", " ") + " UTC") : "Pending"}</dd></div>
                  <div><dt>SSL Files</dt><dd>CA: ${s.ssl_ca_exists ? "OK" : "Missing"} · CRL: ${s.ssl_crl_exists ? "OK" : "Missing"}</dd></div>
                  <div class="span-full">
                    <dt>SHA-256 Fingerprint</dt>
                    <dd class="fp-row">
                      <span class="mono small">${esc(ca.fingerprint_sha256)}</span>
                      <button type="button" class="btn btn-xs btn-secondary copy-val-btn" data-copy="${esc(ca.fingerprint_sha256)}">Copy</button>
                    </dd>
                  </div>
                </dl>
                <details class="danger-zone">
                  <summary>Rotate Client CA ("Revoke All Devices")</summary>
                  <p class="muted">Replaces <code>${esc(caPath)}</code> with a new CA and marks all existing Local CA devices revoked. Every existing device will need a new <code>.p12</code>. <em>(Required to revoke a lost device on unmodified Home Assistant Link 2026.12.)</em></p>
                  <form id="form-rotate-ca" class="form-row">
                    <label><span>New CA Common Name</span><input type="text" name="common_name" value="${esc(ca.subject_cn)}" required /></label>
                    <label class="checkbox"><input type="checkbox" name="confirm" required /><span>I understand all Local CA devices will lose access.</span></label>
                    <button type="submit" class="btn btn-danger">Rotate CA &amp; Revoke All</button>
                  </form>
                </details>
              `}
            </div>

            <!-- 1b. Cloudflare Managed CA (when both Local CA and Cloudflare are active) -->
            ${s.cloudflare_enabled ? `
              <div class="card">
                <div class="card-header">
                  <h2>Cloudflare Managed CA <span class="badge badge-cf">Edge Revocation</span></h2>
                  <div class="inline-actions">
                    <button type="button" id="btn-sync-cf" class="btn btn-secondary">Sync from Cloudflare</button>
                  </div>
                </div>
                <dl class="meta-grid">
                  <div><dt>Status</dt><dd>Connected</dd></div>
                  <div><dt>Active Cloudflare Certs</dt><dd>${cfActiveCount} active / ${cfTotalCount} total</dd></div>
                  <div><dt>Usage</dt><dd>Cloudflare Free-plan mTLS + WAF rule</dd></div>
                </dl>
              </div>
            ` : ""}
          `}

          ${hasBackend ? `
            <!-- 2. Add Device -->
            <div class="card" id="card-add-device">
              <div class="card-header">
                <h2>Add Device Certificate</h2>
                <span class="muted">Private key is generated in memory and never stored</span>
              </div>
              ${ca && s.cloudflare_enabled ? `
                <div class="ca-switcher" role="radiogroup" aria-label="Choose Issuing CA">
                  <button type="button" role="radio" aria-checked="${activeBackend === "local"}" class="ca-choice ${activeBackend === "local" ? "active-local" : ""}" data-backend="local">
                    <strong>Local Client CA</strong>
                    <span>Signs with <code>${esc(caPath)}</code> — for HA Link, Nginx, Caddy</span>
                  </button>
                  <button type="button" role="radio" aria-checked="${activeBackend === "cloudflare"}" class="ca-choice ${activeBackend === "cloudflare" ? "active-cf" : ""}" data-backend="cloudflare">
                    <strong>Cloudflare Managed CA</strong>
                    <span>Signs via Cloudflare API — for Cloudflare mTLS + WAF with instant edge revocation</span>
                  </button>
                </div>
              ` : ""}
              <form id="form-add-device" class="form-grid">
                <input type="hidden" id="input-backend" name="backend" value="${esc(activeBackend)}" />
                <label>
                  <span>Device Name (CN)</span>
                  <input id="input-device-name" type="text" name="name" placeholder="e.g. Alex iPhone 16" required maxlength="64" />
                </label>
                <label>
                  <span>Validity (Days)</span>
                  <input type="number" name="validity_days" value="${esc(s.default_validity_days)}" min="1" max="3650" required />
                </label>
                <label>
                  <span>.p12 Export Password (required by iOS/macOS)</span>
                  <div class="input-with-btn">
                    <input id="p12-pw" type="text" name="password" placeholder="Non-empty passphrase" required autocomplete="off" />
                    <button type="button" id="btn-gen-pw" class="btn btn-secondary">Generate</button>
                  </div>
                </label>
                <div class="span-full" style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;">
                  <button type="submit" id="btn-submit-device" class="btn btn-primary">
                    ${activeBackend === "cloudflare" ? "Issue Cloudflare Certificate (.p12)" : "Issue Local CA Certificate (.p12)"}
                  </button>
                  <label class="checkbox" title="Use legacy 3DES/SHA-1 PKCS#12 encryption only if an older Android (< 12) device rejects modern PBKDF2 bundles.">
                    <input type="checkbox" name="legacy_p12" />
                    <span class="muted">Legacy .p12 encryption (older Android &lt; 12)</span>
                  </label>
                </div>
              </form>
            </div>

            <!-- 3. Devices -->
            <div class="card">
              <div class="card-header">
                <h2>Devices (${activeDevices.length} active / ${visibleDevices.length} total)</h2>
                ${activeDevices.length > 0 ? `
                  <div class="inline-actions">
                    <button type="button" id="btn-export-pems" class="btn btn-secondary">Export Active PEMs</button>
                    <button type="button" id="btn-export-fps" class="btn btn-secondary">Export Fingerprints</button>
                  </div>
                ` : ""}
              </div>

              ${visibleDevices.length > 0 ? `
                <div class="filter-pills" role="group" aria-label="Filter devices">
                  <button type="button" class="pill ${this._deviceFilter === "active" ? "active" : ""}" data-filter="active">Active (${activeDevices.length})</button>
                  <button type="button" class="pill ${this._deviceFilter === "revoked" ? "active" : ""}" data-filter="revoked">Revoked (${revokedDevices.length})</button>
                  <button type="button" class="pill ${this._deviceFilter === "all" ? "active" : ""}" data-filter="all">All (${visibleDevices.length})</button>
                </div>
              ` : ""}

              ${filteredDevices.length === 0 ? `<p class="muted">${visibleDevices.length === 0 ? "No device certificates issued yet." : `No ${this._deviceFilter} devices.`}</p>` : `
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr><th>Device</th><th>Backend</th><th>Status</th><th>Expires</th><th>Serial / SHA-256</th><th>Actions</th></tr>
                    </thead>
                    <tbody>
                      ${filteredDevices.map((d) => `
                        <tr class="${d.status === "revoked" ? "row-revoked" : ""}">
                          <td>
                            <strong>${esc(d.name)}</strong>
                            <div class="muted small mono">#${d.id}</div>
                          </td>
                          <td><span class="badge ${d.backend === "cloudflare" ? "badge-cf" : "badge-local"}">${d.backend === "cloudflare" ? "Cloudflare CA" : "Local CA"}</span></td>
                          <td><span class="badge ${d.status === "active" ? "badge-ok" : "badge-danger"}">${esc(d.status)}</span></td>
                          <td class="nowrap">${esc(d.expires_at.slice(0, 10))}</td>
                          <td class="mono small">
                            <div>SN: ${esc(d.serial_hex)}</div>
                            <div class="fp-row">
                              <span title="${esc(d.fingerprint_sha256)}">FP: ${esc(d.fingerprint_sha256.slice(0, 23))}…</span>
                              <button type="button" class="btn btn-xs btn-secondary copy-val-btn" data-copy="${esc(d.fingerprint_sha256)}">Copy</button>
                            </div>
                          </td>
                          <td class="nowrap">
                            <button type="button" class="btn btn-sm btn-secondary btn-dl-pem" data-id="${d.id}" data-name="${esc(d.name)}">PEM</button>
                            ${d.status === "active" ? `<button type="button" class="btn btn-sm btn-danger btn-revoke" data-id="${d.id}" data-name="${esc(d.name)}" data-backend="${esc(d.backend)}">Revoke</button>` : ""}
                          </td>
                        </tr>
                      `).join("")}
                    </tbody>
                  </table>
                </div>
              `}
            </div>
          ` : ""}

          <!-- 4. Setup Guides -->
          <div class="card">
            <h2>Setup Instructions</h2>
            ${(() => {
              const guideTabs = [];
              if (localEnabled) {
                guideTabs.push(["ha-link", "Home Assistant Link"], ["nginx", "Nginx / NPM"], ["caddy", "Caddy"], ["traefik", "Traefik"], ["haproxy", "HAProxy"]);
              }
              if (s.cloudflare_enabled) {
                guideTabs.push(["cloudflare", "Cloudflare WAF"]);
              }
              const validIds = guideTabs.map(([id]) => id);
              const activeTab = validIds.includes(this._activeTab) ? this._activeTab : (validIds[0] || "ha-link");
              this._activeTab = activeTab;
              return `
                <div class="tabs" role="tablist">
                  ${guideTabs.map(([id, label]) => `
                    <button type="button" role="tab" aria-selected="${activeTab === id}" class="tab ${activeTab === id ? "active" : ""}" data-tab="${id}">${label}</button>
                  `).join("")}
                </div>
                ${localEnabled ? `
                  <div class="tab-panel ${activeTab === "ha-link" ? "active" : ""}" data-panel="ha-link">
                    <p class="muted">In Home Assistant: <strong>Settings → System → Network</strong> → set <strong>SSL peer certificate path</strong> to:</p>
                    <div class="code-block"><pre><code>${esc(caPath)}</code></pre><button type="button" class="btn btn-sm btn-secondary copy-btn">Copy</button></div>
                    <p class="muted">Then toggle <strong>Require client certificates for remote access</strong> (HA Link 2026.12+) and import each device's <code>.p12</code>.</p>
                  </div>
                  <div class="tab-panel ${activeTab === "nginx" ? "active" : ""}" data-panel="nginx">
                    <div class="code-block"><pre><code>ssl_verify_client on;\nssl_client_certificate ${esc(caPath)};\nssl_crl ${esc(crlPath)};</code></pre><button type="button" class="btn btn-sm btn-secondary copy-btn">Copy</button></div>
                    <p class="muted"><code>client-crl.pem</code> is re-signed daily and on revocation. Run <code>nginx -s reload</code> after revoking/rotating (or trigger it via an HA automation on the <code>mtls_manager_updated</code> event). Ensure HA's <code>configuration.yaml</code> includes <code>trusted_proxies</code>.</p>
                  </div>
                  <div class="tab-panel ${activeTab === "caddy" ? "active" : ""}" data-panel="caddy">
                    <div class="code-block"><pre><code>ha.example.com {\n    tls {\n        client_auth {\n            mode require_and_verify\n            trust_pool file ${esc(caPath)}\n        }\n    }\n    reverse_proxy homeassistant:8123\n}</code></pre><button type="button" class="btn btn-sm btn-secondary copy-btn">Copy</button></div>
                    <p class="muted">Stock Caddy does not check <code>client-crl.pem</code> natively (revoke via <strong>Rotate Client CA</strong>, or build with <code>caddy-revocation-validator</code> for automatic reload-free CRL checks).</p>
                  </div>
                  <div class="tab-panel ${activeTab === "traefik" ? "active" : ""}" data-panel="traefik">
                    <div class="code-block"><pre><code>tls:\n  options:\n    mtls:\n      clientAuth:\n        caFiles:\n          - ${esc(caPath)}\n        clientAuthType: RequireAndVerifyClientCert</code></pre><button type="button" class="btn btn-sm btn-secondary copy-btn">Copy</button></div>
                    <p class="muted">Attach <code>tls.options: mtls@file</code> to your Home Assistant router.</p>
                  </div>
                  <div class="tab-panel ${activeTab === "haproxy" ? "active" : ""}" data-panel="haproxy">
                    <div class="code-block"><pre><code>bind *:443 ssl crt /etc/ssl/server.pem ca-file ${esc(caPath)} crl-file ${esc(crlPath)} verify required</code></pre><button type="button" class="btn btn-sm btn-secondary copy-btn">Copy</button></div>
                    <p class="muted">Reload HAProxy after revoking or rotating to pick up the updated CRL/CA.</p>
                  </div>
                ` : ""}
                ${s.cloudflare_enabled ? `
                  <div class="tab-panel ${activeTab === "cloudflare" ? "active" : ""}" data-panel="cloudflare">
                    <p class="muted">Cloudflare Custom WAF Rule (<strong>Block</strong>):</p>
                    <div class="code-block"><pre><code>(http.host eq "ha.example.com") and (not cf.tls_client_auth.cert_verified or cf.tls_client_auth.cert_revoked)</code></pre><button type="button" class="btn btn-sm btn-secondary copy-btn">Copy</button></div>
                  </div>
                ` : ""}
              `;
            })()}
          </div>

          <div class="disclaimer">
            <strong>Security Disclaimer:</strong> This integration provides a simplified, convenience-first Client CA so home users can adopt mTLS easily—it is not a hardened enterprise PKI or offline HSM. In Local CA mode, the CA private key is stored in Home Assistant's private <code>.storage</code> directory (included in HA backups). Device private keys and <code>.p12</code> files are generated in memory only and never stored on disk.
          </div>
        `}
      </div>

      ${this._pendingRevoke ? `
        <div class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="revoke-title">
          <div class="modal">
            <h3 id="revoke-title">Revoke "${esc(this._pendingRevoke.name)}"?</h3>
            <p>Device <strong>#${this._pendingRevoke.id}</strong> (${esc(this._pendingRevoke.backend)}) will be permanently marked revoked.</p>
            ${this._pendingRevoke.backend === "local" ? `
              <div class="modal-note">
                <strong>Note:</strong> Revoking updates <code>client-crl.pem</code> immediately. Nginx and HAProxy require a graceful reload to pick up the new CRL; stock Caddy (without <code>caddy-revocation-validator</code>) and unmodified HA Link 2026.12 require <strong>Rotate Client CA</strong> to immediately lock out a lost device.
              </div>
            ` : `
              <div class="modal-note">
                This will immediately revoke the client certificate at the Cloudflare edge via the Cloudflare API.
              </div>
            `}
            <div class="modal-actions">
              <button type="button" id="btn-cancel-revoke" class="btn btn-secondary">Cancel</button>
              <button type="button" id="btn-confirm-revoke" class="btn btn-danger">Revoke Certificate</button>
            </div>
          </div>
        </div>
      ` : ""}
    `;

    // Sync HA properties onto <ha-menu-button>
    const menuBtn = this.shadowRoot.querySelector("ha-menu-button");
    if (menuBtn) {
      menuBtn.hass = this._hass;
      menuBtn.narrow = this._narrow;
    }

    this._bindEvents();
  }

  _bindEvents() {
    const root = this.shadowRoot;

    root.getElementById("btn-dismiss-secret")?.addEventListener("click", () => {
      this._lastIssued = null;
      this._render();
    });

    root.getElementById("btn-copy-secret")?.addEventListener("click", (e) => {
      if (this._lastIssued?.password) {
        copyText(this._lastIssued.password, e.currentTarget);
      }
    });

    root.getElementById("form-init-ca")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      this._notice = this._error = null;
      const btn = e.target.querySelector('button[type="submit"]');
      if (btn) { btn.disabled = true; btn.textContent = "Initializing…"; }
      const fd = new FormData(e.target);
      try {
        await this._apiJson("POST", "ca/init", { common_name: fd.get("common_name") });
        this._notice = "Initialized Client CA and wrote client-ca.pem & client-crl.pem.";
        await this._refresh();
      } catch (err) {
        this._error = err.message;
        this._render();
      }
    });

    root.getElementById("form-rotate-ca")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      this._notice = this._error = null;
      const btn = e.target.querySelector('button[type="submit"]');
      if (btn) { btn.disabled = true; btn.textContent = "Rotating…"; }
      const fd = new FormData(e.target);
      try {
        await this._apiJson("POST", "ca/rotate", {
          common_name: fd.get("common_name"),
          confirm: true,
        });
        this._notice = "Rotated Client CA. All prior Local CA devices must be re-provisioned.";
        await this._refresh();
      } catch (err) {
        this._error = err.message;
        this._render();
      }
    });

    root.getElementById("btn-refresh-crl")?.addEventListener("click", async (e) => {
      this._notice = this._error = null;
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Refreshing…";
      try {
        await this._apiJson("POST", "ca/refresh_crl");
        this._notice = "Re-signed client-crl.pem.";
        await this._refresh();
      } catch (err) {
        this._error = err.message;
        this._render();
      }
    });

    const handleDownload = (path, fallback) =>
      this._download(path, fallback).catch((err) => {
        this._error = err.message;
        this._render();
      });

    root.getElementById("btn-dl-ca")?.addEventListener("click", () =>
      handleDownload("ca/download.pem", "client-ca.pem")
    );
    root.getElementById("btn-export-pems")?.addEventListener("click", () =>
      handleDownload("export/pinned-certs.pem", "pinned-client-certs.pem")
    );
    root.getElementById("btn-export-fps")?.addEventListener("click", () =>
      handleDownload("export/pinned-fingerprints.txt", "pinned-client-fingerprints.txt")
    );

    const handleSyncCf = async (e) => {
      this._notice = this._error = null;
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Syncing…";
      try {
        const res = await this._apiJson("POST", "cloudflare/sync");
        this._notice = `Synced with Cloudflare (${res.total_remote} found: ${res.added} imported, ${res.updated} updated).`;
        await this._refresh();
      } catch (err) {
        this._error = err.message;
        this._render();
      }
    };
    root.getElementById("btn-sync-cf")?.addEventListener("click", handleSyncCf);

    const selectBackend = (backend) => {
      this._selectedBackend = backend;
      const hiddenInput = root.getElementById("input-backend");
      if (hiddenInput) hiddenInput.value = backend;
      root.querySelectorAll(".ca-choice").forEach((btn) => {
        const isMatch = btn.dataset.backend === backend;
        btn.classList.toggle("active-local", isMatch && backend === "local");
        btn.classList.toggle("active-cf", isMatch && backend === "cloudflare");
        btn.setAttribute("aria-checked", String(isMatch));
      });
      const submitBtn = root.getElementById("btn-submit-device");
      if (submitBtn) {
        submitBtn.textContent =
          backend === "cloudflare"
            ? "Issue Cloudflare Certificate (.p12)"
            : "Issue Local CA Certificate (.p12)";
      }
    };

    root.querySelectorAll(".ca-choice").forEach((btn) => {
      btn.addEventListener("click", () => selectBackend(btn.dataset.backend));
    });

    root.getElementById("btn-issue-cf")?.addEventListener("click", () => {
      selectBackend("cloudflare");
      root.getElementById("card-add-device")?.scrollIntoView({ behavior: "smooth", block: "center" });
      root.getElementById("input-device-name")?.focus();
    });

    root.getElementById("btn-gen-pw")?.addEventListener("click", () => {
      const inp = root.getElementById("p12-pw");
      if (inp) inp.value = generatePassword();
    });

    root.getElementById("form-add-device")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      this._notice = this._error = null;
      const fd = new FormData(e.target);
      const name = String(fd.get("name") || "");
      const password = String(fd.get("password") || "");
      const btn = e.target.querySelector('button[type="submit"]');
      if (btn) { btn.disabled = true; btn.textContent = "Issuing…"; }
      try {
        const filename = await this._download("devices", "device.p12", "POST", {
          name,
          backend: fd.get("backend"),
          validity_days: Number(fd.get("validity_days")),
          password,
          legacy_p12: fd.get("legacy_p12") === "on",
        });
        this._lastIssued = { name, filename, password };
        this._deviceFilter = "active";
        this._notice = `Issued certificate for "${name}" and started .p12 download.`;
        await this._refresh();
      } catch (err) {
        this._error = err.message;
        this._render();
      }
    });

    root.querySelectorAll(".pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        this._deviceFilter = pill.dataset.filter;
        this._render();
      });
    });

    root.querySelectorAll(".btn-revoke").forEach((btn) => {
      btn.addEventListener("click", () => {
        this._pendingRevoke = {
          id: btn.dataset.id,
          name: btn.dataset.name,
          backend: btn.dataset.backend,
        };
        this._render();
      });
    });

    root.getElementById("btn-cancel-revoke")?.addEventListener("click", () => {
      this._pendingRevoke = null;
      this._render();
    });

    root.getElementById("btn-confirm-revoke")?.addEventListener("click", async (e) => {
      if (!this._pendingRevoke) return;
      const { id, name } = this._pendingRevoke;
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Revoking…";
      this._notice = this._error = null;
      try {
        await this._apiJson("POST", `devices/${id}/revoke`);
        this._pendingRevoke = null;
        this._notice = `Revoked "${name}".`;
        await this._refresh();
      } catch (err) {
        this._pendingRevoke = null;
        this._error = err.message;
        this._render();
      }
    });

    root.querySelectorAll(".btn-dl-pem").forEach((btn) => {
      btn.addEventListener("click", () =>
        handleDownload(`devices/${btn.dataset.id}/cert.pem`, `${btn.dataset.name}.pem`)
      );
    });

    // Switch setup tabs without re-rendering the whole panel (preserves form inputs)
    root.querySelectorAll(".tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        const target = tab.dataset.tab;
        this._activeTab = target;
        this._tabChosen = true;
        root.querySelectorAll(".tab").forEach((t) => {
          const isActive = t.dataset.tab === target;
          t.classList.toggle("active", isActive);
          t.setAttribute("aria-selected", String(isActive));
        });
        root.querySelectorAll(".tab-panel").forEach((p) => {
          p.classList.toggle("active", p.dataset.panel === target);
        });
      });
    });

    root.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const code = btn.parentElement?.querySelector("code")?.textContent ?? "";
        copyText(code, btn);
      });
    });

    root.querySelectorAll(".copy-val-btn").forEach((btn) => {
      btn.addEventListener("click", () => copyText(btn.dataset.copy ?? "", btn));
    });
  }
}

if (!customElements.get("mtls-manager-panel")) {
  customElements.define("mtls-manager-panel", MtlsManagerPanel);
}

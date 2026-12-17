"""Zero-dependency Node.js smoke test for the sidebar panel Web Component."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest

PANEL_JS = (
    Path(__file__).resolve().parents[1]
    / "custom_components"
    / "mtls_manager"
    / "frontend"
    / "mtls-manager-panel.js"
)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_panel_js_idempotent_registration_and_render() -> None:
    """Evaluate mtls-manager-panel.js twice to verify reload safety and basic rendering."""
    harness = r"""
const fs = require("fs");
const vm = require("vm");

const code = fs.readFileSync(process.argv[1], "utf8");
const registry = new Map();

class FakeElement {
  attachShadow() {
    this.shadowRoot = {
      innerHTML: "",
      querySelector: () => null,
      querySelectorAll: () => [],
      getElementById: () => null,
    };
    return this.shadowRoot;
  }
}

const sandbox = {
  HTMLElement: FakeElement,
  customElements: {
    get: (name) => registry.get(name),
    define: (name, ctor) => {
      if (registry.has(name)) {
        throw new Error(`the name "${name}" has already been used with this registry`);
      }
      registry.set(name, ctor);
    },
  },
  crypto: { getRandomValues: (arr) => arr.fill(7) },
  navigator: { clipboard: { writeText: async () => {} } },
  URL: { createObjectURL: () => "blob:test", revokeObjectURL: () => {} },
  document: { createElement: () => ({ click() {}, remove() {} }), body: { appendChild() {} } },
  setTimeout,
  clearTimeout,
  console,
};

const ctx = vm.createContext(sandbox);

// Evaluate TWICE in separate module scopes sharing the same customElements registry
vm.runInContext(`(() => {\n${code}\n})();`, ctx, { filename: "mtls-manager-panel.js" });
vm.runInContext(`(() => {\n${code}\n})();`, ctx, { filename: "mtls-manager-panel.js" });

const PanelCtor = registry.get("mtls-manager-panel");
if (!PanelCtor) {
  throw new Error("mtls-manager-panel was not registered");
}

const panel = new PanelCtor();
panel._state = {
  ca_mode: "cloudflare",
  local_ca_enabled: false,
  ca: null,
  devices: [],
  active_count: 0,
  ssl_dir: "/config/ssl",
  ssl_ca_path: "/config/ssl/client-ca.pem",
  ssl_crl_path: "/config/ssl/client-crl.pem",
  ssl_ca_exists: false,
  ssl_crl_exists: false,
  ca_common_name: "Home Assistant Client CA",
  default_validity_days: 3650,
  crl_validity_days: 30,
  cloudflare_enabled: true,
};
panel.narrow = true;
panel._render();

if (!panel.shadowRoot.innerHTML.includes("Cloudflare Managed CA")) {
  throw new Error("Expected Cloudflare Managed CA card to render");
}
if (panel.shadowRoot.innerHTML.includes("Initialize Local CA")) {
  throw new Error("Local CA card should be hidden when local_ca_enabled is false");
}
if (!panel.shadowRoot.innerHTML.includes("Security Disclaimer")) {
  throw new Error("Expected Security Disclaimer to render");
}
// Exercise connectedCallback/disconnectedCallback lifecycle
let unsubCalled = false;
panel._hass = {
  connection: { subscribeEvents: async () => () => { unsubCalled = true; } },
  fetchWithAuth: async () => ({ ok: true, json: async () => panel._state }),
};
panel.connectedCallback();
setTimeout(() => {
  panel.disconnectedCallback();
  if (!unsubCalled) {
    throw new Error("Expected disconnectedCallback to unsubscribe from events");
  }
  console.log(JSON.stringify({ ok: true, registered: Array.from(registry.keys()) }));
}, 10);
"""
    proc = subprocess.run(
        ["node", "-e", harness, str(PANEL_JS)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node harness failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload == {"ok": True, "registered": ["mtls-manager-panel"]}

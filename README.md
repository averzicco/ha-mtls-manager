# Home Assistant mTLS Client CA Manager

A lightweight, zero-container **Home Assistant Custom Integration (HACS)** that manages ECDSA P-256 mTLS Client CAs, auto-refreshed CRLs, one-time `.p12` device bundles, and Cloudflare Managed Client Certificates—directly inside Home Assistant on **HA OS, Container, Core, and Supervised**.

> [!NOTE]
> **Security Model & Disclaimer**
>
> This integration is a **convenience-first, simplified Certificate Authority** designed to make mTLS practical for home users who would otherwise not use mTLS at all. It is **not** a hardened enterprise PKI or offline HSM setup:
> - In **Local CA** mode, the CA private key is stored on your Home Assistant host inside `.storage/mtls_manager` (`0600`, included in Home Assistant backups). Anyone with HA administrator/filesystem access or unencrypted HA backups can extract it.
> - In **Cloudflare Managed CA** mode, Cloudflare holds the CA signing key on their infrastructure; your Home Assistant host only stores a single-zone scoped API token.
> - Device private keys and `.p12` bundles are generated strictly in memory, streamed once for download, and never written to disk; all management endpoints and HA services require Home Assistant administrator privileges.
> - If you need a hardened PKI, use an offline root CA (e.g., `step-ca`, a hardware key / YubiKey, or offline OpenSSL) or Cloudflare Access / Zero Trust instead.

---

## Choosing a CA Mode

During setup (and anytime under **Options**), choose which CA mode fits your remote-access setup:

| Mode | Best For | Instant Per-Device Revocation |
| :--- | :--- | :--- |
| **Cloudflare Managed CA only** | Proxying HA through **Cloudflare (Free plan)** with mTLS + WAF | Yes — instant revocation at Cloudflare edge |
| **Local Client CA only** | **Home Assistant Link (2026.12+)**, **Nginx / NPM**, **Caddy**, **Traefik**, **HAProxy** | Yes on Nginx/Caddy via auto-refreshed CRL; on HA Link 2026.12 use **Rotate CA** |
| **Both Local CA & Cloudflare** | Using both Cloudflare and a local proxy / HA Link | Per-backend |

---

## Installation

### Via HACS (Custom Repository)

[![Open your Home Assistant instance and open a repository inside the Home Assistant Community Store.](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=averzicco&repository=ha-mtls-manager&category=integration)

1. Click the badge above, or open **HACS → ⋮ → Custom repositories**.
2. Add `https://github.com/averzicco/ha-mtls-manager` with category **Integration**.
3. Install **mTLS Client CA Manager** and **restart Home Assistant**.
4. Go to **Settings → Devices & Services → Add Integration → mTLS Client CA Manager**.
5. Open the **mTLS CA** panel from the Home Assistant sidebar (admin-only).

### Manual Installation
Copy `custom_components/mtls_manager` into `<config>/custom_components/mtls_manager/`, restart Home Assistant, and add the integration via **Settings → Devices & Services**.

---

## Server Setup Guides

### Option A: Cloudflare Managed CA (Free Plan mTLS + WAF)

1. **Get your Zone ID:** Open your domain's **Overview** page in the Cloudflare Dashboard and copy **Zone ID** from the right sidebar under *API* *(make sure you copy **Zone ID**, not Account ID)*.
2. **Create a scoped API Token:** Click the **Create Cloudflare API Token (pre-filled)** link inside the integration setup dialog. Verify:
   - **Permissions:** `Zone` → `SSL and Certificates` → `Edit`
   - **Zone Resources:** `Include` → `Specific zone` → *your domain*
3. **Configure the integration:** Choose **Cloudflare Managed CA only** (or **Both**), paste your **Zone ID** and **API Token**, and submit. Any existing client certificates in that zone are synced automatically.
4. **Enable mTLS on your hostname in Cloudflare:**
   - Go to **SSL/TLS → Client Certificates → Hosts → Edit** and add your Home Assistant hostname (e.g. `ha.example.com`).
5. **Create a Cloudflare WAF Custom Rule** (**Security → WAF → Custom rules → Create rule**):
   - **Action:** `Block`
   - **Expression:**
     ```text
     (http.host eq "ha.example.com") and (not cf.tls_client_auth.cert_verified or cf.tls_client_auth.cert_revoked)
     ```
6. **Issue your first `.p12`:** Open the **mTLS CA** sidebar panel, enter a device name and password (click **Generate** for a strong passphrase), and click **Issue Cloudflare Certificate (.p12)**.

---

### Option B: Home Assistant Link (2026.12+)

1. Configure the integration in **Local Client CA only** (or **Both**) mode.
2. Open the **mTLS CA** sidebar panel and click **Initialize Client CA**. This writes `/config/ssl/client-ca.pem` and `/config/ssl/client-crl.pem`.
3. In Home Assistant, go to **Settings → System → Network**:
   - Set **SSL peer certificate path** to `/config/ssl/client-ca.pem`.
   - Enable **Require client certificates for remote access**.
4. Issue a `.p12` certificate for each phone, watch, or computer in the **mTLS CA** panel.

---

### Option C: Nginx / Nginx Proxy Manager / Caddy

- **Nginx / Nginx Proxy Manager** (mount HA's `/config/ssl` or copy the files):
  ```nginx
  ssl_verify_client on;
  ssl_client_certificate /config/ssl/client-ca.pem;
  ssl_crl /config/ssl/client-crl.pem;
  ```
  `client-crl.pem` is automatically re-signed every 24 hours (30-day `nextUpdate`) and immediately on device revocation so Nginx never fails-closed from a stale CRL.

- **Caddy:**
  ```caddyfile
  ha.example.com {
      tls {
          client_auth {
              mode require_and_verify
              trusted_ca_cert_file /config/ssl/client-ca.pem
          }
      }
      reverse_proxy homeassistant:8123
  }
  ```
  *(You can also use **Export Active PEMs** or **Export Fingerprints** in the panel for pinned-cert allowlists.)*

---

## Importing `.p12` Certificates on Your Devices

> All certificates use **ECDSA P-256 (`prime256v1`) + SHA-256** with strict X.509v3 extensions (`clientAuth`) and require a **non-empty `.p12` password** for full iOS, macOS, Android, and Wear OS compatibility.

### Android & Home Assistant Companion App
1. Transfer the `.p12` file to your phone.
2. Open **Settings → Security & privacy → More security settings → Encryption & credentials → Install a certificate → VPN & app user certificate**.
   - *(Important: select **VPN & app user certificate**, not CA or Wi-Fi certificate.)*
3. Pick the `.p12` file, enter the `.p12` export password, and give it a name. Delete the `.p12` file afterward.
4. Switch to **mobile data** (external URL) and open the **Home Assistant Companion App** (or **Chrome**). When Android shows **"Choose certificate"**, select your certificate and tap **Allow**.
   - *(Note: Firefox for Android uses its own certificate store and generally does not prompt for Android KeyChain client certs — use the Companion App or Chrome on Android.)*

### Wear OS (Pixel Watch / Galaxy Watch)
- The `.p12` password is only needed during import. Issue a dedicated `.p12` for your watch with a short numeric PIN (e.g. `492817`), or tap **"Continue on phone"** on Wear OS Gboard to paste from your phone.
- Alternatively, install over Wireless ADB:
  ```bash
  adb connect <watch-ip>:<port>
  adb push watch.p12 /sdcard/Download/
  adb shell am start -a android.credentials.INSTALL
  adb shell input text "your-p12-password"
  ```
  Install as a **VPN & app user certificate**, then delete `/sdcard/Download/watch.p12`.

### iOS, macOS & Apple Watch
- **iOS / Apple Watch:** Transfer the `.p12` to your iPhone (AirDrop / Files) and import it directly inside the **Home Assistant iOS Companion App** (or install as a profile for Safari). Apple Watch uses the paired iPhone's Companion App credentials.
- **macOS:** Double-click the `.p12` to import it into **Keychain Access** (login keychain) using the export password.

### Desktop Browsers (Firefox & Chrome)
- **Firefox (Linux / macOS / Windows):** Open **Settings → Privacy & Security → Certificates → View Certificates… → Your Certificates → Import…**, select the `.p12`, and enter the password.
- **Chrome / Edge / Brave:** Uses your OS certificate store (macOS Keychain / Windows Cert Store), or on Linux import under **Settings → Privacy and security → Security → Manage certificates → Your certificates → Import**.

---

## Revoking Lost or Old Devices

- **Cloudflare Managed CA:** Click **Revoke** next to the device in the **mTLS CA** panel — Cloudflare revokes it at the edge immediately.
- **Nginx / Caddy / HAProxy (Local CA):** Click **Revoke** — `client-crl.pem` is immediately re-signed with the revoked serial.
- **Home Assistant Link (2026.12):** Unmodified HA Link does not yet check CRLs. To immediately cut off a lost device, expand **Rotate Client CA ("Revoke All Devices")** and re-issue `.p12` files for your remaining devices.

---

## Sensors, Services & Diagnostics

- **Sensors** (grouped under the *mTLS Client CA Manager* device):
  - `Active Devices` (always enabled)
  - `CA Expiry` (days remaining — Local CA modes only)
  - `CRL Next Update` (timestamp — Local CA modes only)
- **Admin-only Services:**
  - `mtls_manager.refresh_crl`
  - `mtls_manager.revoke_device` (pass `device_id` shown as `#id` in the Devices table)
  - `mtls_manager.rotate_ca`
- **Repairs & Reauth:** Automatically prompts Reauth if a Cloudflare API token is rejected (`401/403`), and raises Repair issues if CRL writing fails or the Local CA expires within 30 days.
- **Diagnostics:** Download a redacted diagnostic report from **Settings → Devices & Services → mTLS Client CA Manager → ⋮ → Download diagnostics** (API tokens, Zone IDs, and private keys are never included).

---

## Troubleshooting

- **Cloudflare returns `403` / authentication error:**
  - Double-check you pasted the **Zone ID** (not the Account ID right below it on Cloudflare's Overview page).
  - Verify your token has `Zone → SSL and Certificates → Edit` AND **Zone Resources** includes your domain.
- **UI didn't update after upgrading in HACS:**
  - Updating a custom integration in HACS requires a **full Home Assistant restart** (*Settings → System → ⋮ → Restart Home Assistant*) followed by a browser hard refresh (`Ctrl+Shift+R`).

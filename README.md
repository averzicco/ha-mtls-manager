# Home Assistant mTLS Client CA Manager (Custom Integration)

A lightweight, zero-container **Home Assistant Custom Integration (HACS)** that manages ECDSA P-256 mTLS Client CAs, auto-refreshed CRLs, one-time `.p12` device bundles, and optional Cloudflare Managed CA sync & revocation—directly inside Home Assistant on **HA OS, Container, Core, and Supervised**.

> [!NOTE]
> **Security Model & Disclaimer**
>
> This integration is a **convenience-first, simplified Certificate Authority** designed to make mTLS practical for home users who would otherwise not use mTLS at all. It is **not** a hardened enterprise PKI or offline HSM setup:
> - In **Local CA** mode, the CA private key is stored on your Home Assistant host inside `.storage/mtls_manager` (`0600`, included in Home Assistant backups). Anyone with HA administrator/filesystem access or unencrypted HA backups can extract it.
> - Device private keys and `.p12` bundles are generated strictly in memory, streamed once for download, and never written to disk; all management endpoints and HA services require Home Assistant administrator privileges.
> - If you need a hardened PKI, use an offline root CA (e.g., `step-ca`, a hardware key / YubiKey, or offline OpenSSL) or Cloudflare Access / Zero Trust instead.

## Features

- **ECDSA P-256 (`prime256v1`) + Python 3.13+ `VERIFY_X509_STRICT` compliant** (works across iOS, macOS, Android, Wear OS, browsers, HA Link 2026.12+, Nginx, Caddy, and Cloudflare).
- **1-click Client CA Init & Rotate ("Revoke All Devices"):** Writes `/config/ssl/client-ca.pem` and `/config/ssl/client-crl.pem` while keeping the CA private key in Home Assistant's private `.storage/mtls_manager` (`0600`, included in HA backups).
- **One-time `.p12` Device Downloads:** Private keys are generated in memory, bundled with the leaf + CA chain using a non-empty passphrase, streamed once, and never written to disk.
- **Daily Background CRL Auto-Refresh:** Re-signs `client-crl.pem` every 24h (30-day `nextUpdate`) and immediately on revocation so reverse proxies never fail-closed from a stale CRL.
- **Native HA Sensors & Admin Services:**
  - `sensor.mtls_client_ca_manager_ca_expiry` (days remaining)
  - `sensor.mtls_client_ca_manager_active_devices`
  - `sensor.mtls_client_ca_manager_crl_next_update`
  - Services (admin-only): `mtls_manager.refresh_crl`, `mtls_manager.revoke_device`, `mtls_manager.rotate_ca`
- **Optional Cloudflare Managed CA Mode:** Sync existing Cloudflare client certificates, issue new `.p12` bundles, and instantly revoke certificates at the Cloudflare edge (`Zone → SSL and Certificates → Edit`).

## Installation

### Via HACS (Custom Repository)

[![Open your Home Assistant instance and open a repository inside the Home Assistant Community Store.](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=averzicco&repository=ha-mtls-manager&category=integration)

1. Click the badge above, or open **HACS → ⋮ → Custom repositories**.
2. Add `https://github.com/averzicco/ha-mtls-manager` with category **Integration**.
3. Install **mTLS Client CA Manager** and restart Home Assistant.
4. Go to **Settings → Devices & Services → Add Integration → mTLS Client CA Manager**.

### Manual Installation
Copy `custom_components/mtls_manager` into your Home Assistant `<config>/custom_components/` directory, restart Home Assistant, and add the integration via the UI.

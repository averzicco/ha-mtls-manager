# Home Assistant mTLS Client CA Manager (Custom Integration)

A lightweight, zero-container **Home Assistant Custom Integration (HACS)** that manages ECDSA P-256 mTLS Client CAs, auto-refreshed CRLs, one-time `.p12` device bundles, and optional Cloudflare Managed CA revocation—directly inside Home Assistant on **HA OS, Container, Core, and Supervised**.

## Features

- **ECDSA P-256 (`prime256v1`) + Python 3.13+ `VERIFY_X509_STRICT` compliant** (works across iOS, macOS, Android, Wear OS, browsers, HA Link 2026.12+, Nginx, Caddy, and Cloudflare).
- **1-click Client CA Init & Rotate ("Revoke All Devices"):** Writes `/config/ssl/client-ca.pem` and `/config/ssl/client-crl.pem` while keeping the CA private key in Home Assistant's private `.storage/mtls_manager` (`0600`, included in HA backups).
- **One-time `.p12` Device Downloads:** Private keys are generated in memory, bundled with the leaf + CA chain using a non-empty passphrase, streamed once, and never written to disk.
- **Daily Background CRL Auto-Refresh:** Re-signs `client-crl.pem` every 24h (30-day `nextUpdate`) and immediately on revocation so reverse proxies never fail-closed from a stale CRL.
- **Native HA Sensors & Services:**
  - `sensor.mtls_ca_expiry` (days remaining)
  - `sensor.mtls_active_devices`
  - `sensor.mtls_crl_next_update`
  - Services: `mtls_manager.refresh_crl`, `mtls_manager.revoke_device`, `mtls_manager.rotate_ca`
- **Optional Cloudflare Managed CA Mode:** Issue & instantly revoke Cloudflare Free-plan Client Certificates (`Zone → SSL and Certificates → Edit`).

## Installation

### Via HACS (Custom Repository)

[![Open your Home Assistant instance and open a repository inside the Home Assistant Community Store.](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=averzicco&repository=ha-mtls-manager&category=integration)

1. Click the badge above, or open **HACS → ⋮ → Custom repositories**.
2. Add `https://github.com/averzicco/ha-mtls-manager` with category **Integration**.
3. Install **mTLS Client CA Manager** and restart Home Assistant.
4. Go to **Settings → Devices & Services → Add Integration → mTLS Client CA Manager**.

### Manual Installation
Copy `custom_components/mtls_manager` into your Home Assistant `<config>/custom_components/` directory, restart Home Assistant, and add the integration via the UI.

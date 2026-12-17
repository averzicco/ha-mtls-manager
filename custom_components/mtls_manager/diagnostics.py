"""Diagnostics support for mTLS Client CA Manager (secrets redacted)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .const import CONF_CF_API_TOKEN, CONF_CF_ZONE_ID
from .manager import MtlsManager

TO_REDACT = {CONF_CF_API_TOKEN, CONF_CF_ZONE_ID, "key_pem"}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry[MtlsManager]
) -> dict[str, Any]:
    """Return diagnostics for a config entry with all secrets redacted."""
    manager: MtlsManager = entry.runtime_data
    status = manager.get_status()
    devices_summary = [
        {
            "id": d["id"],
            "name": d["name"],
            "backend": d["backend"],
            "status": d["status"],
            "serial_hex": d["serial_hex"],
            "fingerprint_sha256": d["fingerprint_sha256"],
            "issued_at": d["issued_at"],
            "expires_at": d["expires_at"],
            "revoked_at": d.get("revoked_at"),
        }
        for d in status["devices"]
    ]

    return {
        "entry": {
            "data": async_redact_data(dict(entry.data), TO_REDACT),
            "options": async_redact_data(dict(entry.options), TO_REDACT),
        },
        "ssl": {
            "ssl_dir": status["ssl_dir"],
            "ssl_ca_exists": status["ssl_ca_exists"],
            "ssl_crl_exists": status["ssl_crl_exists"],
        },
        "ca": (
            {
                "subject_cn": status["ca"]["subject_cn"],
                "serial_hex": status["ca"]["serial_hex"],
                "fingerprint_sha256": status["ca"]["fingerprint_sha256"],
                "not_before": status["ca"]["not_before"],
                "not_after": status["ca"]["not_after"],
                "crl_next_update": status["ca"]["crl_next_update"],
            }
            if status["ca"]
            else None
        ),
        "ca_mode": status["ca_mode"],
        "local_ca_enabled": status["local_ca_enabled"],
        "cloudflare_enabled": status["cloudflare_enabled"],
        "active_count": status["active_count"],
        "total_devices": len(devices_summary),
        "devices": devices_summary,
    }

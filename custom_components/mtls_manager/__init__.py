"""Home Assistant Custom Integration for mTLS Client CA & .p12 Management."""

from __future__ import annotations

from datetime import datetime
import logging
from pathlib import Path
from typing import Any

import voluptuous as vol

from homeassistant.components import frontend, panel_custom
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.service import async_register_admin_service
from homeassistant.helpers.storage import Store

from .cloudflare import CloudflareAuthError, CloudflareClient
from .const import (
    CONF_CF_API_TOKEN,
    CONF_CF_ZONE_ID,
    CRL_REFRESH_INTERVAL,
    DOMAIN,
    EVENT_UPDATED,
    PANEL_ICON,
    PANEL_STATIC_URL,
    PANEL_TITLE,
    PANEL_URL_PATH,
    SERVICE_REFRESH_CRL,
    SERVICE_REVOKE_DEVICE,
    SERVICE_ROTATE_CA,
    SIGNAL_UPDATED,
    STORAGE_KEY,
    STORAGE_VERSION,
    VERSION,
)
from .crypto import utc_now
from .http_views import ALL_VIEWS
from .manager import MtlsManager

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SENSOR]
CA_EXPIRY_WARNING_DAYS = 30
DEVICE_EXPIRY_WARNING_DAYS = 30

type MtlsConfigEntry = ConfigEntry[MtlsManager]


def _sync_device_expiry_issue(hass: HomeAssistant, manager: MtlsManager) -> None:
    """Create or clear a Repair issue if any active device cert expires within 30 days."""
    nxt = manager.get_next_expiring_device()
    if nxt is None:
        ir.async_delete_issue(hass, DOMAIN, "device_expiring_soon")
        return
    dev, days_remaining = nxt
    if days_remaining <= DEVICE_EXPIRY_WARNING_DAYS:
        ir.async_create_issue(
            hass,
            DOMAIN,
            "device_expiring_soon",
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key="device_expiring_soon",
            translation_placeholders={
                "device_name": str(dev["name"]),
                "days_remaining": str(days_remaining),
            },
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, "device_expiring_soon")


def _sync_ca_expiry_issue(hass: HomeAssistant, manager: MtlsManager) -> None:
    """Create or clear a Repair issue if the Local CA expires within 30 days."""
    ca = manager.get_public_ca()
    if not ca:
        ir.async_delete_issue(hass, DOMAIN, "ca_expiring_soon")
        return
    expires = datetime.fromisoformat(ca["not_after"])
    days_remaining = max(0, int((expires - utc_now()).total_seconds() // 86400))
    if days_remaining <= CA_EXPIRY_WARNING_DAYS:
        ir.async_create_issue(
            hass,
            DOMAIN,
            "ca_expiring_soon",
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key="ca_expiring_soon",
            translation_placeholders={
                "subject_cn": ca["subject_cn"],
                "days_remaining": str(days_remaining),
            },
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, "ca_expiring_soon")


async def async_setup_entry(hass: HomeAssistant, entry: MtlsConfigEntry) -> bool:
    """Set up mTLS Client CA Manager from a config entry."""
    config = {**entry.data, **entry.options}

    store: Store[dict[str, Any]] = Store(hass, STORAGE_VERSION, STORAGE_KEY, private=True)

    cf_client: CloudflareClient | None = None
    zone_id = str(config.get(CONF_CF_ZONE_ID, "")).strip()
    api_token = str(config.get(CONF_CF_API_TOKEN, "")).strip()
    if zone_id and api_token:
        cf_client = CloudflareClient(async_get_clientsession(hass), zone_id, api_token)

    def _notify_updated() -> None:
        async_dispatcher_send(hass, SIGNAL_UPDATED)
        hass.bus.async_fire(EVENT_UPDATED)
        if manager.local_ca_enabled:
            _sync_ca_expiry_issue(hass, manager)
        else:
            ir.async_delete_issue(hass, DOMAIN, "ca_expiring_soon")
        _sync_device_expiry_issue(hass, manager)

    manager = MtlsManager(
        store=store,
        config=config,
        cloudflare_client=cf_client,
        run_in_executor=hass.async_add_executor_job,
        on_update=_notify_updated,
    )
    try:
        await manager.async_load()
    except OSError as exc:
        ir.async_create_issue(
            hass,
            DOMAIN,
            "crl_write_failed",
            is_fixable=False,
            severity=ir.IssueSeverity.ERROR,
            translation_key="crl_write_failed",
            translation_placeholders={
                "ssl_dir": str(manager.ssl_dir),
                "error": str(exc.strerror or exc),
            },
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, "crl_write_failed")

    if manager.local_ca_enabled:
        _sync_ca_expiry_issue(hass, manager)
    else:
        ir.async_delete_issue(hass, DOMAIN, "ca_expiring_soon")
        ir.async_delete_issue(hass, DOMAIN, "crl_write_failed")
    _sync_device_expiry_issue(hass, manager)

    entry.runtime_data = manager

    domain_data = hass.data.setdefault(DOMAIN, {})
    domain_data["manager"] = manager
    domain_data["entry"] = entry

    # Register HTTP API views & static frontend bundle once per HA lifetime
    if not domain_data.get("http_registered"):
        for view_cls in ALL_VIEWS:
            hass.http.register_view(view_cls())

        frontend_dir = Path(__file__).resolve().parent / "frontend"
        await hass.http.async_register_static_paths(
            [StaticPathConfig(PANEL_STATIC_URL, str(frontend_dir), cache_headers=False)]
        )
        domain_data["http_registered"] = True

    # Register admin-only sidebar panel
    await panel_custom.async_register_panel(
        hass,
        webcomponent_name="mtls-manager-panel",
        frontend_url_path=PANEL_URL_PATH,
        sidebar_title=PANEL_TITLE,
        sidebar_icon=PANEL_ICON,
        module_url=f"{PANEL_STATIC_URL}/mtls-manager-panel.js?v={VERSION}",
        require_admin=True,
    )

    # Schedule daily maintenance: device expiry check (all modes) + CRL auto-refresh (Local CA)
    async def _daily_maintenance(_now: datetime) -> None:
        _sync_device_expiry_issue(hass, manager)
        if not manager.local_ca_enabled:
            return
        _sync_ca_expiry_issue(hass, manager)
        try:
            next_update = await manager.async_refresh_crl()
            if next_update:
                ir.async_delete_issue(hass, DOMAIN, "crl_write_failed")
                _LOGGER.debug("Refreshed CRL (nextUpdate=%s)", next_update.isoformat())
        except OSError as exc:
            ir.async_create_issue(
                hass,
                DOMAIN,
                "crl_write_failed",
                is_fixable=False,
                severity=ir.IssueSeverity.ERROR,
                translation_key="crl_write_failed",
                translation_placeholders={
                    "ssl_dir": str(manager.ssl_dir),
                    "error": str(exc.strerror or exc),
                },
            )
            _LOGGER.error("Failed to write mTLS CRL to %s: %s", manager.ssl_dir, exc)
        except Exception:
            _LOGGER.exception("Failed to refresh mTLS CRL")

    unsub_crl = async_track_time_interval(hass, _daily_maintenance, CRL_REFRESH_INTERVAL)
    domain_data["unsub_crl"] = unsub_crl

    # Register admin-only HA services
    async def _svc_refresh_crl(_call: ServiceCall) -> None:
        await manager.async_refresh_crl()
        ir.async_delete_issue(hass, DOMAIN, "crl_write_failed")

    async def _svc_revoke_device(call: ServiceCall) -> None:
        try:
            await manager.async_revoke_device(int(call.data["device_id"]))
        except CloudflareAuthError:
            entry.async_start_reauth(hass)
            raise

    async def _svc_rotate_ca(call: ServiceCall) -> None:
        cn = call.data.get("common_name")
        await manager.async_init_ca(cn, rotate=True)

    async_register_admin_service(hass, DOMAIN, SERVICE_REFRESH_CRL, _svc_refresh_crl)
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_REVOKE_DEVICE,
        _svc_revoke_device,
        schema=vol.Schema({vol.Required("device_id"): vol.Coerce(int)}),
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_ROTATE_CA,
        _svc_rotate_ca,
        schema=vol.Schema({vol.Optional("common_name"): str}),
    )

    entry.async_on_unload(entry.add_update_listener(_async_reload_entry))
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    hass.bus.async_fire(EVENT_UPDATED)
    return True


async def _async_reload_entry(hass: HomeAssistant, entry: MtlsConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: MtlsConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    domain_data = hass.data.get(DOMAIN, {})
    if unsub := domain_data.pop("unsub_crl", None):
        unsub()

    frontend.async_remove_panel(hass, PANEL_URL_PATH)

    for svc in (SERVICE_REFRESH_CRL, SERVICE_REVOKE_DEVICE, SERVICE_ROTATE_CA):
        if hass.services.has_service(DOMAIN, svc):
            hass.services.async_remove(DOMAIN, svc)

    domain_data.pop("manager", None)
    domain_data.pop("entry", None)
    return unload_ok

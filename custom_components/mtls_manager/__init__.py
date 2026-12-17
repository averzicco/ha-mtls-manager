"""Home Assistant Custom Integration for mTLS Client CA & .p12 Management."""

from __future__ import annotations

import logging
from pathlib import Path

import voluptuous as vol

from homeassistant.components import frontend, panel_custom
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.service import async_register_admin_service
from homeassistant.helpers.storage import Store

from .cloudflare import CloudflareClient
from .const import (
    CONF_CF_API_TOKEN,
    CONF_CF_ZONE_ID,
    CRL_REFRESH_INTERVAL,
    DOMAIN,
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
from .http_views import ALL_VIEWS
from .manager import MtlsManager

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SENSOR]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up mTLS Client CA Manager from a config entry."""
    config = {**entry.data, **entry.options}

    store: Store = Store(hass, STORAGE_VERSION, STORAGE_KEY, private=True)

    cf_client: CloudflareClient | None = None
    zone_id = str(config.get(CONF_CF_ZONE_ID, "")).strip()
    api_token = str(config.get(CONF_CF_API_TOKEN, "")).strip()
    if zone_id and api_token:
        cf_client = CloudflareClient(async_get_clientsession(hass), zone_id, api_token)

    def _notify_updated() -> None:
        async_dispatcher_send(hass, SIGNAL_UPDATED)

    manager = MtlsManager(
        store=store,
        config=config,
        cloudflare_client=cf_client,
        run_in_executor=hass.async_add_executor_job,
        on_update=_notify_updated,
    )
    await manager.async_load()

    domain_data = hass.data.setdefault(DOMAIN, {})
    domain_data["manager"] = manager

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
        update=True,
    )

    # Schedule daily CRL auto-refresh
    async def _daily_crl_refresh(_now) -> None:
        try:
            next_update = await manager.async_refresh_crl()
            if next_update:
                _LOGGER.debug("Refreshed CRL (nextUpdate=%s)", next_update.isoformat())
        except Exception:
            _LOGGER.exception("Failed to refresh mTLS CRL")

    unsub_crl = async_track_time_interval(hass, _daily_crl_refresh, CRL_REFRESH_INTERVAL)
    domain_data["unsub_crl"] = unsub_crl

    # Register admin-only HA services
    async def _svc_refresh_crl(_call: ServiceCall) -> None:
        await manager.async_refresh_crl()

    async def _svc_revoke_device(call: ServiceCall) -> None:
        await manager.async_revoke_device(int(call.data["device_id"]))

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
    return True


async def _async_reload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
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
    return unload_ok

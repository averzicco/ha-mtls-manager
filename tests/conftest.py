"""Pytest fixtures and conditional Home Assistant stubs.

When `pytest-homeassistant-custom-component` is installed (e.g. in CI on Python 3.13),
the real Home Assistant Core package is used. Otherwise, lightweight stubs are installed
so unit tests can run standalone on any Python version.
"""

from __future__ import annotations

import copy
import importlib.util
import sys
import types
from typing import Any

HAS_REAL_HA = importlib.util.find_spec("homeassistant") is not None


class InMemoryStore:
    """Drop-in async fake for homeassistant.helpers.storage.Store."""

    def __init__(self) -> None:
        self.data: dict[str, Any] | None = None

    async def async_load(self) -> dict[str, Any] | None:
        return copy.deepcopy(self.data)

    async def async_save(self, data: dict[str, Any]) -> None:
        self.data = copy.deepcopy(data)


def install_ha_stubs() -> None:
    """Install minimal homeassistant module stubs only when real HA Core is absent."""
    if HAS_REAL_HA or "homeassistant" in sys.modules:
        return

    def _mod(name: str) -> types.ModuleType:
        m = types.ModuleType(name)
        sys.modules[name] = m
        return m

    ha = _mod("homeassistant")
    ha_comp = _mod("homeassistant.components")
    ha_http = _mod("homeassistant.components.http")
    ha_frontend = _mod("homeassistant.components.frontend")
    ha_panel = _mod("homeassistant.components.panel_custom")
    ha_diag = _mod("homeassistant.components.diagnostics")
    ha_cfg = _mod("homeassistant.config_entries")
    ha_const = _mod("homeassistant.const")
    ha_core = _mod("homeassistant.core")
    ha_helpers = _mod("homeassistant.helpers")
    ha_aiohttp = _mod("homeassistant.helpers.aiohttp_client")
    ha_disp = _mod("homeassistant.helpers.dispatcher")
    ha_event = _mod("homeassistant.helpers.event")
    ha_ir = _mod("homeassistant.helpers.issue_registry")
    ha_service = _mod("homeassistant.helpers.service")
    ha_storage = _mod("homeassistant.helpers.storage")

    class HomeAssistantView:
        url: str = ""
        name: str = ""
        requires_auth: bool = True

    class StaticPathConfig:
        def __init__(self, url_path: str, path: str, cache_headers: bool = True) -> None:
            self.url_path = url_path
            self.path = path
            self.cache_headers = cache_headers

    class HomeAssistant:
        def __init__(self) -> None:
            self.data: dict[str, Any] = {}

    class ConfigEntry:
        def __class_getitem__(cls, _item: Any) -> type:
            return cls

    class ServiceCall:
        data: dict[str, Any]

    class Platform:
        SENSOR = "sensor"

    class Store:
        def __class_getitem__(cls, _item: Any) -> type:
            return cls

        def __init__(self, hass: Any, version: int, key: str, private: bool = False) -> None:
            pass

    class IssueSeverity:
        ERROR = "error"
        WARNING = "warning"

    ha_http.HomeAssistantView = HomeAssistantView  # type: ignore[attr-defined]
    ha_http.StaticPathConfig = StaticPathConfig  # type: ignore[attr-defined]
    ha_comp.frontend = ha_frontend  # type: ignore[attr-defined]
    ha_comp.panel_custom = ha_panel  # type: ignore[attr-defined]
    ha_diag.async_redact_data = lambda d, _k: d  # type: ignore[attr-defined]
    ha_cfg.ConfigEntry = ConfigEntry  # type: ignore[attr-defined]
    ha_const.Platform = Platform  # type: ignore[attr-defined]
    ha_core.HomeAssistant = HomeAssistant  # type: ignore[attr-defined]
    ha_core.ServiceCall = ServiceCall  # type: ignore[attr-defined]
    ha_aiohttp.async_get_clientsession = lambda hass: None  # type: ignore[attr-defined]
    ha_disp.async_dispatcher_send = lambda hass, signal, *args: None  # type: ignore[attr-defined]
    ha_event.async_track_time_interval = lambda hass, action, interval: (lambda: None)  # type: ignore[attr-defined]
    ha_ir.IssueSeverity = IssueSeverity  # type: ignore[attr-defined]
    ha_ir.async_create_issue = lambda *args, **kwargs: None  # type: ignore[attr-defined]
    ha_ir.async_delete_issue = lambda *args, **kwargs: None  # type: ignore[attr-defined]
    ha_service.async_register_admin_service = lambda *args, **kwargs: None  # type: ignore[attr-defined]
    ha_storage.Store = Store  # type: ignore[attr-defined]
    ha.components = ha_comp  # type: ignore[attr-defined]
    ha.helpers = ha_helpers  # type: ignore[attr-defined]


install_ha_stubs()


if not HAS_REAL_HA:
    import pytest

    @pytest.fixture
    def socket_enabled() -> None:
        """No-op fallback when pytest-homeassistant-custom-component is not installed."""
        return None

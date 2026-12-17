"""Native Home Assistant sensors for mTLS Client CA health and device counts."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import UnitOfTime
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN, SIGNAL_UPDATED, VERSION
from .crypto import utc_now
from .manager import MtlsManager


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry[MtlsManager],
    async_add_entities: AddEntitiesCallback,
) -> None:
    manager: MtlsManager = entry.runtime_data
    entities: list[SensorEntity] = [
        MtlsActiveDevicesSensor(manager, entry.entry_id),
        MtlsNextDeviceExpirySensor(manager, entry.entry_id),
    ]
    if manager.local_ca_enabled:
        entities.extend(
            [
                MtlsCaExpiryDaysSensor(manager, entry.entry_id),
                MtlsCrlNextUpdateSensor(manager, entry.entry_id),
            ]
        )
    async_add_entities(entities)


class _BaseMtlsSensor(SensorEntity):
    _attr_has_entity_name = True

    def __init__(self, manager: MtlsManager, entry_id: str) -> None:
        self._manager = manager
        self._entry_id = entry_id
        self._unsub: Callable[[], None] | None = None
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry_id)},
            name="mTLS Client CA Manager",
            manufacturer="Home Assistant Community",
            model="Client CA Manager",
            sw_version=VERSION,
            entry_type=DeviceEntryType.SERVICE,
        )

    async def async_added_to_hass(self) -> None:
        @callback
        def _handle_update() -> None:
            self.async_write_ha_state()

        self._unsub = async_dispatcher_connect(self.hass, SIGNAL_UPDATED, _handle_update)

    async def async_will_remove_from_hass(self) -> None:
        if self._unsub:
            self._unsub()
            self._unsub = None


class MtlsCaExpiryDaysSensor(_BaseMtlsSensor):
    _attr_translation_key = "ca_expiry"
    _attr_icon = "mdi:certificate"
    _attr_native_unit_of_measurement = UnitOfTime.DAYS
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, manager: MtlsManager, entry_id: str) -> None:
        super().__init__(manager, entry_id)
        self._attr_unique_id = f"{entry_id}_ca_expiry_days"

    @property
    def native_value(self) -> int | None:
        ca = self._manager.get_public_ca()
        if not ca:
            return None
        expires = datetime.fromisoformat(ca["not_after"])
        return max(0, int((expires - utc_now()).total_seconds() // 86400))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        ca = self._manager.get_public_ca()
        if not ca:
            return {"initialized": False}
        return {
            "initialized": True,
            "subject_cn": ca["subject_cn"],
            "fingerprint_sha256": ca["fingerprint_sha256"],
            "not_after": ca["not_after"],
            "ssl_ca_path": str(self._manager.ssl_ca_path),
            "ssl_crl_path": str(self._manager.ssl_crl_path),
        }


class MtlsActiveDevicesSensor(_BaseMtlsSensor):
    _attr_translation_key = "active_devices"
    _attr_icon = "mdi:devices"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, manager: MtlsManager, entry_id: str) -> None:
        super().__init__(manager, entry_id)
        self._attr_unique_id = f"{entry_id}_active_devices"

    @property
    def native_value(self) -> int:
        return sum(1 for d in self._manager.list_visible_devices() if d["status"] == "active")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        devices = self._manager.list_visible_devices()
        return {
            "ca_mode": self._manager.ca_mode,
            "total_devices": len(devices),
            "local_active": sum(
                1 for d in devices if d["status"] == "active" and d["backend"] == "local"
            ),
            "cloudflare_active": sum(
                1 for d in devices if d["status"] == "active" and d["backend"] == "cloudflare"
            ),
            "revoked_count": sum(1 for d in devices if d["status"] == "revoked"),
        }


class MtlsNextDeviceExpirySensor(_BaseMtlsSensor):
    _attr_translation_key = "next_device_expiry"
    _attr_icon = "mdi:certificate-outline"
    _attr_native_unit_of_measurement = UnitOfTime.DAYS
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, manager: MtlsManager, entry_id: str) -> None:
        super().__init__(manager, entry_id)
        self._attr_unique_id = f"{entry_id}_next_device_expiry_days"

    @property
    def native_value(self) -> int | None:
        nxt = self._manager.get_next_expiring_device()
        return nxt[1] if nxt is not None else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        nxt = self._manager.get_next_expiring_device()
        if nxt is None:
            return {"has_active_devices": False}
        dev, days = nxt
        return {
            "has_active_devices": True,
            "device_id": dev["id"],
            "device_name": dev["name"],
            "backend": dev["backend"],
            "expires_at": dev["expires_at"],
            "expiring_within_30_days": days <= 30,
        }


class MtlsCrlNextUpdateSensor(_BaseMtlsSensor):
    _attr_translation_key = "crl_next_update"
    _attr_icon = "mdi:shield-refresh"
    _attr_device_class = SensorDeviceClass.TIMESTAMP

    def __init__(self, manager: MtlsManager, entry_id: str) -> None:
        super().__init__(manager, entry_id)
        self._attr_unique_id = f"{entry_id}_crl_next_update"

    @property
    def native_value(self) -> datetime | None:
        ca = self._manager.get_public_ca()
        if not ca or not ca.get("crl_next_update"):
            return None
        return datetime.fromisoformat(ca["crl_next_update"])

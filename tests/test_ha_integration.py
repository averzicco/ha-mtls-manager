"""Real Home Assistant Core integration tests (via pytest-homeassistant-custom-component)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

if importlib.util.find_spec("pytest_homeassistant_custom_component") is None:
    pytest.skip(
        "pytest-homeassistant-custom-component not installed; skipping real HA Core tests",
        allow_module_level=True,
    )

from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.mtls_manager.cloudflare import CloudflareAuthError
from custom_components.mtls_manager.const import (
    CONF_CA_COMMON_NAME,
    CONF_CF_API_TOKEN,
    CONF_CF_ZONE_ID,
    CONF_CRL_VALIDITY_DAYS,
    CONF_DEFAULT_VALIDITY_DAYS,
    CONF_SSL_DIR,
    DOMAIN,
)
from custom_components.mtls_manager.diagnostics import async_get_config_entry_diagnostics


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable loading custom_components in the test HA instance."""
    yield


async def test_setup_unload_sensors_and_diagnostics(
    hass: HomeAssistant, tmp_path: Path
) -> None:
    ssl_dir = tmp_path / "ssl"
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="mTLS Client CA Manager",
        data={
            CONF_SSL_DIR: str(ssl_dir),
            CONF_CA_COMMON_NAME: "Test HA CA",
            CONF_DEFAULT_VALIDITY_DAYS: 3650,
            CONF_CRL_VALIDITY_DAYS: 30,
            CONF_CF_ZONE_ID: "",
            CONF_CF_API_TOKEN: "",
        },
    )
    entry.add_to_hass(hass)

    with (
        patch(
            "homeassistant.components.panel_custom.async_register_panel",
            new_callable=AsyncMock,
        ) as mock_register_panel,
        patch("homeassistant.components.frontend.async_remove_panel") as mock_remove_panel,
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        # Verify panel_custom.async_register_panel called with valid kwargs (no update=True)
        mock_register_panel.assert_awaited_once()
        assert "update" not in mock_register_panel.call_args.kwargs

        # Verify runtime_data & sensors registered
        manager = entry.runtime_data
        assert manager is not None

        await manager.async_init_ca("Real HA CA")
        await hass.async_block_till_done()

        ca_sensor = hass.states.get("sensor.mtls_client_ca_manager_ca_expiry")
        dev_sensor = hass.states.get("sensor.mtls_client_ca_manager_active_devices")
        crl_sensor = hass.states.get("sensor.mtls_client_ca_manager_crl_next_update")
        assert ca_sensor is not None and int(ca_sensor.state) >= 3649
        assert dev_sensor is not None and dev_sensor.state == "0"
        assert crl_sensor is not None and crl_sensor.state != "unknown"

        # Verify diagnostics redact secrets and never expose private key
        diag = await async_get_config_entry_diagnostics(hass, entry)
        assert "key_pem" not in str(diag)
        assert diag["ca"]["subject_cn"] == "Real HA CA"

        # Verify clean unload
        assert await hass.config_entries.async_unload(entry.entry_id)
        await hass.async_block_till_done()
        mock_remove_panel.assert_called_once()


async def test_config_flow_validates_ssl_dir_and_cloudflare(
    hass: HomeAssistant, tmp_path: Path
) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM

    # 1. Invalid Zone ID format rejected
    res_bad_zone = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_SSL_DIR: str(tmp_path / "ssl"),
            CONF_CA_COMMON_NAME: "Home CA",
            CONF_DEFAULT_VALIDITY_DAYS: 3650,
            CONF_CRL_VALIDITY_DAYS: 30,
            CONF_CF_ZONE_ID: "not-a-32-char-hex-id",
            CONF_CF_API_TOKEN: "some-token",
        },
    )
    assert res_bad_zone["type"] is FlowResultType.FORM
    assert res_bad_zone["errors"][CONF_CF_ZONE_ID] == "invalid_cf_zone_id"

    # 2. Bad Cloudflare token rejected via test-before-configure
    valid_zone = "a" * 32
    with patch(
        "custom_components.mtls_manager.config_flow.CloudflareClient.verify_credentials",
        new_callable=AsyncMock,
        side_effect=CloudflareAuthError("Unauthorized"),
    ):
        res_bad_auth = await hass.config_entries.flow.async_configure(
            result["flow_id"],
            {
                CONF_SSL_DIR: str(tmp_path / "ssl"),
                CONF_CA_COMMON_NAME: "Home CA",
                CONF_DEFAULT_VALIDITY_DAYS: 3650,
                CONF_CRL_VALIDITY_DAYS: 30,
                CONF_CF_ZONE_ID: valid_zone,
                CONF_CF_API_TOKEN: "bad-token",
            },
        )
    assert res_bad_auth["type"] is FlowResultType.FORM
    assert res_bad_auth["errors"][CONF_CF_API_TOKEN] == "cf_invalid_auth"

    # 3. Valid setup creates entry
    with (
        patch(
            "custom_components.mtls_manager.config_flow.CloudflareClient.verify_credentials",
            new_callable=AsyncMock,
        ),
        patch(
            "custom_components.mtls_manager.async_setup_entry",
            return_value=True,
        ),
    ):
        res_ok = await hass.config_entries.flow.async_configure(
            result["flow_id"],
            {
                CONF_SSL_DIR: str(tmp_path / "ssl"),
                CONF_CA_COMMON_NAME: "Home CA",
                CONF_DEFAULT_VALIDITY_DAYS: 3650,
                CONF_CRL_VALIDITY_DAYS: 30,
                CONF_CF_ZONE_ID: valid_zone,
                CONF_CF_API_TOKEN: "good-token",
            },
        )
    assert res_ok["type"] is FlowResultType.CREATE_ENTRY

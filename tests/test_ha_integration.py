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
from homeassistant.components.frontend import DATA_PANELS
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.mtls_manager.cloudflare import CloudflareAuthError
from custom_components.mtls_manager.const import (
    CA_MODE_BOTH,
    CA_MODE_CLOUDFLARE,
    CONF_CA_COMMON_NAME,
    CONF_CA_MODE,
    CONF_CF_API_TOKEN,
    CONF_CF_ZONE_ID,
    CONF_CRL_VALIDITY_DAYS,
    CONF_DEFAULT_VALIDITY_DAYS,
    CONF_SSL_DIR,
    DOMAIN,
    PANEL_URL_PATH,
)
from custom_components.mtls_manager.diagnostics import async_get_config_entry_diagnostics


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations, hass: HomeAssistant):
    """Enable custom_components and satisfy frontend dependency without hass_frontend wheel."""
    hass.config.components.add("frontend")
    hass.data.setdefault(DATA_PANELS, {})
    yield


async def test_setup_unload_sensors_and_diagnostics(
    hass: HomeAssistant, tmp_path: Path, socket_enabled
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

    # Runs REAL panel_custom.async_register_panel() & frontend.async_remove_panel()!
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    assert PANEL_URL_PATH in hass.data[DATA_PANELS]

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

    # Verify clean unload removes panel
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert PANEL_URL_PATH not in hass.data[DATA_PANELS]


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
            CONF_CA_MODE: CA_MODE_BOTH,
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
                CONF_CA_MODE: CA_MODE_CLOUDFLARE,
                CONF_SSL_DIR: "/nonexistent-readonly-ignored-in-cf-mode",
                CONF_CA_COMMON_NAME: "Home CA",
                CONF_DEFAULT_VALIDITY_DAYS: 3650,
                CONF_CRL_VALIDITY_DAYS: 30,
                CONF_CF_ZONE_ID: valid_zone,
                CONF_CF_API_TOKEN: "bad-token",
            },
        )
    assert res_bad_auth["type"] is FlowResultType.FORM
    assert res_bad_auth["errors"][CONF_CF_API_TOKEN] == "cf_invalid_auth"
    assert CONF_SSL_DIR not in res_bad_auth["errors"]

    # 3. Valid Cloudflare-only setup creates entry without touching ssl_dir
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
                CONF_CA_MODE: CA_MODE_CLOUDFLARE,
                CONF_SSL_DIR: "/nonexistent-readonly-ignored-in-cf-mode",
                CONF_CA_COMMON_NAME: "Home CA",
                CONF_DEFAULT_VALIDITY_DAYS: 3650,
                CONF_CRL_VALIDITY_DAYS: 30,
                CONF_CF_ZONE_ID: valid_zone,
                CONF_CF_API_TOKEN: "good-token",
            },
        )
    assert res_ok["type"] is FlowResultType.CREATE_ENTRY


async def test_options_flow_preserves_cf_token_and_updates_ssl_dir(
    hass: HomeAssistant, tmp_path: Path
) -> None:
    valid_zone = "b" * 32
    ssl_dir_1 = tmp_path / "ssl1"
    ssl_dir_2 = tmp_path / "ssl2"
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="mTLS Client CA Manager",
        data={
            CONF_SSL_DIR: str(ssl_dir_1),
            CONF_CA_COMMON_NAME: "Home CA",
            CONF_DEFAULT_VALIDITY_DAYS: 3650,
            CONF_CRL_VALIDITY_DAYS: 30,
            CONF_CF_ZONE_ID: valid_zone,
            CONF_CF_API_TOKEN: "original-secret-token",
        },
    )
    entry.add_to_hass(hass)

    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.FORM

    # Leave cf_api_token blank -> existing token must be preserved and verified
    with patch(
        "custom_components.mtls_manager.config_flow.CloudflareClient.verify_credentials",
        new_callable=AsyncMock,
    ) as mock_verify:
        updated = await hass.config_entries.options.async_configure(
            result["flow_id"],
            {
                CONF_CA_MODE: CA_MODE_BOTH,
                CONF_SSL_DIR: str(ssl_dir_2),
                CONF_CA_COMMON_NAME: "Home CA",
                CONF_DEFAULT_VALIDITY_DAYS: 3650,
                CONF_CRL_VALIDITY_DAYS: 30,
                CONF_CF_ZONE_ID: valid_zone,
                CONF_CF_API_TOKEN: "",
            },
        )
    assert updated["type"] is FlowResultType.CREATE_ENTRY
    assert updated["data"][CONF_SSL_DIR] == str(ssl_dir_2)
    assert updated["data"][CONF_CF_API_TOKEN] == "original-secret-token"
    mock_verify.assert_awaited_once()


async def test_reauth_flow_updates_cloudflare_token(
    hass: HomeAssistant, tmp_path: Path
) -> None:
    valid_zone = "c" * 32
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="mTLS Client CA Manager",
        data={
            CONF_SSL_DIR: str(tmp_path / "ssl"),
            CONF_CA_COMMON_NAME: "Home CA",
            CONF_DEFAULT_VALIDITY_DAYS: 3650,
            CONF_CRL_VALIDITY_DAYS: 30,
            CONF_CF_ZONE_ID: valid_zone,
            CONF_CF_API_TOKEN: "expired-token",
        },
    )
    entry.add_to_hass(hass)

    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={
            "source": config_entries.SOURCE_REAUTH,
            "entry_id": entry.entry_id,
        },
        data=entry.data,
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reauth_confirm"

    # Bad replacement token rejected
    with patch(
        "custom_components.mtls_manager.config_flow.CloudflareClient.verify_credentials",
        new_callable=AsyncMock,
        side_effect=CloudflareAuthError("Still invalid"),
    ):
        bad = await hass.config_entries.flow.async_configure(
            result["flow_id"],
            {CONF_CF_API_TOKEN: "still-bad-token"},
        )
    assert bad["type"] is FlowResultType.FORM
    assert bad["errors"][CONF_CF_API_TOKEN] == "cf_invalid_auth"

    # Good replacement token updates entry and aborts with reauth_successful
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
        ok = await hass.config_entries.flow.async_configure(
            result["flow_id"],
            {CONF_CF_API_TOKEN: "fresh-valid-token"},
        )
    assert ok["type"] is FlowResultType.ABORT
    assert ok["reason"] == "reauth_successful"
    assert entry.data[CONF_CF_API_TOKEN] == "fresh-valid-token"

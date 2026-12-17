"""Config flow and options flow for mTLS Client CA Manager."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigEntry, ConfigFlow, OptionsFlow
from homeassistant.core import HomeAssistant, callback
from homeassistant.data_entry_flow import FlowResult
from homeassistant.helpers import selector

from .const import (
    CF_API_TOKEN_TEMPLATE_URL,
    CONF_CA_COMMON_NAME,
    CONF_CF_API_TOKEN,
    CONF_CF_ZONE_ID,
    CONF_CRL_VALIDITY_DAYS,
    CONF_DEFAULT_VALIDITY_DAYS,
    CONF_SSL_DIR,
    DEFAULT_CA_COMMON_NAME,
    DEFAULT_CRL_VALIDITY_DAYS,
    DEFAULT_VALIDITY_DAYS,
    DOMAIN,
)


def _default_ssl_dir(hass: HomeAssistant) -> str:
    """Default to <config>/ssl, which is writable on HA OS, Container, and Core."""
    return str(Path(hass.config.config_dir) / "ssl")


def _check_ssl_dir_writable(raw_path: str) -> str | None:
    stripped = raw_path.strip()
    if not stripped:
        return "invalid_ssl_dir"
    p = Path(stripped)
    if not p.is_absolute() or ".." in p.parts:
        return "invalid_ssl_dir"
    try:
        p.mkdir(parents=True, exist_ok=True)
        probe = p / ".mtls_manager_write_test"
        probe.write_bytes(b"")
        probe.unlink(missing_ok=True)
    except OSError:
        return "ssl_dir_not_writable"
    return None


def _validate_cf_zone_id(raw_zone_id: str) -> str | None:
    stripped = raw_zone_id.strip()
    if not stripped:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]{32}", stripped):
        return "invalid_cf_zone_id"
    return None


def _build_schema(defaults: dict[str, Any], *, include_token_default: bool) -> vol.Schema:
    password_selector = selector.TextSelector(
        selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
    )
    token_field = (
        vol.Optional(CONF_CF_API_TOKEN, default=defaults.get(CONF_CF_API_TOKEN, ""))
        if include_token_default
        else vol.Optional(CONF_CF_API_TOKEN, default="")
    )
    return vol.Schema(
        {
            vol.Required(CONF_SSL_DIR, default=defaults[CONF_SSL_DIR]): str,
            vol.Required(CONF_CA_COMMON_NAME, default=defaults[CONF_CA_COMMON_NAME]): str,
            vol.Required(
                CONF_DEFAULT_VALIDITY_DAYS,
                default=defaults[CONF_DEFAULT_VALIDITY_DAYS],
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=3650)),
            vol.Required(
                CONF_CRL_VALIDITY_DAYS,
                default=defaults[CONF_CRL_VALIDITY_DAYS],
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=365)),
            vol.Optional(CONF_CF_ZONE_ID, default=defaults[CONF_CF_ZONE_ID]): str,
            token_field: password_selector,
        }
    )


class MtlsManagerConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle initial setup of mTLS Client CA Manager."""

    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")

        errors: dict[str, str] = {}
        if user_input is not None:
            err = await self.hass.async_add_executor_job(
                _check_ssl_dir_writable, str(user_input.get(CONF_SSL_DIR, ""))
            )
            if err:
                errors[CONF_SSL_DIR] = err
            if zone_err := _validate_cf_zone_id(str(user_input.get(CONF_CF_ZONE_ID, ""))):
                errors[CONF_CF_ZONE_ID] = zone_err
            if not errors:
                return self.async_create_entry(
                    title="mTLS Client CA Manager",
                    data=user_input,
                )

        defaults = {
            CONF_SSL_DIR: _default_ssl_dir(self.hass),
            CONF_CA_COMMON_NAME: DEFAULT_CA_COMMON_NAME,
            CONF_DEFAULT_VALIDITY_DAYS: DEFAULT_VALIDITY_DAYS,
            CONF_CRL_VALIDITY_DAYS: DEFAULT_CRL_VALIDITY_DAYS,
            CONF_CF_ZONE_ID: "",
            CONF_CF_API_TOKEN: "",
        }
        return self.async_show_form(
            step_id="user",
            data_schema=_build_schema(defaults, include_token_default=True),
            errors=errors,
            description_placeholders={"cf_token_url": CF_API_TOKEN_TEMPLATE_URL},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return MtlsManagerOptionsFlow(config_entry)


class MtlsManagerOptionsFlow(OptionsFlow):
    """Allow updating SSL path, defaults, and Cloudflare credentials."""

    def __init__(self, config_entry: ConfigEntry) -> None:
        self._entry = config_entry

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        current = {**self._entry.data, **self._entry.options}
        errors: dict[str, str] = {}

        if user_input is not None:
            err = await self.hass.async_add_executor_job(
                _check_ssl_dir_writable, str(user_input.get(CONF_SSL_DIR, ""))
            )
            if err:
                errors[CONF_SSL_DIR] = err
            if zone_err := _validate_cf_zone_id(str(user_input.get(CONF_CF_ZONE_ID, ""))):
                errors[CONF_CF_ZONE_ID] = zone_err
            if not errors:
                updated = dict(user_input)
                # Preserve existing Cloudflare API token if left blank in the password field
                if not str(updated.get(CONF_CF_API_TOKEN, "")).strip() and str(
                    updated.get(CONF_CF_ZONE_ID, "")
                ).strip():
                    updated[CONF_CF_API_TOKEN] = current.get(CONF_CF_API_TOKEN, "")
                return self.async_create_entry(title="", data=updated)

        defaults = {
            CONF_SSL_DIR: current.get(CONF_SSL_DIR, _default_ssl_dir(self.hass)),
            CONF_CA_COMMON_NAME: current.get(CONF_CA_COMMON_NAME, DEFAULT_CA_COMMON_NAME),
            CONF_DEFAULT_VALIDITY_DAYS: current.get(
                CONF_DEFAULT_VALIDITY_DAYS, DEFAULT_VALIDITY_DAYS
            ),
            CONF_CRL_VALIDITY_DAYS: current.get(
                CONF_CRL_VALIDITY_DAYS, DEFAULT_CRL_VALIDITY_DAYS
            ),
            CONF_CF_ZONE_ID: current.get(CONF_CF_ZONE_ID, ""),
        }
        return self.async_show_form(
            step_id="init",
            data_schema=_build_schema(defaults, include_token_default=False),
            errors=errors,
            description_placeholders={"cf_token_url": CF_API_TOKEN_TEMPLATE_URL},
        )

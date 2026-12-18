"""Config flow, options flow, and reauth flow for mTLS Client CA Manager."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
import re
import tempfile
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .cloudflare import CloudflareAuthError, CloudflareClient, CloudflareError
from .const import (
    CA_MODE_BOTH,
    CA_MODE_CLOUDFLARE,
    CA_MODE_LOCAL,
    CF_API_TOKEN_TEMPLATE_URL,
    CONF_CA_COMMON_NAME,
    CONF_CA_MODE,
    CONF_CF_API_TOKEN,
    CONF_CF_ZONE_ID,
    CONF_CRL_VALIDITY_DAYS,
    CONF_DEFAULT_VALIDITY_DAYS,
    CONF_SSL_DIR,
    DEFAULT_CA_COMMON_NAME,
    DEFAULT_CA_MODE,
    DEFAULT_CRL_VALIDITY_DAYS,
    DEFAULT_VALIDITY_DAYS,
    DOMAIN,
)


def _default_ssl_dir(hass: HomeAssistant) -> str:
    """Default to <config>/ssl, which is writable on HA OS, Container, and Core."""
    return str(Path(hass.config.config_dir) / "ssl")


def _infer_ca_mode(config: Mapping[str, Any]) -> str:
    if raw := config.get(CONF_CA_MODE):
        if raw in (CA_MODE_LOCAL, CA_MODE_CLOUDFLARE, CA_MODE_BOTH):
            return str(raw)
    if str(config.get(CONF_CF_ZONE_ID, "")).strip() and str(
        config.get(CONF_CF_API_TOKEN, "")
    ).strip():
        return CA_MODE_BOTH
    return DEFAULT_CA_MODE


def _check_ssl_dir_writable(raw_path: str) -> str | None:
    stripped = raw_path.strip()
    if not stripped:
        return "invalid_ssl_dir"
    p = Path(stripped)
    if not p.is_absolute() or ".." in p.parts:
        return "invalid_ssl_dir"
    try:
        p.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            prefix=".mtls_write_test_", dir=str(p), delete=True
        ):
            pass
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


async def _validate_cloudflare_credentials(
    hass: HomeAssistant,
    zone_id: str,
    api_token: str,
    *,
    required: bool = False,
) -> dict[str, str]:
    """Validate Cloudflare Zone ID & API Token pair and test against Cloudflare API."""
    z = zone_id.strip()
    t = api_token.strip()
    if not z and not t:
        if required:
            return {
                CONF_CF_ZONE_ID: "cf_zone_required",
                CONF_CF_API_TOKEN: "cf_token_required",
            }
        return {}
    if z and not t:
        return {CONF_CF_API_TOKEN: "cf_token_required"}
    if t and not z:
        return {CONF_CF_ZONE_ID: "cf_zone_required"}
    if zone_err := _validate_cf_zone_id(z):
        return {CONF_CF_ZONE_ID: zone_err}

    client = CloudflareClient(async_get_clientsession(hass), z, t)
    try:
        await client.verify_credentials()
    except CloudflareAuthError:
        return {CONF_CF_API_TOKEN: "cf_invalid_auth"}
    except CloudflareError:
        return {"base": "cf_cannot_connect"}
    return {}


def _build_schema(defaults: dict[str, Any], *, include_token_default: bool) -> vol.Schema:
    mode_selector = selector.SelectSelector(
        selector.SelectSelectorConfig(
            options=[CA_MODE_LOCAL, CA_MODE_CLOUDFLARE, CA_MODE_BOTH],
            mode=selector.SelectSelectorMode.DROPDOWN,
            translation_key="ca_mode",
        )
    )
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
            vol.Required(CONF_CA_MODE, default=defaults[CONF_CA_MODE]): mode_selector,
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
    """Handle initial setup and reauth of mTLS Client CA Manager."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")

        errors: dict[str, str] = {}
        if user_input is not None:
            mode = str(user_input.get(CONF_CA_MODE, DEFAULT_CA_MODE))
            if mode in (CA_MODE_LOCAL, CA_MODE_BOTH):
                err = await self.hass.async_add_executor_job(
                    _check_ssl_dir_writable, str(user_input.get(CONF_SSL_DIR, ""))
                )
                if err:
                    errors[CONF_SSL_DIR] = err

            if mode in (CA_MODE_CLOUDFLARE, CA_MODE_BOTH):
                cf_errors = await _validate_cloudflare_credentials(
                    self.hass,
                    str(user_input.get(CONF_CF_ZONE_ID, "")),
                    str(user_input.get(CONF_CF_API_TOKEN, "")),
                    required=True,
                )
                errors.update(cf_errors)
            else:
                # Local-only mode: still validate if user supplied CF credentials
                cf_errors = await _validate_cloudflare_credentials(
                    self.hass,
                    str(user_input.get(CONF_CF_ZONE_ID, "")),
                    str(user_input.get(CONF_CF_API_TOKEN, "")),
                    required=False,
                )
                errors.update(cf_errors)

            if not errors:
                return self.async_create_entry(
                    title="mTLS Client CA Manager",
                    data=user_input,
                )

        defaults = {
            CONF_CA_MODE: DEFAULT_CA_MODE,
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

    async def async_step_reauth(
        self, _entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Handle reauthentication when Cloudflare API token is rejected."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        reauth_entry = self._get_reauth_entry()
        current = {**reauth_entry.data, **reauth_entry.options}
        zone_id = str(current.get(CONF_CF_ZONE_ID, "")).strip()
        errors: dict[str, str] = {}

        if user_input is not None:
            new_token = str(user_input.get(CONF_CF_API_TOKEN, "")).strip()
            errors.update(
                await _validate_cloudflare_credentials(
                    self.hass, zone_id, new_token, required=True
                )
            )
            if not errors:
                return self.async_update_reload_and_abort(
                    reauth_entry,
                    data_updates={CONF_CF_API_TOKEN: new_token},
                    options={**reauth_entry.options, CONF_CF_API_TOKEN: new_token},
                )

        password_selector = selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        )
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_CF_API_TOKEN): password_selector}),
            errors=errors,
            description_placeholders={"cf_token_url": CF_API_TOKEN_TEMPLATE_URL},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return MtlsManagerOptionsFlow(config_entry)


class MtlsManagerOptionsFlow(OptionsFlow):
    """Allow updating CA mode, SSL path, defaults, and Cloudflare credentials."""

    def __init__(self, config_entry: ConfigEntry) -> None:
        self._entry = config_entry

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        current = {**self._entry.data, **self._entry.options}
        errors: dict[str, str] = {}

        if user_input is not None:
            updated = dict(user_input)
            mode = str(updated.get(CONF_CA_MODE, _infer_ca_mode(current)))

            if mode in (CA_MODE_LOCAL, CA_MODE_BOTH):
                err = await self.hass.async_add_executor_job(
                    _check_ssl_dir_writable, str(updated.get(CONF_SSL_DIR, ""))
                )
                if err:
                    errors[CONF_SSL_DIR] = err

            zone_id = str(updated.get(CONF_CF_ZONE_ID, "")).strip()
            api_token = str(updated.get(CONF_CF_API_TOKEN, "")).strip()
            # Preserve existing Cloudflare API token if left blank while Zone ID is set
            if not api_token and zone_id:
                api_token = str(current.get(CONF_CF_API_TOKEN, "")).strip()
                updated[CONF_CF_API_TOKEN] = api_token
            elif not zone_id:
                updated[CONF_CF_API_TOKEN] = ""
                api_token = ""

            if mode in (CA_MODE_CLOUDFLARE, CA_MODE_BOTH):
                cf_errors = await _validate_cloudflare_credentials(
                    self.hass, zone_id, api_token, required=True
                )
                errors.update(cf_errors)

            if not errors:
                return self.async_create_entry(title="", data=updated)

        defaults = {
            CONF_CA_MODE: _infer_ca_mode(current),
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

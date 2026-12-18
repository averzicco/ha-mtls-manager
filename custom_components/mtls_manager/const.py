"""Constants for the mTLS Client CA Manager integration."""

from __future__ import annotations

from datetime import timedelta

DOMAIN = "mtls_manager"
VERSION = "0.4.1"

CF_API_TOKEN_TEMPLATE_URL = (
    "https://dash.cloudflare.com/profile/api-tokens"
    "?permissionGroupKeys=%5B%7B%22key%22%3A%22ssl_and_certificates%22%2C%22type%22%3A%22edit%22%7D%5D"
    "&name=Home%20Assistant%20mTLS%20Manager"
)

STORAGE_KEY = "mtls_manager"
STORAGE_VERSION = 1

CONF_CA_MODE = "ca_mode"
CONF_SSL_DIR = "ssl_dir"
CONF_CA_COMMON_NAME = "ca_common_name"
CONF_DEFAULT_VALIDITY_DAYS = "default_cert_validity_days"
CONF_CRL_VALIDITY_DAYS = "crl_validity_days"
CONF_CF_ZONE_ID = "cf_zone_id"
CONF_CF_API_TOKEN = "cf_api_token"

CA_MODE_LOCAL = "local"
CA_MODE_CLOUDFLARE = "cloudflare"
CA_MODE_BOTH = "both"
DEFAULT_CA_MODE = CA_MODE_LOCAL

DEFAULT_CA_COMMON_NAME = "Home Assistant Client CA"
DEFAULT_CA_VALIDITY_DAYS = 7300
DEFAULT_VALIDITY_DAYS = 3650
DEFAULT_CRL_VALIDITY_DAYS = 30

CRL_REFRESH_INTERVAL = timedelta(hours=24)

PANEL_URL_PATH = "mtls-manager"
PANEL_STATIC_URL = "/mtls_manager_static"
PANEL_TITLE = "mTLS CA"
PANEL_ICON = "mdi:certificate"

SERVICE_REFRESH_CRL = "refresh_crl"
SERVICE_REVOKE_DEVICE = "revoke_device"
SERVICE_ROTATE_CA = "rotate_ca"

SIGNAL_UPDATED = f"{DOMAIN}_updated"
EVENT_UPDATED = f"{DOMAIN}_updated"

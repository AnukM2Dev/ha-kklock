"""Constants for the KK Home integration."""

from __future__ import annotations

DOMAIN = "kkhome"
PLATFORMS = ["binary_sensor", "lock", "sensor"]

CONF_ACCESS_TOKEN = "access_token"
CONF_BASE_URL = "base_url"
CONF_DEVICE_DETAIL_PATH = "device_detail_path"
CONF_DEVICES_PATH = "devices_path"
CONF_LOCK_PATH = "lock_path"
CONF_LOGIN_PATH = "login_path"
CONF_NAME = "name"
CONF_PASSWORD = "password"
CONF_POLL_INTERVAL = "poll_interval"
CONF_STATUS_PATH = "status_path"
CONF_TENANT_ID = "tenant_id"
CONF_UNLOCK_PATH = "unlock_path"
CONF_USERNAME = "username"

DEFAULT_BASE_URL = "https://api.kksecurityhome.com"
DEFAULT_TENANT_ID = "kawden"
DEFAULT_POLL_INTERVAL = 30

DEFAULT_LOGIN_PATH = "/v3/user/login/get-user-by-mail"
DEFAULT_DEVICES_PATH = "/v3/user/device/list"
DEFAULT_DEVICE_DETAIL_PATH = "/v4/device/query-device-attr"
DEFAULT_LOCK_PATH = "/v3/device/close-device"
DEFAULT_STATUS_PATH = "/v3/device/get-open-status"
DEFAULT_UNLOCK_PATH = "/v3/device/open-device"

ATTR_RAW_STATE = "raw_state"

# Locks paired to a G1 gateway are driven through the gateway, not directly.
GATEWAY_LOCK_PATH = "/v3/gateway/set-lock-close"
GATEWAY_UNLOCK_PATH = "/v3/gateway/set-lock-open"

GATEWAY_MANUFACTURER = "Veise / KK Home"


def gateway_model(gateway: dict) -> str:
    """Best model name for a gateway record, defaulting to the G1 bridge."""
    raw = gateway.get("raw") or {}
    for key in ("model", "productModel", "productName"):
        if raw.get(key):
            return str(raw[key])
    return "G1 Wi-Fi bridge"

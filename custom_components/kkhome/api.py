"""Async API client for KK Home (Veise / Kaadas cloud).

Locks paired to a G1 Wi-Fi gateway show up as ``subDevices`` of the gateway
record in ``/v3/user/device/list``. They are locked and unlocked through the
gateway command paths with the lock ESN plus the gateway ESN (``masterSn``).
Stand-alone Wi-Fi locks keep using the direct device command paths.
"""

from __future__ import annotations

import asyncio
from base64 import b64decode, b64encode, urlsafe_b64decode
from dataclasses import dataclass, field
import json
import logging
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from httpx import HTTPError

from homeassistant.helpers.httpx_client import get_async_client

from .const import (
    CONF_ACCESS_TOKEN,
    CONF_BASE_URL,
    CONF_DEVICES_PATH,
    CONF_LOCK_PATH,
    CONF_LOGIN_PATH,
    CONF_PASSWORD,
    CONF_TENANT_ID,
    CONF_UNLOCK_PATH,
    CONF_USERNAME,
    DEFAULT_BASE_URL,
    DEFAULT_DEVICES_PATH,
    DEFAULT_LOCK_PATH,
    DEFAULT_LOGIN_PATH,
    DEFAULT_TENANT_ID,
    DEFAULT_UNLOCK_PATH,
    GATEWAY_LOCK_PATH,
    GATEWAY_UNLOCK_PATH,
)
from .debug_util import summarize_payload

_LOGGER = logging.getLogger(__name__)

_APP_PRIVATE_KEY = b64decode(
    "MIICXgIBAAKBgQC7M6FvIfDuzM3/QHcYKz5LcPcBm3829kb2UCH/GJThmMjiPqWQzN7Zzh666lSnWIB1mPa6xLQMRUsd/eNH68fWTYcrqnBXunVgkf56ppD9QZTf4y8IbEAetWiyGDp/4rVG3nsPKXYQTFgN59gzZ++qdtAehsGaC+dce96cNcvowQIDAQABAoGAXDGtS6IXmkPbH96LyKdjYpwbyfreyB66DAyi8ZMVn5UzOdlIiOucxP+yOrO1RUVc3o2a1ZiSY4is2fRzvrPsElMVQaX/wxCF73dqeJvZ8w2Y5izaR04DO5Q3GReVAupXjS0aGuWVzik+w+oTzGxKr9JE5ZFT/de94dULxRzMvAECQQDiSikSfTYv7fHhknfOVhgSJ4lKsgj48x5Bb3MONIJl1yRnYVm8NnXzg7Zga7CurhyLTqaZl6Wz0QiepIFy0sHxAkEA08euJNXW0sMT+Qc3XXXiHITBDjCBHRyjX0xsIf3pcRwBPhgG90jGGuyKOJYNZhu8U/mV9CGd9JBVrlq73RHD0QJBAKs1swejJslyvWyO9ghuiT3LHgwe0b0RrNWTbjjUL8i/03JIbK2DgxCgme8v63jukPgxpMlWvG9le6EUFED9BvECQQCVEgInlYoQcxZ0/TpghCDz+BI4XbYUetsYsp+O0b7nSlIplhoZKFWiEAw/RogJ7s4CwjVmUd9wjcRx5RZFx0JxAkEA0g9KjPzq+duwEnqADu6ls0fzTD8rpkYzukxlNSAFdHMVLnXoRlbmAqS3VcnNkcDJOkYTWXLxPuMGbf4YT0f3BA=="
)
_SERVICE_PUBLIC_KEY = b64decode(
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDAhvfVLGrJ/M3xpUnT1xlN30E1UESxhAmGmFyTx3p3vpxF4zMYpUjwHckCvg/zvZwhNTgsm3CNT7LAdE8lCl2YK4BoUZ6IYbbXSOa02/brASX4kjpOPbTcaDfYud2CFWQba95d5dlf3Jf9Z3eTPwNK7YQ0LDDWMOQ6LxoGqcLciQIDAQAB"
)
_ENCRYPT_DATA_HEADER = "encrypt_data"
_AUTH_REFRESH_SKEW_SECONDS = 300
_APP_VERSION = "3.5.0"
_PHONE_NAME = "iPhone19,3"
_USER_AGENT = "KKHome/3.5.0 (iPhone; iOS 27.0.1; Scale/3.00)"
_COMMAND_STATE_GRACE_SECONDS = 90
_TIMEOUT_SECONDS = 15


class KKHomeApiError(Exception):
    """Raised when the KK Home API returns an error."""


class KKHomeAuthError(KKHomeApiError):
    """Raised when authentication fails."""


@dataclass(slots=True)
class KKHomeLockDevice:
    """A normalized lock."""

    device_id: str
    name: str
    is_locked: bool | None
    battery_level: int | None
    raw: dict[str, Any]
    master_sn: str | None = None
    model: str | None = None
    firmware: str | None = None
    online: bool = True
    extra: dict[str, Any] = field(default_factory=dict)


def _esn_of(record: dict[str, Any]) -> str:
    for key in ("wifiSN", "esn", "deviceSn", "sn", "mac", "_id"):
        value = record.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


def _is_gateway(record: dict[str, Any]) -> bool:
    if isinstance(record.get("subDevices"), list):
        return True
    kind = " ".join(
        str(record.get(k, "")) for k in ("deviceType", "productType", "category", "model", "productModel")
    ).upper()
    return "GATEWAY" in kind or "BRIDGE" in kind


def _battery(value: Any) -> int | None:
    """Return 0-100 or None. Top-level hub locks report 200 as a placeholder."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = int(value)
    elif isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
    else:
        return None
    return number if 0 <= number <= 100 else None


def _locked_from_open_status(value: Any) -> bool | None:
    """openStatus: 1 = locked, 2 = unlocked (0 seen as unlocked on some builds)."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    if number == 1:
        return True
    if number in (0, 2):
        return False
    return None


def _online(value: Any) -> bool:
    return str(value if value is not None else "1") in ("1", "true", "True")


def parse_device_list(records: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Split a device list into (gateways, locks) keyed by ESN.

    Pure function so it can be tested without Home Assistant.
    """
    gateways: dict[str, dict[str, Any]] = {}
    locks: dict[str, dict[str, Any]] = {}

    # Pass 1: stand-alone lock records (hub locks also appear here with a
    # placeholder battery and stale openStatus).
    for record in records:
        if not isinstance(record, dict) or _is_gateway(record):
            continue
        esn = _esn_of(record)
        if not esn:
            continue
        locks[esn] = {
            "id": esn,
            "master_sn": record.get("masterSn") or None,
            "name": record.get("lockNickname") or record.get("name") or record.get("deviceName"),
            "model": record.get("model") or record.get("productModel") or record.get("productName"),
            "open_status": record.get("openStatus"),
            "battery": _battery(record.get("power", record.get("battery"))),
            "firmware": record.get("lockFirmwareVersion"),
            "online": _online(record.get("online")),
            "user_number_id": record.get("userNumberId"),
            "raw": record,
        }

    # Pass 2: gateways, overlaying the live state of their subDevices.
    for record in records:
        if not isinstance(record, dict) or not _is_gateway(record):
            continue
        gw_esn = _esn_of(record)
        if not gw_esn:
            continue
        gateways[gw_esn] = {
            "id": gw_esn,
            "name": record.get("lockNickname") or record.get("name") or "KK Wi-Fi Bridge",
            "online": _online(record.get("online")),
            "raw": record,
        }
        for sub in record.get("subDevices") or []:
            if not isinstance(sub, dict):
                continue
            esn = _esn_of(sub)
            if not esn:
                continue
            prev = locks.get(esn, {})
            sub_battery = _battery(sub.get("power", sub.get("battery")))
            user_number_id = sub.get("userNumberId")
            if user_number_id is None:
                user_number_id = prev.get("user_number_id", record.get("userNumberId"))
            locks[esn] = {
                "id": esn,
                "master_sn": gw_esn,
                "name": sub.get("lockNickname") or prev.get("name"),
                "model": sub.get("model") or sub.get("productModel") or prev.get("model"),
                "open_status": sub.get("openStatus", prev.get("open_status")),
                "battery": sub_battery if sub_battery is not None else prev.get("battery"),
                "firmware": sub.get("lockFirmwareVersion") or prev.get("firmware"),
                "online": _online(sub.get("online")),
                "user_number_id": user_number_id,
                "raw": {**prev.get("raw", {}), **sub},
            }

    return gateways, locks


def extract_records(payload: Any) -> list[dict[str, Any]]:
    """Find the device list inside a decoded response."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("records", "rows", "list", "devices", "deviceList", "items", "data", "result"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
            if isinstance(value, dict):
                nested = extract_records(value)
                if nested:
                    return nested
    return []


class KKHomeApiClient:
    """Cloud client."""

    def __init__(self, hass, config: dict[str, Any]) -> None:
        self._hass = hass
        self._client = get_async_client(hass)
        self._config = config
        self._token: str | None = config.get(CONF_ACCESS_TOKEN) or None
        self._token_expires_at = self._decode_token_expiration(self._token)
        self._private_key = serialization.load_der_private_key(_APP_PRIVATE_KEY, password=None)
        self._public_key = serialization.load_der_public_key(_SERVICE_PUBLIC_KEY)
        self._auth_lock = asyncio.Lock()
        self._command_state_overrides: dict[str, tuple[bool, float]] = {}
        self.gateways: dict[str, dict[str, Any]] = {}

    def _cfg(self, key: str, default: str) -> str:
        value = self._config.get(key)
        return str(value) if value not in (None, "") else default

    @property
    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "*/*",
            "k-language": "en_US",
            "k-signv": "1.0.0",
            "k-tenant": self._cfg(CONF_TENANT_ID, DEFAULT_TENANT_ID),
            "k-version": _APP_VERSION,
            "phoneName": _PHONE_NAME,
            "User-Agent": _USER_AGENT,
        }
        if self._token:
            headers["token"] = self._token
        return headers

    # ---- auth ---------------------------------------------------------

    async def async_authenticate(self, force: bool = False) -> None:
        async with self._auth_lock:
            if not force and self._token and not self._token_needs_refresh():
                return
            username = self._config.get(CONF_USERNAME)
            password = self._config.get(CONF_PASSWORD)
            if not username or not password:
                if self._token and not force:
                    return
                raise KKHomeAuthError("Username and password are required.")
            data = await self._request(
                self._cfg(CONF_LOGIN_PATH, DEFAULT_LOGIN_PATH),
                json_body=self._encrypt_payload({"mail": username, "password": password}),
                headers={_ENCRYPT_DATA_HEADER: _ENCRYPT_DATA_HEADER},
                allow_unauthenticated=True,
            )
            token = self._find_token(data)
            if not token:
                raise KKHomeAuthError(
                    f"Login returned no token (shape={summarize_payload(data)})"
                )
            self._token = token
            self._token_expires_at = self._decode_token_expiration(token)
            _LOGGER.debug("KK Home login ok")

    async def async_test_connection(self) -> None:
        await self.async_authenticate(force=True)
        await self.async_get_locks()

    # ---- devices ------------------------------------------------------

    async def async_get_locks(self) -> list[KKHomeLockDevice]:
        await self.async_authenticate()
        # The app posts this with an empty body; signed or encrypted bodies
        # are what returned HTTP 500 in earlier builds of this fork.
        payload = await self._request(self._cfg(CONF_DEVICES_PATH, DEFAULT_DEVICES_PATH))
        records = extract_records(payload)
        gateways, locks = parse_device_list(records)
        self.gateways = gateways
        _LOGGER.debug(
            "KK Home device list: %s records, %s gateways, %s locks, shape=%s",
            len(records), len(gateways), len(locks), summarize_payload(payload),
        )
        if not locks:
            _LOGGER.warning(
                "KK Home returned no locks. Raw shape: %s", summarize_payload(payload)
            )
        result: list[KKHomeLockDevice] = []
        for esn, info in locks.items():
            locked = _locked_from_open_status(info.get("open_status"))
            result.append(
                KKHomeLockDevice(
                    device_id=esn,
                    name=str(info.get("name") or f"KK Lock {esn[-4:]}"),
                    is_locked=self._effective_locked_state(esn, locked),
                    battery_level=info.get("battery"),
                    raw=info.get("raw", {}),
                    master_sn=info.get("master_sn"),
                    model=info.get("model"),
                    firmware=info.get("firmware"),
                    online=bool(info.get("online", True)),
                    extra={"user_number_id": info.get("user_number_id")},
                )
            )
        return result

    async def async_lock(self, device: KKHomeLockDevice) -> None:
        await self._async_command(device, lock=True)

    async def async_unlock(self, device: KKHomeLockDevice) -> None:
        await self._async_command(device, lock=False)

    async def _async_command(self, device: KKHomeLockDevice, *, lock: bool) -> None:
        payload: dict[str, Any] = {"esn": device.device_id}
        if device.master_sn:
            path = GATEWAY_LOCK_PATH if lock else GATEWAY_UNLOCK_PATH
            payload["masterSn"] = device.master_sn
        else:
            path = self._cfg(CONF_LOCK_PATH if lock else CONF_UNLOCK_PATH,
                             DEFAULT_LOCK_PATH if lock else DEFAULT_UNLOCK_PATH)
            user_number_id = device.extra.get("user_number_id")
            if user_number_id is not None:
                payload["userNumberId"] = int(user_number_id)
        _LOGGER.debug("KK Home %s %s via %s", "lock" if lock else "unlock", device.device_id, path)
        await self._request(
            path,
            json_body=self._encrypt_payload(payload),
            headers={_ENCRYPT_DATA_HEADER: _ENCRYPT_DATA_HEADER},
        )
        self._command_state_overrides[device.device_id] = (
            lock, time.time() + _COMMAND_STATE_GRACE_SECONDS
        )

    # ---- transport ----------------------------------------------------

    async def _request(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allow_unauthenticated: bool = False,
        retry_on_auth_failure: bool = True,
    ) -> Any:
        if not allow_unauthenticated and self._token_needs_refresh() and self._credentials_available():
            await self.async_authenticate()
        url = f"{self._cfg(CONF_BASE_URL, DEFAULT_BASE_URL).rstrip('/')}/{path.lstrip('/')}"
        request_headers = dict(self._headers)
        if allow_unauthenticated:
            request_headers.pop("token", None)
        if headers:
            request_headers.update(headers)
        kwargs: dict[str, Any] = {"headers": request_headers, "timeout": _TIMEOUT_SECONDS}
        if json_body is not None:
            request_headers["Content-Type"] = "application/json"
            kwargs["content"] = json.dumps(json_body, separators=(",", ":")).encode()
        else:
            kwargs["content"] = b""
        try:
            response = await self._client.post(url, **kwargs)
        except HTTPError as err:
            raise KKHomeApiError(f"Network error for {path}: {err}") from err

        text = response.text
        try:
            parsed: Any = json.loads(text) if text else {}
        except json.JSONDecodeError:
            parsed = text
        if isinstance(parsed, dict) and isinstance(parsed.get("encryptData"), str):
            try:
                parsed = self._decrypt_response(parsed["encryptData"])
            except Exception as err:  # noqa: BLE001
                raise KKHomeApiError(f"Could not decrypt response from {path}: {err}") from err

        if response.status_code in (401, 403) or (
            isinstance(parsed, dict) and self._response_needs_reauthentication(parsed)
        ):
            if not allow_unauthenticated and retry_on_auth_failure and self._credentials_available():
                _LOGGER.info("KK Home session expired, logging in again")
                self._token = None
                await self.async_authenticate(force=True)
                return await self._request(
                    path, json_body=json_body, headers=headers, retry_on_auth_failure=False
                )
            msg = parsed.get("msg") if isinstance(parsed, dict) else None
            raise KKHomeAuthError(msg or f"HTTP {response.status_code}")

        if response.status_code >= 400:
            raise KKHomeApiError(f"HTTP {response.status_code} from {path}: {text[:300]}")

        if isinstance(parsed, dict):
            code = parsed.get("code")
            if code is not None and str(code) not in ("0", "200"):
                msg = parsed.get("msg") or parsed.get("message") or f"code {code}"
                if allow_unauthenticated:
                    raise KKHomeAuthError(f"Login rejected ({code}): {msg}")
                raise KKHomeApiError(f"{path} returned {code}: {msg}")
            if parsed.get("success") is False:
                raise KKHomeApiError(parsed.get("msg") or f"{path} returned success=false")
            if "data" in parsed:
                return parsed["data"]
        return parsed

    # ---- helpers ------------------------------------------------------

    def _effective_locked_state(self, device_id: str, locked: bool | None) -> bool | None:
        override = self._command_state_overrides.get(device_id)
        if override is None:
            return locked
        desired, expires_at = override
        if time.time() >= expires_at or locked is desired:
            self._command_state_overrides.pop(device_id, None)
            return locked
        return desired

    def _credentials_available(self) -> bool:
        return bool(self._config.get(CONF_USERNAME) and self._config.get(CONF_PASSWORD))

    def _find_token(self, payload: Any) -> str | None:
        if isinstance(payload, str) and len(payload) >= 12:
            return payload
        if isinstance(payload, dict):
            for key in ("token", "accessToken", "access_token", "bearerToken"):
                value = payload.get(key)
                if isinstance(value, str) and value:
                    return value
            for value in payload.values():
                token = self._find_token(value)
                if token:
                    return token
        return None

    def _response_needs_reauthentication(self, payload: dict[str, Any]) -> bool:
        if str(payload.get("code", "")).strip() in {"401", "403", "444"}:
            return True
        message = " ".join(str(payload.get(k, "")) for k in ("msg", "message", "error")).lower()
        return any(
            marker in message
            for marker in ("not logged in", "login expired", "token expired", "invalid token", "unauthorized")
        )

    def _token_needs_refresh(self) -> bool:
        if not self._token:
            return True
        if self._token_expires_at is None:
            return False
        return time.time() >= self._token_expires_at - _AUTH_REFRESH_SKEW_SECONDS

    @staticmethod
    def _decode_token_expiration(token: str | None) -> int | None:
        if not token or token.count(".") < 2:
            return None
        try:
            part = token.split(".", 2)[1]
            claims = json.loads(urlsafe_b64decode((part + "=" * (-len(part) % 4)).encode()).decode())
            exp = claims.get("exp")
            return int(exp) if exp is not None else None
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            return None

    def _sign_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        signed = dict(payload)
        signed["reqTime"] = str(int(time.time() * 1000))
        canonical = json.dumps(signed, sort_keys=True, separators=(",", ":"))
        signature = self._private_key.sign(canonical.encode(), padding.PKCS1v15(), hashes.SHA256())
        signed["sign"] = b64encode(signature).decode()
        return signed

    def _encrypt_payload(self, payload: dict[str, Any]) -> dict[str, str]:
        data = json.dumps(self._sign_payload(payload), separators=(",", ":")).encode()
        block = (self._public_key.key_size // 8) - 11
        chunks = [
            self._public_key.encrypt(data[i : i + block], padding.PKCS1v15())
            for i in range(0, len(data), block)
        ]
        return {"encryptData": b64encode(b"".join(chunks)).decode()}

    def _decrypt_response(self, encrypted: str) -> Any:
        raw = b64decode(encrypted)
        block = self._private_key.key_size // 8
        chunks = [
            self._private_key.decrypt(raw[i : i + block], padding.PKCS1v15())
            for i in range(0, len(raw), block)
        ]
        return json.loads(b"".join(chunks).decode())

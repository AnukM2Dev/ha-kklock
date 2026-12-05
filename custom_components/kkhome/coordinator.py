"""Coordinator for KK Home."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
import logging
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import KKHomeApiClient, KKHomeApiError, KKHomeAuthError, KKHomeLockDevice
from .const import CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL, DOMAIN

_LOGGER = logging.getLogger(__name__)


@dataclass(slots=True)
class KKHomeData:
    """Coordinator payload."""

    locks: dict[str, KKHomeLockDevice]
    gateways: dict[str, dict[str, Any]] = field(default_factory=dict)


class KKHomeCoordinator(DataUpdateCoordinator[KKHomeData]):
    """Poll KK Home devices."""

    def __init__(self, hass: HomeAssistant, api: KKHomeApiClient, config: dict) -> None:
        """Initialize coordinator."""
        super().__init__(
            hass,
            logger=_LOGGER,
            name=DOMAIN,
            update_interval=timedelta(
                seconds=int(config.get(CONF_POLL_INTERVAL) or DEFAULT_POLL_INTERVAL)
            ),
        )
        self.api = api

    async def _async_update_data(self) -> KKHomeData:
        try:
            locks = await self.api.async_get_locks()
        except KKHomeAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except KKHomeApiError as err:
            raise UpdateFailed(str(err)) from err
        return KKHomeData(
            locks={lock.device_id: lock for lock in locks},
            gateways=dict(self.api.gateways),
        )

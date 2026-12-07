"""Shared entity helpers for KK Home."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import KKHomeCoordinator


class KKHomeEntity(CoordinatorEntity[KKHomeCoordinator]):
    """Base KK Home entity."""

    _attr_has_entity_name = True
    _entity_suffix = "entity"

    def __init__(self, coordinator: KKHomeCoordinator, device_id: str) -> None:
        """Initialize entity."""
        super().__init__(coordinator)
        self._device_id = device_id

    @property
    def device(self):
        """Return the current normalized device."""
        return self.coordinator.data.locks[self._device_id]

    @property
    def available(self) -> bool:
        """Available while the lock is in the latest poll and online."""
        return (
            super().available
            and self._device_id in self.coordinator.data.locks
            and self.device.online
        )

    @property
    def device_info(self) -> DeviceInfo:
        """Return device metadata."""
        extra = {}
        if self.device.master_sn:
            # Passed at construction; assigning the key afterwards is deprecated.
            extra["via_device"] = (DOMAIN, self.device.master_sn)
        return DeviceInfo(
            identifiers={(DOMAIN, self._device_id)},
            manufacturer="Veise / KK Home",
            model=self.device.model,
            sw_version=self.device.firmware,
            name=self.device.name,
            **extra,
        )

    @property
    def unique_id(self) -> str:
        """Return unique id."""
        return f"{self._device_id}_{self._entity_suffix}"

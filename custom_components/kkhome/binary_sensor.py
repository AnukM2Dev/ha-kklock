"""Binary sensor platform for KK Home: G1 bridge connectivity."""

from __future__ import annotations

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, GATEWAY_MANUFACTURER, gateway_model
from .coordinator import KKHomeCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up one connectivity sensor per G1 bridge."""
    coordinator = hass.data[DOMAIN][entry.entry_id]["coordinator"]
    async_add_entities(
        KKHomeGatewayOnline(coordinator, gw_id) for gw_id in coordinator.data.gateways
    )


class KKHomeGatewayOnline(CoordinatorEntity[KKHomeCoordinator], BinarySensorEntity):
    """Whether the KK Home cloud reports the G1 bridge as online."""

    _attr_has_entity_name = True
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: KKHomeCoordinator, gateway_id: str) -> None:
        super().__init__(coordinator)
        self._gateway_id = gateway_id
        self._attr_unique_id = f"{gateway_id}_online"
        gateway = coordinator.data.gateways[gateway_id]
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, gateway_id)},
            manufacturer=GATEWAY_MANUFACTURER,
            model=gateway_model(gateway),
            name=gateway["name"],
            serial_number=gateway_id,
        )

    @property
    def available(self) -> bool:
        return super().available and self._gateway_id in self.coordinator.data.gateways

    @property
    def is_on(self) -> bool | None:
        gateway = self.coordinator.data.gateways.get(self._gateway_id)
        return None if gateway is None else bool(gateway.get("online"))

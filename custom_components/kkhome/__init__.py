"""The KK Home integration."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from .api import KKHomeApiClient
from .const import DOMAIN, GATEWAY_MANUFACTURER, PLATFORMS, gateway_model
from .coordinator import KKHomeCoordinator


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up KK Home from a config entry."""
    data = {**entry.data, **entry.options}
    api = KKHomeApiClient(hass, data)
    coordinator = KKHomeCoordinator(hass, api, data)
    await coordinator.async_config_entry_first_refresh()

    # Register each G1 bridge first so the locks can hang off it (via_device).
    device_registry = dr.async_get(hass)
    for gw_id, gateway in coordinator.data.gateways.items():
        device_registry.async_get_or_create(
            config_entry_id=entry.entry_id,
            identifiers={(DOMAIN, gw_id)},
            manufacturer=GATEWAY_MANUFACTURER,
            model=gateway_model(gateway),
            name=gateway["name"],
            serial_number=gw_id,
        )

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = {
        "api": api,
        "coordinator": coordinator,
    }
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        hass.data[DOMAIN].pop(entry.entry_id)
    return unload_ok

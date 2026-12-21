"""Teltonika Security (Secolink) alarm integration via alarmserver.net."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .const import PLATFORMS
from .coordinator import SecolinkCoordinator

type SecolinkConfigEntry = ConfigEntry[SecolinkCoordinator]


async def async_setup_entry(hass: HomeAssistant, entry: SecolinkConfigEntry) -> bool:
    coordinator = SecolinkCoordinator(hass, entry)
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_async_options_updated))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: SecolinkConfigEntry) -> bool:
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def _async_options_updated(hass: HomeAssistant, entry: SecolinkConfigEntry) -> None:
    """Reload when options change. Key renewals only touch entry.data -> ignore those."""
    coordinator: SecolinkCoordinator = entry.runtime_data
    if coordinator.scan_interval != entry.options.get(
        "scan_interval", coordinator.scan_interval
    ) or coordinator.live_option != entry.options.get("live_status", True):
        await hass.config_entries.async_reload(entry.entry_id)

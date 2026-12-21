"""Diagnostic sensors."""

from __future__ import annotations

from datetime import datetime

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.util import dt as dt_util

from . import SecolinkConfigEntry
from .coordinator import SecolinkCoordinator
from .entity import SecolinkEntity


def _parse(value: str | None) -> datetime | None:
    """AlarmServer times are local time 'YYYY-MM-DD HH:MM:SS'."""
    if not value:
        return None
    try:
        naive = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return naive.replace(tzinfo=dt_util.get_default_time_zone())


async def async_setup_entry(
    hass: HomeAssistant, entry: SecolinkConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    coordinator = entry.runtime_data
    async_add_entities(
        [
            SecolinkTimeSensor(coordinator, "last_connected"),
            SecolinkTimeSensor(coordinator, "status_updated"),
        ]
    )


class SecolinkTimeSensor(SecolinkEntity, SensorEntity):
    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: SecolinkCoordinator, key: str) -> None:
        super().__init__(coordinator, key)
        self._key = key
        self._attr_translation_key = key

    @property
    def native_value(self) -> datetime | None:
        d = self.coordinator.data
        return _parse(d.last_connected if self._key == "last_connected" else d.updated)

"""Zone and system binary sensors."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import SecolinkConfigEntry
from .api import MODULE_MASKS
from .coordinator import SecolinkCoordinator
from .entity import SecolinkEntity

# zone name keyword (lowercase, LT/EN) -> device class
_NAME_CLASSES = (
    (("dūm", "dum", "smoke", "gaisr", "fire"), BinarySensorDeviceClass.SMOKE),
    (("jud", "motion", "pir"), BinarySensorDeviceClass.MOTION),
    (("lang", "window"), BinarySensorDeviceClass.WINDOW),
    (("vart", "garage", "gate"), BinarySensorDeviceClass.GARAGE_DOOR),
    (("dur", "door"), BinarySensorDeviceClass.DOOR),
    (("vand", "water", "leak", "užliej"), BinarySensorDeviceClass.MOISTURE),
    (("sabot", "tamper", "siren"), BinarySensorDeviceClass.TAMPER),
)


def _device_class(name: str) -> BinarySensorDeviceClass | None:
    low = name.lower()
    for words, cls in _NAME_CLASSES:
        if any(w in low for w in words):
            return cls
    return None


async def async_setup_entry(
    hass: HomeAssistant, entry: SecolinkConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    coordinator = entry.runtime_data
    zones = set(coordinator.client.names.get("Z", {}))
    for mask in coordinator.data.zones.values():  # zones without a name but active
        zones.update(mask)
    entities: list[BinarySensorEntity] = [
        SecolinkZone(coordinator, z) for z in sorted(zones)
    ]
    entities += [SecolinkOnline(coordinator), SecolinkTrouble(coordinator), SecolinkAlarm(coordinator)]
    async_add_entities(entities)


class SecolinkZone(SecolinkEntity, BinarySensorEntity):
    def __init__(self, coordinator: SecolinkCoordinator, zone: int) -> None:
        super().__init__(coordinator, f"zone_{zone}")
        self._zone = zone
        self._attr_name = coordinator.zone_name(zone)
        self._attr_device_class = _device_class(self._attr_name)

    def _in(self, mask: str) -> bool:
        return self._zone in self.coordinator.data.zones.get(mask, [])

    @property
    def is_on(self) -> bool:
        return self._in("zone_violations")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {
            "zone": self._zone,
            "bypassed": self._in("bypassed_zones"),
            "bypassed_permanently": self._in("long_bypassed_zones"),
            "tamper": self._in("zone_tampers"),
            "alarm_memory": self._in("zone_alarm_memory"),
            "tamper_alarm_memory": self._in("zone_tamper_alarm_memory"),
        }


class SecolinkOnline(SecolinkEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_translation_key = "online"

    def __init__(self, coordinator: SecolinkCoordinator) -> None:
        super().__init__(coordinator, "online")

    @property
    def is_on(self) -> bool:
        return self.coordinator.data.online

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {
            "last_connected": self.coordinator.data.last_connected,
            "live_status": self.coordinator.data.live,
        }


class SecolinkTrouble(SecolinkEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_translation_key = "trouble"

    def __init__(self, coordinator: SecolinkCoordinator) -> None:
        super().__init__(coordinator, "trouble")

    @property
    def is_on(self) -> bool:
        return self.coordinator.data.any_trouble

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        d = self.coordinator.data
        attrs: dict[str, Any] = {
            "system_trouble": d.sup_trouble,
            "troubles_raw": d.troubles,
            "pgm_troubles_raw": d.pgm_troubles,
        }
        for key in MODULE_MASKS:
            attrs[key] = d.modules.get(key, [])
        return attrs


class SecolinkAlarm(SecolinkEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.SAFETY
    _attr_translation_key = "alarm"

    def __init__(self, coordinator: SecolinkCoordinator) -> None:
        super().__init__(coordinator, "alarm")

    @property
    def is_on(self) -> bool:
        d = self.coordinator.data
        return d.sup_alarm or any(p.alarm for p in d.partitions.values())

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        d = self.coordinator.data
        return {
            "zone_alarm_memory": d.zones.get("zone_alarm_memory", []),
            "zone_tamper_alarm_memory": d.zones.get("zone_tamper_alarm_memory", []),
        }

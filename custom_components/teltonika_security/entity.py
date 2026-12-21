"""Base entity for Teltonika Security (Secolink)."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, MANUFACTURER
from .coordinator import SecolinkCoordinator


class SecolinkEntity(CoordinatorEntity[SecolinkCoordinator]):
    _attr_has_entity_name = True

    def __init__(self, coordinator: SecolinkCoordinator, key: str) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.bi}_{key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, str(coordinator.bi))},
            manufacturer=MANUFACTURER,
            model="Alarm system (AlarmServer)",
            name=f"Secolink {coordinator.partition_name(1)}",
            serial_number=str(coordinator.bi),
        )

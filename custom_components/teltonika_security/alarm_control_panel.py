"""Alarm panel (read-only) per partition."""

from __future__ import annotations

from typing import Any

from homeassistant.components.alarm_control_panel import (
    AlarmControlPanelEntity,
    AlarmControlPanelEntityFeature,
    AlarmControlPanelState,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import SecolinkConfigEntry
from .api import MODE_AWAY, MODE_DISARMED, MODE_MAX_AWAY, MODE_NIGHT, MODE_STAY
from .coordinator import SecolinkCoordinator
from .entity import SecolinkEntity

MODE_TO_STATE = {
    MODE_DISARMED: AlarmControlPanelState.DISARMED,
    MODE_AWAY: AlarmControlPanelState.ARMED_AWAY,
    MODE_MAX_AWAY: AlarmControlPanelState.ARMED_VACATION,
    MODE_STAY: AlarmControlPanelState.ARMED_HOME,
    MODE_NIGHT: AlarmControlPanelState.ARMED_NIGHT,
}


async def async_setup_entry(
    hass: HomeAssistant, entry: SecolinkConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    coordinator = entry.runtime_data
    async_add_entities(
        SecolinkAlarmPanel(coordinator, part) for part in coordinator.data.partitions
    )


class SecolinkAlarmPanel(SecolinkEntity, AlarmControlPanelEntity):
    _attr_supported_features = AlarmControlPanelEntityFeature(0)
    _attr_code_arm_required = False

    def __init__(self, coordinator: SecolinkCoordinator, part: int) -> None:
        super().__init__(coordinator, f"partition_{part}")
        self._part = part
        self._attr_name = coordinator.partition_name(part)

    @property
    def available(self) -> bool:
        return super().available and self._part in self.coordinator.data.partitions

    @property
    def alarm_state(self) -> AlarmControlPanelState | None:
        p = self.coordinator.data.partitions.get(self._part)
        if p is None:
            return None
        if p.alarm:
            return AlarmControlPanelState.TRIGGERED
        return MODE_TO_STATE.get(p.mode)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        d = self.coordinator.data
        p = d.partitions.get(self._part)
        return {
            "mode": p.mode if p else None,
            "raw_status": f"0x{p.raw:02X}" if p else None,
            "keypad_or_tamper_alarm": p.keypad_or_tamper_alarm if p else None,
            "keypad_fire_alarm": p.keypad_fire_alarm if p else None,
            "system_alarm": d.sup_alarm,
            "last_change_type": d.change_type,
            "last_change_user": d.change_arg,
            "status_updated": d.updated,
            "live_status": d.live,
        }

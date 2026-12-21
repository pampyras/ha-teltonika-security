"""Data update coordinator for Secolink."""

from __future__ import annotations

import logging
from datetime import timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import SecolinkAuthError, SecolinkClient, SecolinkError, SecolinkStatus
from .const import (
    CONF_APP_ID,
    CONF_AS_KEY,
    CONF_BI,
    CONF_DEVICE_TOKEN,
    CONF_LIVE_STATUS,
    CONF_PIN,
    CONF_SCAN_INTERVAL,
    CONF_VALID_UNTIL,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    KEY_FIELDS,
)

_LOGGER = logging.getLogger(__name__)


class SecolinkCoordinator(DataUpdateCoordinator[SecolinkStatus]):
    """Polls AlarmServer for the status of one alarm object."""

    config_entry: ConfigEntry

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        interval = entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
        self.scan_interval = interval
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=f"{DOMAIN}_{entry.data[CONF_BI]}",
            update_interval=timedelta(seconds=interval),
        )
        data = entry.data
        self.bi = int(data[CONF_BI])
        self.client = SecolinkClient(
            bi=self.bi,
            pin=data[CONF_PIN],
            email=data[CONF_EMAIL],
            password=data[CONF_PASSWORD],
            device_token=data.get(CONF_DEVICE_TOKEN),
            app_id=data.get(CONF_APP_ID, 0),
            as_key=data.get(CONF_AS_KEY, ""),
            valid_until=data.get(CONF_VALID_UNTIL, ""),
            live_status=entry.options.get(CONF_LIVE_STATUS, True),
            tunnel_sn=data.get("tunnel_sn", ""),
            tcp_uuid=data.get("tcp_uuid", ""),
            tcp_user_id=data.get("tcp_user_id", 0),
            tcp_algo=data.get("tcp_algo", 2),
            tcp_key=data.get("tcp_key", ""),
        )
        self.live_option = entry.options.get(CONF_LIVE_STATUS, True)

    async def _async_update_data(self) -> SecolinkStatus:
        try:
            status = await self.client.async_get_status()
        except SecolinkAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except SecolinkError as err:
            raise UpdateFailed(str(err)) from err
        self._persist_keys()
        return status

    def _persist_keys(self) -> None:
        """Store a renewed AlarmServer key so restarts do not need a new exchange."""
        data = self.config_entry.data
        new = {k: v for k, v in self.client.key_data.items() if k in KEY_FIELDS}
        if any(data.get(k) != v for k, v in new.items()):
            self.hass.config_entries.async_update_entry(
                self.config_entry, data={**data, **new}
            )

    def zone_name(self, zone: int) -> str:
        return self.client.names.get("Z", {}).get(zone, {}).get("name") or f"Zone {zone}"

    def partition_name(self, part: int) -> str:
        return self.client.names.get("P", {}).get(part, {}).get("name") or f"Partition {part}"

"""Config flow for Teltonika Security (Secolink)."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import callback

from .api import SecolinkAuthError, SecolinkClient, SecolinkError, SecolinkPinError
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
    MIN_SCAN_INTERVAL,
)

_LOGGER = logging.getLogger(__name__)

USER_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_BI): str,
        vol.Required(CONF_PIN): str,
        vol.Required(CONF_EMAIL): str,
        vol.Required(CONF_PASSWORD): str,
    }
)


async def _validate(data: dict[str, Any], old: Mapping[str, Any] | None = None) -> tuple[dict, str]:
    """Return (key data, title) or raise."""
    old = old or {}
    client = SecolinkClient(
        bi=int(data[CONF_BI]),
        pin=data[CONF_PIN],
        email=data[CONF_EMAIL],
        password=data[CONF_PASSWORD],
        device_token=old.get(CONF_DEVICE_TOKEN),
        app_id=old.get(CONF_APP_ID, 0),
        as_key=old.get(CONF_AS_KEY, ""),
        valid_until=old.get(CONF_VALID_UNTIL, ""),
    )
    await client.async_validate()
    keys = client.key_data
    part = client.names.get("P", {}).get(1, {}).get("name")
    title = f"{part} ({data[CONF_BI]})" if part else f"Secolink {data[CONF_BI]}"
    return {
        CONF_DEVICE_TOKEN: keys["device_token"],
        CONF_APP_ID: keys["app_id"],
        CONF_AS_KEY: keys["as_key"],
        CONF_VALID_UNTIL: keys["valid_until"],
    }, title


def _errors_for(err: Exception) -> dict[str, str]:
    if isinstance(err, SecolinkPinError):
        return {CONF_PIN: "invalid_pin"}
    if isinstance(err, SecolinkAuthError):
        return {"base": "invalid_auth"}
    if isinstance(err, SecolinkError):
        return {"base": "cannot_connect"}
    _LOGGER.exception("Unexpected error")
    return {"base": "unknown"}


class SecolinkConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            user_input[CONF_BI] = user_input[CONF_BI].strip().lstrip("0") or "0"
            if not user_input[CONF_BI].isdigit():
                errors[CONF_BI] = "invalid_bi"
            else:
                await self.async_set_unique_id(user_input[CONF_BI])
                self._abort_if_unique_id_configured()
                try:
                    keys, title = await _validate(user_input)
                except Exception as err:  # noqa: BLE001
                    errors = _errors_for(err)
                else:
                    return self.async_create_entry(title=title, data={**user_input, **keys})
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(USER_SCHEMA, user_input),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        entry = self._get_reauth_entry()
        errors: dict[str, str] = {}
        schema = vol.Schema(
            {
                vol.Required(CONF_PIN): str,
                vol.Required(CONF_EMAIL, default=entry.data.get(CONF_EMAIL, "")): str,
                vol.Required(CONF_PASSWORD): str,
            }
        )
        if user_input is not None:
            data = {**entry.data, **user_input}
            try:
                keys, _ = await _validate(data, entry.data)
            except Exception as err:  # noqa: BLE001
                errors = _errors_for(err)
            else:
                return self.async_update_reload_and_abort(entry, data={**data, **keys})
        return self.async_show_form(step_id="reauth_confirm", data_schema=schema, errors=errors)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return SecolinkOptionsFlow()


class SecolinkOptionsFlow(OptionsFlow):
    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data=user_input)
        opts = self.config_entry.options
        current = opts.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_SCAN_INTERVAL, default=current): vol.All(
                        vol.Coerce(int), vol.Range(min=MIN_SCAN_INTERVAL, max=3600)
                    ),
                    vol.Required(CONF_LIVE_STATUS, default=opts.get(CONF_LIVE_STATUS, True)): bool,
                }
            ),
        )

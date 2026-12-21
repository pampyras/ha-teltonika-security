"""Constants for the Secolink integration."""

from datetime import timedelta

DOMAIN = "teltonika_security"
MANUFACTURER = "Secolink"

CONF_BI = "bi"
CONF_PIN = "pin"
CONF_DEVICE_TOKEN = "device_token"
CONF_APP_ID = "app_id"
CONF_AS_KEY = "as_key"
CONF_VALID_UNTIL = "valid_until"
CONF_SCAN_INTERVAL = "scan_interval"

DEFAULT_SCAN_INTERVAL = 30
MIN_SCAN_INTERVAL = 10
DEFAULT_TIMEOUT = timedelta(seconds=60)

PLATFORMS = ["alarm_control_panel", "binary_sensor", "sensor"]

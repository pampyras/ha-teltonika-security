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
CONF_LIVE_STATUS = "live_status"
CONF_TUNNEL_SN = "tunnel_sn"
CONF_TCP_UUID = "tcp_uuid"
CONF_TCP_USER_ID = "tcp_user_id"
CONF_TCP_ALGO = "tcp_algo"
CONF_TCP_KEY = "tcp_key"
KEY_FIELDS = ("device_token", "app_id", "as_key", "valid_until", "tunnel_sn", "tcp_uuid", "tcp_user_id", "tcp_algo", "tcp_key")

DEFAULT_SCAN_INTERVAL = 30
MIN_SCAN_INTERVAL = 10
DEFAULT_TIMEOUT = timedelta(seconds=60)

PLATFORMS = ["alarm_control_panel", "binary_sensor", "sensor"]

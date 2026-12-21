# Teltonika Security (Secolink) for Home Assistant

Unofficial Home Assistant integration for **Teltonika Security / Secolink** alarm systems
connected to the **alarmserver.net** cloud (the service used by the *Secolink Pro* mobile app).

> ⚠️ Not affiliated with or endorsed by Teltonika / Secolink. The protocol was reverse
> engineered from the mobile app. Use at your own risk.

## Features (v0.2 – read-only)

| Entity | Description |
|---|---|
| `alarm_control_panel` per partition | disarmed / armed away / armed home (Stay) / armed night / armed vacation (Max away) / triggered |
| `binary_sensor` per zone | open / violated; attributes: bypassed, tamper, alarm memory. Device class guessed from the zone name (motion, door, window, smoke, …) |
| `binary_sensor` Online | panel connected to AlarmServer |
| `binary_sensor` Trouble | system / module troubles (tamper, AC loss, low battery, bus fault, AUX) |
| `binary_sensor` Alarm | alarm active |
| `sensor` Last connected / Status updated | timestamps |

Zone, partition and user names are taken from the panel configuration.

Arming / disarming from Home Assistant is **not** supported yet (planned).

## Installation (HACS)

1. HACS → ⋮ → **Custom repositories** → add `https://github.com/pampyras/ha-teltonika-security`,
   category **Integration**.
2. Install **Teltonika Security (Secolink)** and restart Home Assistant.
3. *Settings → Devices & services → Add integration → Teltonika Security (Secolink)*.

[![Open in HACS](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=pampyras&repository=ha-teltonika-security&category=integration)

### Manual
Copy `custom_components/teltonika_security` into your `config/custom_components/` folder and restart.

## Configuration

| Field | Where to find it |
|---|---|
| Object ID (BI) | Secolink Pro app, object list: `BI: …` |
| User PIN | your keypad / app code |
| AlarmServer e-mail / password | your alarmserver.net (Secolink Pro) account |

Options:
* polling interval (default 30 s, minimum 10 s);
* **live status from the panel** (default on). On first use the integration registers on the panel
  as a remote (TCP) user named `HomeAssistant` – the same way the Secolink Pro app does – and then
  reads the status directly from the panel through the AlarmServer tunnel. Turn it off to use only
  the status cached by AlarmServer (zone states may be outdated while disarmed).

## How it works

* TCP connection to `alarmserver.net:10768`.
* One-time key exchange (ECDH P-192) gives an AES-128 key, which is stored in the config entry.
* Each poll: login → last update info (`5E00`) → status; names (`2800`) are re-read when they change.
* Status with *live status* on: tunnel to the panel (`5400`/`5100`, panel command `0301`).
  If the tunnel fails, the cached AlarmServer status (`4A00`) is used and a warning is logged.
  Entities have a `live_status` attribute showing which source was used.

The cloud service must be active for your object (the app shows *"Cloud services required"* otherwise).

## Debugging

```yaml
logger:
  logs:
    custom_components.teltonika_security: debug
```

## Changelog

### 0.2.0
* Live panel status through the AlarmServer tunnel (zones now update while disarmed).
* Registers the panel TCP user `HomeAssistant` automatically; keys are kept in the config entry.
* New option *Live status from the panel*; falls back to the cached status on errors.

### 0.1.0
* First release: partitions, zones, online / trouble / alarm sensors from the AlarmServer cached status.

## License

MIT

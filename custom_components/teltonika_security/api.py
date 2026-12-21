"""Async client for the Secolink AlarmServer (alarmserver.net) cloud protocol.

Protocol reverse engineered from the Secolink Pro Android app (v3.24):
plain TCP to alarmserver.net:10768, "K" packets, AES-128-ECB (enc 5) with a key
obtained via an ECDH P-192 exchange (command 5D00). Read-only: login (3A00),
status (4A00), last-update info (5E00) and object names (2800).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import secrets
import struct
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_LOGGER = logging.getLogger(__name__)

HOST = "alarmserver.net"
PORT = 10768
TIMEOUT = 15

PROTO = 0x4B
VERSION = 0x03
SN_DEFAULT = 2004318071  # 0x77777777
RESERVED_PLAIN = bytes.fromhex("10000000")
ENC_NONE = 0
ENC_AS_KEY = 5

CMD_KEYX = "5D00"
CMD_LOGIN = "3A00"
CMD_STATUS = "4A00"
CMD_UPDATED = "5E00"
CMD_NAMES = "2800"

# raw status TLV tags (4A00 "raw")
RAW_TAGS = {
    0: "partition_status",
    1: "troubles",
    2: "bypassed_zones",
    3: "long_bypassed_zones",
    4: "enabled_pgms",
    5: "modules",
    6: "cp_type",
    7: "pgm_troubles",
    8: "zone_tampers",
    9: "zone_alarm_memory",
    10: "zone_tamper_alarm_memory",
    11: "enabled_timers",
    12: "module_tampers",
    13: "module_bus_faults",
    14: "module_aux_troubles",
    15: "module_long_ac_loss",
    16: "module_low_battery",
    17: "zone_violations",
    18: "partition_change_timestamp",
    19: "partition_change_type",
    20: "partition_change_arg",
}
ZONE_MASKS = (
    "bypassed_zones",
    "long_bypassed_zones",
    "zone_tampers",
    "zone_alarm_memory",
    "zone_tamper_alarm_memory",
    "zone_violations",
)
MODULE_MASKS = (
    "module_tampers",
    "module_bus_faults",
    "module_aux_troubles",
    "module_long_ac_loss",
    "module_low_battery",
)

MODE_DISARMED = "disarmed"
MODE_AWAY = "armed_away"
MODE_MAX_AWAY = "armed_max_away"
MODE_STAY = "armed_stay"
MODE_NIGHT = "armed_night"
PART_MODES = {
    0x00: MODE_DISARMED,
    0x80: MODE_AWAY,
    0x90: MODE_MAX_AWAY,
    0xA0: MODE_STAY,
    0xB0: MODE_NIGHT,
}
PART_ABSENT = 0xF0


class SecolinkError(Exception):
    """Generic communication error."""


class SecolinkAuthError(SecolinkError):
    """Wrong e-mail / password."""


class SecolinkPinError(SecolinkAuthError):
    """Wrong PIN."""


# ------------------------------------------------------------------ crypto helpers
def _aes(key: bytes, data: bytes, encrypt: bool) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    op = cipher.encryptor() if encrypt else cipher.decryptor()
    return op.update(data) + op.finalize()


def _x16_encrypt(data: bytearray, key: bytes) -> bytearray:
    n = len(data)
    for _ in range(n * 8):
        last = n - 1
        k = key[data[last] & 7]
        for i in range(last):
            data[i] ^= k
        carry = data[last] & 1
        for i in range(last, 0, -1):
            data[i] = ((data[i] >> 1) & 0x7F) | ((data[i - 1] << 7) & 0x80)
        data[0] = ((data[0] >> 1) & 0x7F) | ((carry << 7) & 0x80)
    return data


def login_password(bi: int, pin: str) -> str:
    """Encode the PIN with the object id, as the app does (nc.a.j)."""
    if not pin:
        return ""
    b = struct.pack("<I", bi & 0xFFFFFFFF)
    key = b + b
    num = 0
    for i, ch in enumerate(pin[:8]):
        num |= ((ord(ch) - ord("0")) & 15) << (28 - i * 4)
    for i in range(len(pin), 8):
        num |= 15 << (28 - i * 4)
    data = bytearray(struct.pack(">I", num & 0xFFFFFFFF))
    return _x16_encrypt(data, key).hex().upper()


def _static_key(bi: int, pad: int) -> bytes:
    return (
        struct.pack("<I", bi & 0xFFFFFFFF)
        + struct.pack("<I", SN_DEFAULT)
        + bytes(((i * 120) + pad) & 0xFF for i in range(8))
    )


def fake_device_token() -> str:
    """The server only accepts tokens shaped like an FCM registration token."""
    return secrets.token_urlsafe(16)[:22] + ":APA91b" + secrets.token_urlsafe(105)[:134]


# ------------------------------------------------------------------ packets
def build_packet(
    bi: int, cmd: str, data: bytes, seq: int, enc: int, app_id: int, key: bytes
) -> bytes:
    cs = sum(data) & 0xFF
    sn = app_id if enc == ENC_AS_KEY else SN_DEFAULT
    pad = 0 if enc == ENC_NONE else (16 - ((len(data) + 9) % 16)) % 16
    hdr = (
        bytes([PROTO, VERSION])
        + struct.pack("<I", bi & 0xFFFFFFFF)
        + struct.pack("<I", sn & 0xFFFFFFFF)
        + bytes([pad, enc])
        + struct.pack("<I", len(data))
    )
    if enc == ENC_NONE:
        return (
            hdr
            + RESERVED_PLAIN
            + struct.pack("<H", seq & 0xFFFF)
            + bytes([cs])
            + bytes.fromhex(cmd)
            + data
        )
    inner = (
        bytes(4)
        + struct.pack("<H", seq & 0xFFFF)
        + bytes([cs])
        + bytes.fromhex(cmd)
        + data
        + bytes(pad)
    )
    return hdr + _aes(key, inner, True)


def parse_packet(raw: bytes, as_key: bytes) -> tuple[str, bytes]:
    """Return (cmd, data) of a complete packet."""
    pad, enc = raw[10], raw[11]
    length = struct.unpack("<I", raw[12:16])[0]
    bi = struct.unpack("<I", raw[2:6])[0]
    body = raw[16:]
    if enc != ENC_NONE:
        if enc == ENC_AS_KEY:
            if not as_key:
                raise SecolinkError("Encrypted reply but no key")
            key = as_key
        elif enc in (2, 4):
            raise SecolinkError(f"Unsupported encryption {enc}")
        else:
            key = _static_key(bi, pad)
        body = _aes(key, body, False)
    cmd = body[7:9].hex().upper()
    data = body[9 : 9 + length]
    if body[6] != (sum(data) & 0xFF):
        raise SecolinkError("Checksum mismatch (wrong encryption key?)")
    return cmd, data


# ------------------------------------------------------------------ decoding
def parse_tlv(raw: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    i = 0
    while i + 3 <= len(raw):
        ln = raw[i] | (raw[i + 1] << 8)
        if ln == 0:
            break
        out[raw[i + 2]] = raw[i + 3 : i + 2 + ln]
        i += 2 + ln
    return out


def mask_bits(mask: bytes, base: int = 1) -> list[int]:
    return [n + base for n in range(len(mask) * 8) if mask[n // 8] >> (n % 8) & 1]


def parse_names(text: str) -> dict[str, dict[int, dict[str, Any]]]:
    """'Z81Name;P01Name;...' -> {'Z': {1: {...}}, 'P': {...}, ...}."""
    res: dict[str, dict[int, dict[str, Any]]] = {}
    for item in text.split(";"):
        if len(item) < 4 or item[0] not in "ZPMUTO":
            continue
        try:
            key = int(item[1:3], 16)
        except ValueError:
            continue
        idx = key & (0x3F if item[0] == "O" else 0x7F)
        res.setdefault(item[0], {})[idx] = {
            "name": item[3:].strip(),
            "controllable": key > 128,
        }
    return res


@dataclass
class Partition:
    number: int
    mode: str
    keypad_or_tamper_alarm: bool
    keypad_fire_alarm: bool
    raw: int

    @property
    def alarm(self) -> bool:
        return self.keypad_or_tamper_alarm or self.keypad_fire_alarm


@dataclass
class SecolinkStatus:
    online: bool = False
    updated: str | None = None
    last_connected: str | None = None
    sup_alarm: bool = False
    sup_trouble: bool = False
    partitions: dict[int, Partition] = field(default_factory=dict)
    zones: dict[str, list[int]] = field(default_factory=dict)
    modules: dict[str, list[int]] = field(default_factory=dict)
    troubles: str = ""
    pgm_troubles: str = ""
    enabled_pgms: list[int] = field(default_factory=list)
    change_type: str = ""
    change_arg: str = ""
    raw_json: dict[str, Any] = field(default_factory=dict)

    @property
    def any_trouble(self) -> bool:
        return (
            self.sup_trouble
            or any(c != "0" for c in self.troubles)
            or any(self.modules.get(k) for k in MODULE_MASKS)
        )


def decode_status(st: dict[str, Any], updated: dict[str, Any]) -> SecolinkStatus:
    tlv = parse_tlv(bytes.fromhex(st.get("raw", "") or ""))
    s = SecolinkStatus(
        online=bool(updated.get("Online", False)),
        updated=st.get("Updated"),
        last_connected=updated.get("LAST_CONNECTED"),
        sup_alarm=bool(st.get("sup_alarm", False)),
        sup_trouble=bool(st.get("sup_trouble", False)),
        raw_json=st,
    )
    part_bytes = tlv.get(0)
    if part_bytes is None and st.get("parts"):
        part_bytes = bytes.fromhex(st["parts"])
    for i, b in enumerate(part_bytes or b""):
        hi = b & 0xF0
        if hi == PART_ABSENT:
            continue
        s.partitions[i + 1] = Partition(
            number=i + 1,
            mode=PART_MODES.get(hi, f"unknown_{hi:02x}"),
            keypad_or_tamper_alarm=bool(b & 0x0A),
            keypad_fire_alarm=bool(b & 0x05),
            raw=b,
        )
    for tag, val in tlv.items():
        name = RAW_TAGS.get(tag)
        if name in ZONE_MASKS:
            s.zones[name] = mask_bits(val)
        elif name in MODULE_MASKS:
            s.modules[name] = mask_bits(val, 0)
        elif name == "enabled_pgms":
            s.enabled_pgms = mask_bits(val)
        elif name == "troubles":
            s.troubles = val.hex()
        elif name == "pgm_troubles":
            s.pgm_troubles = val.hex()
        elif name == "partition_change_type":
            s.change_type = val.hex()
        elif name == "partition_change_arg":
            s.change_arg = val.hex()
    if "zone_violations" not in s.zones and st.get("z_viol"):
        s.zones["zone_violations"] = mask_bits(bytes.fromhex(st["z_viol"]))
    return s


# ------------------------------------------------------------------ client
class SecolinkClient:
    """One instance per alarm object (BI)."""

    def __init__(
        self,
        bi: int,
        pin: str,
        email: str,
        password: str,
        device_token: str | None = None,
        app_id: int = 0,
        as_key: str = "",
        valid_until: str = "",
        host: str = HOST,
        port: int = PORT,
    ) -> None:
        self.bi = int(bi)
        self.pin = pin
        self.email = email
        self.password = password
        self.device_token = device_token or fake_device_token()
        self.app_id = app_id
        self.as_key = as_key
        self.valid_until = valid_until
        self.host = host
        self.port = port
        self.names: dict[str, dict[int, dict[str, Any]]] = {}
        self._names_stamp: str | None = None
        self._lock = asyncio.Lock()

    # credentials that should be persisted by the caller
    @property
    def key_data(self) -> dict[str, Any]:
        return {
            "device_token": self.device_token,
            "app_id": self.app_id,
            "as_key": self.as_key,
            "valid_until": self.valid_until,
        }

    def _key_valid(self) -> bool:
        if not self.app_id or not self.as_key:
            return False
        if self.valid_until:
            try:
                if datetime.now() >= datetime.strptime(self.valid_until, "%Y-%m-%d %H:%M:%S"):
                    return False
            except ValueError:
                pass
        return True

    async def _open(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), TIMEOUT
            )
        except (OSError, asyncio.TimeoutError) as err:
            raise SecolinkError(f"Cannot connect to {self.host}:{self.port}: {err}") from err

    async def _xfer(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        seq: int,
        cmd: str,
        data: bytes,
        enc: int,
    ) -> tuple[str, bytes]:
        key = bytes.fromhex(self.as_key) if self.as_key else b""
        writer.write(build_packet(self.bi, cmd, data, seq, enc, self.app_id, key))
        await writer.drain()
        try:
            hdr = await asyncio.wait_for(reader.readexactly(25), TIMEOUT)
            if hdr[0] != PROTO:
                raise SecolinkError(f"Bad reply header {hdr.hex()}")
            length = struct.unpack("<I", hdr[12:16])[0]
            if length > 0xFFFFFF:
                raise SecolinkError("Reply too large")
            rest = await asyncio.wait_for(
                reader.readexactly(length + hdr[10]), TIMEOUT
            )
        except asyncio.IncompleteReadError as err:
            raise SecolinkError(f"Connection closed by server (cmd {cmd})") from err
        except asyncio.TimeoutError as err:
            raise SecolinkError(f"Timeout waiting for reply (cmd {cmd})") from err
        return parse_packet(hdr + rest, key)

    async def _key_exchange(self) -> None:
        reader, writer = await self._open()
        try:
            priv = ec.generate_private_key(ec.SECP192R1())
            nums = priv.public_key().public_numbers()
            req: dict[str, Any] = {"deviceToken": self.device_token}
            if self.app_id:
                req["appId"] = self.app_id
            req["pubX"] = f"{nums.x:048X}"
            req["pubY"] = f"{nums.y:048X}"
            _, data = await self._xfer(
                reader, writer, 1, CMD_KEYX,
                json.dumps(req, separators=(",", ":")).encode(), ENC_NONE,
            )
        finally:
            writer.close()
        text = data.decode("utf-8", "replace")
        if text.startswith("ERR"):
            raise SecolinkError(f"Key exchange refused: {text}")
        reply = json.loads(text)
        if "appId" in reply:
            self.app_id = int(reply["appId"])
        if reply.get("appKey"):
            self.as_key = reply["appKey"]
        elif "pubX" in reply and "pubY" in reply:
            peer = ec.EllipticCurvePublicNumbers(
                int(reply["pubX"], 16), int(reply["pubY"], 16), ec.SECP192R1()
            ).public_key()
            secret = priv.exchange(ec.ECDH(), peer)
            if secret[0] == 0:
                raise SecolinkError("Unlucky key exchange, retry")
            self.as_key = secret[2:18].hex().upper()
        else:
            raise SecolinkError(f"Unexpected key exchange reply: {text}")
        self.valid_until = reply.get("validUntil", "")
        _LOGGER.debug("Got AlarmServer key, appId=%s valid until %s", self.app_id, self.valid_until)

    async def _session(self, commands: list[str]) -> dict[str, bytes]:
        """Connect, login and run the given commands; returns {cmd: data}."""
        if not self._key_valid():
            await self._key_exchange()
        reader, writer = await self._open()
        out: dict[str, bytes] = {}
        try:
            seq = 1
            body = json.dumps(
                {
                    "password": login_password(self.bi, self.pin),
                    "deviceToken": self.device_token,
                    "email": self.email,
                    "passHash": hashlib.sha1(self.password.encode()).hexdigest().upper(),
                },
                separators=(",", ":"),
            ).encode()
            _, data = await self._xfer(reader, writer, seq, CMD_LOGIN, body, ENC_AS_KEY)
            text = data.decode("utf-8", "replace")
            if text == "NA":
                raise SecolinkPinError("Wrong PIN")
            if text != "OK":
                raise SecolinkAuthError(f"Login failed: {text}")
            for cmd in commands:
                seq += 1
                _, out[cmd] = await self._xfer(reader, writer, seq, cmd, b"", ENC_AS_KEY)
        finally:
            writer.close()
        return out

    async def _run(self, commands: list[str]) -> dict[str, bytes]:
        async with self._lock:
            try:
                return await self._session(commands)
            except SecolinkAuthError:
                raise
            except SecolinkError as err:
                # key may have been revoked: renew once and retry
                _LOGGER.debug("Retrying with a new key after: %s", err)
                self.as_key = ""
                return await self._session(commands)

    async def async_validate(self) -> None:
        """Used by the config flow: key exchange + login + names."""
        res = await self._run([CMD_NAMES])
        self.names = parse_names(res[CMD_NAMES].decode("utf-8", "replace"))

    async def async_get_status(self) -> SecolinkStatus:
        res = await self._run([CMD_STATUS, CMD_UPDATED])
        st = _json(res[CMD_STATUS])
        upd = _json(res[CMD_UPDATED])
        stamp = upd.get("NAMES_UPDATED")
        if not self.names or (stamp and stamp != self._names_stamp):
            names = await self._run([CMD_NAMES])
            self.names = parse_names(names[CMD_NAMES].decode("utf-8", "replace"))
            self._names_stamp = stamp
        return decode_status(st, upd)


def _json(data: bytes) -> dict[str, Any]:
    text = data.decode("utf-8", "replace")
    try:
        obj = json.loads(text)
    except ValueError as err:
        raise SecolinkError(f"Unexpected reply: {text[:100]}") from err
    if not isinstance(obj, dict):
        raise SecolinkError(f"Unexpected reply: {text[:100]}")
    return obj

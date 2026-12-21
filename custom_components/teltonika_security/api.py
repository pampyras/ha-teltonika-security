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
from datetime import datetime, timezone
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
CMD_REPORTING = "3F00"
CMD_TUNNEL_OPEN = "5400"
CMD_TUNNEL_DATA = "5100"

# tunnel (panel) commands
T_REGISTER = "0601"
T_SEQ = "0C01"
T_STATUS = "0301"
ENC_AES_USER = 2
ENC_X16_USER = 4
PANEL_PIN_KEY = b"65928183"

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


class SecolinkTunnelError(SecolinkError):
    """Error reported by the tunnel / panel."""

    def __init__(self, code: int, msg: str) -> None:
        super().__init__(msg)
        self.code = code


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


def _x16_decrypt(data: bytearray, key: bytes) -> bytearray:
    n = len(data)
    for _ in range(n * 8):
        top = (data[0] >> 7) & 1
        for i in range(n - 1):
            data[i] = ((data[i] << 1) & 0xFE) | ((data[i + 1] >> 7) & 1)
        data[n - 1] = top | ((data[n - 1] << 1) & 0xFE)
        k = key[data[n - 1] & 7]
        for i in range(n - 1):
            data[i] ^= k
    return data


def _x16_blocks(data: bytes, key: bytes, encrypt: bool) -> bytes:
    out = bytearray()
    for i in range(len(data) // 16):
        blk = bytearray(data[i * 16 : (i + 1) * 16])
        out += _x16_encrypt(blk, key) if encrypt else _x16_decrypt(blk, key)
    return bytes(out)


def encode_panel_pin(pin: str) -> bytes:
    """ua.a.c(): PIN BCD + UTC timestamp, X16 with a fixed key."""
    digits = "".join(ch for ch in pin if ch.isdigit())
    p = bytearray(4)
    for i in range(8):
        d = int(digits[i]) if i < len(digits) else 15
        p[i // 2] |= (d << (((i + 1) % 2) * 4)) & 0xFF
    t = datetime.now(timezone.utc)
    v = ((t.year - 2000) << 24) | (t.month << 16) | (t.day << 8) | t.hour
    v |= ((t.minute & 15) << 20) | ((t.minute & 48) << 26)
    v |= ((t.second & 7) << 5) | ((t.second & 56) << 10)
    return bytes(_x16_encrypt(bytearray(p + struct.pack(">I", v & 0xFFFFFFFF)), PANEL_PIN_KEY))


def tlv(tag: int, data: bytes) -> bytes:
    ln = len(data) + 1
    return bytes([ln & 0xFF, ln >> 8, tag]) + data


def tlv_get(data: bytes, tag: int) -> bytes:
    i = 0
    while i + 3 < len(data):
        ln = data[i] | (data[i + 1] << 8)
        if ln <= 0:
            break
        if data[i + 2] == tag:
            return data[i + 3 : i + 2 + ln]
        i += 2 + ln
    return b""


def build_inner(bi: int, cmd: str, data: bytes, seq: int, enc: int, user_id: int, key: bytes) -> bytes:
    """Panel packet encrypted with the TCP user key (enc 2 AES / 4 X16)."""
    cs = sum(data) & 0xFF
    pad = (16 - ((len(data) + 9) % 16)) % 16
    hdr = (
        bytes([PROTO, VERSION])
        + struct.pack("<I", bi & 0xFFFFFFFF)
        + struct.pack("<I", user_id & 0xFFFFFFFF)
        + bytes([pad, enc])
        + struct.pack("<I", len(data))
    )
    inner = bytes(4) + struct.pack("<H", seq & 0xFFFF) + bytes([cs]) + bytes.fromhex(cmd) + data + bytes(pad)
    body = _aes(key, inner, True) if enc == ENC_AES_USER else _x16_blocks(inner, key[:8], True)
    return hdr + body


def parse_inner(raw: bytes, key: bytes) -> tuple[str, bytes]:
    if len(raw) < 25 or raw[0] != PROTO:
        raise SecolinkTunnelError(0, f"Bad tunnel packet {raw[:32].hex()}")
    pad, enc = raw[10], raw[11]
    length = struct.unpack("<I", raw[12:16])[0]
    if enc == ENC_NONE:
        body = raw[16 : 16 + 9 + length]
    else:
        body = raw[16 : 16 + 9 + length + pad]
        if enc == ENC_AES_USER:
            body = _aes(key, body, False)
        elif enc == ENC_X16_USER:
            body = _x16_blocks(body, key[:8], False)
        else:
            body = _aes(_static_key(struct.unpack("<I", raw[2:6])[0], pad), body, False)
    data = body[9 : 9 + length]
    if body[6] != (sum(data) & 0xFF):
        raise SecolinkTunnelError(3, "Tunnel checksum mismatch (panel key?)")
    return body[7:9].hex().upper(), data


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
        out.setdefault(raw[i + 2], raw[i + 3 : i + 2 + ln])  # first wins (tag 5 repeats per module)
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
    live: bool = False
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
        live_status: bool = True,
        panel_user_name: str = "HomeAssistant",
        tunnel_sn: str = "",
        tcp_uuid: str = "",
        tcp_user_id: int = 0,
        tcp_algo: int = ENC_AES_USER,
        tcp_key: str = "",
    ) -> None:
        self.live_status = live_status
        self.panel_user_name = panel_user_name
        self.tunnel_sn = tunnel_sn
        self.tcp_uuid = tcp_uuid
        self.tcp_user_id = tcp_user_id
        self.tcp_algo = tcp_algo
        self.tcp_key = tcp_key
        self.tcp_seq = 0
        self._seq_synced = False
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
            "tunnel_sn": self.tunnel_sn,
            "tcp_uuid": self.tcp_uuid,
            "tcp_user_id": self.tcp_user_id,
            "tcp_algo": self.tcp_algo,
            "tcp_key": self.tcp_key,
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

    # -------------------------------------------------------------- sessions
    async def _login(self) -> _Session:
        if not self._key_valid():
            await self._key_exchange()
        reader, writer = await self._open()
        sess = _Session(self, reader, writer)
        try:
            body = json.dumps(
                {
                    "password": login_password(self.bi, self.pin),
                    "deviceToken": self.device_token,
                    "email": self.email,
                    "passHash": hashlib.sha1(self.password.encode()).hexdigest().upper(),
                },
                separators=(",", ":"),
            ).encode()
            data = await sess.cmd(CMD_LOGIN, body)
        except BaseException:
            sess.close()
            raise
        text = data.decode("utf-8", "replace")
        if text == "NA":
            sess.close()
            raise SecolinkPinError("Wrong PIN")
        if text != "OK":
            sess.close()
            raise SecolinkAuthError(f"Login failed: {text}")
        return sess

    async def _with_session(self, func):
        """Run func(session) with login; renew the AS key once on failure."""
        async with self._lock:
            for attempt in (1, 2):
                try:
                    sess = await self._login()
                except SecolinkAuthError:
                    raise
                except SecolinkError as err:
                    if attempt == 2:
                        raise
                    _LOGGER.debug("Renewing AlarmServer key after: %s", err)
                    self.as_key = ""
                    continue
                try:
                    return await func(sess)
                finally:
                    sess.close()

    # -------------------------------------------------------------- tunnel
    def _tunnel_prefix(self) -> bytes:
        sn = int(self.tunnel_sn or 0)
        return bytes.fromhex(self.tcp_uuid) + struct.pack("<I", sn & 0xFFFFFFFF) + bytes(4)

    async def _tunnel(self, sess: _Session, tcmd: str, data: bytes = b"", register: bool = False) -> bytes:
        """5400 + 5100(inner packet) -> inner reply data."""
        await sess.cmd(CMD_TUNNEL_OPEN)
        key = bytes.fromhex(self.tcp_key) if self.tcp_key else b""
        if register:
            pkt = build_packet(self.bi, tcmd, data, self.tcp_seq, ENC_NONE, 0, b"")
        else:
            pkt = build_inner(self.bi, tcmd, data, self.tcp_seq, self.tcp_algo, self.tcp_user_id, key)
        self.tcp_seq = (self.tcp_seq + 1) & 0xFFFF
        reply = await sess.cmd(CMD_TUNNEL_DATA, self._tunnel_prefix() + pkt)
        _raise_tunnel_error(reply)
        if len(reply) < 41:
            raise SecolinkTunnelError(0, f"Short tunnel reply: {reply[:40]!r}")
        cmd, inner = parse_inner(reply[16:], key)
        _raise_tunnel_error(inner)
        _LOGGER.debug("Tunnel %s -> %s %s", tcmd, cmd, inner.hex())
        return inner

    async def _tunnel_register(self, sess: _Session) -> None:
        priv = ec.generate_private_key(ec.SECP192R1())
        nums = priv.public_key().public_numbers()
        if not self.tcp_uuid:
            self.tcp_uuid = "01" + secrets.token_hex(7).upper()
        payload = (
            tlv(0, bytes.fromhex(self.tcp_uuid))
            + tlv(1, self.panel_user_name.encode("utf-16-be"))
            + tlv(2, nums.x.to_bytes(24, "big"))
            + tlv(3, nums.y.to_bytes(24, "big"))
            + tlv(5, b"\x00")
            + tlv(8, encode_panel_pin(self.pin))
        )
        self.tcp_seq = 0
        data = await self._tunnel(sess, T_REGISTER, payload, register=True)
        uid = tlv_get(data, 4)
        if not uid:
            raise SecolinkTunnelError(0, f"Registration refused: {data.hex()}")
        algo = (tlv_get(data, 7) or bytes([ENC_AES_USER]))[0]
        key = tlv_get(data, 6)
        if not key:
            peer = ec.EllipticCurvePublicNumbers(
                int.from_bytes(tlv_get(data, 2), "big"),
                int.from_bytes(tlv_get(data, 3), "big"),
                ec.SECP192R1(),
            ).public_key()
            secret = priv.exchange(ec.ECDH(), peer)
            if secret[0] == 0:
                raise SecolinkTunnelError(0, "Unlucky panel key exchange, retry")
            key = secret[2:18]
        self.tcp_user_id = int.from_bytes(uid[:4], "little")
        self.tcp_algo = algo
        self.tcp_key = key.hex().upper()
        _LOGGER.info("Registered on the panel as TCP user %s", self.tcp_user_id)

    async def _tunnel_refresh_seq(self, sess: _Session) -> None:
        data = await self._tunnel(sess, T_SEQ)
        seqs = tlv_get(data, 0)
        uid = self.tcp_user_id
        if len(seqs) >= 2 * (uid + 1):
            self.tcp_seq = (seqs[2 * uid] | (seqs[2 * uid + 1] << 8)) + 2
        self._seq_synced = True

    async def _ensure_tunnel(self, sess: _Session) -> None:
        if not self.tunnel_sn:
            rep = _json(await sess.cmd(CMD_REPORTING))
            lan = str(rep.get("TunnelLanSn") or "")
            gsm = str(rep.get("TunnelGsmSn") or "")
            self.tunnel_sn = lan if lan not in ("", "0") else gsm
            if self.tunnel_sn in ("", "0"):
                raise SecolinkTunnelError(0, "Panel has no tunnel (TunnelLanSn/TunnelGsmSn)")
        if not self.tcp_key:
            await self._tunnel_register(sess)
            self._seq_synced = False
        if not self._seq_synced:
            await self._tunnel_refresh_seq(sess)

    async def _live_status(self, sess: _Session) -> bytes:
        """Tunnel 0301 with the recovery steps the app uses."""
        await self._ensure_tunnel(sess)
        try:
            return await self._tunnel(sess, T_STATUS)
        except SecolinkTunnelError as err:
            _LOGGER.debug("Tunnel status failed (%s), resyncing", err)
            if err.code == 3:  # key not accepted -> register again
                self.tcp_key = ""
            self._seq_synced = False
            await self._ensure_tunnel(sess)
            return await self._tunnel(sess, T_STATUS)

    # -------------------------------------------------------------- public API
    async def async_validate(self) -> None:
        """Used by the config flow: key exchange + login + names."""

        async def work(sess: _Session) -> None:
            self.names = parse_names((await sess.cmd(CMD_NAMES)).decode("utf-8", "replace"))

        await self._with_session(work)

    async def async_get_status(self) -> SecolinkStatus:
        async def work(sess: _Session) -> SecolinkStatus:
            upd = _json(await sess.cmd(CMD_UPDATED))
            stamp = upd.get("NAMES_UPDATED")
            if not self.names or (stamp and stamp != self._names_stamp):
                self.names = parse_names((await sess.cmd(CMD_NAMES)).decode("utf-8", "replace"))
                self._names_stamp = stamp
            if self.live_status and upd.get("Online", True):
                try:
                    raw = await self._live_status(sess)
                except SecolinkError as err:
                    _LOGGER.warning("Live panel status failed, using cached status: %s", err)
                else:
                    st = {"raw": raw.hex(), "Updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
                    status = decode_status(st, upd)
                    status.live = True
                    return status
            return decode_status(_json(await sess.cmd(CMD_STATUS)), upd)

        return await self._with_session(work)


class _Session:
    """One logged-in TCP connection."""

    def __init__(self, client: SecolinkClient, reader, writer) -> None:
        self.client = client
        self.reader = reader
        self.writer = writer
        self.seq = 1

    async def cmd(self, cmd: str, data: bytes = b"") -> bytes:
        enc = ENC_AS_KEY
        _, reply = await self.client._xfer(self.reader, self.writer, self.seq, cmd, data, enc)
        self.seq = 1 if self.seq >= 65535 else self.seq + 1
        return reply

    def close(self) -> None:
        self.writer.close()


def _raise_tunnel_error(data: bytes) -> None:
    """fd.h.d(): 'ERR' + 3-byte code, or 'ERR:text'."""
    if data.startswith(b"ERR:"):
        raise SecolinkTunnelError(0, data.decode("utf-8", "replace"))
    if data.startswith(b"ERR") and len(data) >= 6:
        code = (data[3] << 16) | (data[4] << 8) | data[5]
        raise SecolinkTunnelError(code, f"tunnel error {code}")
    if data == b"NA":
        raise SecolinkTunnelError(0, "tunnel NA")


def _json(data: bytes) -> dict[str, Any]:
    text = data.decode("utf-8", "replace")
    try:
        obj = json.loads(text)
    except ValueError as err:
        raise SecolinkError(f"Unexpected reply: {text[:100]}") from err
    if not isinstance(obj, dict):
        raise SecolinkError(f"Unexpected reply: {text[:100]}")
    return obj

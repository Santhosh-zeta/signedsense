"""Encoding and decoding of SignedSense v1 records (see docs/SPEC.md)."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag
from typing import Tuple

MAGIC = b"SS"
VERSION = 1
ALG_ECDSA_P256_SHA256 = 1
DOMAIN = b"SignedSense record v1\x00"

HEADER_LEN = 62
READING_LEN = 8
SIG_LEN = 64
DIGEST_LEN = 32
KEY_ID_LEN = 8
PUBKEY_LEN = 65
MAX_READINGS = 32
MIN_RECORD_LEN = HEADER_LEN + SIG_LEN
MAX_RECORD_LEN = HEADER_LEN + MAX_READINGS * READING_LEN + SIG_LEN

ZERO_DIGEST = bytes(DIGEST_LEN)

_HEADER = struct.Struct(">2sBB8sIIqBB32s")
_READING = struct.Struct(">BBbBi")
assert _HEADER.size == HEADER_LEN
assert _READING.size == READING_LEN

U32_MAX = 0xFFFFFFFF
I32_MIN, I32_MAX = -(2**31), 2**31 - 1
I64_MIN, I64_MAX = -(2**63), 2**63 - 1


class Flags(IntFlag):
    NONE = 0
    TIME_SYNCED = 0x01
    BOOT_START = 0x02
    CHAIN_START = 0x04
    SENSOR_FAULT = 0x08


RESERVED_FLAGS = 0xF0


class Quantity(IntEnum):
    UNSPECIFIED = 0
    TEMPERATURE = 1
    RELATIVE_HUMIDITY = 2
    PRESSURE = 3
    VOLTAGE = 4
    CURRENT = 5
    ILLUMINANCE = 6
    CONTACT = 7
    BATTERY = 8
    CO2 = 9
    PM2_5 = 10
    WATER_LEVEL = 11


UNITS = {
    Quantity.UNSPECIFIED: "",
    Quantity.TEMPERATURE: "°C",
    Quantity.RELATIVE_HUMIDITY: "%",
    Quantity.PRESSURE: "Pa",
    Quantity.VOLTAGE: "V",
    Quantity.CURRENT: "A",
    Quantity.ILLUMINANCE: "lx",
    Quantity.CONTACT: "",
    Quantity.BATTERY: "%",
    Quantity.CO2: "ppm",
    Quantity.PM2_5: "µg/m³",
    Quantity.WATER_LEVEL: "m",
}


class FormatError(ValueError):
    """Raised when bytes are not a well-formed SignedSense v1 record."""


@dataclass(frozen=True)
class Reading:
    channel: int
    quantity: int
    exponent: int
    mantissa: int

    def __post_init__(self) -> None:
        if not 0 <= self.channel <= 255:
            raise ValueError("channel must be 0..255")
        if not 0 <= self.quantity <= 255:
            raise ValueError("quantity must be 0..255")
        if not -128 <= self.exponent <= 127:
            raise ValueError("exponent must be -128..127")
        if not I32_MIN <= self.mantissa <= I32_MAX:
            raise ValueError("mantissa must fit in a signed 32-bit integer")

    @property
    def value(self) -> float:
        """The reading as a float. Use :attr:`decimal` when exactness matters."""
        return self.mantissa * (10.0**self.exponent)

    @property
    def decimal(self) -> str:
        """The exact value as a decimal string, for example ``"4.37"``."""
        from decimal import Decimal

        return format(Decimal(self.mantissa).scaleb(self.exponent), "f")

    @property
    def unit(self) -> str:
        try:
            return UNITS[Quantity(self.quantity)]
        except ValueError:
            return ""

    @classmethod
    def from_value(cls, channel: int, quantity: int, value: float, exponent: int) -> "Reading":
        """Build a reading by rounding ``value`` to ``10**exponent`` steps."""
        mantissa = round(value / (10.0**exponent))
        return cls(channel, int(quantity), exponent, mantissa)


@dataclass(frozen=True)
class Record:
    key_id: bytes
    boot: int
    seq: int
    time_ms: int
    flags: int
    prev: bytes
    readings: Tuple[Reading, ...] = field(default_factory=tuple)
    signature: bytes = bytes(SIG_LEN)
    version: int = VERSION
    alg: int = ALG_ECDSA_P256_SHA256

    def __post_init__(self) -> None:
        if len(self.key_id) != KEY_ID_LEN:
            raise ValueError("key_id must be 8 bytes")
        if len(self.prev) != DIGEST_LEN:
            raise ValueError("prev must be 32 bytes")
        if len(self.signature) != SIG_LEN:
            raise ValueError("signature must be 64 bytes")
        if not 0 <= self.boot <= U32_MAX or not 0 <= self.seq <= U32_MAX:
            raise ValueError("boot and seq must fit in an unsigned 32-bit integer")
        if not I64_MIN <= self.time_ms <= I64_MAX:
            raise ValueError("time_ms must fit in a signed 64-bit integer")
        if not 0 <= self.flags <= 255:
            raise ValueError("flags must be 0..255")
        if len(self.readings) > MAX_READINGS:
            raise ValueError(f"at most {MAX_READINGS} readings per record")
        object.__setattr__(self, "readings", tuple(self.readings))

    # --- encoding -------------------------------------------------------

    def body(self) -> bytes:
        parts = [
            _HEADER.pack(
                MAGIC,
                self.version,
                self.alg,
                self.key_id,
                self.boot,
                self.seq,
                self.time_ms,
                self.flags,
                len(self.readings),
                self.prev,
            )
        ]
        for r in self.readings:
            parts.append(_READING.pack(r.channel, r.quantity, r.exponent, 0, r.mantissa))
        return b"".join(parts)

    def to_bytes(self) -> bytes:
        return self.body() + self.signature

    def digest(self) -> bytes:
        return record_digest(self.body())

    @property
    def position(self) -> Tuple[int, int]:
        return (self.boot, self.seq)


def record_digest(body: bytes) -> bytes:
    """SHA-256 over the domain string and the record body."""
    return hashlib.sha256(DOMAIN + body).digest()


def record_length(count: int) -> int:
    return HEADER_LEN + count * READING_LEN + SIG_LEN


def decode(data: bytes) -> Record:
    """Parse one record. The whole of ``data`` must be exactly one record.

    Raises :class:`FormatError` for anything that is not a canonical v1 record:
    a verifier must never accept two different byte strings for the same record.
    """
    if len(data) < MIN_RECORD_LEN:
        raise FormatError(f"record too short ({len(data)} bytes)")
    (magic, version, alg, key_id, boot, seq, time_ms, flags, count, prev) = _HEADER.unpack_from(data, 0)
    if magic != MAGIC:
        raise FormatError("bad magic")
    if version != VERSION:
        raise FormatError(f"unsupported version {version}")
    if count > MAX_READINGS:
        raise FormatError(f"too many readings ({count})")
    expected = record_length(count)
    if len(data) != expected:
        raise FormatError(f"length {len(data)} does not match {count} readings (expected {expected})")
    if flags & RESERVED_FLAGS:
        raise FormatError("reserved flag bits set")
    readings = []
    off = HEADER_LEN
    for _ in range(count):
        channel, quantity, exponent, reserved, mantissa = _READING.unpack_from(data, off)
        if reserved != 0:
            raise FormatError("reserved reading byte is not zero")
        readings.append(Reading(channel, quantity, exponent, mantissa))
        off += READING_LEN
    if bool(flags & Flags.BOOT_START) != (seq == 0):
        raise FormatError("BOOT_START must be set exactly when seq is 0")
    if flags & Flags.CHAIN_START and prev != ZERO_DIGEST:
        raise FormatError("CHAIN_START record must have an all-zero prev")
    if not flags & Flags.CHAIN_START and prev == ZERO_DIGEST:
        raise FormatError("all-zero prev without CHAIN_START")
    if boot == 0:
        raise FormatError("boot counter starts at 1")
    signature = bytes(data[off : off + SIG_LEN])
    return Record(
        key_id=bytes(key_id),
        boot=boot,
        seq=seq,
        time_ms=time_ms,
        flags=flags,
        prev=bytes(prev),
        readings=tuple(readings),
        signature=signature,
        version=version,
        alg=alg,
    )


def peek_length(data: bytes, offset: int = 0) -> int:
    """Length of the record starting at ``offset`` in a binary stream."""
    if len(data) - offset < HEADER_LEN:
        raise FormatError("truncated record header")
    count = data[offset + 29]
    if count > MAX_READINGS:
        raise FormatError(f"too many readings ({count})")
    return record_length(count)

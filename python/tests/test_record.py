from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from signedsense.record import (
    DOMAIN,
    MAX_READINGS,
    ZERO_DIGEST,
    Flags,
    FormatError,
    Quantity,
    Reading,
    Record,
    decode,
    record_digest,
    record_length,
)

KID = bytes(range(8))
PREV = bytes([0xAB]) * 32


def rec(**kw):  # type: ignore[no-untyped-def]
    base = dict(key_id=KID, boot=1, seq=1, time_ms=1000, flags=0, prev=PREV, readings=(), signature=bytes(64))
    base.update(kw)
    return Record(**base)


def test_layout_is_exact():
    r = rec(readings=(Reading(3, Quantity.TEMPERATURE, -2, 437),))
    b = r.to_bytes()
    assert len(b) == record_length(1) == 134
    assert b[:4] == b"SS\x01\x01"
    assert b[4:12] == KID
    assert b[12:16] == (1).to_bytes(4, "big")
    assert b[16:20] == (1).to_bytes(4, "big")
    assert b[20:28] == (1000).to_bytes(8, "big", signed=True)
    assert b[28] == 0 and b[29] == 1
    assert b[30:62] == PREV
    assert b[62:70] == bytes([3, 1, 0xFE, 0]) + (437).to_bytes(4, "big", signed=True)


def test_digest_uses_domain():
    r = rec()
    assert r.digest() == record_digest(r.body())
    import hashlib

    assert r.digest() == hashlib.sha256(DOMAIN + r.body()).digest()
    assert len(DOMAIN) == 22


def test_round_trip_with_readings():
    readings = tuple(Reading(i, i % 12, -(i % 4), (-1) ** i * i * 1000) for i in range(MAX_READINGS))
    r = rec(readings=readings, signature=bytes(range(64)))
    assert decode(r.to_bytes()) == r


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda b: b"XS" + b[2:], "magic"),
        (lambda b: b[:2] + b"\x02" + b[3:], "version"),
        (lambda b: b[:-1], "length"),
        (lambda b: b + b"\x00", "length"),
        (lambda b: b[:28] + b"\x10" + b[29:], "reserved flag"),
        (lambda b: b[:29] + b"\x21" + b[30:], "too many"),
    ],
)
def test_rejects_malformed(mutate, message):
    b = rec(readings=(Reading(0, 1, 0, 1),)).to_bytes()
    with pytest.raises(FormatError, match=message):
        decode(mutate(b))


def test_rejects_nonzero_reading_reserved_byte():
    b = bytearray(rec(readings=(Reading(0, 1, 0, 1),)).to_bytes())
    b[65] = 1
    with pytest.raises(FormatError, match="reserved reading"):
        decode(bytes(b))


def test_boot_start_rule():
    with pytest.raises(FormatError, match="BOOT_START"):
        decode(rec(seq=0, flags=0).to_bytes())
    with pytest.raises(FormatError, match="BOOT_START"):
        decode(rec(seq=3, flags=Flags.BOOT_START).to_bytes())
    decode(rec(seq=0, flags=Flags.BOOT_START).to_bytes())


def test_chain_start_rule():
    with pytest.raises(FormatError, match="CHAIN_START"):
        decode(rec(flags=Flags.CHAIN_START).to_bytes())
    with pytest.raises(FormatError, match="all-zero prev"):
        decode(rec(prev=ZERO_DIGEST).to_bytes())
    decode(rec(seq=0, flags=Flags.CHAIN_START | Flags.BOOT_START, prev=ZERO_DIGEST).to_bytes())


def test_boot_zero_rejected():
    with pytest.raises(FormatError, match="boot"):
        decode(rec(boot=0).to_bytes())


def test_reading_values():
    r = Reading(0, Quantity.TEMPERATURE, -2, 437)
    assert r.decimal == "4.37"
    assert r.value == pytest.approx(4.37)
    assert r.unit == "°C"
    assert Reading(0, 200, 3, -2).decimal == "-2000"
    assert Reading.from_value(0, 1, -0.05, -2).mantissa == -5


@pytest.mark.parametrize("bad", [dict(channel=256), dict(exponent=128), dict(mantissa=2**31)])
def test_reading_bounds(bad):
    args = dict(channel=0, quantity=1, exponent=0, mantissa=0)
    args.update(bad)
    with pytest.raises(ValueError):
        Reading(**args)


readings_st = st.lists(
    st.builds(
        Reading,
        st.integers(0, 255),
        st.integers(0, 255),
        st.integers(-128, 127),
        st.integers(-(2**31), 2**31 - 1),
    ),
    max_size=MAX_READINGS,
)


@given(
    boot=st.integers(1, 2**32 - 1),
    seq=st.integers(1, 2**32 - 1),
    time_ms=st.integers(-(2**63), 2**63 - 1),
    flags=st.sampled_from([0, 1, 8, 9]),
    readings=readings_st,
    prev=st.binary(min_size=32, max_size=32).filter(lambda p: p != ZERO_DIGEST),
    sig=st.binary(min_size=64, max_size=64),
)
def test_round_trip_property(boot, seq, time_ms, flags, readings, prev, sig):
    r = Record(KID, boot, seq, time_ms, flags, prev, tuple(readings), sig)
    assert decode(r.to_bytes()) == r


@given(st.binary(max_size=400))
def test_decode_never_crashes(data):
    try:
        r = decode(data)
    except FormatError:
        return
    assert r.to_bytes() == data  # anything accepted is canonical

"""The shared test vectors in spec/test-vectors must hold for this implementation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from signedsense import Keyring, PinnedKey, Reading, Record, decode, verify
from signedsense.keys import key_id_of, verify_digest
from signedsense.logio import encode_line, read_text

VECTORS = Path(__file__).resolve().parents[2] / "spec" / "test-vectors" / "vectors.json"
DOC = json.loads(VECTORS.read_text())
PUB = bytes.fromhex(DOC["key"]["public_key"])


def test_key_id():
    assert key_id_of(PUB).hex() == DOC["key"]["key_id"]


@pytest.mark.parametrize("v", DOC["records"], ids=lambda v: v["name"])
def test_record_vector(v):
    f = v["fields"]
    rec = Record(
        key_id=bytes.fromhex(f["key_id"]),
        boot=f["boot"],
        seq=f["seq"],
        time_ms=f["time_ms"],
        flags=f["flags"],
        prev=bytes.fromhex(f["prev"]),
        readings=tuple(Reading(**r) for r in f["readings"]),
    )
    assert rec.body().hex() == v["body"]
    assert rec.digest().hex() == v["digest"]
    raw = bytes.fromhex(v["record"])
    parsed = decode(raw)
    assert parsed.body() == rec.body()
    assert verify_digest(PUB, parsed.digest(), parsed.signature)
    assert encode_line(raw) == v["line"]


@pytest.mark.parametrize("lg", DOC["logs"], ids=lambda lg: lg["name"])
def test_log_vector(lg):
    ring = Keyring([PinnedKey(PUB, "test device")])
    rep = verify(read_text("\n".join(lg["lines"])), ring, [bytes.fromhex(h) for h in lg["expect_heads"]])
    assert rep.passed == lg["passed"]
    assert rep.codes() == lg["codes"]

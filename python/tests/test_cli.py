from __future__ import annotations

import base64
import csv
import json
from pathlib import Path

import pytest

from signedsense.cli import main
from signedsense.keys import KeyMaterialError, Keyring, PinnedKey, SoftwareSigner, parse_public_key
from signedsense.logio import LINE_PREFIX


@pytest.fixture()
def setup(tmp_path: Path):
    key = tmp_path / "device.pem"
    assert main(["keygen", "-o", str(key)]) == 0
    log = tmp_path / "box.sslog"
    assert main(["simulate", "--key", str(key), "--profile", "excursion", "--hours", "24", "-o", str(log)]) == 0
    ring = tmp_path / "keyring.json"
    assert main(["keys", "add", str(log), "--label", "Fridge 2", "-k", str(ring)]) == 0
    return tmp_path, key, log, ring


def test_full_flow(setup, capsys):
    tmp, _key, log, ring = setup
    assert main(["verify", str(log), "-k", str(ring), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "PASS" in out and "Fridge 2: 289 verified record(s)" in out

    csv_path = tmp / "box.csv"
    assert main(["export", str(log), "-k", str(ring), "-o", str(csv_path)]) == 0
    rows = list(csv.reader(csv_path.open()))
    assert rows[0] == ["timestamp", "temperature_celsius"]
    assert len(rows) == 290
    assert rows[1][0] == "2025-12-01T00:00:00+00:00"
    assert max(float(r[1]) for r in rows[1:]) > 20  # the excursion is there


def test_tampered_log_fails_and_export_refuses(setup, capsys):
    tmp, _key, log, ring = setup
    lines = log.read_text().splitlines()
    # Remove three records in the middle of the excursion.
    tampered = tmp / "tampered.sslog"
    tampered.write_text("\n".join(lines[:150] + lines[153:]) + "\n")
    assert main(["verify", str(tampered), "-k", str(ring), "--no-color"]) == 1
    assert "3 record(s) of 'Fridge 2' are missing" in capsys.readouterr().out
    out_csv = tmp / "t.csv"
    assert main(["export", str(tampered), "-k", str(ring), "-o", str(out_csv)]) == 1
    assert not out_csv.exists()
    assert main(["export", str(tampered), "-k", str(ring), "-o", str(out_csv), "--allow-gaps"]) == 0
    assert "missing" in capsys.readouterr().err


def test_edited_value_fails(setup, capsys):
    tmp, _key, log, ring = setup
    from signedsense.logio import encode_line, read_file
    from signedsense.record import Reading

    entries = read_file(log)
    import dataclasses

    r = entries[150].record
    assert r is not None
    edited = dataclasses.replace(r, readings=(Reading(0, 1, -2, 500),) + r.readings[1:])
    lines = log.read_text().splitlines()
    lines[151] = encode_line(edited)  # line 0 is the key line
    bad = tmp / "edited.sslog"
    bad.write_text("\n".join(lines) + "\n")
    assert main(["verify", str(bad), "-k", str(ring), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert {"bad_signature", "missing_records"} <= {f["code"] for f in report["findings"]}


def test_expect_head(setup, capsys):
    _tmp, _key, log, ring = setup
    assert main(["verify", str(log), "-k", str(ring), "--json"]) == 0
    head = json.loads(capsys.readouterr().out)["devices"][0]["last_digest"]
    assert main(["verify", str(log), "-k", str(ring), "--expect-head", head]) == 0
    assert main(["verify", str(log), "-k", str(ring), "--expect-head", "00" * 32]) == 1
    assert main(["verify", str(log), "-k", str(ring), "--expect-head", "abc"]) == 2


def test_no_trust_is_usage_error(setup, capsys):
    _tmp, _key, log, _ring = setup
    assert main(["verify", str(log)]) == 2
    assert "no trusted keys" in capsys.readouterr().err


def test_pubkey_flag(setup, tmp_path):
    _tmp, key, log, _ring = setup
    signer = SoftwareSigner.from_pem(key.read_bytes())
    pub = tmp_path / "fridge.pub"
    pub.write_text(base64.b64encode(signer.public_key).decode())
    assert main(["verify", str(log), "--pubkey", str(pub)]) == 0


def test_keys_fingerprint_check(setup, tmp_path, capsys):
    _tmp, key, log, _ring = setup
    ring = tmp_path / "r.json"
    assert main(["keys", "add", str(log), "-k", str(ring), "--fingerprint", "deadbeef"]) == 2
    assert not ring.exists()
    fp = SoftwareSigner.from_pem(key.read_bytes()).public_key
    import hashlib

    good = hashlib.sha256(fp).hexdigest()[:16]
    assert main(["keys", "add", str(log), "-k", str(ring), "--fingerprint", good, "-l", "X"]) == 0
    assert main(["keys", "list", "-k", str(ring)]) == 0
    assert "X" in capsys.readouterr().out


def test_inspect(setup, capsys):
    _tmp, _key, log, ring = setup
    assert main(["inspect", str(log), "-k", str(ring)]) == 0
    out = capsys.readouterr().out
    assert "Fridge 2 1.0" in out and "temperature=" in out


def test_readings_export(setup):
    tmp, _key, log, ring = setup
    out = tmp / "all.csv"
    assert main(["export", str(log), "-k", str(ring), "--format", "readings", "-o", str(out)]) == 0
    rows = list(csv.DictReader(out.open()))
    assert {r["quantity"] for r in rows} == {"temperature", "contact"}


def test_keygen_refuses_overwrite(tmp_path):
    k = tmp_path / "k.pem"
    assert main(["keygen", "-o", str(k)]) == 0
    assert main(["keygen", "-o", str(k)]) == 2
    assert oct(k.stat().st_mode & 0o777) == "0o600"


def test_keyring_rejects_conflicting_id_and_bad_files(tmp_path):
    a = SoftwareSigner.generate()
    ring = Keyring([PinnedKey(a.public_key, "a")])
    assert ring.add(PinnedKey(a.public_key, "again")) is False
    text = ring.to_json().replace(a.public_key.hex()[:4], "ffff")
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"signedsense_keyring": 1, "keys": [{"public_key": "AAAA"}]}))
    with pytest.raises(KeyMaterialError):
        Keyring.load(p)
    p.write_text("not json")
    with pytest.raises(KeyMaterialError):
        Keyring.load(p)
    doc = json.loads(ring.to_json())
    doc["keys"][0]["key_id"] = "00" * 8
    p.write_text(json.dumps(doc))
    with pytest.raises(KeyMaterialError, match="does not match"):
        Keyring.load(p)
    assert text  # silence unused


def test_parse_public_key_forms():
    s = SoftwareSigner.generate()
    from cryptography.hazmat.primitives import serialization

    pem = s._key.public_key().public_bytes(  # noqa: SLF001
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert parse_public_key(pem) == s.public_key
    assert parse_public_key(s.public_key.hex()) == s.public_key
    assert parse_public_key("ss1-key:" + base64.b64encode(s.public_key).decode()) == s.public_key
    with pytest.raises(KeyMaterialError):
        parse_public_key(base64.b64encode(b"\x04" + b"\x01" * 64).decode())  # not on the curve


def test_binary_log(setup, tmp_path):
    _tmp, _key, log, ring = setup
    from signedsense.logio import read_file

    raw = b"".join(e.raw for e in read_file(log))
    b = tmp_path / "box.bin"
    b.write_bytes(raw)
    assert main(["verify", str(b), "-k", str(ring)]) == 0
    b.write_bytes(raw[:-10])
    assert main(["verify", str(b), "-k", str(ring)]) == 1


def test_line_prefix_constant():
    assert LINE_PREFIX == "ss1:"

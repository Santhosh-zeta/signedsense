from __future__ import annotations

import dataclasses

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from signedsense import Device, Keyring, MemoryStore, PinnedKey, Quantity, Reading, SoftwareSigner, verify
from signedsense.logio import encode_line, read_text
from signedsense.record import Flags

from .conftest import make_log


def entries(records):
    return read_text("\n".join(encode_line(r) for r in records))


def check(records, keyring, **kw):
    return verify(entries(records), keyring, **kw)


def test_clean_log_passes(log, keyring):
    rep = check(log, keyring)
    assert rep.passed, rep.findings
    assert rep.codes() == []
    dev = next(iter(rep.devices.values()))
    assert len(dev.records) == 10 and dev.gaps == []


def test_order_in_file_does_not_matter(log, keyring):
    assert check(list(reversed(log)), keyring).passed


def test_edited_reading_is_caught(log, keyring):
    r = log[4]
    forged = dataclasses.replace(r, readings=(Reading(0, Quantity.TEMPERATURE, -2, 300),))
    rep = check(log[:4] + [forged] + log[5:], keyring)
    assert "bad_signature" in rep.codes() and not rep.passed
    # The forged record is dropped, which leaves a gap the verifier also reports.
    assert "missing_records" in rep.codes()


def test_deleted_record_is_caught(log, keyring):
    rep = check(log[:3] + log[4:], keyring)
    assert rep.codes() == ["missing_records"]
    gap = next(iter(rep.devices.values())).gaps[0]
    assert gap.missing == 1 and gap.after.seq == 2 and gap.before.seq == 4


def test_unknown_key(log):
    other = Keyring([PinnedKey(SoftwareSigner.generate().public_key, "someone else")])
    rep = check(log, other)
    assert rep.codes() == ["unknown_key"]


def test_record_from_another_device_with_same_id_fails(log, keyring, signer):
    # An attacker signs with their own key but copies the victim's key_id.
    attacker = SoftwareSigner.generate()
    attacker.key_id = signer.key_id  # type: ignore[misc]
    fake = make_log(attacker, 3)
    rep = check(fake, keyring)
    assert rep.codes() == ["bad_signature"]


def test_duplicates_counted_once(log, keyring):
    rep = check(log + log[2:4], keyring)
    assert rep.passed and rep.codes() == ["duplicate"]
    assert len(next(iter(rep.devices.values())).records) == 10


def test_fork_after_state_rollback(signer, keyring):
    store = MemoryStore()
    dev = Device(signer, store)
    dev.boot()
    a = [dev.record([Reading(0, 1, 0, i)], time_ms=1000 + i, time_synced=True) for i in range(3)]
    saved = store.load()
    a += [dev.record([Reading(0, 1, 0, 99)], time_ms=2000, time_synced=True)]
    store.save(saved)  # attacker restores an old flash image
    dev2 = Device(signer, store)
    dev2._state = store.load()
    b = dev2.record([Reading(0, 1, 0, 5)], time_ms=2000, time_synced=True)
    rep = check(a + [b], keyring)
    assert "fork" in rep.codes()


def test_reboots_chain_through(signer, keyring):
    log = make_log(signer, 9, boots=3)
    rep = check(log, keyring)
    assert rep.passed and rep.codes() == []


def test_missing_end_of_boot(signer, keyring):
    log = make_log(signer, 9, boots=3)  # boots 1,2,3 with 3 records each
    rep = check(log[:4] + log[6:], keyring)  # drop last two of boot 2
    assert rep.codes() == ["missing_records"]
    assert next(iter(rep.devices.values())).gaps[0].missing is None


def test_missing_start_of_boot(signer, keyring):
    log = make_log(signer, 9, boots=3)
    rep = check(log[:3] + log[4:], keyring)  # drop first of boot 2
    assert rep.codes() == ["missing_records"]


def test_boots_without_records(signer, keyring):
    store = MemoryStore()
    dev = Device(signer, store)
    dev.boot()
    a = dev.record([Reading(0, 1, 0, 1)], time_ms=1, time_synced=True)
    dev.boot()
    dev.boot()
    b = dev.record([Reading(0, 1, 0, 1)], time_ms=2, time_synced=True)
    rep = check([a, b], keyring)
    assert rep.passed and rep.codes() == ["boots_without_records"]


def test_chain_restart_is_an_error(signer, keyring):
    a = make_log(signer, 3)
    b = make_log(signer, 3, start_ms=1_764_547_200_000 + 10 * 60_000)  # fresh state: CHAIN_START again
    b = [dataclasses.replace(r) for r in b]
    rep = check(a + b, keyring)
    # Same (boot, seq) positions with different content: fork, and the restart.
    assert "fork" in rep.codes()


def test_chain_restart_after_wipe(signer, keyring):
    store = MemoryStore()
    dev = Device(signer, store)
    dev.boot()
    a = [dev.record([Reading(0, 1, 0, i)], time_ms=i + 1, time_synced=True) for i in range(2)]
    store.state.head = None  # state partly erased
    dev.boot()
    b = [dev.record([Reading(0, 1, 0, 9)], time_ms=10, time_synced=True)]
    rep = check(a + b, keyring)
    assert rep.codes() == ["chain_restart"]


def test_starts_mid_chain_is_info(log, keyring):
    rep = check(log[3:], keyring)
    assert rep.passed and rep.codes() == ["starts_mid_chain"]


def test_truncation_caught_with_anchor(log, keyring):
    head = log[-1].digest()
    assert check(log, keyring, expect_heads=[head]).passed
    rep = check(log[:-2], keyring, expect_heads=[head])
    assert rep.codes() == ["truncated"]
    # An older anchor is fine: the log continues past it.
    assert check(log, keyring, expect_heads=[log[5].digest()]).passed


def test_time_warnings(signer, keyring):
    dev = Device(signer, MemoryStore())
    dev.boot()
    recs = [
        dev.record([Reading(0, 1, 0, 1)], time_ms=5000),
        dev.record([Reading(0, 1, 0, 1)], time_ms=4000, sensor_fault=True),
    ]
    rep = check(recs, keyring)
    assert rep.passed
    assert set(rep.codes()) == {"time_backwards", "time_not_synced", "sensor_fault"}


def test_malformed_line(keyring, log):
    text = "\n".join(encode_line(r) for r in log) + "\nss1:not-base64!!\nss1:AAAA\n"
    rep = verify(read_text(text), keyring)
    assert rep.codes() == ["malformed"]
    assert len(rep.errors) == 2


def test_noise_lines_ignored(log, keyring):
    text = "I (123) boot: ESP-IDF v6.1\n" + "\n".join(f"[12:00:0{i}] " + encode_line(r) for i, r in enumerate(log))
    assert verify(read_text(text), keyring).passed


def test_signature_malleation_does_not_break_chain(log, keyring):
    from signedsense.keys import P256_N

    r = log[3]
    s = int.from_bytes(r.signature[32:], "big")
    other = dataclasses.replace(r, signature=r.signature[:32] + (P256_N - s).to_bytes(32, "big"))
    rep = check(log[:3] + [other] + log[4:], keyring)
    assert rep.passed


def test_report_json(log, keyring):
    d = check(log[:3] + log[5:], keyring).to_dict()
    assert d["passed"] is False
    assert d["devices"][0]["gaps"][0]["missing"] == 2
    assert d["findings"][0]["code"] == "missing_records"


@settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(data=st.data())
def test_any_single_byte_change_is_detected(data, log, keyring):
    """Flipping any bit of any record must never yield a passing, complete, unchanged-looking log."""
    i = data.draw(st.integers(0, len(log) - 1))
    raw = bytearray(log[i].to_bytes())
    pos = data.draw(st.integers(0, len(raw) - 1))
    bit = data.draw(st.integers(0, 7))
    raw[pos] ^= 1 << bit
    lines = [encode_line(r) for r in log]
    lines[i] = encode_line(bytes(raw))
    rep = verify(read_text("\n".join(lines)), keyring)
    dev = rep.devices.get(log[0].key_id)
    original = [r.to_bytes() for r in log]
    if rep.passed and dev is not None:
        # Only a signature malleation of the same body may pass; content must be identical.
        assert [r.body() for r in dev.records] == [o[:-64] for o in original]
    else:
        assert rep.errors


def test_flags_on_device_records(log):
    assert log[0].flags & Flags.CHAIN_START and log[0].flags & Flags.BOOT_START
    assert not log[1].flags & (Flags.CHAIN_START | Flags.BOOT_START)
    assert all(r.flags & Flags.TIME_SYNCED for r in log)

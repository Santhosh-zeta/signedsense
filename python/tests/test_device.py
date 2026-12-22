from __future__ import annotations

import pytest

from signedsense import ChainState, Device, FileStore, MemoryStore, Reading, verify
from signedsense.device import ChainExhausted
from signedsense.logio import encode_line, read_text
from signedsense.record import U32_MAX, Flags
from signedsense.simulate import fridge_samples, simulate


def test_state_is_saved_before_record_is_returned(signer):
    store = MemoryStore()
    dev = Device(signer, store)
    dev.boot()
    assert store.state == ChainState(1, 0, None)
    r = dev.record([Reading(0, 1, 0, 1)])
    assert store.state == ChainState(1, 1, r.digest())


def test_file_store_survives_restart(signer, keyring, tmp_path):
    path = tmp_path / "chain.json"
    a = Device(signer, FileStore(path))
    a.boot()
    first = [a.record([Reading(0, 1, 0, i)], time_ms=i + 1, time_synced=True) for i in range(3)]
    b = Device(signer, FileStore(path))  # a new process, as after a power cut
    b.boot()
    second = b.record([Reading(0, 1, 0, 9)], time_ms=10, time_synced=True)
    assert second.boot == 2 and second.seq == 0 and second.prev == first[-1].digest()
    assert second.flags & Flags.BOOT_START and not second.flags & Flags.CHAIN_START
    rep = verify(read_text("\n".join(encode_line(r) for r in first + [second])), keyring)
    assert rep.passed and rep.codes() == []


def test_record_needs_boot(signer):
    with pytest.raises(RuntimeError):
        Device(signer, MemoryStore()).record([])


def test_counters_exhausted(signer):
    dev = Device(signer, MemoryStore(ChainState(U32_MAX, 0, None)))
    with pytest.raises(ChainExhausted):
        dev.boot()
    dev = Device(signer, MemoryStore(ChainState(1, 0, None)))
    dev.boot()
    dev._state = ChainState(2, U32_MAX, None)
    with pytest.raises(ChainExhausted):
        dev.record([])


def test_too_many_readings(signer):
    dev = Device(signer, MemoryStore())
    dev.boot()
    with pytest.raises(ValueError):
        dev.record([Reading(0, 1, 0, 0)] * 33)


@pytest.mark.parametrize("profile", ["normal", "excursion", "freeze", "door"])
def test_simulator_profiles(signer, keyring, profile):
    recs = simulate(Device(signer, MemoryStore()), profile=profile, hours=12, interval_s=600, reboot_every=20)
    assert verify(read_text("\n".join(encode_line(r) for r in recs)), keyring).passed
    temps = [s.temperature_c for s in fridge_samples(profile, 0, 600, 12)]
    if profile == "excursion":
        assert max(temps) > 8
    if profile == "freeze":
        assert min(temps) < 0
    if profile == "normal":
        assert min(temps) > 2 and max(temps) < 8


def test_unknown_profile():
    with pytest.raises(ValueError):
        list(fridge_samples("hot", 0, 60, 1))

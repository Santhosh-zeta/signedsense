from __future__ import annotations

from typing import List

import pytest

from signedsense import Device, Keyring, MemoryStore, PinnedKey, Quantity, Reading, Record, SoftwareSigner


@pytest.fixture(scope="session")
def signer() -> SoftwareSigner:
    return SoftwareSigner.generate()


@pytest.fixture()
def keyring(signer: SoftwareSigner) -> Keyring:
    return Keyring([PinnedKey(signer.public_key, "Fridge A")])


def make_log(signer: SoftwareSigner, n: int = 10, boots: int = 1, start_ms: int = 1_764_547_200_000) -> List[Record]:
    dev = Device(signer, MemoryStore())
    out: List[Record] = []
    per_boot = max(1, n // boots)
    i = 0
    for _ in range(boots):
        dev.boot()
        for _ in range(per_boot):
            out.append(
                dev.record(
                    [Reading(0, Quantity.TEMPERATURE, -2, 450 + i)],
                    time_ms=start_ms + i * 60_000,
                    time_synced=True,
                )
            )
            i += 1
    return out


@pytest.fixture()
def log(signer: SoftwareSigner) -> List[Record]:
    return make_log(signer, 10)

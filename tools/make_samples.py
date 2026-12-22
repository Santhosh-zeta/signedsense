#!/usr/bin/env python3
"""Regenerate the sample logs used by the web verifier and the ColdGuard example.

The samples are signed with a published DEMO key; it proves nothing and must
never be used on a device.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from signedsense import Device, Keyring, MemoryStore, PinnedKey, SoftwareSigner
from signedsense.keys import P256_N
from signedsense.logio import encode_line
from signedsense.simulate import simulate

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "web" / "samples"


def main() -> None:
    scalar = int.from_bytes(hashlib.sha256(b"SignedSense demo key - DO NOT USE ON A DEVICE").digest(), "big") % P256_N
    signer = SoftwareSigner(ec.derive_private_key(scalar, ec.SECP256R1()))
    records = simulate(Device(signer, MemoryStore()), profile="excursion", hours=48, interval_s=600, reboot_every=150)
    key_line = "ss1-key:" + base64.b64encode(signer.public_key).decode()
    header = [
        "I (312) coldbox: demo capture from a simulated vaccine fridge",
        key_line,
        "signedsense: device fingerprint " + hashlib.sha256(signer.public_key).hexdigest(),
    ]
    lines = [encode_line(r) for r in records]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "fridge-clean.sslog").write_text("\n".join(header + lines) + "\n")
    # The tampered copy hides the two hottest hours of the power cut, as someone covering up an excursion would.
    temps = [r.readings[0].mantissa for r in records]
    hottest = temps.index(max(temps))
    cut = lines[: hottest - 6] + lines[hottest + 6 :]
    (OUT / "fridge-tampered.sslog").write_text("\n".join(header + cut) + "\n")
    Keyring([PinnedKey(signer.public_key, "Demo fridge (simulated)")]).save(OUT / "demo-keyring.json")
    print(f"wrote {len(records)} records; tampered copy is missing 12 around reading {hottest}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Generate the SignedSense test vectors.

Writes spec/test-vectors/vectors.json and the C header used by the host tests.
The key is a published TEST key: never use it on a device.

    python tools/gen_vectors.py          # regenerate (signatures change; bodies and digests do not)
    python tools/gen_vectors.py --check  # fail if the files on disk are stale
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from signedsense import (
    Keyring,
    PinnedKey,
    Reading,
    SoftwareSigner,
    verify,
)
from signedsense.keys import P256_N, fingerprint_of, verify_digest
from signedsense.logio import encode_line, read_text
from signedsense.record import ZERO_DIGEST, Flags, Record, decode

ROOT = Path(__file__).resolve().parent.parent
JSON_OUT = ROOT / "spec" / "test-vectors" / "vectors.json"
HEADER_OUT = ROOT / "components" / "signedsense" / "host_test" / "vectors_gen.h"


def test_key(label: bytes) -> SoftwareSigner:
    scalar = int.from_bytes(hashlib.sha256(label).digest(), "big") % P256_N
    return SoftwareSigner(ec.derive_private_key(scalar, ec.SECP256R1()))


def record_fields(r: Record) -> dict:
    return {
        "key_id": r.key_id.hex(),
        "boot": r.boot,
        "seq": r.seq,
        "time_ms": r.time_ms,
        "flags": r.flags,
        "prev": r.prev.hex(),
        "readings": [
            {
                "channel": x.channel,
                "quantity": x.quantity,
                "exponent": x.exponent,
                "mantissa": x.mantissa,
            }
            for x in r.readings
        ],
    }


def build(existing: dict | None) -> dict:
    key = test_key(b"SignedSense test key 1 - DO NOT USE ON A DEVICE")
    other = test_key(b"SignedSense test key 2 - DO NOT USE ON A DEVICE")
    old_sigs = {}
    if existing:
        for v in existing.get("records", []):
            old_sigs[v["body"]] = v["record"][-128:]
        for lg in existing.get("logs", []):
            for line in lg["lines"]:
                try:
                    raw = base64.b64decode(line[4:], validate=True)
                    decode(raw)
                except Exception:  # noqa: BLE001,S112 - garbage lines are part of the vectors
                    continue
                old_sigs.setdefault(raw[:-64].hex(), raw[-64:].hex())

    def sign_stable(signer: SoftwareSigner, unsigned: Record) -> Record:
        # Reuse a previous signature over the same body so regenerating is stable.
        body_hex = unsigned.body().hex()
        sig = bytes.fromhex(old_sigs[body_hex]) if body_hex in old_sigs else signer.sign_digest(unsigned.digest())
        if not verify_digest(signer.public_key, unsigned.digest(), sig):
            sig = signer.sign_digest(unsigned.digest())
        return dataclasses.replace(unsigned, signature=sig)

    T0 = 1_764_547_200_000  # 2025-12-01T00:00:00Z

    def chain(signer, boots):  # boots: list of lists of (time_ms, readings, synced)
        out = []
        head = None
        for b, recs in enumerate(boots, start=1):
            for s, (t, readings, synced) in enumerate(recs):
                flags = 0
                if synced:
                    flags |= Flags.TIME_SYNCED
                if s == 0:
                    flags |= Flags.BOOT_START
                if head is None:
                    flags |= Flags.CHAIN_START
                u = Record(
                    signer.key_id,
                    b,
                    s,
                    t,
                    int(flags),
                    head or ZERO_DIGEST,
                    tuple(readings),
                )
                r = sign_stable(signer, u)
                head = r.digest()
                out.append(r)
        return out

    def temp(c: int) -> list:
        return [Reading(0, 1, -2, c)]

    main_chain = chain(
        key,
        [
            [(T0 + i * 300_000, temp(450 + i), True) for i in range(5)],
            [(T0 + (5 + i) * 300_000, temp(470 + i), True) for i in range(3)],
        ],
    )

    vectors = []
    named = [
        (
            "genesis",
            main_chain[0],
            "first record of a new device: CHAIN_START, BOOT_START, zero prev",
        ),
        ("second", main_chain[1], "second record, linked to the first"),
        (
            "new_boot",
            main_chain[5],
            "first record after a restart: BOOT_START, chained to the last record of boot 1",
        ),
    ]
    rich_u = Record(
        key.key_id,
        7,
        42,
        -1,
        int(Flags.SENSOR_FAULT),
        bytes(range(32)),
        (
            Reading(0, 1, -3, -18250),
            Reading(1, 2, -1, 655),
            Reading(2, 3, 0, 101325),
            Reading(3, 7, 0, 1),
            Reading(255, 200, 127, -(2**31)),
            Reading(4, 0, -128, 2**31 - 1),
        ),
    )
    named.append(
        (
            "edge_values",
            sign_stable(key, rich_u),
            "extreme field values, unsynced, sensor fault",
        )
    )
    for name, r, note in named:
        vectors.append(
            {
                "name": name,
                "note": note,
                "fields": record_fields(r),
                "body": r.body().hex(),
                "digest": r.digest().hex(),
                "record": r.to_bytes().hex(),
                "line": encode_line(r),
            }
        )

    lines = [encode_line(r) for r in main_chain]
    forged = dataclasses.replace(main_chain[2], readings=tuple(temp(300)))
    other_chain = chain(other, [[(T0, temp(1), True)]])
    logs = [
        ("clean", lines, [], []),
        ("clean_reversed", list(reversed(lines)), [], []),
        (
            "edited_reading",
            lines[:2] + [encode_line(forged)] + lines[3:],
            [],
            ["bad_signature", "missing_records"],
        ),
        ("deleted_record", lines[:2] + lines[3:], [], ["missing_records"]),
        ("deleted_end_of_boot", lines[:4] + lines[5:], [], ["missing_records"]),
        ("deleted_start_of_boot", lines[:5] + lines[6:], [], ["missing_records"]),
        ("cut_off_end", lines[:6], [main_chain[-1].digest().hex()], ["truncated"]),
        ("duplicate", lines + lines[1:2], [], ["duplicate"]),
        ("starts_mid_chain", lines[3:], [], ["starts_mid_chain"]),
        ("unknown_device", lines + [encode_line(other_chain[0])], [], ["unknown_key"]),
        ("garbage_line", lines + ["ss1:%%%"], [], ["malformed"]),
    ]
    ring = Keyring([PinnedKey(key.public_key, "test device")])
    log_vectors = []
    for name, ls, heads, codes in logs:
        rep = verify(read_text("\n".join(ls)), ring, [bytes.fromhex(h) for h in heads])
        assert sorted(rep.codes()) == sorted(codes), (name, rep.codes())
        log_vectors.append(
            {
                "name": name,
                "lines": ls,
                "expect_heads": heads,
                "passed": rep.passed,
                "codes": sorted(codes),
            }
        )

    return {
        "format": "SignedSense test vectors",
        "spec_version": 1,
        "warning": "The private key below is public. Never use it on a device.",
        "domain": base64.b16encode(b"SignedSense record v1\x00").decode().lower(),
        "key": {
            "private_scalar": format(key._key.private_numbers().private_value, "064x"),
            "public_key": key.public_key.hex(),
            "key_id": key.key_id.hex(),
            "fingerprint": fingerprint_of(key.public_key),
        },
        "records": vectors,
        "logs": log_vectors,
    }


def c_header(doc: dict) -> str:
    out = [
        "/* Generated by tools/gen_vectors.py from spec/test-vectors/vectors.json. Do not edit. */",
        "#pragma once",
        "#include <stdint.h>",
        '#include "signedsense/ss_record.h"',
        "",
        f'#define SSV_PUBKEY_HEX "{doc["key"]["public_key"]}"',
        f'#define SSV_KEY_ID_HEX "{doc["key"]["key_id"]}"',
        f'#define SSV_PRIVATE_SCALAR_HEX "{doc["key"]["private_scalar"]}"',
        "",
        "typedef struct {",
        "    const char *name;",
        "    ss_record_t rec;",
        "    const char *body_hex;",
        "    const char *digest_hex;",
        "    const char *record_hex;",
        "    const char *line;",
        "} ssv_vector_t;",
        "",
        "static const ssv_vector_t SSV_VECTORS[] = {",
    ]
    for v in doc["records"]:
        f = v["fields"]

        def hexarr(h: str) -> str:
            return "{" + ", ".join(f"0x{h[i : i + 2]}" for i in range(0, len(h), 2)) + "}"

        rd = ", ".join(
            f"{{{x['channel']}, {x['quantity']}, {x['exponent']}, {'INT32_MIN' if x['mantissa'] == -(2**31) else str(x['mantissa']) + 'L'}}}"
            for x in f["readings"]
        )
        out.append(
            f'    {{"{v["name"]}", {{{hexarr(f["key_id"])}, {f["boot"]}u, {f["seq"]}u, {f["time_ms"]}LL, '
            f"{f['flags']}u, {len(f['readings'])}u, {hexarr(f['prev'])}, {{{rd}}}}},\n"
            f'     "{v["body"]}",\n     "{v["digest"]}",\n     "{v["record"]}",\n     "{v["line"]}"}},'
        )
    out += [
        "};",
        "",
        "#define SSV_VECTOR_COUNT (sizeof(SSV_VECTORS) / sizeof(SSV_VECTORS[0]))",
        "",
    ]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    existing = json.loads(JSON_OUT.read_text()) if JSON_OUT.exists() else None
    doc = build(existing)
    js = json.dumps(doc, indent=2) + "\n"
    hdr = c_header(doc)
    if args.check:
        stale = []
        if not JSON_OUT.exists() or JSON_OUT.read_text() != js:
            stale.append(str(JSON_OUT))
        if not HEADER_OUT.exists() or HEADER_OUT.read_text() != hdr:
            stale.append(str(HEADER_OUT))
        if stale:
            print(
                "stale test vectors: " + ", ".join(stale) + "\nrun: python tools/gen_vectors.py",
                file=sys.stderr,
            )
            return 1
        return 0
    JSON_OUT.parent.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(js)
    HEADER_OUT.parent.mkdir(parents=True, exist_ok=True)
    HEADER_OUT.write_text(hdr)
    for v in doc["records"]:
        decode(bytes.fromhex(v["record"]))
    print(f"wrote {JSON_OUT.relative_to(ROOT)} and {HEADER_OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

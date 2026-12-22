# SignedSense record format, version 1

Status: draft 1 (December 2026). The format is versioned, so a later version can change any of this without breaking old logs.

SignedSense makes every sensor reading tamper-evident. The device signs each record with a key that never leaves it, and links each record to the one before it. Anyone holding the device's public key can then check that a log is authentic, complete and in order, without trusting the server, the gateway or the person who hands the log over.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

A device produces a sequence of **records**. Each record holds up to 32 sensor **readings**, a counter, the device time, the hash of the previous record, and an ECDSA signature.

```
   record 0              record 1              record 2
+---------------+     +---------------+     +---------------+
| boot 1, seq 0 |     | boot 1, seq 1 |     | boot 1, seq 2 |
| prev = zeros  |<----| prev = H(r0)  |<----| prev = H(r1)  |
| readings      |     | readings      |     | readings      |
| signature     |     | signature     |     | signature     |
+---------------+     +---------------+     +---------------+
```

Changing a reading breaks the signature. Deleting, reordering or inserting a record breaks the chain or leaves a gap in the counters. Both show up in verification.

## 2. Byte layout

All integers are big-endian. Signed integers are two's complement.

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 2 | `magic` | `0x53 0x53` (ASCII `SS`) |
| 2 | 1 | `version` | `0x01` |
| 3 | 1 | `alg` | `0x01` = ECDSA over P-256 with SHA-256 |
| 4 | 8 | `key_id` | first 8 bytes of SHA-256 of the 65-byte public key (section 4) |
| 12 | 4 | `boot` | boot counter, unsigned, starts at 1 |
| 16 | 4 | `seq` | record counter within this boot, unsigned, starts at 0 |
| 20 | 8 | `time_ms` | device clock in milliseconds since 1970-01-01T00:00:00Z, signed; `0` means unknown |
| 28 | 1 | `flags` | bit field (section 2.2) |
| 29 | 1 | `count` | number of readings, 0 to 32 |
| 30 | 32 | `prev` | digest of the previous record (section 3), or 32 zero bytes when `CHAIN_START` is set |
| 62 | 8 × `count` | `readings` | section 2.1 |
| 62 + 8 × `count` | 64 | `signature` | ECDSA signature as `r` then `s`, each 32 bytes, big-endian |

The **body** is every byte before `signature`. A record is exactly `126 + 8 × count` bytes long, so the largest record is 382 bytes.

### 2.1 Readings

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 1 | `channel` | which sensor on the device, 0 to 255 |
| 1 | 1 | `quantity` | what is measured (table below) |
| 2 | 1 | `exponent` | signed decimal exponent |
| 3 | 1 | `reserved` | MUST be `0x00` |
| 4 | 4 | `mantissa` | signed integer |

The value is `mantissa × 10^exponent` in the quantity's unit. A fridge reading of 4.37 °C is quantity 1, mantissa 437, exponent −2. Integers keep the encoding exact and identical on every platform, which floating point would not.

| Code | Quantity | Unit |
|---:|---|---|
| 0 | unspecified | none |
| 1 | temperature | degree Celsius |
| 2 | relative humidity | percent |
| 3 | pressure | pascal |
| 4 | voltage | volt |
| 5 | current | ampere |
| 6 | illuminance | lux |
| 7 | contact state (door, lid) | 1 = open, 0 = closed |
| 8 | battery level | percent |
| 9 | carbon dioxide | parts per million |
| 10 | PM2.5 | microgram per cubic metre |
| 11 | water level | metre |
| 12 to 127 | reserved for this specification | |
| 128 to 255 | vendor-defined | |

Verifiers MUST accept any quantity code; codes they do not know are shown as raw numbers.

### 2.2 Flags

| Bit | Name | Meaning |
|---:|---|---|
| 0 | `TIME_SYNCED` | the device clock was set from a trusted source (NTP, GNSS, a battery-backed RTC that was set) during this boot |
| 1 | `BOOT_START` | first record of this boot. MUST be set exactly when `seq` is 0 |
| 2 | `CHAIN_START` | the device had no stored chain (new device, or its state was erased). `prev` MUST be all zero |
| 3 | `SENSOR_FAULT` | at least one sensor failed to read; its reading is left out |
| 4 to 7 | reserved | MUST be 0 |

## 3. Digest and signature

```
DOMAIN = "SignedSense record v1" || 0x00      (22 bytes)
digest = SHA-256(DOMAIN || body)
signature = ECDSA-P256-Sign(private_key, digest)
```

`digest` is the record's identity. The next record's `prev` field holds it.

The chain links digests, not whole records, on purpose. An ECDSA signature can be rewritten into a second valid form (`s` replaced by `n − s`) without the key. Because `prev` covers only the signed body, such a rewrite cannot break or fork the chain.

The domain string keeps a SignedSense signature from ever being valid for another protocol that uses the same key.

Verifiers MUST reject a signature whose `r` or `s` is 0 or not below the group order.

## 4. Keys

* Curve: NIST P-256 (secp256r1).
* The **public key** is the 65-byte uncompressed SEC1 point `0x04 || X || Y`.
* `key_id = SHA-256(public_key)[0..8]`. It is a lookup hint only. Verifiers MUST still check the signature with the pinned key.
* The **fingerprint** shown to people is the full SHA-256 of the public key in hex.

The private key SHOULD live in hardware that cannot export it: a secure element such as the ATECC608, or a chip's own key storage. A key held in ordinary flash is suitable for development only, unless flash encryption protects it.

A verifier MUST NOT trust a public key just because a log or a device announces it. The key is pinned once, out of band, for example by comparing the fingerprint printed on the device label (see [THREAT_MODEL.md](THREAT_MODEL.md)).

## 5. Device behaviour

A device keeps a small persistent **chain state**: `boot`, `next_seq`, `head` (the digest of the last record) and whether `head` is set.

On every boot the device MUST:

1. Load the chain state. If none exists, start with `boot = 0` and no head.
2. Set `boot = boot + 1` and `next_seq = 0`.
3. Save the chain state before producing any record.

For every record the device MUST:

1. Fill the body with the current `boot` and `next_seq`, set `prev` to `head` (or zeros and `CHAIN_START` if there is no head), and set `BOOT_START` when `next_seq` is 0.
2. Compute the digest and the signature.
3. Save the new chain state (`next_seq + 1`, `head = digest`) **before** the record leaves the device.
4. Only then emit the record.

Saving before emitting means a power cut can lose a record but can never reuse a counter. A lost record shows up as an honest gap, never as two different records with the same number.

## 6. Transport

Records are bytes and can be stored or sent in any way. Two encodings are defined.

**Line format.** One record per line: the prefix `ss1:` followed by the standard base64 (RFC 4648, with padding) of the whole record. Lines that do not start with `ss1:` are ignored, so a raw serial capture mixed with other log output can be verified as it is.

A device announces its public key with a line `ss1-key:` followed by the base64 of the 65-byte public key. This line is a convenience for pinning, never a source of trust.

**Binary format.** Records written back to back. Each record's length follows from its `count` byte.

## 7. Verification

A verifier groups records by `key_id`, orders each group by `(boot, seq)`, and reports every finding below. A log **passes** only when it has no error.

| Code | Severity | Raised when |
|---|---|---|
| `malformed` | error | wrong length, magic, version, reserved bits or reserved bytes, or `BOOT_START`/`CHAIN_START` rules broken |
| `unsupported_alg` | error | `alg` is not one this verifier knows |
| `unknown_key` | error | no pinned key has this `key_id` |
| `bad_signature` | error | the signature does not verify with the pinned key |
| `fork` | error | two different records share the same `(boot, seq)` |
| `missing_records` | error | `seq` jumps within a boot, or a new boot's `prev` does not match the last record of the previous boot |
| `chain_broken` | error | consecutive records in a boot whose `prev` does not match |
| `chain_restart` | error | `CHAIN_START` appears after the first record: the device lost or wiped its state |
| `truncated` | error | the last record does not match the head the verifier was told to expect |
| `duplicate` | warning | the same record appears more than once (it is counted once) |
| `time_backwards` | warning | a later record has an earlier time within one boot |
| `time_not_synced` | warning | records without `TIME_SYNCED`; their times rest on the device clock alone |
| `sensor_fault` | warning | records with `SENSOR_FAULT` set |
| `starts_mid_chain` | info | the first record is not a `CHAIN_START`, so earlier history is not in this log |
| `boots_without_records` | info | the boot counter jumps, but the chain is intact: the device restarted without logging |

### 7.1 What a log alone cannot prove

Deleting records from the **end** of a log leaves a shorter log that is still valid. To catch this, the receiver records the newest digest it has seen (for example each time the device uploads) and passes it to the verifier as the expected head. The `truncated` check then fails if anything after it was removed. See [THREAT_MODEL.md](THREAT_MODEL.md) for this and the other limits.

## 8. Test vectors

[`spec/test-vectors/vectors.json`](../spec/test-vectors/vectors.json) holds records with their exact body bytes, digests and signatures, plus logs that have been tampered with and the findings a verifier must report for each. Every implementation in this repository is tested against them.

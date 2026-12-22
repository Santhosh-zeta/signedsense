# Threat model

This page says what SignedSense protects against, what it does not, and what you have to do yourself. If you rely on SignedSense for an audit, read all of it.

## What is protected

A SignedSense log lets anyone holding the device's public key check that:

| Attack | How it is caught |
|---|---|
| Changing a reading, a time or any other field | the record's signature no longer verifies (`bad_signature`) |
| Inventing records | the forger has no device key (`bad_signature`, or `unknown_key` with a key of their own) |
| Deleting records from the middle | the sequence counter jumps, or the next boot does not chain to the last record (`missing_records`) |
| Reordering records | the verifier orders by counter and checks every link |
| Mixing in records from another device | they carry another key id and do not verify against the pinned key |
| Re-sending old records | they are counted once (`duplicate`) |
| Wiping the device state to start a clean history | the new chain starts with `CHAIN_START` after older records (`chain_restart`) |
| Restoring an old flash image to rewrite history | the device signs two different records for the same counter, and both are in circulation (`fork`) |

None of this depends on trusting the network, the gateway, the server, the database or the person who hands the log over. They can all be hostile.

## What is not protected, and what to do about it

**Cutting off the end of a log.** A log whose last records are deleted is still a valid log; nothing inside it is wrong. Receivers must remember the newest digest they have seen (each upload, each audit) and check later logs against it with `--expect-head`. Uploading often keeps the window small.

**A stolen or copied key.** Anyone with the private key can sign anything. This is why the key belongs in a secure element such as the ATECC608, where it is made inside the chip and cannot be read. The software signer keeps the key in flash and is for development only, unless flash encryption, NVS encryption and secure boot are all on. See [HARDWARE.md](HARDWARE.md).

**A compromised device.** Malicious firmware on the device can sign false readings with the real key, and a secure element will happily sign them. Use secure boot so only your firmware runs.

**Lying sensors.** SignedSense proves what the device measured and signed, not what was true in the fridge. A probe taped to an ice pack produces honestly signed, misleading readings. Physical tamper evidence and placement checks are still needed.

**The device clock.** `time_ms` is what the device's clock said. `TIME_SYNCED` tells you the clock was set from a trusted source during that boot, nothing more. For strong time evidence, a receiver can record when it first saw each digest, or a future version can carry signed time from a trusted server.

**Trusting the wrong key.** The verifier trusts whatever key you pin. A key that a log announces about itself is no evidence at all: whoever edited the log could have put in their own key and re-signed everything. Pin a key once, by comparing its fingerprint with the one on the device label, or by provisioning devices yourself and recording their keys. `signedsense keys add --fingerprint` refuses a key that does not match.

**Rolling back the device state without anyone seeing both branches.** A restored flash image makes the device repeat old counters. If only the new branch ever leaves the device, it looks like a log that ends earlier, which is the cut-off-end case above, and `--expect-head` catches it. A secure element's monotonic counter could make this impossible; it is on the roadmap.

**Privacy.** Records are signed, not encrypted. Anyone who sees a log can read it. Encrypt it in transit and at rest if the readings are sensitive.

## Cryptography

* ECDSA over NIST P-256 with SHA-256, as specified in FIPS 186-5. P-256 is what common secure elements and the ESP32's own crypto support.
* Signatures cover `SHA-256("SignedSense record v1\0" || body)`. The domain prefix stops a SignedSense signature from being valid in any other protocol that uses the same key.
* The chain links these digests, not raw records, so the known malleability of ECDSA signatures (`s` replaced by `n - s`) cannot break or fork it.
* The verifier rejects signatures with `r` or `s` out of range and records that are not in their single canonical encoding, so two different byte strings can never pass as the same record.

## Reporting a weakness

Please report security problems privately, as described in [SECURITY.md](../SECURITY.md).

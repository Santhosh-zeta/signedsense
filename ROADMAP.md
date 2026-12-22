# Roadmap

Where SignedSense is going. Items marked **good first issue** are scoped for a new contributor.

## Next (0.2)

* **Test on real boards.** Run both coldbox firmwares on ESP32-S3 and ESP32-C3 boards with an ATECC608 breakout for a week each, and publish the captures as test data.
* **Upload to a receiver.** An optional HTTPS upload from the coldbox example, and a small reference receiver that stores records and keeps the newest digest per device, so truncation is caught without anyone passing `--expect-head` by hand.
* **Rollback-proof boot counter.** Use the ATECC608's monotonic counter for the boot number, so restoring an old flash image cannot rewind the chain.
* **ESP32 on-chip key.** A signer for the ECDSA peripheral with an eFuse key on chips that have one (ESP32-H2, C5, P4), for boards without a secure element.
* **DS18B20 and SHT4x sensors** in the coldbox example. *good first issue*
* **Battery and door channels** in the coldbox example. *good first issue*
* **Publish to PyPI and the ESP-IDF component registry**, with release automation.

## Later

* Signed time from a trusted server, so `time_ms` can carry stronger evidence than the device clock.
* A compact CBOR encoding for LoRaWAN, where every byte counts.
* Verifiers in Go and Rust, tested against the shared vectors. *good first issue*
* Device attestation: proving that a key was made inside a genuine secure element (Trust&GO certificates).
* A ColdGuard input mode that takes a signed log directly and shows that it was verified.
* An outside security review of the specification and the C core.

Ideas and disagreements are welcome as issues.

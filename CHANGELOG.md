# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/); the record format has its own version number in [docs/SPEC.md](docs/SPEC.md).

## 0.1.0 (2026-12-24)

First version.

* Record format v1: ECDSA P-256 signatures over domain-separated SHA-256, a hash chain with boot and sequence counters, and the verifier findings that detect edits, gaps, forks, restarts and a cut-off end.
* Python package and `signedsense` CLI: verify, inspect, export to CSV (refusing failed logs), pin keys by fingerprint, simulate signed fridge logs.
* Portable C99 signing core, ESP-IDF component with NVS state and a software signer, and an ATECC608 signer.
* Coldbox example firmwares for ESP32, ESP32-S3, ESP32-C3 and ESP32-C6.
* Browser verifier with a temperature chart and ColdGuard export.
* Shared test vectors, fuzzing of the C decoder, and CI for every part.
* Contributor guides: support page, full code of conduct, a documentation issue form, triage labels, wider code owners and an editorconfig.

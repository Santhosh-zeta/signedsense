<div align="center">

# SignedSense

**Sensor readings signed on the device, so anyone can prove a log was never edited.**

[![CI](https://github.com/Santhosh-zeta/signedsense/actions/workflows/ci.yml/badge.svg)](https://github.com/Santhosh-zeta/signedsense/actions/workflows/ci.yml)
[![Firmware](https://github.com/Santhosh-zeta/signedsense/actions/workflows/firmware.yml/badge.svg)](https://github.com/Santhosh-zeta/signedsense/actions/workflows/firmware.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-0b5d4b.svg)](LICENSE)
[![CodeQL](https://github.com/Santhosh-zeta/signedsense/actions/workflows/codeql.yml/badge.svg)](https://github.com/Santhosh-zeta/signedsense/actions/workflows/codeql.yml)
[![Good first issues](https://img.shields.io/github/issues/Santhosh-zeta/signedsense/good%20first%20issue?label=good%20first%20issues&color=7057ff)](https://github.com/Santhosh-zeta/signedsense/labels/good%20first%20issue)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-2ea44f.svg)](CONTRIBUTING.md)

[Try the verifier in your browser](https://signedsense.vercel.app) · [Specification](docs/SPEC.md) · [Threat model](docs/THREAT_MODEL.md) · [Hardware](docs/HARDWARE.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## The problem

A vaccine fridge's temperature log decides whether thousands of doses are used or thrown away. So does a pollution reading in a compliance report, a water level in an insurance claim, or a soil-moisture series in a research paper. Today almost all of these are CSV files that anyone along the way can edit, and nobody downstream can tell.

Photos and videos are getting [Content Credentials](https://c2pa.org/). Sensor data has nothing like it.

## How SignedSense works

```mermaid
flowchart LR
    S["Sensor"] --> D["ESP32<br/>key sealed in an ATECC608"]
    D -- "signed, chained records" --> N["Any network, gateway,<br/>server or USB stick"]
    N --> V{"signedsense verify"}
    V -- "pass" --> A["Analysis, e.g. ColdGuard"]
    V -- "fail" --> X["Refused, with the reason"]
```

1. **Signed at the source.** The device signs every record with a private key that never leaves it. The key lives in a secure element, so even someone holding the board cannot copy it.
2. **Chained.** Each record carries a counter and the hash of the record before it. Deleting, reordering or inserting a record breaks the chain in a way the verifier can point to.
3. **Checked by anyone.** The verifier needs only the device's public key, pinned once from the device label. It does not trust the network, the server or whoever hands over the log.

How the chain catches a deleted record:

```mermaid
flowchart LR
    R1["record 41<br/>boot 4, seq 41<br/>4.3 °C<br/>signed"] --> R2["record 42<br/>prev = hash(41)<br/>4.4 °C<br/>signed"]
    R2 --> R3["record 43<br/>prev = hash(42)<br/>9.8 °C<br/>signed"]
    R3 --> R4["record 44<br/>prev = hash(43)<br/>4.5 °C<br/>signed"]
    R3 -. "someone deletes 43<br/>to hide the warm spell" .-> X(("verifier"))
    X --> F["missing_records:<br/>seq jumps from 42 to 44,<br/>and 44 links to a hash<br/>no record in the log has"]
```

A record is 126 bytes plus 8 per reading, small enough for LoRa or a serial line. The full format is in [docs/SPEC.md](docs/SPEC.md).

## What it catches

| Someone... | The verifier says |
|---|---|
| edits a reading or a timestamp | `bad_signature` |
| deletes records from the middle | `missing_records`, with how many and where |
| wipes the device to start a clean history | `chain_restart` |
| restores an old flash image | `fork` |
| cuts off the end of the log | `truncated`, when you pass the last digest you saw with `--expect-head` |
| slips in records from another device | `unknown_key` or `bad_signature` |

What a log cannot prove on its own, and what you need to do about it, is in the [threat model](docs/THREAT_MODEL.md).

## Quick start

### Verify a log

```bash
pip install ./python
signedsense keys add capture.txt --label "PHC fridge 2" --fingerprint 9c41f0 -k keyring.json
signedsense verify capture.txt -k keyring.json
```

```
PHC fridge 2: 288 verified record(s), boot 3.0 to 4.137, 2026-12-01T00:00:00+00:00 to 2026-12-03T00:00:00+00:00
  error missing_records: 12 record(s) of 'PHC fridge 2' are missing between boot 4 record 16 and boot 4 record 29
FAIL: 1 error(s); do not trust this log
```

Or drop the log into the [browser verifier](https://signedsense.vercel.app). It runs entirely on the page; nothing is uploaded.

### Sign on an ESP32

```c
#include "signedsense_atecc608.h"   // key sealed in the secure element
#include "signedsense_esp.h"

ss_logger_t logger;
ss_signer_t signer;
ss_store_t store;
signedsense_atecc608_t atecc;
signedsense_nvs_store_t nvs;
signedsense_atecc608_config_t cfg = SIGNEDSENSE_ATECC608_CONFIG_DEFAULT();

ESP_ERROR_CHECK(signedsense_atecc608_init(&atecc, &signer, &cfg));
ESP_ERROR_CHECK(signedsense_nvs_store_init(&nvs, &store, NULL));
ss_logger_begin(&logger, &signer, &store);          // once per boot

ss_reading_t r = {.channel = 0, .quantity = SS_Q_TEMPERATURE, .exponent = -2, .mantissa = 437};  // 4.37 °C
char line[SS_LINE_MAX_LEN];
ss_logger_sign_line(&logger, signedsense_wall_time_ms(), SS_FLAG_TIME_SYNCED, &r, 1, line, sizeof(line), NULL);
printf("%s\n", line);                                // ss1:U1MBAf...
```

Two complete firmwares are in [`examples/coldbox`](examples/coldbox) (software key, for trying it out) and [`examples/coldbox_atecc608`](examples/coldbox_atecc608). Wiring and provisioning are in [docs/HARDWARE.md](docs/HARDWARE.md).

### Feed ColdGuard only verified data

```bash
signedsense export fridge.txt -k keyring.json -o fridge.csv   # refuses a log that failed
python coldguard_cli.py -i fridge.csv -v OPV
```

[`examples/coldguard`](examples/coldguard) runs the whole story, including a log with two hours of a power cut cut out, which the export refuses.

## What is in this repository

| Path | What it is |
|---|---|
| [`docs/SPEC.md`](docs/SPEC.md) | The record format, device rules and verifier findings |
| [`components/signedsense`](components/signedsense) | Portable C99 signing core and ESP-IDF component (NVS store, software signer) |
| [`components/signedsense_atecc608`](components/signedsense_atecc608) | Signer whose key never leaves an ATECC608 |
| [`examples/`](examples) | Coldbox fridge-logger firmware, and the ColdGuard demo |
| [`python/`](python) | The `signedsense` verifier, CLI, keyring, reference device and simulator |
| [`web/`](web) | The browser verifier |
| [`spec/test-vectors`](spec/test-vectors) | Shared vectors every implementation is tested against |

## How it is tested

* Every implementation (C, Python, JavaScript) passes the same [test vectors](spec/test-vectors/vectors.json), and logs made by the C library pass the Python verifier.
* The Python tests include property tests that flip every bit of a log and check that nothing slips through.
* The C core is built with `-Wconversion -Werror` and tested under AddressSanitizer and UBSan, and its decoder is fuzzed in CI.
* Both firmwares are built for ESP32, ESP32-S3, ESP32-C3 and ESP32-C6 on ESP-IDF 6.0 and 6.1.

## Status

Version 0.1, December 2026. The format is versioned and the code is tested, but it has not had an outside security review yet, and real-board testing is just starting. Please do not use it as the only evidence in a decision that matters until it has. Help with either is very welcome.

## Contributing

SignedSense is young, and this is the best time to shape it. You do not need to be a cryptographer:

* Pick a [starter task](docs/STARTER_TASKS.md) or an issue labelled [good first issue](https://github.com/Santhosh-zeta/signedsense/labels/good%20first%20issue), from new sensors in the coldbox example to a Go or Rust verifier.
* Run the firmware on a real board and file a hardware test report.
* Review [the spec](docs/SPEC.md) and [the threat model](docs/THREAT_MODEL.md); a second pair of eyes is one of the most useful things you can give.

Read [CONTRIBUTING.md](CONTRIBUTING.md) first; the [roadmap](ROADMAP.md) shows where the project is going. Questions and ideas go to [Discussions](https://github.com/Santhosh-zeta/signedsense/discussions), and [SUPPORT.md](SUPPORT.md) says where everything else goes.

### Contributors

<a href="https://github.com/Santhosh-zeta/signedsense/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=Santhosh-zeta/signedsense" alt="Contributors to SignedSense" />
</a>

### Star history

<a href="https://star-history.com/#Santhosh-zeta/signedsense&Date">
  <img src="https://api.star-history.com/svg?repos=Santhosh-zeta/signedsense&type=Date" alt="SignedSense star history" width="600" />
</a>

## Citing SignedSense

If you use SignedSense in research, GitHub's "Cite this repository" button gives you a ready citation from [CITATION.cff](CITATION.cff).

## License

[Apache 2.0](LICENSE). Copyright 2026 Santhosh V.

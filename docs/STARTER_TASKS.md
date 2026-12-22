# Starter tasks

Scoped tasks for new contributors, each about a day or two. Each one is written so it can be copied into a GitHub issue as it is. Comment on the issue before you start, so two people do not build the same thing.

---

## 1. Read a DS18B20 probe in the coldbox example

**Labels:** good first issue, firmware

The coldbox example reads a simulated fridge or the chip's own temperature sensor. Real vaccine fridges are monitored with waterproof DS18B20 probes.

* Add a third choice, `COLDBOX_SENSOR_DS18B20`, to `examples/common/coldbox_app/Kconfig`, with a GPIO option.
* Use Espressif's `onewire_bus` and `ds18b20` components from the component registry.
* A failed read sets `SS_FLAG_SENSOR_FAULT` and leaves the reading out, like the other sensors.
* Add a `sdkconfig.ci.ds18b20` variant to the firmware workflow.

**Done when:** the variant builds in CI and the README of the example explains the wiring.

## 2. Report the door state and battery level

**Labels:** good first issue, firmware

Records can hold up to 32 readings. A cold box is more useful to audit with its lid state (quantity 7, contact) and battery level (quantity 8).

* Add optional channels 1 (door, from a GPIO with a reed switch) and 2 (battery, from an ADC pin with a divider) to the coldbox app.
* Keep each behind its own Kconfig option, off by default.

**Done when:** both build in CI, and a capture shows them in `signedsense inspect`.

## 3. A Go verifier

**Labels:** good first issue, verifier

Write `go/` with a package that parses records and verifies logs, following `docs/SPEC.md` section 7.

* Use only the Go standard library (`crypto/ecdsa`, `crypto/sha256`).
* Make it pass every record and log in `spec/test-vectors/vectors.json`.
* Add a CI job.

**Done when:** the Go tests pass the shared vectors in CI.

## 4. A Rust verifier

**Labels:** good first issue, verifier

The same as task 3 in Rust, using the `p256` and `sha2` crates, as a library with a small command line tool.

## 5. `signedsense verify --watch` for a live serial port

**Labels:** good first issue, verifier

Today you capture a log and then verify it. A watch mode would read a serial port (with `pyserial` as an optional extra), verify each record as it arrives, and stop loudly at the first problem.

* Keep `pyserial` optional: `pip install signedsense[serial]`.
* Reuse `verify()` on a growing list; do not duplicate the chain logic.

**Done when:** it is tested with a fake serial port and documented in the README.

## 6. Show findings on the chart in the web verifier

**Labels:** good first issue, web

The web page hatches missing stretches on the temperature chart. Records with a bad signature are left out silently.

* Mark the time of each `bad_signature` record with a red tick on the chart, and list the time in the finding.
* Add a hover tooltip with the exact reading and its boot and sequence numbers.

**Done when:** the tampered sample shows the change on the chart, and the tests still pass.

## 7. A keyring editor in the web verifier

**Labels:** good first issue, web

People who pin a key on the page lose it when they reload.

* Add a "Download keyring" button that saves the pinned keys in the keyring format (`keyringJson` in `web/signedsense.js` already writes it).
* Show each key's short key id next to its label.

## 8. Hardware test report

**Labels:** hardware, help wanted

Run `examples/coldbox_atecc608` on a real ESP32 board with an ATECC608 breakout for at least 24 hours, verify the capture, and file a report with the Hardware test report template. Pull the power a few times while it runs: the log must still verify, with the reboots showing as new boots and no records missing.

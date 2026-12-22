# Contributing to SignedSense

Thank you for helping. SignedSense is security software, so the bar is careful rather than fast: a small, well-tested change is worth more than a large one.

## Ways to help

* **Try it on real hardware** and tell us what broke. Board, ESP-IDF version and a serial capture help most.
* **Pick an issue.** [good first issue](https://github.com/Santhosh-zeta/signedsense/labels/good%20first%20issue) issues and the [starter tasks](docs/STARTER_TASKS.md) are scoped to a day or two and say where to start. Comment on the issue before you begin so two people do not build the same thing.
* **Review the cryptography or the spec.** A second pair of eyes on [docs/SPEC.md](docs/SPEC.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) is one of the most useful things you can give.
* **Write another verifier** (Go, Rust, Kotlin). The test vectors tell you when it is right.

## Setting up

```bash
git clone https://github.com/Santhosh-zeta/signedsense && cd signedsense
python -m venv .venv && . .venv/bin/activate
pip install -e "python[test]" ruff mypy

# Python
ruff check . && ruff format --check . && mypy python/src && pytest python

# C core on your computer (needs cmake and OpenSSL 3 headers)
cmake -S components/signedsense/host_test -B build && cmake --build build && ctest --test-dir build
tools/cross_check.sh build/ss_gen_log

# Browser verifier
node --test web/test/*.test.mjs

# Firmware (ESP-IDF 6.0 or newer)
cd examples/coldbox && idf.py set-target esp32s3 && idf.py build
```

## Rules for changes

* **The spec comes first.** A change to the record format or to what the verifier reports starts as an issue and a change to `docs/SPEC.md`, then the code. Every implementation must keep passing `spec/test-vectors`. If you change the vectors, regenerate them with `python tools/gen_vectors.py` and explain why in the pull request.
* **Never weaken a check to make a test pass.** If the verifier rejects something, either the input is wrong or the spec needs changing.
* **No new dependencies without a reason.** The C core has none, the Python package has one (`cryptography`), the web verifier has none. Please keep it that way.
* **Tests with every change.** Bugs get a test that fails before the fix.
* **Keep secrets out.** Never commit a real device key, keyring or capture from a deployed device. The keys in `spec/` and `web/samples/` are published test keys.

## Pull requests

* One topic per pull request, on a branch named for it (`feat/…`, `fix/…`, `docs/…`).
* Fill in the template: what changes for the user, how you tested it.
* CI must be green. A maintainer reviews every pull request; security-relevant ones get a second look.

## Code style

* Python: `ruff` and `ruff format`, type hints, `mypy --strict` clean.
* C: C99, no heap in the core, warnings are errors, `clang-format` style as in the existing files.
* JavaScript: plain ES modules, no build step.

Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).

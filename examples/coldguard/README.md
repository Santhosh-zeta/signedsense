# ColdGuard example

[ColdGuard](https://github.com/Santhosh-zeta/ColdGuard) estimates whether a vaccine is still potent after a cold-chain excursion. Its answer is only as good as the temperature log it is given, and today that log is a CSV anyone can edit. Removing two hours from the middle of a power cut is enough to turn a DISCARD into a USE.

SignedSense closes that gap. The fridge logger signs every reading, and `signedsense export` hands ColdGuard only readings that passed verification. If anything was removed or changed, the export refuses and ColdGuard never sees the log.

```
fridge logger (ESP32)  --ss1: lines-->  signedsense verify  --verified CSV-->  ColdGuard
     key in ATECC608                     refuses on any gap                    potency estimate
```

## Run it

```bash
pip install ./python
git clone https://github.com/Santhosh-zeta/ColdGuard
pip install -e ColdGuard
COLDGUARD_DIR=ColdGuard examples/coldguard/run_demo.sh
```

The script uses the sample logs in [`web/samples`](../../web/samples): a simulated fridge with a six-hour power cut, signed with a published demo key, and a copy of it with the two hottest hours cut out. The first passes and ColdGuard analyses it. The second fails with `missing_records`, and the export stops there.

## With a real device

1. Flash [`examples/coldbox_atecc608`](../coldbox_atecc608) (or [`coldbox`](../coldbox) for a quick try with a software key) and capture its serial output: `idf.py monitor | tee fridge.txt`.
2. Pin the device key once, after checking its fingerprint against the label:
   `signedsense keys add fridge.txt --label "PHC fridge 2" --fingerprint <first digits> -k keyring.json`
3. `signedsense export fridge.txt -k keyring.json -o fridge.csv`
4. `python coldguard_cli.py -i fridge.csv -v OPV`

Keep the last record digest that `signedsense verify` prints. Passing it back later with `--expect-head` catches a log whose end was cut off, which a log on its own cannot show.

## Building it into ColdGuard

The cleaner long-term shape is for ColdGuard to accept a signed log directly and show "verified by SignedSense" next to its decision. The `signedsense` Python package is small and has one dependency (`cryptography`):

```python
from signedsense import Keyring, read_file, verify
from signedsense.export import write_coldguard_csv

report = verify(read_file(path), Keyring.load(keyring_path))
if not report.passed:
    raise ValueError("; ".join(f.message for f in report.errors))
```

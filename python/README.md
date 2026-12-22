# signedsense (Python)

Verifier, command line tool and reference device for [SignedSense](https://github.com/Santhosh-zeta/signedsense): sensor readings signed on the device, so anyone can check that a log was never edited, reordered or cut.

```bash
pip install signedsense
signedsense keys add capture.txt --label "PHC fridge 2" -k keyring.json
signedsense verify capture.txt -k keyring.json
signedsense export capture.txt -k keyring.json -o fridge2.csv   # only verified readings
```

```python
from signedsense import Keyring, read_file, verify

report = verify(read_file("capture.txt"), Keyring.load("keyring.json"))
if not report.passed:
    for finding in report.errors:
        print(finding.code, finding.message)
```

See the [specification](https://github.com/Santhosh-zeta/signedsense/blob/main/docs/SPEC.md) and the [project README](https://github.com/Santhosh-zeta/signedsense#readme).

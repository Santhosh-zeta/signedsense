# Security policy

SignedSense exists to make sensor logs trustworthy, so a weakness in it matters. Thank you for reporting one.

## Reporting

Please **do not open a public issue** for a security problem. Use GitHub's private reporting instead: go to the [Security tab](https://github.com/Santhosh-zeta/signedsense/security) and choose **Report a vulnerability**.

Useful to include: what an attacker can do, the steps or a proof of concept, and the version or commit.

You will get an answer within a week. Once a fix is ready we agree on a disclosure date with you and credit you in the release notes, unless you prefer not to be named.

## In scope

* A log that passes verification although it was changed, shortened in the middle, reordered or forged.
* A way to make the device sign something it should not, or to read its key out through the firmware.
* Crashes, memory errors or hangs in the decoder or verifier on hostile input.
* Weaknesses in the specification itself.

## Out of scope

The limits listed in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), for example a cut-off log end without `--expect-head`, or the software signer's key being readable from unencrypted flash. Ideas to narrow those limits are welcome as normal issues.

## Supported versions

SignedSense is at 0.1. Fixes go into the latest release.

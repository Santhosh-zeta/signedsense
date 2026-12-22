#!/usr/bin/env bash
# SignedSense + ColdGuard: only readings that pass verification reach the potency estimate.
#
#   pip install ./python                # signedsense
#   git clone https://github.com/Santhosh-zeta/ColdGuard && pip install -e ColdGuard
#   COLDGUARD_DIR=ColdGuard examples/coldguard/run_demo.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
samples="$root/web/samples"
coldguard="${COLDGUARD_DIR:?set COLDGUARD_DIR to a ColdGuard checkout}"
vaccine="${VACCINE:-OPV}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1. Verify the fridge log against the pinned device key"
signedsense verify "$samples/fridge-clean.sslog" -k "$samples/demo-keyring.json"

step "2. Export only verified readings in ColdGuard's CSV format"
signedsense export "$samples/fridge-clean.sslog" -k "$samples/demo-keyring.json" -o "$work/fridge.csv"

step "3. Estimate potency with ColdGuard"
python3 "$coldguard/coldguard_cli.py" -i "$work/fridge.csv" -v "$vaccine" --samples 2000 --seed 1

step "4. The same log with the two hottest hours of the power cut removed"
if signedsense verify "$samples/fridge-tampered.sslog" -k "$samples/demo-keyring.json"; then
  echo "unexpected: the tampered log passed" >&2
  exit 1
fi

step "5. The export refuses it, so ColdGuard never sees the doctored data"
if signedsense export "$samples/fridge-tampered.sslog" -k "$samples/demo-keyring.json" -o "$work/tampered.csv"; then
  echo "unexpected: the tampered log was exported" >&2
  exit 1
fi
echo "Refused, as it should be."

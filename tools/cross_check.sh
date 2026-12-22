#!/usr/bin/env bash
# Logs made by the C logger must pass the Python verifier, including across reboots,
# and must fail once tampered with. Usage: tools/cross_check.sh path/to/ss_gen_log
set -euo pipefail
gen="$1"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$gen" "$work/c.sslog" 120 37
signedsense keys add "$work/c.sslog" --label "C logger" -k "$work/keyring.json" >/dev/null 2>&1
signedsense verify "$work/c.sslog" -k "$work/keyring.json" --strict --no-color

# Drop one record from the middle: verification must now fail.
grep -v '^I (60000) ' "$work/c.sslog" > "$work/cut.sslog"
if signedsense verify "$work/cut.sslog" -k "$work/keyring.json" --no-color > "$work/out.txt"; then
  echo "tampered C log passed verification" >&2
  exit 1
fi
grep -q missing_records "$work/out.txt"
echo "cross-check passed"

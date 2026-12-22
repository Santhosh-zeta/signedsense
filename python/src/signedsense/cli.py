"""The ``signedsense`` command line tool."""

from __future__ import annotations

import argparse
import base64
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .device import Device, FileStore, MemoryStore
from .export import ExportRefused, iso_utc, write_coldguard_csv, write_readings_csv
from .keys import (
    KEY_LINE_PREFIX,
    KeyMaterialError,
    Keyring,
    PinnedKey,
    SoftwareSigner,
    fingerprint_of,
    format_key_id,
    key_lines,
    parse_public_key,
)
from .logio import read_files, write_lines
from .record import Flags, Quantity
from .simulate import PROFILES, simulate
from .verify import Report, Severity, verify

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


class _Color:
    def __init__(self, enabled: bool) -> None:
        self.on = enabled

    def _w(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def red(self, s: str) -> str:
        return self._w("31;1", s)

    def green(self, s: str) -> str:
        return self._w("32;1", s)

    def yellow(self, s: str) -> str:
        return self._w("33", s)

    def dim(self, s: str) -> str:
        return self._w("2", s)


def _load_keyring(args: argparse.Namespace) -> Keyring:
    ring = Keyring()
    if getattr(args, "keyring", None):
        ring = Keyring.load(args.keyring)
    for p in getattr(args, "pubkey", None) or []:
        pub = parse_public_key(Path(p).read_bytes())
        ring.add(PinnedKey(pub, Path(p).stem))
    if not len(ring):
        raise KeyMaterialError("no trusted keys: pass --keyring or --pubkey")
    return ring


def _parse_heads(values: Optional[List[str]]) -> List[bytes]:
    heads = []
    for v in values or []:
        v = v.strip().lower()
        if len(v) != 64:
            raise ValueError(f"--expect-head must be 64 hex characters, got {len(v)}")
        heads.append(bytes.fromhex(v))
    return heads


def _verified(args: argparse.Namespace) -> Report:
    entries = read_files(args.logs)
    return verify(entries, _load_keyring(args), _parse_heads(getattr(args, "expect_head", None)))


def _print_report(report: Report, c: _Color, verbose: bool) -> None:
    for dev in report.devices.values():
        first, last = dev.first, dev.last
        assert first and last
        span = ""
        if first.time_ms and last.time_ms:
            span = f", {iso_utc(first.time_ms)} to {iso_utc(last.time_ms)}"
        print(
            f"{dev.label or format_key_id(dev.key_id)}: {len(dev.records)} verified record(s), "
            f"boot {first.boot}.{first.seq} to {last.boot}.{last.seq}{span}"
        )
        print(c.dim(f"  last record digest {last.digest().hex()}"))
    shown = report.findings if verbose else [f for f in report.findings if f.severity > Severity.INFO]
    for f in shown:
        tag = {Severity.ERROR: c.red("error"), Severity.WARNING: c.yellow("warning"), Severity.INFO: c.dim("info")}[
            f.severity
        ]
        where = f" ({f.source})" if f.source else ""
        print(f"  {tag} {f.code}: {f.message}{where}")
    if report.passed:
        print(c.green("PASS") + f": {report.entries} item(s) read, no tampering found")
    else:
        print(c.red("FAIL") + f": {len(report.errors)} error(s); do not trust this log")


def cmd_verify(args: argparse.Namespace) -> int:
    report = _verified(args)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        _print_report(report, _Color(args.color), args.verbose)
    if not report.passed:
        return EXIT_FAILED
    if args.strict and report.warnings:
        return EXIT_FAILED
    return EXIT_OK


def cmd_inspect(args: argparse.Namespace) -> int:
    entries = read_files(args.logs)
    ring = Keyring.load(args.keyring) if args.keyring else Keyring()
    for e in entries:
        r = e.record
        if r is None:
            print(f"{e.source}: unreadable: {e.error}")
            continue
        pinned = ring.get(r.key_id)
        who = pinned.label if pinned else format_key_id(r.key_id)
        names = [n for n in ("TIME_SYNCED", "BOOT_START", "CHAIN_START", "SENSOR_FAULT") if r.flags & Flags[n]]
        when = iso_utc(r.time_ms) if r.time_ms else "no time"
        values = []
        for rd in r.readings:
            try:
                q = Quantity(rd.quantity).name.lower()
            except ValueError:
                q = f"q{rd.quantity}"
            values.append(f"ch{rd.channel} {q}={rd.decimal}{rd.unit}")
        print(f"{who} {r.boot}.{r.seq} {when} [{','.join(names) or '-'}] " + "; ".join(values))
    print("(inspect does not check signatures; use 'signedsense verify')", file=sys.stderr)
    return EXIT_OK


def cmd_export(args: argparse.Namespace) -> int:
    report = _verified(args)
    key_id = None
    if args.device:
        key_id = bytes.fromhex(args.device.replace("-", ""))
    buf = io.StringIO()
    if args.format == "coldguard":
        n = write_coldguard_csv(
            report,
            buf,
            channel=args.channel,
            key_id=key_id,
            allow_gaps=args.allow_gaps,
            require_synced_time=args.require_synced_time,
        )
    else:
        n = write_readings_csv(report, buf, allow_gaps=args.allow_gaps)
    # Nothing is written until the export succeeded, so a refused log never leaves a partial file.
    if args.output == "-":
        sys.stdout.write(buf.getvalue())
    else:
        with open(args.output, "w", encoding="utf-8", newline="") as out:
            out.write(buf.getvalue())
    for dev in report.devices.values():
        for g in dev.gaps:
            missing = f"{g.missing} record(s)" if g.missing is not None else "an unknown number of records"
            span = f"{iso_utc(g.after.time_ms)} to {iso_utc(g.before.time_ms)}" if g.after.time_ms else ""
            print(f"warning: {missing} missing {span}", file=sys.stderr)
    print(f"wrote {n} verified row(s)", file=sys.stderr)
    return EXIT_OK


def cmd_keys(args: argparse.Namespace) -> int:
    path = Path(args.keyring)
    ring = Keyring.load(path) if path.exists() else Keyring()
    if args.keys_cmd == "list":
        if not len(ring):
            print("(no keys)")
        for k in ring:
            print(f"{k.label}\n  key id      {format_key_id(k.key_id)}\n  fingerprint {k.fingerprint}")
        return EXIT_OK
    if args.keys_cmd == "add":
        source = Path(args.source).read_bytes()
        text = source.decode("utf-8", errors="replace")
        pubs = list(key_lines(text.splitlines())) if KEY_LINE_PREFIX in text else [parse_public_key(source)]
        if not pubs:
            raise KeyMaterialError(f"no public key found in {args.source}")
        pubs = list(dict.fromkeys(pubs))
        if len(pubs) > 1 and args.label:
            raise KeyMaterialError("the file announces several keys; add them one at a time")
        for pub in pubs:
            fp = fingerprint_of(pub)
            if args.fingerprint and not fp.startswith(args.fingerprint.lower().replace(":", "").replace(" ", "")):
                raise KeyMaterialError(f"fingerprint {fp} does not match the one you gave; the key was not added")
            label = args.label or format_key_id(PinnedKey(pub, "").key_id)
            added = ring.add(PinnedKey(pub, label))
            print(f"{'pinned' if added else 'already pinned'}: {label}\n  fingerprint {fp}")
        if not args.fingerprint:
            print(
                "Compare that fingerprint with the one the device printed or its label shows. "
                "A key read from a log or a serial line proves nothing by itself.",
                file=sys.stderr,
            )
        ring.save(path)
        return EXIT_OK
    raise AssertionError(args.keys_cmd)


def cmd_keygen(args: argparse.Namespace) -> int:
    out = Path(args.output)
    if out.exists() and not args.force:
        raise FileExistsError(f"{out} exists; pass --force to replace it")
    signer = SoftwareSigner.generate()
    out.write_bytes(signer.to_pem())
    out.chmod(0o600)
    print(KEY_LINE_PREFIX + base64.b64encode(signer.public_key).decode())
    print(f"fingerprint {fingerprint_of(signer.public_key)}", file=sys.stderr)
    print(
        "This is a software key for development and simulation. Real devices keep their key in hardware.",
        file=sys.stderr,
    )
    return EXIT_OK


def _parse_time(s: str) -> int:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def cmd_simulate(args: argparse.Namespace) -> int:
    signer = SoftwareSigner.from_pem(Path(args.key).read_bytes())
    store = FileStore(args.state) if args.state else MemoryStore()
    device = Device(signer, store)
    records = simulate(
        device,
        profile=args.profile,
        start_ms=_parse_time(args.start),
        interval_s=args.interval,
        hours=args.hours,
        seed=args.seed,
        reboot_every=args.reboot_every,
    )
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(KEY_LINE_PREFIX + base64.b64encode(signer.public_key).decode() + "\n")
        write_lines(records, f)
    print(f"wrote {len(records)} signed record(s) to {args.output}", file=sys.stderr)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="signedsense",
        description="Verify tamper-evident sensor logs signed on the device.",
    )
    p.add_argument("--version", action="version", version=f"signedsense {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def trust(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--keyring", "-k", help="keyring JSON file of pinned device keys")
        sp.add_argument("--pubkey", action="append", help="a device public key file (PEM, hex or base64); repeatable")
        sp.add_argument(
            "--expect-head",
            action="append",
            metavar="DIGEST",
            help="digest of a record you saw earlier; fail if it is missing (catches a cut-off end)",
        )

    v = sub.add_parser("verify", help="check signatures and the chain of one or more logs")
    v.add_argument("logs", nargs="+", type=Path)
    trust(v)
    v.add_argument("--json", action="store_true", help="print the full report as JSON")
    v.add_argument("--strict", action="store_true", help="also fail on warnings")
    v.add_argument("--verbose", "-v", action="store_true", help="show informational findings too")
    v.add_argument("--no-color", dest="color", action="store_false")
    v.set_defaults(func=cmd_verify, color=sys.stdout.isatty())

    i = sub.add_parser("inspect", help="list the records in a log without verifying them")
    i.add_argument("logs", nargs="+", type=Path)
    i.add_argument("--keyring", "-k")
    i.set_defaults(func=cmd_inspect)

    e = sub.add_parser("export", help="write verified readings to CSV (refuses a log that fails)")
    e.add_argument("logs", nargs="+", type=Path)
    trust(e)
    e.add_argument("--format", choices=("coldguard", "readings"), default="coldguard")
    e.add_argument("--channel", type=int, default=0, help="temperature channel for --format coldguard")
    e.add_argument("--device", help="key id of the device to export, when a log holds several")
    e.add_argument("--allow-gaps", action="store_true", help="export even if records are missing (gaps are listed)")
    e.add_argument("--require-synced-time", action="store_true")
    e.add_argument("--output", "-o", default="-")
    e.set_defaults(func=cmd_export)

    k = sub.add_parser("keys", help="manage the keyring of trusted device keys")
    ksub = k.add_subparsers(dest="keys_cmd", required=True)
    ka = ksub.add_parser("add", help="pin a device key from a PEM, key file or serial capture")
    ka.add_argument("source")
    ka.add_argument("--label", "-l", help="a name for the device, such as 'PHC Fridge 2'")
    ka.add_argument("--fingerprint", help="expected fingerprint (or its start); refuse the key if it differs")
    ka.add_argument("--keyring", "-k", required=True)
    kl = ksub.add_parser("list", help="show pinned keys")
    kl.add_argument("--keyring", "-k", required=True)
    k.set_defaults(func=cmd_keys)

    g = sub.add_parser("keygen", help="make a software device key (development only)")
    g.add_argument("--output", "-o", required=True)
    g.add_argument("--force", action="store_true")
    g.set_defaults(func=cmd_keygen)

    s = sub.add_parser("simulate", help="write a signed log of a simulated vaccine fridge")
    s.add_argument("--key", required=True, help="private key PEM from 'signedsense keygen'")
    s.add_argument("--profile", choices=PROFILES, default="normal")
    s.add_argument("--start", default="2025-12-01T00:00:00Z")
    s.add_argument("--interval", type=int, default=300, help="seconds between readings")
    s.add_argument("--hours", type=float, default=24.0)
    s.add_argument("--seed", type=int, default=1)
    s.add_argument("--reboot-every", type=int, help="restart the simulated device every N records")
    s.add_argument("--state", help="file that keeps the chain state between runs")
    s.add_argument("--output", "-o", required=True)
    s.set_defaults(func=cmd_simulate)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (KeyMaterialError, ExportRefused, ValueError, FileExistsError, FileNotFoundError, OSError) as exc:
        print(f"signedsense: {exc}", file=sys.stderr)
        return EXIT_FAILED if isinstance(exc, ExportRefused) else EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

"""Export verified readings to CSV, including the format ColdGuard reads."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from typing import IO, Iterable, List, Optional, Tuple

from .record import Quantity, Record
from .verify import DeviceReport, Report


class ExportRefused(RuntimeError):
    """The log did not pass verification, so its readings are not exported."""


def iso_utc(time_ms: int) -> str:
    dt = datetime.fromtimestamp(time_ms / 1000.0, tz=timezone.utc)
    return dt.isoformat(timespec="seconds" if time_ms % 1000 == 0 else "milliseconds")


def _check(report: Report, allow_gaps: bool) -> None:
    if report.passed:
        return
    blocking = [f for f in report.errors if not (allow_gaps and f.code == "missing_records")]
    if blocking:
        lines = "\n".join(f"  - {f.message}" for f in blocking[:10])
        more = f"\n  ... and {len(blocking) - 10} more" if len(blocking) > 10 else ""
        raise ExportRefused(f"the log did not pass verification:\n{lines}{more}")


def _pick_device(report: Report, key_id: Optional[bytes]) -> DeviceReport:
    if key_id is not None:
        try:
            return report.devices[key_id]
        except KeyError:
            raise ExportRefused("that device has no verified records in this log") from None
    if len(report.devices) != 1:
        raise ExportRefused(f"the log holds {len(report.devices)} verified devices; choose one with --device")
    return next(iter(report.devices.values()))


def temperature_rows(records: Iterable[Record], channel: int) -> List[Tuple[str, str]]:
    rows = []
    for r in records:
        if not r.time_ms:
            raise ExportRefused(f"boot {r.boot} record {r.seq} has no time, so it cannot be placed on a timeline")
        for reading in r.readings:
            if reading.channel == channel and reading.quantity == Quantity.TEMPERATURE:
                rows.append((iso_utc(r.time_ms), reading.decimal))
                break
    return rows


def write_coldguard_csv(
    report: Report,
    out: IO[str],
    channel: int = 0,
    key_id: Optional[bytes] = None,
    allow_gaps: bool = False,
    require_synced_time: bool = False,
) -> int:
    """Write ``timestamp,temperature_celsius`` rows from verified records only.

    Refuses when verification failed. Missing records are only accepted with
    ``allow_gaps``, because a deleted stretch of a log is exactly where an
    excursion would hide.
    """
    _check(report, allow_gaps)
    dev = _pick_device(report, key_id)
    if require_synced_time:
        bad = [r for r in dev.records if not r.flags & 0x01]
        if bad:
            raise ExportRefused(f"{len(bad)} record(s) have times from an unsynchronised clock")
    rows = temperature_rows(dev.records, channel)
    if not rows:
        raise ExportRefused(f"no temperature readings on channel {channel}")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["timestamp", "temperature_celsius"])
    writer.writerows(rows)
    return len(rows)


def write_readings_csv(report: Report, out: IO[str], allow_gaps: bool = False) -> int:
    """Every verified reading of every device, one row per reading."""
    _check(report, allow_gaps)
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["device", "boot", "seq", "time_utc", "time_synced", "channel", "quantity", "value", "unit"])
    n = 0
    for dev in report.devices.values():
        for r in dev.records:
            for reading in r.readings:
                try:
                    qname = Quantity(reading.quantity).name.lower()
                except ValueError:
                    qname = str(reading.quantity)
                writer.writerow(
                    [
                        dev.label or dev.key_id.hex(),
                        r.boot,
                        r.seq,
                        iso_utc(r.time_ms) if r.time_ms else "",
                        "yes" if r.flags & 0x01 else "no",
                        reading.channel,
                        qname,
                        reading.decimal,
                        reading.unit,
                    ]
                )
                n += 1
    return n

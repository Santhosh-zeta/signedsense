"""Verification of SignedSense logs (SPEC section 7)."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .keys import Keyring, format_key_id, verify_digest
from .logio import Entry
from .record import ALG_ECDSA_P256_SHA256, Flags, Record


class Severity(IntEnum):
    INFO = 0
    WARNING = 1
    ERROR = 2

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    message: str
    key_id: Optional[bytes] = None
    position: Optional[Tuple[int, int]] = None
    source: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": str(self.severity),
            "message": self.message,
            "key_id": self.key_id.hex() if self.key_id else None,
            "boot": self.position[0] if self.position else None,
            "seq": self.position[1] if self.position else None,
            "source": self.source,
        }


@dataclass(frozen=True)
class Gap:
    """Records known to be missing between two verified records."""

    after: Record
    before: Record
    missing: Optional[int]  # None when the count cannot be known (end of a boot)


@dataclass
class DeviceReport:
    key_id: bytes
    label: str
    records: List[Record] = field(default_factory=list)
    gaps: List[Gap] = field(default_factory=list)

    @property
    def first(self) -> Optional[Record]:
        return self.records[0] if self.records else None

    @property
    def last(self) -> Optional[Record]:
        return self.records[-1] if self.records else None


@dataclass
class Report:
    entries: int
    findings: List[Finding] = field(default_factory=list)
    devices: Dict[bytes, DeviceReport] = field(default_factory=dict)

    @property
    def errors(self) -> List[Finding]:
        return [f for f in self.findings if f.severity is Severity.ERROR]

    @property
    def warnings(self) -> List[Finding]:
        return [f for f in self.findings if f.severity is Severity.WARNING]

    @property
    def passed(self) -> bool:
        return not self.errors

    def codes(self) -> List[str]:
        return sorted({f.code for f in self.findings})

    def add(self, *args, **kwargs) -> None:  # type: ignore[no-untyped-def]
        self.findings.append(Finding(*args, **kwargs))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "entries": self.entries,
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "devices": [
                {
                    "key_id": d.key_id.hex(),
                    "label": d.label,
                    "records": len(d.records),
                    "first": _pos_time(d.first),
                    "last": _pos_time(d.last),
                    "last_digest": d.last.digest().hex() if d.last else None,
                    "gaps": [
                        {
                            "after": {"boot": g.after.boot, "seq": g.after.seq},
                            "before": {"boot": g.before.boot, "seq": g.before.seq},
                            "missing": g.missing,
                        }
                        for g in d.gaps
                    ],
                }
                for d in self.devices.values()
            ],
            "findings": [f.to_dict() for f in self.findings],
        }


def _pos_time(r: Optional[Record]) -> Optional[Dict[str, int]]:
    if r is None:
        return None
    return {"boot": r.boot, "seq": r.seq, "time_ms": r.time_ms}


def _fmt(pos: Tuple[int, int]) -> str:
    return f"boot {pos[0]} record {pos[1]}"


def verify(
    entries: Sequence[Entry],
    keyring: Keyring,
    expect_heads: Iterable[bytes] = (),
) -> Report:
    """Check every record and the chain linking them. Nothing is trusted that was not verified."""
    report = Report(entries=len(entries))
    unknown: Dict[bytes, int] = defaultdict(int)
    unsupported = 0
    by_device: Dict[bytes, List[Tuple[Entry, Record, bytes]]] = defaultdict(list)

    # 1. Each record on its own: well formed, known key, valid signature.
    for entry in entries:
        r = entry.record
        if r is None:
            report.add("malformed", Severity.ERROR, f"cannot read record: {entry.error}", source=entry.source)
            continue
        if r.alg != ALG_ECDSA_P256_SHA256:
            unsupported += 1
            continue
        pinned = keyring.get(r.key_id)
        if pinned is None:
            unknown[r.key_id] += 1
            continue
        digest = r.digest()
        if not verify_digest(pinned.public_key, digest, r.signature):
            report.add(
                "bad_signature",
                Severity.ERROR,
                f"{_fmt(r.position)} of '{pinned.label}' has an invalid signature: "
                "its content was changed or it was not made by this device",
                key_id=r.key_id,
                position=r.position,
                source=entry.source,
            )
            continue
        by_device[r.key_id].append((entry, r, digest))

    if unsupported:
        report.add(
            "unsupported_alg",
            Severity.ERROR,
            f"{unsupported} record(s) use a signature algorithm this verifier does not know",
        )
    for key_id, n in unknown.items():
        report.add(
            "unknown_key",
            Severity.ERROR,
            f"{n} record(s) from device {format_key_id(key_id)}, whose key is not pinned; they were not checked",
            key_id=key_id,
        )

    # 2. The chain of each device.
    seen_digests: Dict[bytes, bytes] = {}
    for key_id, items in by_device.items():
        pinned = keyring.get(key_id)
        assert pinned is not None
        dev = DeviceReport(key_id, pinned.label)
        report.devices[key_id] = dev
        label = pinned.label or format_key_id(key_id)

        by_pos: Dict[Tuple[int, int], Tuple[Record, bytes]] = {}
        duplicates = 0
        for entry, r, digest in items:
            prior = by_pos.get(r.position)
            if prior is None:
                by_pos[r.position] = (r, digest)
            elif prior[1] == digest:
                duplicates += 1
            else:
                report.add(
                    "fork",
                    Severity.ERROR,
                    f"two different signed records claim {_fmt(r.position)} of '{label}'. "
                    "The device state was rolled back or its key is in someone else's hands",
                    key_id=key_id,
                    position=r.position,
                    source=entry.source,
                )
        if duplicates:
            report.add(
                "duplicate",
                Severity.WARNING,
                f"{duplicates} duplicate record(s) of '{label}' counted once",
                key_id=key_id,
            )

        ordered = [by_pos[p] for p in sorted(by_pos)]
        dev.records = [r for r, _ in ordered]
        for _, d in ordered:
            seen_digests[d] = key_id

        first, _ = ordered[0]
        if not first.flags & Flags.CHAIN_START:
            report.add(
                "starts_mid_chain",
                Severity.INFO,
                f"the log of '{label}' starts at {_fmt(first.position)}; earlier records are not in this log",
                key_id=key_id,
                position=first.position,
            )

        unsynced = sum(1 for r, _ in ordered if not r.flags & Flags.TIME_SYNCED)
        faults = sum(1 for r, _ in ordered if r.flags & Flags.SENSOR_FAULT)

        for (p, pd), (c, _) in zip(ordered, ordered[1:], strict=False):
            if c.flags & Flags.CHAIN_START:
                report.add(
                    "chain_restart",
                    Severity.ERROR,
                    f"'{label}' started a new chain at {_fmt(c.position)}: it lost or erased its stored state, "
                    "so records before this point may be missing",
                    key_id=key_id,
                    position=c.position,
                )
            elif c.boot == p.boot:
                if c.seq != p.seq + 1:
                    missing = c.seq - p.seq - 1
                    dev.gaps.append(Gap(p, c, missing))
                    report.add(
                        "missing_records",
                        Severity.ERROR,
                        f"{missing} record(s) of '{label}' are missing between {_fmt(p.position)} and {_fmt(c.position)}",
                        key_id=key_id,
                        position=c.position,
                    )
                elif c.prev != pd:
                    report.add(
                        "chain_broken",
                        Severity.ERROR,
                        f"{_fmt(c.position)} of '{label}' does not link to the record before it",
                        key_id=key_id,
                        position=c.position,
                    )
            else:  # a later boot
                if c.seq != 0:
                    dev.gaps.append(Gap(p, c, None))
                    report.add(
                        "missing_records",
                        Severity.ERROR,
                        f"records of '{label}' are missing between {_fmt(p.position)} and {_fmt(c.position)}, "
                        f"including at least the first {c.seq} of boot {c.boot}",
                        key_id=key_id,
                        position=c.position,
                    )
                elif c.prev != pd:
                    dev.gaps.append(Gap(p, c, None))
                    report.add(
                        "missing_records",
                        Severity.ERROR,
                        f"records of '{label}' are missing after {_fmt(p.position)}: "
                        f"boot {c.boot} does not continue from it",
                        key_id=key_id,
                        position=c.position,
                    )
                elif c.boot > p.boot + 1:
                    report.add(
                        "boots_without_records",
                        Severity.INFO,
                        f"'{label}' restarted {c.boot - p.boot - 1} time(s) without logging before boot {c.boot}; "
                        "no records are missing",
                        key_id=key_id,
                        position=c.position,
                    )

            same_boot = c.boot == p.boot
            both_synced = bool(c.flags & p.flags & Flags.TIME_SYNCED)
            if c.time_ms and p.time_ms and c.time_ms < p.time_ms and (same_boot or both_synced):
                report.add(
                    "time_backwards",
                    Severity.WARNING,
                    f"{_fmt(c.position)} of '{label}' has an earlier time than the record before it",
                    key_id=key_id,
                    position=c.position,
                )

        if unsynced:
            report.add(
                "time_not_synced",
                Severity.WARNING,
                f"{unsynced} of {len(ordered)} record(s) of '{label}' have times from an unsynchronised clock",
                key_id=key_id,
            )
        if faults:
            report.add(
                "sensor_fault",
                Severity.WARNING,
                f"{faults} record(s) of '{label}' report a sensor fault",
                key_id=key_id,
            )

    # 3. Anchors: digests the receiver saw earlier must still be in the log.
    for head in expect_heads:
        if head not in seen_digests:
            report.add(
                "truncated",
                Severity.ERROR,
                f"the expected record {head.hex()[:16]}... is not in this log; records were removed from its end "
                "or it is a different log",
            )

    report.findings.sort(key=lambda f: (-int(f.severity), f.position or (0, 0)))
    return report

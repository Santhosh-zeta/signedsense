"""Reading and writing logs in the line and binary formats (SPEC section 6)."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Iterable, Iterator, List, Optional, Tuple, Union

from .keys import KEY_LINE_PREFIX
from .record import MAGIC, FormatError, Record, decode, peek_length

LINE_PREFIX = "ss1:"

# A capture line longer than this cannot hold a record (382 bytes -> 512 base64
# characters) and is ignored without decoding, so huge junk lines cost nothing.
_MAX_LINE = 4096


@dataclass(frozen=True)
class Entry:
    """One item read from a log: a record, or the reason it could not be read."""

    index: int
    source: str
    record: Optional[Record]
    raw: bytes
    error: Optional[str] = None


def encode_line(record: Union[Record, bytes]) -> str:
    data = record.to_bytes() if isinstance(record, Record) else record
    return LINE_PREFIX + base64.b64encode(data).decode("ascii")


def write_lines(records: Iterable[Record], out: IO[str]) -> None:
    for r in records:
        out.write(encode_line(r) + "\n")


def _decode_line(payload: str) -> bytes:
    return base64.b64decode(payload.strip(), validate=True)


def read_text(text: str, source: str = "<text>") -> List[Entry]:
    entries: List[Entry] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > _MAX_LINE:
            continue
        idx = line.find(LINE_PREFIX)
        # Serial monitors often prefix lines with timestamps or colour codes, so
        # the marker may appear anywhere; "ss1-key:" lines are not records.
        if idx < 0 or line.startswith(KEY_LINE_PREFIX, idx):
            continue
        where = f"{source}:{lineno}"
        try:
            raw = _decode_line(line[idx + len(LINE_PREFIX) :])
        except (binascii.Error, ValueError):
            entries.append(Entry(len(entries), where, None, b"", "line is not valid base64"))
            continue
        try:
            entries.append(Entry(len(entries), where, decode(raw), raw))
        except FormatError as exc:
            entries.append(Entry(len(entries), where, None, raw, str(exc)))
    return entries


def read_binary(data: bytes, source: str = "<binary>") -> List[Entry]:
    entries: List[Entry] = []
    off = 0
    while off < len(data):
        where = f"{source}@{off}"
        try:
            length = peek_length(data, off)
        except FormatError as exc:
            entries.append(Entry(len(entries), where, None, data[off:], str(exc)))
            break
        raw = data[off : off + length]
        if len(raw) < length:
            entries.append(Entry(len(entries), where, None, raw, "truncated record at end of file"))
            break
        try:
            entries.append(Entry(len(entries), where, decode(raw), raw))
        except FormatError as exc:
            entries.append(Entry(len(entries), where, None, raw, str(exc)))
        off += length
    return entries


def looks_binary(data: bytes) -> bool:
    return data[:2] == MAGIC and len(data) > 2 and data[2] == 1


def read_file(path: Union[str, Path]) -> List[Entry]:
    path = Path(path)
    data = path.read_bytes()
    if looks_binary(data):
        return read_binary(data, str(path))
    return read_text(data.decode("utf-8", errors="replace"), str(path))


def read_files(paths: Iterable[Union[str, Path]]) -> List[Entry]:
    out: List[Entry] = []
    for p in paths:
        for e in read_file(p):
            out.append(Entry(len(out), e.source, e.record, e.raw, e.error))
    return out


def records_only(entries: Iterable[Entry]) -> Iterator[Tuple[Entry, Record]]:
    for e in entries:
        if e.record is not None:
            yield e, e.record

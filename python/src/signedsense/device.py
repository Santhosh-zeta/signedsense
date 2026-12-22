"""A reference device: the same chain logic the firmware runs, in Python.

Used by the simulator, the tests and anyone building a gateway that signs on
behalf of a sensor. It follows section 5 of docs/SPEC.md exactly.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Protocol, Sequence, Union

from .record import (
    DIGEST_LEN,
    MAX_READINGS,
    U32_MAX,
    ZERO_DIGEST,
    Flags,
    Reading,
    Record,
)


class Signer(Protocol):
    public_key: bytes
    key_id: bytes

    def sign_digest(self, digest: bytes) -> bytes: ...


@dataclass
class ChainState:
    boot: int = 0
    next_seq: int = 0
    head: Optional[bytes] = None

    def to_json(self) -> str:
        return json.dumps(
            {"boot": self.boot, "next_seq": self.next_seq, "head": self.head.hex() if self.head else None}
        )

    @classmethod
    def from_json(cls, text: str) -> "ChainState":
        d = json.loads(text)
        head = bytes.fromhex(d["head"]) if d.get("head") else None
        if head is not None and len(head) != DIGEST_LEN:
            raise ValueError("stored head must be 32 bytes")
        return cls(int(d["boot"]), int(d["next_seq"]), head)


class StateStore(Protocol):
    def load(self) -> Optional[ChainState]: ...

    def save(self, state: ChainState) -> None: ...


class MemoryStore:
    def __init__(self, state: Optional[ChainState] = None) -> None:
        self.state = state

    def load(self) -> Optional[ChainState]:
        if self.state is None:
            return None
        return ChainState(self.state.boot, self.state.next_seq, self.state.head)

    def save(self, state: ChainState) -> None:
        self.state = ChainState(state.boot, state.next_seq, state.head)


class FileStore:
    """Chain state in a JSON file, replaced atomically on every save."""

    def __init__(self, path: Union[str, Path]) -> None:
        self.path = Path(path)

    def load(self) -> Optional[ChainState]:
        if not self.path.exists():
            return None
        return ChainState.from_json(self.path.read_text(encoding="utf-8"))

    def save(self, state: ChainState) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(state.to_json())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


class ChainExhausted(RuntimeError):
    pass


class Device:
    """Produces signed, chained records. Call :meth:`boot` once per power-up."""

    def __init__(self, signer: Signer, store: StateStore) -> None:
        self.signer = signer
        self.store = store
        self._state: Optional[ChainState] = None

    def boot(self) -> None:
        state = self.store.load() or ChainState()
        if state.boot >= U32_MAX:
            raise ChainExhausted("boot counter exhausted")
        state = ChainState(state.boot + 1, 0, state.head)
        self.store.save(state)
        self._state = state

    @property
    def state(self) -> ChainState:
        if self._state is None:
            raise RuntimeError("call boot() first")
        return self._state

    def record(
        self,
        readings: Sequence[Reading],
        time_ms: int = 0,
        time_synced: bool = False,
        sensor_fault: bool = False,
    ) -> Record:
        st = self.state
        if len(readings) > MAX_READINGS:
            raise ValueError(f"at most {MAX_READINGS} readings per record")
        if st.next_seq >= U32_MAX:
            raise ChainExhausted("sequence counter exhausted; reboot to continue")
        flags = Flags.NONE
        if time_synced:
            flags |= Flags.TIME_SYNCED
        if sensor_fault:
            flags |= Flags.SENSOR_FAULT
        if st.next_seq == 0:
            flags |= Flags.BOOT_START
        if st.head is None:
            flags |= Flags.CHAIN_START
        unsigned = Record(
            key_id=self.signer.key_id,
            boot=st.boot,
            seq=st.next_seq,
            time_ms=time_ms,
            flags=int(flags),
            prev=st.head or ZERO_DIGEST,
            readings=tuple(readings),
        )
        digest = unsigned.digest()
        signature = self.signer.sign_digest(digest)
        new_state = ChainState(st.boot, st.next_seq + 1, digest)
        # Persist before the record leaves the device (SPEC section 5).
        self.store.save(new_state)
        self._state = new_state
        return Record(
            key_id=unsigned.key_id,
            boot=unsigned.boot,
            seq=unsigned.seq,
            time_ms=unsigned.time_ms,
            flags=unsigned.flags,
            prev=unsigned.prev,
            readings=unsigned.readings,
            signature=signature,
        )

"""SignedSense: tamper-evident sensor readings, signed on the device."""

from .device import ChainState, Device, FileStore, MemoryStore
from .keys import KeyMaterialError, Keyring, PinnedKey, SoftwareSigner, fingerprint_of, key_id_of
from .logio import encode_line, read_binary, read_file, read_files, read_text
from .record import Flags, FormatError, Quantity, Reading, Record, decode, record_digest
from .verify import Finding, Report, Severity, verify

__version__ = "0.1.0"

__all__ = [
    "ChainState",
    "Device",
    "FileStore",
    "Finding",
    "Flags",
    "FormatError",
    "KeyMaterialError",
    "Keyring",
    "MemoryStore",
    "PinnedKey",
    "Quantity",
    "Reading",
    "Record",
    "Report",
    "Severity",
    "SoftwareSigner",
    "__version__",
    "decode",
    "encode_line",
    "fingerprint_of",
    "key_id_of",
    "read_binary",
    "read_file",
    "read_files",
    "read_text",
    "record_digest",
    "verify",
]

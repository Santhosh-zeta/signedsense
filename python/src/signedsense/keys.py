"""Public keys, signing and the keyring of pinned device keys."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .record import KEY_ID_LEN, PUBKEY_LEN, SIG_LEN

KEYRING_FORMAT = 1
KEY_LINE_PREFIX = "ss1-key:"

# Order of the P-256 group.
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class KeyMaterialError(ValueError):
    """Raised for unusable key material."""


def key_id_of(public_key: bytes) -> bytes:
    return hashlib.sha256(public_key).digest()[:KEY_ID_LEN]


def fingerprint_of(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def format_key_id(key_id: bytes) -> str:
    h = key_id.hex()
    return "-".join(h[i : i + 4] for i in range(0, len(h), 4))


def load_public_point(public_key: bytes) -> ec.EllipticCurvePublicKey:
    if len(public_key) != PUBKEY_LEN or public_key[0] != 0x04:
        raise KeyMaterialError("public key must be a 65-byte uncompressed P-256 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
    except ValueError as exc:
        raise KeyMaterialError("public key is not a point on P-256") from exc


def public_bytes(key: Union[ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey]) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def verify_digest(public_key: bytes, digest: bytes, signature: bytes) -> bool:
    """Check a raw r||s ECDSA P-256 signature over a 32-byte digest."""
    if len(signature) != SIG_LEN or len(digest) != 32:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (0 < r < P256_N and 0 < s < P256_N):
        return False
    point = load_public_point(public_key)
    try:
        point.verify(
            utils.encode_dss_signature(r, s),
            digest,
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
    except InvalidSignature:
        return False
    return True


class SoftwareSigner:
    """A P-256 key held in software. For tests, simulations and development only."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise KeyMaterialError("only P-256 keys are supported")
        self._key = private_key
        self.public_key = public_bytes(private_key)
        self.key_id = key_id_of(self.public_key)

    @classmethod
    def generate(cls) -> "SoftwareSigner":
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_pem(cls, pem: bytes) -> "SoftwareSigner":
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise KeyMaterialError("PEM file does not hold an EC private key")
        return cls(key)

    def to_pem(self) -> bytes:
        return self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def sign_digest(self, digest: bytes) -> bytes:
        der = self._key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def parse_public_key(text_or_bytes: Union[str, bytes]) -> bytes:
    """Accept a PEM public key, an ``ss1-key:`` line, base64 or hex of the 65-byte point."""
    data = text_or_bytes.encode() if isinstance(text_or_bytes, str) else text_or_bytes
    stripped = data.strip()
    if stripped.startswith(b"-----BEGIN"):
        key = serialization.load_pem_public_key(stripped)
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise KeyMaterialError("PEM file does not hold a P-256 public key")
        return public_bytes(key)
    text = stripped.decode("ascii", errors="strict")
    if text.startswith(KEY_LINE_PREFIX):
        text = text[len(KEY_LINE_PREFIX) :]
    raw: Optional[bytes] = None
    if len(text) == 2 * PUBKEY_LEN:
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raw = None
    if raw is None:
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise KeyMaterialError("not a PEM, hex or base64 public key") from exc
    load_public_point(raw)
    return raw


def key_lines(lines: Iterable[str]) -> Iterator[bytes]:
    """Public keys announced with ``ss1-key:`` lines in a capture."""
    for line in lines:
        line = line.strip()
        idx = line.find(KEY_LINE_PREFIX)
        if idx < 0:
            continue
        yield parse_public_key(line[idx:])


@dataclass(frozen=True)
class PinnedKey:
    public_key: bytes
    label: str

    @property
    def key_id(self) -> bytes:
        return key_id_of(self.public_key)

    @property
    def fingerprint(self) -> str:
        return fingerprint_of(self.public_key)


class Keyring:
    """Device keys the verifier trusts, stored as a small JSON file."""

    def __init__(self, keys: Iterable[PinnedKey] = ()) -> None:
        self._keys: Dict[bytes, PinnedKey] = {}
        for k in keys:
            self.add(k)

    def add(self, key: PinnedKey) -> bool:
        """Add a key. Returns False if it was already pinned."""
        load_public_point(key.public_key)
        existing = self._keys.get(key.key_id)
        if existing is not None:
            if existing.public_key != key.public_key:
                raise KeyMaterialError(
                    f"a different key with id {format_key_id(key.key_id)} is already pinned as '{existing.label}'"
                )
            return False
        self._keys[key.key_id] = key
        return True

    def get(self, key_id: bytes) -> Optional[PinnedKey]:
        return self._keys.get(key_id)

    def __iter__(self) -> Iterator[PinnedKey]:
        return iter(self._keys.values())

    def __len__(self) -> int:
        return len(self._keys)

    # --- file format ----------------------------------------------------

    def to_json(self) -> str:
        doc = {
            "signedsense_keyring": KEYRING_FORMAT,
            "keys": [
                {
                    "label": k.label,
                    "key_id": k.key_id.hex(),
                    "fingerprint": k.fingerprint,
                    "public_key": base64.b64encode(k.public_key).decode(),
                }
                for k in self._keys.values()
            ],
        }
        return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"

    @classmethod
    def from_json(cls, text: str) -> "Keyring":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise KeyMaterialError(f"keyring is not valid JSON: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("signedsense_keyring") != KEYRING_FORMAT:
            raise KeyMaterialError("not a SignedSense keyring (format 1)")
        ring = cls()
        entries = doc.get("keys", [])
        if not isinstance(entries, list):
            raise KeyMaterialError("keyring 'keys' must be a list")
        for entry in entries:
            if not isinstance(entry, dict):
                raise KeyMaterialError("keyring entries must be objects")
            pub = parse_public_key(str(entry.get("public_key", "")))
            ring.add(PinnedKey(pub, str(entry.get("label", ""))))
            # The stored id and fingerprint are for people reading the file;
            # they are recomputed, never trusted.
            stored_id = entry.get("key_id")
            if stored_id is not None and stored_id != key_id_of(pub).hex():
                raise KeyMaterialError(
                    f"keyring entry '{entry.get('label', '')}' has a key_id that does not match its key"
                )
        return ring

    @classmethod
    def load(cls, path: Union[str, Path]) -> "Keyring":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))

    def save(self, path: Union[str, Path]) -> None:
        path = Path(path)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(self.to_json(), encoding="utf-8")
        os.replace(tmp, path)

    def labels(self) -> List[str]:
        return [k.label for k in self._keys.values()]

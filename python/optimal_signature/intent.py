# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""Intent record creation & verification (Ed25519).
Canonical form: JSON, all values strings, keys sorted, separators (',',':'), UTF-8.
The same canonicalization is implemented in cpp/ for interoperability."""
from __future__ import annotations
import base64, hashlib, json, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .watermark import WATERMARK

VERSION = "os-intent-v1"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonicalize(fields: dict[str, str]) -> bytes:
    for k, v in fields.items():
        if not isinstance(v, str):
            raise TypeError(f"field {k} must be str")
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def create_record(key: Ed25519PrivateKey, document: bytes, gesture: str, purpose: str = "contract",
                  attestation: str = "PLACEHOLDER-webauthn-attestation", timestamp: int | None = None) -> dict:
    pub = key.public_key().public_bytes_raw()
    fields = {
        "version": VERSION,
        "purpose": purpose,                 # login | contract | blockchain
        "document_sha256": sha256_hex(document),
        "gesture": gesture,
        "timestamp": str(int(timestamp if timestamp is not None else time.time())),
        "device_attestation": attestation,  # WebAuthn assertion/attestation goes here
        "public_key": _b64(pub),
        "watermark": WATERMARK,
    }
    sig = key.sign(canonicalize(fields))
    return {**fields, "signature": _b64(sig)}


def verify_record(record: dict, document: bytes | None = None, max_age_s: int | None = None) -> bool:
    fields = {k: v for k, v in record.items() if k != "signature"}
    try:
        if fields.get("version") != VERSION:
            return False
        if document is not None and fields["document_sha256"] != sha256_hex(document):
            return False
        if max_age_s is not None and time.time() - int(fields["timestamp"]) > max_age_s:
            return False
        Ed25519PublicKey.from_public_bytes(_unb64(fields["public_key"])).verify(
            _unb64(record["signature"]), canonicalize(fields))
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False

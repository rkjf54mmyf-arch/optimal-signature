# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""Intent record creation and verification (Ed25519).
Canonical form: JSON, all values strings, sorted keys, compact separators, UTF-8.
The same canonicalization is implemented in cpp/."""
from __future__ import annotations
import base64, hashlib, json, re, secrets, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from .watermark import WATERMARK

LEGACY_VERSION = "os-intent-v1"
VERSION = "os-intent-v2"
PURPOSES = ("contract", "login", "blockchain")
CONFIRMATIONS = ("camera", "manual", "demo")
CLOCK_SKEW_S = 300
V1_FIELDS = {"version", "purpose", "document_sha256", "gesture", "timestamp",
             "device_attestation", "public_key", "watermark"}
V2_FIELDS = V1_FIELDS | {"nonce", "confirmation", "challenge"}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonicalize(fields: dict[str, str]) -> bytes:
    if not isinstance(fields, dict):
        raise TypeError("record must be an object")
    for k, v in fields.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise TypeError(f"field {k} must be str")
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("invalid base64 encoding")
    data = base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
    if _b64(data) != s:
        raise ValueError("noncanonical base64 encoding")
    return data


def public_key_text(key) -> str:
    if isinstance(key, Ed25519PrivateKey):
        key = key.public_key()
    return _b64(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def fingerprint(public_key: str) -> str:
    raw = _unb64(public_key)
    if len(raw) != 32:
        raise ValueError("invalid Ed25519 public key")
    h = hashlib.sha256(raw).hexdigest().upper()
    return " ".join(h[i:i + 8] for i in range(0, 32, 8))


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON field: {k}")
        out[k] = v
    return out


def parse_json(data):
    return json.loads(data, object_pairs_hook=_pairs)


def prepare_fields(key: Ed25519PrivateKey, document: bytes, gesture: str, purpose: str = "contract",
                   confirmation: str = "manual", challenge: str = "", timestamp: int | None = None) -> dict:
    from .gesture import SUPPORTED
    if purpose not in PURPOSES:
        raise ValueError(f"unknown purpose: {purpose}")
    if confirmation not in CONFIRMATIONS:
        raise ValueError(f"unknown confirmation mode: {confirmation}")
    if confirmation == "manual":
        if gesture != "manual":
            raise ValueError("manual confirmation must use gesture 'manual'")
    elif gesture not in SUPPORTED:
        raise ValueError(f"unsupported gesture: {gesture}")
    if not isinstance(challenge, str) or (challenge and not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", challenge)):
        raise ValueError("invalid challenge")
    return {
        "version": VERSION,
        "purpose": purpose,
        "document_sha256": sha256_hex(document),
        "gesture": gesture,
        "timestamp": str(int(timestamp if timestamp is not None else time.time())),
        "device_attestation": "none",
        "public_key": public_key_text(key),
        "watermark": WATERMARK,
        "nonce": secrets.token_urlsafe(16),
        "confirmation": confirmation,
        "challenge": challenge,
    }


def sign_fields(key: Ed25519PrivateKey, fields: dict) -> dict:
    return {**fields, "signature": _b64(key.sign(canonicalize(fields)))}


def create_record(key: Ed25519PrivateKey, document: bytes, gesture: str, purpose: str = "contract",
                  attestation: str = "none", timestamp: int | None = None,
                  confirmation: str | None = None, challenge: str = "") -> dict:
    if confirmation is None:
        confirmation = "manual" if gesture == "manual" else "camera"
    fields = prepare_fields(key, document, gesture, purpose, confirmation, challenge, timestamp)
    fields["device_attestation"] = attestation
    return sign_fields(key, fields)


def inspect_record(record, document: bytes | None = None, max_age_s: int | None = None,
                   trusted_public_key: str | None = None, purpose: str | None = None,
                   allow_demo: bool = True) -> dict:
    """Return verification details. Never raises for malformed records."""
    try:
        if not isinstance(record, dict):
            raise ValueError("record is not a JSON object")
        fields = {k: v for k, v in record.items() if k != "signature"}
        version = fields.get("version")
        if version == VERSION:
            expected = V2_FIELDS
        elif version == LEGACY_VERSION:
            expected = V1_FIELDS
        else:
            raise ValueError("unsupported record version")
        if set(fields) != expected or "signature" not in record:
            raise ValueError("record fields are missing or unexpected")
        data = canonicalize(fields)
        pub = fields["public_key"]
        Ed25519PublicKey.from_public_bytes(_unb64(pub)).verify(_unb64(record["signature"]), data)
        if not re.fullmatch(r"[0-9]{1,12}", fields["timestamp"]):
            raise ValueError("invalid timestamp")
        if not re.fullmatch(r"[0-9a-f]{64}", fields["document_sha256"]):
            raise ValueError("invalid document hash")
        if fields["purpose"] not in PURPOSES:
            raise ValueError("unknown purpose")
        if document is not None and fields["document_sha256"] != sha256_hex(document):
            raise ValueError("document does not match the signed record")
        if trusted_public_key is not None and pub != trusted_public_key:
            raise ValueError("record was signed by a different key")
        if purpose is not None and fields["purpose"] != purpose:
            raise ValueError("purpose does not match")
        if max_age_s is not None:
            if max_age_s < 0:
                raise ValueError("maximum age must not be negative")
            age = time.time() - int(fields["timestamp"])
            if age > max_age_s:
                raise ValueError("record is too old")
            if age < -CLOCK_SKEW_S:
                raise ValueError("record timestamp is in the future")
        confirmation = "legacy"
        passkey = False
        if version == VERSION:
            from .gesture import SUPPORTED
            confirmation = fields["confirmation"]
            if confirmation not in CONFIRMATIONS:
                raise ValueError("unknown confirmation mode")
            if confirmation == "manual":
                if fields["gesture"] != "manual":
                    raise ValueError("invalid manual confirmation")
            elif fields["gesture"] not in SUPPORTED:
                raise ValueError("unsupported gesture")
            if len(_unb64(fields["nonce"])) != 16:
                raise ValueError("invalid nonce")
            if fields["challenge"] and not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", fields["challenge"]):
                raise ValueError("invalid challenge")
            if confirmation == "demo" and not allow_demo:
                raise ValueError("demo record: the gesture was simulated")
            if fields["device_attestation"] != "none":
                from .passkeys import verify_assertion
                verify_assertion(fields)
                passkey = True
        return {
            "valid": True,
            "reason": "signature is valid",
            "public_key": pub,
            "fingerprint": fingerprint(pub),
            "signer_checked": trusted_public_key is not None,
            "document_checked": document is not None,
            "confirmation": confirmation,
            "passkey": passkey,
            "gesture": fields["gesture"],
            "purpose": fields["purpose"],
            "timestamp": int(fields["timestamp"]),
            "challenge": fields.get("challenge", ""),
        }
    except InvalidSignature:
        return {"valid": False, "reason": "signature is invalid or the record was changed"}
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError, RecursionError) as e:
        return {"valid": False, "reason": str(e) or "invalid record"}


def verify_record(record: dict, document: bytes | None = None, max_age_s: int | None = None,
                  trusted_public_key: str | None = None, purpose: str | None = None,
                  allow_demo: bool = True) -> bool:
    return inspect_record(record, document, max_age_s, trusted_public_key, purpose, allow_demo)["valid"]

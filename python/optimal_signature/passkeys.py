# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""WebAuthn passkey enrollment and assertion verification.
Only public credential data and signed assertions are stored."""
from __future__ import annotations
import hashlib, json, re
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding, ed25519
from cryptography.exceptions import InvalidSignature
from .intent import _b64, _unb64, canonicalize, parse_json, public_key_text
from .keys import read_limited, write_file

RP_ID = "localhost"


def assertion_challenge(fields: dict) -> str:
    bound = {k: v for k, v in fields.items() if k not in ("device_attestation", "signature")}
    return _b64(hashlib.sha256(canonicalize(bound)).digest())


def load_credential_key(spki: str, alg: int):
    key = serialization.load_der_public_key(_unb64(spki))
    if alg == -7 and isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    if alg == -257 and isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048:
        return key
    if alg == -8 and isinstance(key, ed25519.Ed25519PublicKey):
        return key
    raise ValueError("unsupported passkey algorithm")


def check_client(client: bytes, expected_type: str, challenge: str, origin: str) -> None:
    if not isinstance(origin, str) or not re.fullmatch(r"http://localhost:[0-9]{1,5}", origin):
        raise ValueError("invalid passkey origin")
    data = parse_json(client)
    if not isinstance(data, dict):
        raise ValueError("invalid passkey client data")
    if data.get("type") != expected_type or data.get("challenge") != challenge or data.get("origin") != origin:
        raise ValueError("passkey response does not match this request")
    if data.get("crossOrigin", False) is not False:
        raise ValueError("cross-origin passkey response rejected")


def check_auth(auth: bytes) -> int:
    if len(auth) < 37:
        raise ValueError("invalid authenticator data")
    if auth[:32] != hashlib.sha256(RP_ID.encode()).digest():
        raise ValueError("passkey belongs to a different site")
    flags = auth[32]
    if not (flags & 0x01) or not (flags & 0x04):
        raise ValueError("passkey did not verify the user")
    return int.from_bytes(auth[33:37], "big")


def registration(challenge: str, origin: str, body: dict) -> dict:
    client = _unb64(body["client_data"])
    auth = _unb64(body["authenticator_data"])
    check_client(client, "webauthn.create", challenge, origin)
    counter = check_auth(auth)
    cred_id = body["credential_id"]
    raw_id = _unb64(cred_id)
    if not raw_id or len(raw_id) > 1023:
        raise ValueError("invalid passkey identifier")
    if not (auth[32] & 0x40) or len(auth) < 55:
        raise ValueError("passkey registration has no credential data")
    length = int.from_bytes(auth[53:55], "big")
    if auth[55:55 + length] != raw_id:
        raise ValueError("passkey registration identifier mismatch")
    alg = int(body["alg"])
    load_credential_key(body["credential_public_key"], alg)
    return {"credential_id": cred_id, "credential_public_key": body["credential_public_key"],
            "alg": alg, "counter": counter}


def _enrollment_bytes(credential: dict, signing_public: str) -> bytes:
    stable = {k: str(credential[k]) for k in ("credential_id", "credential_public_key", "alg")}
    stable["signing_public_key"] = signing_public
    return b"optimal-signature-passkey-enrollment\x00" + canonicalize(stable)


def save_enrollment(path: Path, signing_key, credential: dict) -> None:
    sig = signing_key.sign(_enrollment_bytes(credential, public_key_text(signing_key)))
    write_file(path, (json.dumps({"credential": credential, "signature": _b64(sig)}, indent=2) + "\n").encode(),
               private=True, overwrite=True)


def load_enrollment(path: Path, signing_key):
    if not path.exists():
        return None
    try:
        data = parse_json(read_limited(path, 16384))
        credential = data["credential"]
        signing_key.public_key().verify(
            _unb64(data["signature"]), _enrollment_bytes(credential, public_key_text(signing_key)))
        load_credential_key(credential["credential_public_key"], int(credential["alg"]))
        return credential
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise ValueError("saved passkey enrollment is invalid") from None


def make_assertion(credential: dict, origin: str, body: dict) -> str:
    if body.get("credential_id") != credential["credential_id"]:
        raise ValueError("a different passkey was used")
    return json.dumps({
        "type": "webauthn",
        "credential_id": credential["credential_id"],
        "credential_public_key": credential["credential_public_key"],
        "alg": str(credential["alg"]),
        "origin": origin,
        "client_data": body["client_data"],
        "authenticator_data": body["authenticator_data"],
        "signature": body["signature"],
    }, sort_keys=True, separators=(",", ":"))


def verify_assertion(fields: dict, challenge: str | None = None) -> int:
    data = parse_json(fields["device_attestation"])
    if not isinstance(data, dict) or data.get("type") != "webauthn":
        raise ValueError("unknown authenticator data")
    client = _unb64(data["client_data"])
    auth = _unb64(data["authenticator_data"])
    check_client(client, "webauthn.get", challenge or assertion_challenge(fields), data["origin"])
    counter = check_auth(auth)
    key = load_credential_key(data["credential_public_key"], int(data["alg"]))
    signed = auth + hashlib.sha256(client).digest()
    sig = _unb64(data["signature"])
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            key.verify(sig, signed)
    except InvalidSignature:
        raise ValueError("passkey signature is invalid") from None
    return counter

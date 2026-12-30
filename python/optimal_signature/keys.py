# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""Passphrase-encrypted signing keys and safe local file handling."""
from __future__ import annotations
import os, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .intent import public_key_text, _unb64

MAX_DOCUMENT = 25 * 1024 * 1024
MAX_RECORD = 128 * 1024


def data_dir(value: str | os.PathLike | None = None) -> Path:
    return Path(value or os.environ.get("OPTIMAL_SIGNATURE_HOME") or (Path.home() / ".optimal-signature")).expanduser().absolute()


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)


def same_file(a, b) -> bool:
    a, b = Path(a), Path(b)
    if a.resolve() == b.resolve():
        return True
    try:
        return a.exists() and b.exists() and os.path.samefile(a, b)
    except OSError:
        return False


def read_limited(path, limit: int = MAX_DOCUMENT) -> bytes:
    p = Path(path).expanduser()
    if not p.is_file():
        raise ValueError(f"file not found or not a regular file: {p}")
    with p.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file is too large (limit {limit // 1024} KiB): {p}")
    return data


def write_file(path, data: bytes, *, private: bool = False, overwrite: bool = False) -> None:
    """Write atomically. Refuse to replace an existing file unless overwrite is set."""
    p = Path(path).expanduser()
    if not p.parent.is_dir():
        raise ValueError(f"directory does not exist: {p.parent}")
    fd, tmp = tempfile.mkstemp(prefix=".optsig-", dir=str(p.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600 if private else 0o644)
        if overwrite:
            os.replace(tmp, p)
        else:
            try:
                os.link(tmp, p)
            except FileExistsError:
                raise FileExistsError(f"file already exists: {p}") from None
            except OSError:
                # Filesystems without hard links (some USB drives / Windows shares).
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
                out = os.open(p, flags, 0o600 if private else 0o644)
                try:
                    with os.fdopen(out, "wb") as f:
                        f.write(data)
                except BaseException:
                    try: p.unlink()
                    except OSError: pass
                    raise
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def generate_key(path, passphrase: str) -> tuple[str, Path]:
    if not isinstance(passphrase, str) or len(passphrase) < 10:
        raise ValueError("passphrase must contain at least 10 characters")
    p = Path(path).expanduser()
    pubpath = public_path(p)
    protected = [p, pubpath]
    for q in protected:
        if q.exists() or q.is_symlink():
            raise FileExistsError(f"file already exists: {q}")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(passphrase.encode("utf-8")))
    pub = public_key_text(key)
    write_file(p, pem, private=True)
    try:
        write_file(pubpath, (pub + "\n").encode("ascii"))
    except BaseException:
        p.unlink()
        raise
    return pub, pubpath


def public_path(path) -> Path:
    p = Path(path).expanduser()
    return p.with_name(p.name + ".pub")


def load_key(path, passphrase: str) -> Ed25519PrivateKey:
    pem = read_limited(path, 16384)
    try:
        key = serialization.load_pem_private_key(pem, password=passphrase.encode("utf-8"))
    except (ValueError, TypeError):
        raise ValueError("incorrect passphrase or invalid encrypted key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("key is not an Ed25519 private key")
    return key


def parse_public_key(value: str) -> str:
    value = value.strip()
    raw = _unb64(value)
    Ed25519PublicKey.from_public_bytes(raw)
    return value


def read_public_key(value: str) -> str:
    p = Path(value).expanduser()
    if p.is_file():
        return parse_public_key(read_limited(p, 4096).decode("utf-8"))
    try:
        return parse_public_key(value)
    except ValueError:
        raise ValueError(f"trusted key is neither a public-key file nor a valid public key: {value}") from None

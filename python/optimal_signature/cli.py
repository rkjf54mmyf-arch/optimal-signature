# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""Command-line interface: optimal-signature --help."""
from __future__ import annotations
import argparse, getpass, json, os, secrets, sys
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from . import __version__
from .watermark import WATERMARK
from .gesture import GESTURES, SUPPORTED, MockDetector, CameraDetector, download_model, model_file
from .intent import (PURPOSES, create_record, inspect_record, parse_json, fingerprint,
                     public_key_text)
from .keys import (MAX_DOCUMENT, MAX_RECORD, data_dir, ensure_private_dir, generate_key,
                   load_key, public_path, read_limited, read_public_key, same_file, write_file)
from .ledger import Ledger


def record_bytes(record: dict) -> bytes:
    return (json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def passphrase(confirm: bool = False, use_env: bool = False) -> str:
    if use_env:
        value = os.environ.get("OPTIMAL_SIGNATURE_PASSPHRASE")
        if not value:
            raise ValueError("OPTIMAL_SIGNATURE_PASSPHRASE is not set")
        return value
    if not sys.stdin or not sys.stdin.isatty():
        raise ValueError("no interactive terminal for the passphrase; for automation use --passphrase-env")
    value = getpass.getpass("Key passphrase: ")
    if confirm and value != getpass.getpass("Repeat passphrase: "):
        raise ValueError("passphrases do not match")
    return value


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="optimal-signature", description="Sign and verify files locally with Optimal Signature.",
                                epilog=WATERMARK)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--data-dir", help="private data directory (default: ~/.optimal-signature or OPTIMAL_SIGNATURE_HOME)")
    sub = p.add_subparsers(dest="cmd")

    def add_key(sp):
        sp.add_argument("--key", help="encrypted private-key file (default: signing-key.pem in the data directory)")
        sp.add_argument("--passphrase-env", action="store_true",
                        help="read passphrase from OPTIMAL_SIGNATURE_PASSPHRASE")

    k = sub.add_parser("keygen", help="create a persistent passphrase-encrypted signing key")
    add_key(k)
    pk = sub.add_parser("public-key", help="show the public key to share with verifiers")
    pk.add_argument("--key")

    s = sub.add_parser("sign", help="sign a file and create a separate signature record")
    s.add_argument("document")
    add_key(s)
    s.add_argument("--gesture", choices=list(GESTURES), help="gesture to request (camera mode defaults to a random gesture)")
    s.add_argument("--purpose", default="contract", choices=PURPOSES)
    modes = s.add_mutually_exclusive_group()
    modes.add_argument("--camera", action="store_true", help="confirm with a camera gesture (MediaPipe)")
    modes.add_argument("--manual", action="store_true", help="confirm by typing SIGN (default without a camera)")
    modes.add_argument("--demo", action="store_true", help="simulate a gesture; the record is marked as a demo")
    s.add_argument("--fail-gesture", action="store_true", help=argparse.SUPPRESS)
    s.add_argument("--model", help="path to the Face Landmarker model")
    s.add_argument("--camera-index", type=int, default=0)
    s.add_argument("--timeout", type=float, default=10.0)
    s.add_argument("--challenge", default="", help="single-use challenge issued by the verifier")
    s.add_argument("--out", help="signature file (default: DOCUMENT.sig.json); '-' writes JSON to stdout")
    s.add_argument("--force", action="store_true", help="replace an existing signature file")

    v = sub.add_parser("verify", help="verify a signature record and its document")
    v.add_argument("record")
    doc = v.add_mutually_exclusive_group(required=True)
    doc.add_argument("--document")
    doc.add_argument("--record-only", action="store_true", help="check the record without comparing a document")
    trust = v.add_mutually_exclusive_group()
    trust.add_argument("--trusted-key", help="trusted public-key file or encoded public key")
    trust.add_argument("--any-signer", action="store_true", help="check integrity without authenticating the signer")
    v.add_argument("--max-age", type=int, help="maximum record age in seconds")
    v.add_argument("--purpose", choices=PURPOSES)
    v.add_argument("--consume-challenge", action="store_true",
                   help="require and consume a single-use challenge issued in this data directory")
    v.add_argument("--allow-demo", action="store_true", help="accept simulated demo records")

    c = sub.add_parser("challenge", help="issue a single-use challenge for a document")
    c.add_argument("--document", required=True)
    c.add_argument("--purpose", default="contract", choices=PURPOSES)
    c.add_argument("--ttl", type=int, default=600, help="lifetime in seconds (default: 600)")

    h = sub.add_parser("history", help="list locally created signature records")
    add_key(h)
    h.add_argument("--delete-all", action="store_true", help="delete saved history; separately saved signature files remain")
    h.add_argument("--yes", action="store_true", help="confirm deletion of history")

    m = sub.add_parser("download-model", help="download the optional camera model (3.8 MB) and check its checksum")
    m.add_argument("--model")

    w = sub.add_parser("serve", help="start the local web app (default command)")
    w.add_argument("--port", type=int, default=8765, help="local port; 0 chooses a free port")
    w.add_argument("--open", action="store_true", help="open the app in the default browser")

    sub.add_parser("demo", help="run a self-contained demo without saving files")
    return p


def info(msg: str):
    print(msg, file=sys.stderr)


def main(argv=None) -> int:
    p = parser()
    a = p.parse_args(argv)
    directory = data_dir(a.data_dir)
    try:
        if a.cmd in (None, "serve"):
            from .web import serve
            return serve(directory, getattr(a, "port", 8765), getattr(a, "open", a.cmd is None))
        if a.cmd == "demo":
            key = Ed25519PrivateKey.generate()
            doc = b"Optimal Signature demo document"
            r = create_record(key, doc, "smile", confirmation="demo")
            good = inspect_record(r, doc, trusted_public_key=public_key_text(key))["valid"]
            changed = inspect_record(r, doc + b"!", trusted_public_key=public_key_text(key))["valid"]
            print(WATERMARK)
            print("Original document:", "VALID (demo)" if good else "INVALID")
            print("Changed document:", "VALID" if changed else "INVALID")
            print("Nothing was saved.")
            return 0 if good and not changed else 1

        if a.cmd == "download-model":
            print(download_model(directory, a.model))
            return 0

        if a.cmd == "challenge":
            doc = read_limited(a.document)
            print(json.dumps(Ledger(directory).issue(doc, a.purpose, a.ttl), indent=2))
            return 0

        keypath = Path(a.key).expanduser() if getattr(a, "key", None) else directory / "signing-key.pem"

        if a.cmd == "keygen":
            if not a.key:
                ensure_private_dir(directory)
            if keypath.exists() or keypath.is_symlink() or public_path(keypath).exists():
                raise FileExistsError(f"a key already exists at {keypath}; existing keys are never overwritten")
            pub, pubpath = generate_key(keypath, passphrase(True, a.passphrase_env))
            print(f"Encrypted private key: {keypath}")
            print(f"Public key file: {pubpath}")
            print(f"Public key: {pub}")
            print(f"Fingerprint: {fingerprint(pub)}")
            info("Back up the encrypted private key. A lost passphrase cannot be recovered.")
            return 0

        if a.cmd == "public-key":
            pub = read_public_key(str(public_path(keypath))) if public_path(keypath).is_file() else None
            if pub is None:
                raise ValueError(f"public key not found: {public_path(keypath)}. Run 'optimal-signature keygen' first.")
            print(pub)
            info(f"Fingerprint: {fingerprint(pub)}")
            return 0

        if a.cmd == "history":
            ledger = Ledger(directory)
            if a.delete_all:
                if not a.yes:
                    raise ValueError("add --yes to delete all saved history")
                with ledger.connect() as c:
                    c.execute("DELETE FROM records")
                print("Saved history deleted.")
                return 0
            pp = public_path(keypath)
            if not pp.is_file():
                raise ValueError("no key found; run 'optimal-signature keygen' first")
            for item in ledger.list_records(read_public_key(str(pp))):
                r = item["record"]
                when = datetime.fromtimestamp(int(r["timestamp"]), timezone.utc).astimezone().isoformat(timespec="seconds")
                name = "".join(ch if ch.isprintable() else "?" for ch in item["name"])
                print(f"{when}\t{r['confirmation']}\t{r['purpose']}\t{name}")
            return 0

        if a.cmd == "sign":
            return do_sign(a, directory, keypath)

        if a.cmd == "verify":
            try:
                rec = parse_json(read_limited(a.record, MAX_RECORD))
            except (ValueError, UnicodeError) as e:
                print(f"INVALID: {e}")
                return 1
            doc = None if a.record_only else read_limited(a.document)
            trusted = None
            if a.trusted_key:
                trusted = read_public_key(a.trusted_key)
            elif not a.any_signer:
                pp = public_path(keypath)
                if not pp.is_file():
                    raise ValueError("specify --trusted-key with the signer's public key, or --any-signer to check integrity only")
                trusted = read_public_key(str(pp))
                info(f"Checking signer against local public key: {pp}")
            result = inspect_record(rec, doc, a.max_age, trusted, a.purpose, a.allow_demo)
            if result["valid"] and a.consume_challenge:
                try:
                    Ledger(directory).consume(rec)
                    result["challenge_consumed"] = True
                except ValueError as e:
                    result = {"valid": False, "reason": str(e)}
            if not result["valid"]:
                print(f"INVALID: {result['reason']}")
                return 1
            print("VALID" if trusted else "VALID SIGNATURE (signer identity not checked)")
            print(f"Signer fingerprint: {result['fingerprint']}")
            print(f"Confirmation: {result['confirmation']}; gesture: {result['gesture']}; purpose: {result['purpose']}")
            print("Passkey:", "verified" if result["passkey"] else "none")
            when = datetime.fromtimestamp(result["timestamp"], timezone.utc).astimezone().isoformat(timespec="seconds")
            print(f"Signed: {when}")
            if a.record_only:
                print("Document: not checked")
            else:
                print("Document: matches")
            if result["confirmation"] == "demo":
                print("Warning: demo record; the gesture was simulated.")
            elif result["confirmation"] == "legacy":
                print("Warning: legacy v1 record; it does not state how signing was confirmed.")
            if not a.consume_challenge:
                print("Replay: not checked (use --consume-challenge for single-use verification)")
            else:
                print("Replay: challenge consumed; this challenge cannot be used again")
            return 0
        p.error("unknown command")
    except (OSError, ValueError, TypeError, KeyError) as e:
        info(f"Error: {e}")
        return 1
    except (KeyboardInterrupt, EOFError):
        info("Cancelled.")
        return 130
    return 1


def do_sign(a, directory: Path, keypath: Path) -> int:
    document_path = Path(a.document).expanduser()
    document = read_limited(document_path, MAX_DOCUMENT)
    out = a.out or (str(document_path) + ".sig.json")
    if out != "-":
        outpath = Path(out).expanduser()
        protected = [document_path, keypath, public_path(keypath), directory / "passkey.json",
                     directory / "history.sqlite3", directory / "face_landmarker.task"]
        if any(same_file(outpath, q) for q in protected):
            raise ValueError("output must not overwrite the document, a key, or application data")
        if not outpath.parent.is_dir():
            raise ValueError(f"directory does not exist: {outpath.parent}")
        if (outpath.exists() or outpath.is_symlink()) and not a.force:
            raise FileExistsError(f"file already exists: {outpath}; choose another --out or use --force")

    mode = "camera" if a.camera else ("demo" if a.demo or a.fail_gesture else "manual")
    gesture = a.gesture
    if mode == "manual":
        if gesture is not None:
            raise ValueError("--gesture requires --camera or --demo")
        gesture = "manual"
    else:
        gesture = gesture or (secrets.choice(SUPPORTED) if mode == "camera" else "wink_left")
        if gesture not in SUPPORTED:
            raise ValueError(f"unsupported gesture: {gesture}")

    if mode == "demo" and not keypath.exists() and not a.key:
        key = Ed25519PrivateKey.generate()
        info("Demo: using a temporary key because no signing key exists.")
    else:
        if not keypath.is_file():
            raise ValueError(f"signing key not found: {keypath}. Run 'optimal-signature keygen' first.")
        # Validate other inputs before asking for the passphrase.
        if a.challenge:
            import re
            if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", a.challenge):
                raise ValueError("invalid challenge")
        key = load_key(keypath, passphrase(False, a.passphrase_env))

    info(WATERMARK)
    info(f"Document: {document_path}")
    import hashlib
    info(f"SHA-256: {hashlib.sha256(document).hexdigest()}")
    info(f"Purpose: {a.purpose}")
    if mode == "manual":
        if not sys.stdin or not sys.stdin.isatty():
            raise ValueError("manual confirmation requires an interactive terminal")
        info("Type SIGN to confirm that you intend to sign this document:")
        if input().strip() != "SIGN":
            info("Intent not confirmed; nothing signed.")
            return 2
    elif mode == "camera":
        info(f"Perform this gesture now: {gesture.replace('_', ' ')}")
        with CameraDetector(model_file(directory, a.model), a.camera_index, a.timeout) as det:
            result = det.detect(gesture)
        if not result.detected:
            info("Intent not confirmed; nothing signed.")
            return 2
        info(f"Gesture detected; score={result.score:.2f}")
    else:
        result = MockDetector(succeed=not a.fail_gesture).detect(gesture)
        if not result.detected:
            info("Intent not confirmed; nothing signed.")
            return 2
        info("Demo: simulated gesture. This record will be marked as a demo.")

    rec = create_record(key, document, gesture, a.purpose, confirmation=mode, challenge=a.challenge)
    if out == "-":
        Ledger(directory).add_record(document_path.name, rec)
        sys.stdout.write(record_bytes(rec).decode("utf-8"))
    else:
        write_file(outpath, record_bytes(rec), overwrite=a.force)
        Ledger(directory).add_record(document_path.name, rec)
        info(f"Signature record written to {outpath}")
        print(outpath)
    info(f"Signer fingerprint: {fingerprint(rec['public_key'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

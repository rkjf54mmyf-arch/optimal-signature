# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""CLI demo: python -m optimal_signature.cli sign|verify ..."""
from __future__ import annotations
import argparse, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .watermark import WATERMARK
from .gesture import MockDetector, GESTURES
from .intent import create_record, verify_record


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="optimal-signature", epilog=WATERMARK)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign"); s.add_argument("document"); s.add_argument("--gesture", default="wink_left", choices=GESTURES)
    s.add_argument("--purpose", default="contract", choices=["login", "contract", "blockchain"])
    s.add_argument("--camera", action="store_true", help="use real camera (MediaPipe)")
    s.add_argument("--fail-gesture", action="store_true", help="mock: simulate no gesture")
    s.add_argument("--out", default="-")
    v = sub.add_parser("verify"); v.add_argument("record"); v.add_argument("--document")
    a = p.parse_args(argv)
    print(WATERMARK)
    if a.cmd == "sign":
        if a.camera:
            from .gesture import CameraDetector
            det = CameraDetector()
        else:
            det = MockDetector(succeed=not a.fail_gesture)
        print(f"[1] Biometric auth: (placeholder — would call WebAuthn platform authenticator)")
        print(f"[2] Perform intent gesture: {a.gesture}")
        r = det.detect(a.gesture)
        print(f"    detected={r.detected} score={r.score:.2f} mode={r.mode}")
        if not r.detected:
            print("Intent not confirmed; nothing signed."); return 2
        doc = open(a.document, "rb").read()
        key = Ed25519PrivateKey.generate()  # demo: ephemeral key; real: passkey/secure enclave
        rec = create_record(key, doc, a.gesture, a.purpose)
        out = json.dumps(rec, indent=2, ensure_ascii=False)
        if a.out == "-": print(out)
        else: open(a.out, "w", encoding="utf-8").write(out + "\n"); print(f"record written to {a.out}")
        return 0
    rec = json.load(open(a.record, encoding="utf-8"))
    doc = open(a.document, "rb").read() if a.document else None
    ok = verify_record(rec, doc)
    print("VALID" if ok else "INVALID")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

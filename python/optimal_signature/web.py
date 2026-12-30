# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""Local web app. Listens on the loopback interface only."""
from __future__ import annotations
import base64, hmac, json, secrets, threading, time, webbrowser
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from . import __version__
from .intent import (PURPOSES, _b64, fingerprint, inspect_record,
                     parse_json, prepare_fields, public_key_text, sign_fields)
from .gesture import SUPPORTED, CameraDetector, MockDetector, download_model, model_file
from .keys import (MAX_DOCUMENT, MAX_RECORD, ensure_private_dir, generate_key, load_key,
                   parse_public_key)
from .ledger import Ledger
from . import passkeys
from .passkeys import assertion_challenge
from .watermark import WATERMARK

IDLE_SECONDS = 15 * 60
REQUEST_SECONDS = 120
MAX_BODY = (MAX_DOCUMENT * 4 // 3) + 512 * 1024


def decode_document(body) -> bytes:
    value = body.get("document")
    if not isinstance(value, str):
        raise ValueError("choose a document")
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError("invalid document encoding") from None
    if len(data) > MAX_DOCUMENT:
        raise ValueError("document is too large (limit 25 MiB)")
    return data


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, directory, port=8765):
        self.directory = Path(directory)
        self.keypath = self.directory / "signing-key.pem"
        self.passkeypath = self.directory / "passkey.json"
        self.token = secrets.token_urlsafe(32)
        self.lock = threading.RLock()
        self.key = None
        self.last_active = time.monotonic()
        self.pending = {}
        self.enrollment = None
        super().__init__(("127.0.0.1", port), Handler)
        self.port = self.server_address[1]
        self.origin = f"http://localhost:{self.port}"

    def lock_app(self):
        self.key = None
        self.pending.clear()
        self.enrollment = None

    def expire(self):
        now = time.monotonic()
        if self.key is not None and now - self.last_active > IDLE_SECONDS:
            self.lock_app()
        for k, v in list(self.pending.items()):
            if now - v["created"] > REQUEST_SECONDS:
                del self.pending[k]
        if self.enrollment and now - self.enrollment["created"] > REQUEST_SECONDS:
            self.enrollment = None

    def require_key(self):
        if self.key is None:
            raise PermissionError("unlock the app first")
        return self.key

    def dispatch(self, route: str, b: dict):
        if not isinstance(b, dict):
            raise ValueError("request must be a JSON object")
        with self.lock:
            self.expire()
            if route == "status":
                credential = passkeys.load_enrollment(self.passkeypath, self.key) if self.key else None
                result = {"version": __version__, "key_exists": self.keypath.exists(),
                          "unlocked": self.key is not None, "watermark": WATERMARK,
                          "model_available": model_file(self.directory).is_file(),
                          "gestures": list(SUPPORTED)}
                if self.key:
                    pub = public_key_text(self.key)
                    result.update(public_key=pub, fingerprint=fingerprint(pub),
                                  passkey=credential["credential_id"] if credential else None)
                return result
            if route == "lock":
                self.lock_app()
                return {"ok": True}
            if route in ("create-key", "unlock"):
                pw = b.get("passphrase")
                if not isinstance(pw, str) or len(pw) > 1024:
                    raise ValueError("enter a passphrase")
                if route == "create-key":
                    ensure_private_dir(self.directory)
                    generate_key(self.keypath, pw)
                try:
                    key = load_key(self.keypath, pw)
                except ValueError:
                    time.sleep(0.4)
                    raise
                self.lock_app()
                self.key = key
                self.last_active = time.monotonic()
                Ledger(self.directory)
                return {"ok": True}

            if route == "verify":
                raw = b.get("record")
                if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_RECORD:
                    raise ValueError("choose a signature record")
                try:
                    rec = parse_json(raw)
                except (ValueError, RecursionError):
                    return {"valid": False, "reason": "signature record is not valid JSON"}
                doc = decode_document(b)
                trusted = b.get("trusted_key", "")
                if not isinstance(trusted, str):
                    raise ValueError("invalid trusted key")
                trusted = parse_public_key(trusted) if trusted.strip() else None
                purpose = b.get("purpose") or None
                if purpose is not None and purpose not in PURPOSES:
                    raise ValueError("unknown purpose")
                max_age = b.get("max_age")
                if max_age is not None and (not isinstance(max_age, int) or isinstance(max_age, bool) or max_age < 0):
                    raise ValueError("maximum age must be a non-negative number of seconds")
                result = inspect_record(rec, doc, max_age, trusted, purpose, bool(b.get("allow_demo", False)))
                if result["valid"] and b.get("consume_challenge"):
                    self.require_key()
                    try:
                        Ledger(self.directory).consume(rec)
                        result["challenge_consumed"] = True
                    except ValueError as e:
                        return {"valid": False, "reason": str(e)}
                return result

            key = self.require_key()
            self.last_active = time.monotonic()
            ledger = Ledger(self.directory)

            if route == "history":
                return {"records": ledger.list_records(public_key_text(key))}
            if route == "history/clear":
                with ledger.connect() as c:
                    c.execute("DELETE FROM records")
                return {"ok": True}
            if route == "download-model":
                download_model(self.directory)
                return {"ok": True}
            if route == "challenge":
                return ledger.issue(decode_document(b), b.get("purpose", "contract"))

            if route == "passkey/register-start":
                if passkeys.load_enrollment(self.passkeypath, key):
                    raise ValueError("a passkey is already enrolled")
                challenge = _b64(secrets.token_bytes(32))
                self.enrollment = {"action": "register", "challenge": challenge, "created": time.monotonic()}
                return {"challenge": challenge, "rp_id": passkeys.RP_ID,
                        "user_id": _b64(secrets.token_bytes(16))}
            if route == "passkey/remove-start":
                credential = passkeys.load_enrollment(self.passkeypath, key)
                if not credential:
                    raise ValueError("no passkey is enrolled")
                challenge = _b64(secrets.token_bytes(32))
                self.enrollment = {"action": "remove", "challenge": challenge, "created": time.monotonic()}
                return {"challenge": challenge, "rp_id": passkeys.RP_ID,
                        "credential_id": credential["credential_id"]}
            if route in ("passkey/register", "passkey/remove"):
                enrollment, self.enrollment = self.enrollment, None
                action = route.split("/")[1]
                if not enrollment or enrollment["action"] != action:
                    raise ValueError("passkey request expired; start again")
                if action == "register":
                    if passkeys.load_enrollment(self.passkeypath, key):
                        raise ValueError("a passkey is already enrolled")
                    credential = passkeys.registration(enrollment["challenge"], self.origin, b)
                    passkeys.save_enrollment(self.passkeypath, key, credential)
                else:
                    credential = passkeys.load_enrollment(self.passkeypath, key)
                    if not credential:
                        raise ValueError("no passkey is enrolled")
                    attestation = passkeys.make_assertion(credential, self.origin, b)
                    self.check_counter(credential, passkeys.verify_assertion(
                        {"device_attestation": attestation}, enrollment["challenge"]))
                    self.passkeypath.unlink()
                self.pending.clear()
                return {"ok": True}

            if route == "prepare":
                doc = decode_document(b)
                mode = b.get("confirmation", "manual")
                gesture = b.get("gesture", "random")
                if mode == "manual":
                    gesture = "manual"
                elif gesture == "random":
                    gesture = secrets.choice(SUPPORTED)
                fields = prepare_fields(key, doc, gesture, b.get("purpose", "contract"),
                                        mode, b.get("challenge", ""))
                name = b.get("name", "document")
                if not isinstance(name, str):
                    raise ValueError("invalid document name")
                name = name.replace("\\", "/").split("/")[-1][:255] or "document"
                if len(self.pending) >= 10:
                    oldest = min(self.pending, key=lambda k: self.pending[k]["created"])
                    del self.pending[oldest]
                rid = secrets.token_urlsafe(18)
                self.pending[rid] = {"created": time.monotonic(), "fields": fields,
                                     "name": name, "confirmed": False}
                return {"id": rid, "gesture": gesture, "document_sha256": fields["document_sha256"],
                        "purpose": fields["purpose"], "confirmation": mode}

            if route in ("confirm", "sign", "cancel"):
                rid = b.get("id")
                if not isinstance(rid, str) or rid not in self.pending:
                    raise ValueError("signing request expired or was already used; start again")
                pending = self.pending[rid]
                fields = pending["fields"]
                if route == "cancel":
                    del self.pending[rid]
                    return {"ok": True}
                if route == "confirm":
                    if pending["confirmed"]:
                        raise ValueError("this request is already confirmed")
                    mode = fields["confirmation"]
                    try:
                        if mode == "manual":
                            if b.get("confirm") is not True:
                                raise ValueError("confirm that you intend to sign")
                        elif mode == "camera":
                            with CameraDetector(model_file(self.directory)) as detector:
                                detected = detector.detect(fields["gesture"])
                            if not detected.detected:
                                raise ValueError("gesture not detected; nothing was signed")
                        elif mode == "demo":
                            if not MockDetector().detect(fields["gesture"]).detected:
                                raise ValueError("gesture not detected")
                        else:
                            raise ValueError("unknown confirmation mode")
                    except BaseException:
                        self.pending.pop(rid, None)
                        raise
                    # Use the time of confirmation, before binding any passkey assertion.
                    fields["timestamp"] = str(int(time.time()))
                    pending["confirmed"] = True
                    credential = passkeys.load_enrollment(self.passkeypath, key)
                    return {"confirmed": True, "passkey_challenge": assertion_challenge(fields) if credential else None,
                            "credential_id": credential["credential_id"] if credential else None,
                            "rp_id": passkeys.RP_ID}

                if not pending["confirmed"]:
                    raise ValueError("confirm your intent before signing")
                del self.pending[rid]
                credential = passkeys.load_enrollment(self.passkeypath, key)
                if credential:
                    assertion = b.get("assertion")
                    if not isinstance(assertion, dict):
                        raise ValueError("passkey confirmation is required; nothing was signed")
                    fields["device_attestation"] = passkeys.make_assertion(credential, self.origin, assertion)
                    counter = passkeys.verify_assertion(fields)
                    self.check_counter(credential, counter)
                    if counter:
                        credential["counter"] = counter
                        passkeys.save_enrollment(self.passkeypath, key, credential)
                rec = sign_fields(key, fields)
                ledger.add_record(pending["name"], rec)
                return {"record": rec, "name": pending["name"]}

            raise ValueError("unknown request")

    @staticmethod
    def check_counter(credential, counter):
        previous = int(credential.get("counter", 0))
        if (counter or previous) and counter <= previous:
            raise ValueError("passkey counter did not increase; authentication rejected")


class Handler(BaseHTTPRequestHandler):
    server: AppServer
    server_version = "OptimalSignature"
    sys_version = ""
    timeout = 30

    def log_message(self, format, *args):
        pass

    def send_data(self, status, data: bytes, content_type="application/json; charset=utf-8", nonce=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        script = f"'nonce-{nonce}'" if nonce else "'none'"
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; script-src {script}; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def json_response(self, status, obj):
        self.send_data(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def valid_host(self):
        return self.headers.get("Host") in (f"localhost:{self.server.port}", f"127.0.0.1:{self.server.port}")

    def do_GET(self):
        if not self.valid_host():
            return self.json_response(403, {"error": "invalid host"})
        if self.path == "/":
            nonce = secrets.token_urlsafe(18)
            template = files("optimal_signature").joinpath("webui.html").read_text(encoding="utf-8")
            html_page = template.replace("__NONCE__", nonce).replace("__WATERMARK__", escape(WATERMARK))
            return self.send_data(200, html_page.encode("utf-8"), "text/html; charset=utf-8", nonce)
        if self.path == "/health":
            return self.json_response(200, {"status": "ok", "version": __version__})
        return self.json_response(404, {"error": "not found"})

    def do_POST(self):
        if not self.valid_host():
            return self.json_response(403, {"error": "invalid host"})
        host = self.headers.get("Host")
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://{host}":
            return self.json_response(403, {"error": "invalid origin"})
        token = self.headers.get("X-Optimal-Token", "")
        if not hmac.compare_digest(token.encode("utf-8"), self.server.token.encode("utf-8")):
            return self.json_response(403, {"error": "open the full address printed by the app"})
        if not self.path.startswith("/api/"):
            return self.json_response(404, {"error": "not found"})
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return self.json_response(415, {"error": "expected application/json"})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.json_response(411, {"error": "content length required"})
        if length < 0 or length > MAX_BODY:
            return self.json_response(413, {"error": "request is too large"})
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("incomplete request")
            body = parse_json(raw)
            result = self.server.dispatch(self.path[5:], body)
            return self.json_response(200, result)
        except PermissionError as e:
            return self.json_response(401, {"error": str(e)})
        except (ValueError, TypeError, KeyError, OSError, RecursionError) as e:
            return self.json_response(400, {"error": str(e) or "invalid request"})
        except Exception:
            return self.json_response(500, {"error": "internal error"})


def serve(directory, port=8765, open_browser=False) -> int:
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    try:
        server = AppServer(directory, port)
    except OSError as e:
        raise OSError(f"could not start local web app on port {port}: {e}. Try --port 0.") from None
    url = f"{server.origin}/#{server.token}"
    print(WATERMARK, flush=True)
    print(f"Optimal Signature is running. Open:\n{url}\nPress Ctrl+C to stop.", flush=True)
    stop = threading.Event()

    def cleaner():
        while not stop.wait(15):
            with server.lock:
                server.expire()

    threading.Thread(target=cleaner, daemon=True).start()
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        stop.set()
        with server.lock:
            server.lock_app()
        server.server_close()
    return 0

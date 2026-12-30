# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
import base64
import hashlib
import http.client
import io
import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from optimal_signature import cli, gesture
from optimal_signature.intent import (create_record, inspect_record, parse_json,
                                      public_key_text, sha256_hex, sign_fields, verify_record, _b64)
from optimal_signature.keys import generate_key, load_key
from optimal_signature.ledger import Ledger
from optimal_signature.watermark import WATERMARK
from optimal_signature.web import AppServer

PW = "correct horse battery"


@pytest.fixture
def home(tmp_path, monkeypatch):
    d = tmp_path / "private"
    monkeypatch.setenv("OPTIMAL_SIGNATURE_HOME", str(d))
    monkeypatch.setenv("OPTIMAL_SIGNATURE_PASSPHRASE", PW)
    return d


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


def test_encrypted_key_persistence_and_no_overwrite(home):
    home.mkdir()
    path = home / "signing-key.pem"
    pub, pp = generate_key(path, PW)
    assert b"ENCRYPTED PRIVATE KEY" in path.read_bytes()
    assert public_key_text(load_key(path, PW)) == pub == pp.read_text().strip()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(ValueError):
        load_key(path, "wrong passphrase")
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        generate_key(path, PW)
    assert path.read_bytes() == before
    with pytest.raises(ValueError):
        generate_key(home / "other.pem", "short")


def test_cli_persistent_signing_and_verification(home, tmp_path, monkeypatch, capsys):
    assert cli.main(["keygen", "--passphrase-env"]) == 0
    doc = tmp_path / "contract.pdf"
    doc.write_bytes(b"\x00contract\xff")
    monkeypatch.setattr(sys, "stdin", type("TTY", (io.StringIO,), {"isatty": lambda self: True})("SIGN\n"))
    monkeypatch.setattr("builtins.input", lambda: "SIGN")
    capsys.readouterr()
    assert cli.main(["sign", str(doc), "--manual", "--passphrase-env", "--out", "-"]) == 0
    rec = json.loads(capsys.readouterr().out)
    assert rec["confirmation"] == "manual"
    assert rec["public_key"] == public_key_text(load_key(home / "signing-key.pem", PW))
    path = tmp_path / "record.json"
    path.write_text(json.dumps(rec))
    assert cli.main(["verify", str(path), "--document", str(doc)]) == 0
    doc.write_bytes(b"changed")
    assert cli.main(["verify", str(path), "--document", str(doc)]) == 1
    assert cli.main(["history"]) == 0
    assert "contract.pdf" in capsys.readouterr().out
    assert cli.main(["history", "--delete-all"]) == 1
    assert cli.main(["history", "--delete-all", "--yes"]) == 0


def test_cli_refuses_unsafe_output_and_missing_files(home, tmp_path, capsys):
    doc = tmp_path / "a.txt"
    doc.write_text("original")
    assert cli.main(["sign", str(doc), "--demo", "--out", str(doc), "--force"]) == 1
    assert doc.read_text() == "original"
    assert cli.main(["sign", str(tmp_path / "missing"), "--demo"]) == 1
    out = tmp_path / "a.txt.sig.json"
    assert cli.main(["sign", str(doc), "--demo"]) == 0
    before = out.read_bytes()
    assert cli.main(["sign", str(doc), "--demo"]) == 1
    assert out.read_bytes() == before
    assert cli.main(["sign", str(doc), "--demo", "--force"]) == 0
    assert cli.main(["keygen", "--passphrase-env"]) == 0
    assert cli.main(["sign", str(doc), "--demo", "--passphrase-env", "--force",
                     "--out", str(home / "signing-key.pem")]) == 1
    assert cli.main(["verify", str(tmp_path / "missing"), "--document", str(doc)]) == 1
    out.write_text("[]")
    assert cli.main(["verify", str(out), "--document", str(doc)]) == 1
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err


def test_manual_cancel_and_noninteractive(home, tmp_path, monkeypatch):
    cli.main(["keygen", "--passphrase-env"])
    d = tmp_path / "d"
    d.write_text("x")
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert cli.main(["sign", str(d), "--manual", "--passphrase-env"]) == 1
    monkeypatch.setattr(sys, "stdin", type("TTY", (io.StringIO,), {"isatty": lambda self: True})(""))
    monkeypatch.setattr("builtins.input", lambda: "no")
    assert cli.main(["sign", str(d), "--manual", "--passphrase-env"]) == 2
    assert not (tmp_path / "d.sig.json").exists()


@pytest.mark.parametrize("record", [None, [], "text", 1, {}, {"version": "os-intent-v2"}])
def test_malformed_records_rejected(record):
    assert verify_record(record, b"x") is False


def test_record_validation(key):
    now = int(time.time())
    r = create_record(key, b"doc", "smile", timestamp=now)
    assert verify_record(r, b"doc", max_age_s=60, trusted_public_key=public_key_text(key), purpose="contract")
    other = Ed25519PrivateKey.generate()
    assert not verify_record(r, b"doc", trusted_public_key=public_key_text(other))
    assert not verify_record(r, b"doc", purpose="login")
    assert not verify_record(create_record(key, b"doc", "smile", timestamp=now - 100), max_age_s=60)
    assert not verify_record(create_record(key, b"doc", "smile", timestamp=now + 1000), max_age_s=60)
    assert not verify_record({**r, "extra": "value"})
    assert not verify_record({**r, "signature": r["signature"] + "!"})
    assert not verify_record({**r, "timestamp": 123})
    assert not verify_record(r, b"")
    assert create_record(key, b"doc", "smile")["nonce"] != create_record(key, b"doc", "smile")["nonce"]
    with pytest.raises(ValueError):
        create_record(key, b"doc", "ear_wiggle")
    with pytest.raises(ValueError):
        create_record(key, b"doc", "smile", purpose="unknown")
    with pytest.raises(ValueError):
        parse_json('{"a":"1","a":"2"}')


def test_legacy_record_still_verifies(key):
    fields = {"version": "os-intent-v1", "purpose": "contract", "document_sha256": sha256_hex(b"old"),
              "gesture": "smile", "timestamp": "1700000000", "device_attestation": "PLACEHOLDER-webauthn-attestation",
              "public_key": public_key_text(key), "watermark": WATERMARK}
    result = inspect_record(sign_fields(key, fields), b"old")
    assert result["valid"] and result["confirmation"] == "legacy"


def test_single_use_challenge(home, key, tmp_path, capsys):
    doc = tmp_path / "doc"
    doc.write_bytes(b"document")
    assert cli.main(["challenge", "--document", str(doc)]) == 0
    challenge = json.loads(capsys.readouterr().out)["challenge"]
    record = create_record(key, b"document", "manual", challenge=challenge)
    ledger = Ledger(home)
    wrong = create_record(key, b"other", "manual", challenge=challenge)
    with pytest.raises(ValueError, match="different document"):
        ledger.consume(wrong)
    rp = tmp_path / "r.json"
    rp.write_text(json.dumps({**record, "purpose": "login"}))
    assert cli.main(["verify", str(rp), "--document", str(doc), "--any-signer", "--consume-challenge"]) == 1
    rp.write_text(json.dumps(record))
    assert cli.main(["verify", str(rp), "--document", str(doc), "--any-signer", "--consume-challenge"]) == 0
    assert cli.main(["verify", str(rp), "--document", str(doc), "--any-signer", "--consume-challenge"]) == 1
    expired = ledger.issue(b"document", ttl=1)["challenge"]
    with ledger.connect() as c:
        c.execute("UPDATE challenges SET expires=0 WHERE challenge=?", (expired,))
    with pytest.raises(ValueError, match="expired"):
        ledger.consume(create_record(key, b"document", "manual", challenge=expired))


def test_gesture_classification():
    for name in gesture.SUPPORTED:
        assert gesture.MockDetector().detect(name).detected
    assert not gesture.classify({"eyeBlinkLeft": .9}, "wink_left").detected
    assert not gesture.classify({"jawOpen": float("nan")}, "mouth_open").detected
    assert not gesture.classify({"jawOpen": .9}, "ear_wiggle").detected
    with pytest.raises(ValueError):
        gesture.classify({}, "unknown")


def fake_camera(tmp_path, faces, opened=True):
    model = tmp_path / "model.task"
    model.write_bytes(b"model")
    det = gesture.CameraDetector.__new__(gesture.CameraDetector)
    state = {"released": False, "closed": False, "index": 0}

    class Cap:
        def isOpened(self): return opened
        def read(self): return True, object()
        def release(self): state["released"] = True

    def detect(img):
        f = faces[min(state["index"], len(faces) - 1)]
        state["index"] += 1
        return SimpleNamespace(face_blendshapes=[
            [SimpleNamespace(category_name=k, score=v) for k, v in face.items()] for face in f])

    det.cv2 = SimpleNamespace(VideoCapture=lambda _: Cap(), cvtColor=lambda f, _: f, COLOR_BGR2RGB=1)
    det.mp = SimpleNamespace(Image=lambda **kw: kw, ImageFormat=SimpleNamespace(SRGB=1))
    det.lm = SimpleNamespace(detect=detect, close=lambda: state.update(closed=True))
    det.timeout = .08
    det.cam = 0
    det.required_frames = 3
    return det, state


def test_camera_requires_consecutive_single_face_frames(tmp_path):
    smile = {"mouthSmileLeft": .9, "mouthSmileRight": .9}
    det, state = fake_camera(tmp_path, [[smile]])
    with det:
        assert det.detect("smile").detected
    assert state["released"] and state["closed"] and state["index"] == 3
    det, state = fake_camera(tmp_path, [[smile, smile]])
    assert not det.detect("smile").detected
    assert state["released"]
    det, state = fake_camera(tmp_path, [[smile], [] , [smile]])
    # Alternate repeatedly so three consecutive frames never occur.
    seq = [[smile], [smile], []]
    count = {"n": 0}
    original = det.lm.detect
    def alternating(img):
        f = seq[count["n"] % 3]; count["n"] += 1
        return SimpleNamespace(face_blendshapes=[[SimpleNamespace(category_name=k, score=v) for k, v in x.items()] for x in f])
    det.lm.detect = alternating
    assert not det.detect("smile").detected
    det, state = fake_camera(tmp_path, [[]], opened=False)
    with pytest.raises(gesture.CameraError):
        det.detect("smile")
    assert state["released"]


def test_model_download_checks_checksum(home, monkeypatch):
    content = b"test model"
    monkeypatch.setattr(gesture, "MODEL_SIZE", len(content))
    monkeypatch.setattr(gesture, "MODEL_SHA256", hashlib.sha256(content).hexdigest())
    monkeypatch.setattr(gesture.urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(b"wrong"))
    with pytest.raises(gesture.CameraError):
        gesture.download_model(home)
    assert not gesture.model_file(home).exists()
    monkeypatch.setattr(gesture.urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(content))
    assert gesture.download_model(home).read_bytes() == content


def test_cpp_interoperability(tmp_path, key):
    root = Path(__file__).resolve().parents[2]
    binary = Path(os.environ.get("OPTSIG_CPP", root / "build" / "optsig-cli"))
    if not binary.is_file():
        pytest.skip("optional C++ executable is not built")
    doc = tmp_path / "doc"
    doc.write_bytes(b"interop\x00document")
    made = subprocess.run([str(binary), str(doc), "smile"], capture_output=True, text=True)
    assert made.returncode == 0, made.stderr
    assert verify_record(json.loads(made.stdout), doc.read_bytes())
    rec = tmp_path / "record.json"
    rec.write_text(json.dumps(create_record(key, doc.read_bytes(), "manual")))
    args = [str(binary), "--verify", str(rec), str(doc), public_key_text(key)]
    assert subprocess.run(args, capture_output=True).returncode == 0
    assert subprocess.run([str(binary), "--verify", str(rec), str(doc),
                           public_key_text(Ed25519PrivateKey.generate())], capture_output=True).returncode == 1
    doc.write_bytes(b"changed")
    assert subprocess.run(args, capture_output=True).returncode == 1
    assert subprocess.run([str(binary), str(tmp_path / "missing")], capture_output=True).returncode == 1


@pytest.fixture
def server(home):
    s = AppServer(home, 0)
    t = threading.Thread(target=s.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
    t.start()
    yield s
    s.shutdown()
    s.server_close()
    t.join(timeout=2)


def request(s, route, body=None, headers=None, method="POST"):
    c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=10)
    h = {"Content-Type": "application/json", "X-Optimal-Token": s.token}
    h.update(headers or {})
    if method == "GET":
        c.request("GET", route, headers=h)
    else:
        c.request("POST", "/api/" + route, body=json.dumps(body or {}), headers=h)
    r = c.getresponse()
    data = r.read()
    status, hdr = r.status, dict(r.getheaders())
    c.close()
    if hdr.get("Content-Type", "").startswith("application/json"):
        data = json.loads(data)
    return status, data, hdr


def b64doc(data=b"web document"):
    return base64.b64encode(data).decode()


def test_web_access_controls(server):
    status, page, headers = request(server, "/", method="GET")
    assert status == 200
    assert page.decode().count(WATERMARK) == 2
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert server.token.encode() not in page
    assert request(server, "/health", method="GET")[0] == 200
    assert request(server, "status", headers={"X-Optimal-Token": "wrong"})[0] == 403
    assert request(server, "status", headers={"Origin": "https://example.invalid"})[0] == 403
    assert request(server, "status", headers={"Host": "example.invalid"})[0] == 403
    assert request(server, "status", headers={"Content-Type": "text/plain"})[0] == 415
    assert request(server, "prepare", {"document": b64doc()})[0] == 401


def test_web_signing_verification_history_and_lock(server):
    assert request(server, "create-key", {"passphrase": PW})[0] == 200
    assert request(server, "create-key", {"passphrase": PW})[0] == 400
    pub = request(server, "status")[1]["public_key"]
    challenge = request(server, "challenge", {"document": b64doc()})[1]["challenge"]
    status, p, _ = request(server, "prepare", {"document": b64doc(), "name": "../contract.txt",
                                             "confirmation": "manual", "challenge": challenge})
    assert status == 200
    assert request(server, "sign", {"id": p["id"]})[0] == 400
    assert request(server, "confirm", {"id": p["id"], "confirm": True})[0] == 200
    status, signed, _ = request(server, "sign", {"id": p["id"]})
    assert status == 200
    rec = signed["record"]
    assert signed["name"] == "contract.txt"
    assert request(server, "sign", {"id": p["id"]})[0] == 400
    verify = {"document": b64doc(), "record": json.dumps(rec), "trusted_key": pub, "consume_challenge": True}
    assert request(server, "verify", verify)[1]["valid"]
    assert not request(server, "verify", verify)[1]["valid"]
    assert not request(server, "verify", {**verify, "document": b64doc(b"changed"), "consume_challenge": False})[1]["valid"]
    assert len(request(server, "history")[1]["records"]) == 1

    demo = request(server, "prepare", {"document": b64doc(), "confirmation": "demo"})[1]
    request(server, "confirm", {"id": demo["id"]})
    drec = request(server, "sign", {"id": demo["id"]})[1]["record"]
    dv = {"document": b64doc(), "record": json.dumps(drec)}
    assert not request(server, "verify", dv)[1]["valid"]
    assert request(server, "verify", {**dv, "allow_demo": True})[1]["valid"]

    expired = request(server, "prepare", {"document": b64doc()})[1]
    server.pending[expired["id"]]["created"] -= 1000
    assert request(server, "confirm", {"id": expired["id"], "confirm": True})[0] == 400

    server.last_active -= 10000
    assert not request(server, "status")[1]["unlocked"]
    assert request(server, "unlock", {"passphrase": "incorrect password"})[0] == 400
    assert request(server, "unlock", {"passphrase": PW})[0] == 200
    assert request(server, "verify", {"record": "bad", "document": b64doc()})[1]["valid"] is False
    request(server, "history/clear")
    assert request(server, "history")[1]["records"] == []


class Authenticator:
    """Software authenticator for testing standard WebAuthn response verification."""
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = b"test-credential"
        self.counter = 0

    def client(self, server, typ, challenge):
        return json.dumps({"type": typ, "challenge": challenge, "origin": server.origin}).encode()

    def auth(self, flags=5):
        return hashlib.sha256(b"localhost").digest() + bytes([flags]) + self.counter.to_bytes(4, "big")

    def enroll(self, server):
        start = request(server, "passkey/register-start")[1]
        auth = self.auth(0x45) + b"\0" * 16 + len(self.id).to_bytes(2, "big") + self.id
        spki = self.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        body = {"credential_id": _b64(self.id), "client_data": _b64(self.client(server, "webauthn.create", start["challenge"])),
                "authenticator_data": _b64(auth), "credential_public_key": _b64(spki), "alg": -7}
        return request(server, "passkey/register", body)

    def assert_(self, server, challenge, flags=5):
        self.counter += 1
        client = self.client(server, "webauthn.get", challenge)
        auth = self.auth(flags)
        sig = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"credential_id": _b64(self.id), "client_data": _b64(client),
                "authenticator_data": _b64(auth), "signature": _b64(sig)}


def test_web_passkey_signing_and_removal(server):
    request(server, "create-key", {"passphrase": PW})
    a = Authenticator()
    assert a.enroll(server)[0] == 200
    assert request(server, "status")[1]["passkey"] == _b64(a.id)

    def prepared():
        p = request(server, "prepare", {"document": b64doc()})[1]
        c = request(server, "confirm", {"id": p["id"], "confirm": True})[1]
        return p["id"], c["passkey_challenge"]

    rid, ch = prepared()
    assert request(server, "sign", {"id": rid})[0] == 400
    rid, ch = prepared()
    assert request(server, "sign", {"id": rid, "assertion": a.assert_(server, _b64(b"wrong"))})[0] == 400
    rid, ch = prepared()
    assert request(server, "sign", {"id": rid, "assertion": a.assert_(server, ch, flags=1)})[0] == 400
    rid, ch = prepared()
    status, signed, _ = request(server, "sign", {"id": rid, "assertion": a.assert_(server, ch)})
    assert status == 200, signed
    result = inspect_record(signed["record"], b"web document")
    assert result["valid"] and result["passkey"]

    start = request(server, "passkey/remove-start")[1]
    assert request(server, "passkey/remove", a.assert_(server, start["challenge"]))[0] == 200
    assert request(server, "status")[1]["passkey"] is None


def test_web_camera_signing(server, monkeypatch):
    from optimal_signature import web
    class Camera:
        detected = True
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def detect(self, g): return SimpleNamespace(detected=Camera.detected, score=.9)
    monkeypatch.setattr(web, "CameraDetector", Camera)
    request(server, "create-key", {"passphrase": PW})
    p = request(server, "prepare", {"document": b64doc(), "confirmation": "camera"})[1]
    assert request(server, "confirm", {"id": p["id"]})[0] == 200
    rec = request(server, "sign", {"id": p["id"]})[1]["record"]
    assert rec["confirmation"] == "camera" and verify_record(rec, b"web document")
    Camera.detected = False
    p = request(server, "prepare", {"document": b64doc(), "confirmation": "camera"})[1]
    assert request(server, "confirm", {"id": p["id"]})[0] == 400
    assert request(server, "sign", {"id": p["id"]})[0] == 400

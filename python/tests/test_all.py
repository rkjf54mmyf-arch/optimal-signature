# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from optimal_signature import WATERMARK
from optimal_signature.gesture import MockDetector, classify
from optimal_signature.intent import create_record, verify_record, canonicalize
from optimal_signature.cli import main


def test_watermark():
    assert WATERMARK == "Optimal Signature System — created by Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — 2026-10-11"

def test_mock_gestures():
    assert MockDetector().detect("wink_left").detected
    assert MockDetector().detect("nostril_flare").detected
    assert not MockDetector(succeed=False).detect("mouth_open").detected
    assert not MockDetector().detect("ear_wiggle").detected  # unsupported yet

def test_full_blink_is_not_wink():
    assert not classify({"eyeBlinkLeft": .9, "eyeBlinkRight": .9}, "wink_left").detected

def test_sign_verify_and_tamper():
    k = Ed25519PrivateKey.generate()
    r = create_record(k, b"contract", "wink_left", timestamp=1700000000)
    assert r["watermark"] == WATERMARK
    assert verify_record(r, b"contract")
    assert not verify_record(r, b"other")
    assert not verify_record({**r, "gesture": "smile"})
    assert not verify_record({**r, "signature": r["signature"][:-2] + "AA"})

def test_canonical_sorted():
    assert canonicalize({"b": "1", "a": "2"}) == b'{"a":"2","b":"1"}'

def test_cli(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("OPTIMAL_SIGNATURE_HOME", str(tmp_path / "data"))
    d = tmp_path / "doc.txt"; d.write_text("hello")
    o = tmp_path / "rec.json"
    assert main(["sign", str(d), "--demo", "--out", str(o)]) == 0
    rec = json.loads(o.read_text(encoding="utf-8"))
    assert rec["watermark"] == WATERMARK
    assert rec["confirmation"] == "demo"
    assert main(["verify", str(o), "--document", str(d), "--any-signer", "--allow-demo"]) == 0
    assert main(["verify", str(o), "--document", str(d), "--any-signer"]) == 1
    assert main(["sign", str(d), "--fail-gesture", "--out", str(tmp_path / "none.json")]) == 2
    assert not (tmp_path / "none.json").exists()
    captured = capsys.readouterr()
    assert WATERMARK in captured.out + captured.err

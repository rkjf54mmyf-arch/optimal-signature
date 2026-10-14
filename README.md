# Optimal Signature System ("emoji signature")

**One gesture. Who you are. What you meant.**

A user authenticates with a device biometric (fingerprint / face via a platform authenticator), then performs a deliberate **intent gesture** — a wink, a nostril flare, an ear movement, or a mouth movement — captured by camera. Identity and intent are bound into **one signed intent record** usable for website/account login, contract e-signatures, and blockchain transactions.

> Status: early prototype (v0.1). Not for production use. Proprietary concept of Viorel Badescu / Optimal Corporation — see LICENSE.

## Architecture
```mermaid
flowchart LR
  U[User] -->|fingerprint / face| PA[Platform authenticator<br/>WebAuthn / passkey]
  U -->|wink / sneer / mouth| CAM[Camera + MediaPipe<br/>Face Landmarker blendshapes]
  PA -->|assertion, no biometrics leave device| IB[Intent binder]
  CAM -->|gesture label + score only| IB
  DOC[Document / login challenge / tx] -->|SHA-256 / EIP-712 hash| IB
  IB -->|canonical JSON + Ed25519 signature| REC[(Intent record)]
  REC --> V1[Website login verifier]
  REC --> V2[E-signature audit trail]
  REC --> V3[Blockchain tx (secp256k1, future)]
```

## Intent record (v1)
All fields are strings; canonical form = JSON, sorted keys, no whitespace, UTF-8; signature = Ed25519 over the canonical bytes.
`version, purpose, document_sha256, gesture, timestamp, device_attestation (placeholder), public_key, watermark, signature`

## Security model
- **Never store raw biometrics.** Fingerprint/face matching stays inside the platform authenticator (WebAuthn); camera frames are processed in memory and discarded — only the gesture label and score are kept.
- The record binds *what* (document hash), *how intent was shown* (gesture), *when* (timestamp) and *which device/key* (attestation + public key); any change breaks the signature.
- Threats to address next: replay (add server nonce/challenge), deepfake/presentation attacks on the camera (liveness, randomized gesture prompts), key compromise (hardware-backed keys), coercion.

## Repo layout
- `python/` — gesture detection (MediaPipe/OpenCV + mock mode), intent records, verification, CLI, pytest tests
- `cpp/` — portable core (canonicalization, SHA-256, Ed25519 via libsodium), CLI, test, CMake
- `.github/workflows/ci.yml` — CI

## Quick start
```bash
cd python && pip install -e .[test] && pytest
python -m optimal_signature.cli sign some.pdf --gesture wink_left --out rec.json
python -m optimal_signature.cli verify rec.json --document some.pdf
cd ../cpp && cmake -S . -B build && cmake --build build && ctest --test-dir build
```
(Debian/Ubuntu: `apt install libsodium-dev cmake g++`.) Camera mode: `pip install .[camera]`, download the Face Landmarker model, pass `--camera`.

## Roadmap
1. Real WebAuthn assertion in `device_attestation` (browser demo with passkeys).
2. Server challenge/nonce; randomized gesture prompts; liveness checks.
3. Ear-movement detector (not covered by MediaPipe blendshapes).
4. EIP-712 typed-data + secp256k1 signing path for Ethereum transactions.
5. E-SIGN/UETA-friendly audit trail (consent screen, record retention, PDF signing — PAdES).
6. Mobile SDKs (iOS/Android) on top of the C++ core.

## Watermark
Every output carries: `Optimal Signature System — created by Viorel Badescu`, defined once in `python/optimal_signature/watermark.py` and `cpp/include/optsig.hpp`.

---
*Optimal Signature System — created by Viorel Badescu*

## Ownership

Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved. See NOTICE, COPYRIGHT and LICENSE.

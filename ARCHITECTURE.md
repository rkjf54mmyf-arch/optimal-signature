# Architecture

## Components
| Layer | Python | C++ |
|---|---|---|
| Gesture detection | `gesture.py`: `CameraDetector` (MediaPipe FaceLandmarker blendshapes: eyeBlinkLeft/Right, noseSneerLeft/Right, jawOpen, mouthSmile*, mouthPucker), `MockDetector` | — (future) |
| Canonicalization | `intent.canonicalize` | `optsig::canonicalize` (same bytes) |
| Hashing | SHA-256 (hashlib) | SHA-256 (libsodium) |
| Signing | Ed25519 (`cryptography`) | Ed25519 (libsodium) |
| Verification | `verify_record` (sig, doc hash, version, optional max age) | `optsig::verify` |

## Flow
```mermaid
sequenceDiagram
  participant User
  participant App
  participant Auth as Platform authenticator
  participant Cam as Gesture detector
  participant RP as Verifier (site / e-sign / chain)
  RP->>App: challenge + document/tx
  App->>Auth: WebAuthn get() (biometric UV)
  Auth-->>App: assertion (signature, no biometric data)
  App->>User: "Wink to confirm you intend to sign"
  Cam-->>App: gesture=wink_left score=0.92
  App->>App: build record, canonicalize, sign Ed25519
  App->>RP: intent record
  RP->>RP: verify signature, hash, freshness, attestation
```

## Gesture rules
- Score = min of the required blendshape scores; threshold 0.5.
- Winks require the *other* eye to stay open (< 0.25) so a normal blink does not count.
- `ear_wiggle` is a declared-but-unsupported gesture (returns not detected).

## Open design questions
- Should the gesture key be a separate key from the passkey, or should the WebAuthn assertion sign the record hash directly (WebAuthn "sign" extension work)?
- Blockchain: Ethereum requires secp256k1 + EIP-712; Ed25519 records serve as off-chain evidence or for Ed25519 chains (Solana etc.).

---
*Optimal Signature System — created by Viorel Badescu*

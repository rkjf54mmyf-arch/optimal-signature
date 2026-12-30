Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — Created 2026-10-11

# Architecture

| Component | Implementation |
|---|---|
| Local web app | \`python/optimal_signature/web.py\` and \`webui.html\`; loopback HTTP server |
| Command line | \`python/optimal_signature/cli.py\` |
| Keys and files | \`python/optimal_signature/keys.py\`; passphrase-encrypted PKCS#8 Ed25519 keys |
| Records | \`python/optimal_signature/intent.py\`; SHA-256 and Ed25519 |
| Passkeys | \`python/optimal_signature/passkeys.py\`; WebAuthn with required user verification |
| Gestures | \`python/optimal_signature/gesture.py\`; optional MediaPipe Face Landmarker |
| History and challenges | \`python/optimal_signature/ledger.py\`; local SQLite |
| C++ core | \`cpp/\`; libsodium, canonical JSON, signing demo, and record verification |

## Signing flow

1. The user selects a file and unlocks the signing key.
2. The app hashes the file and asks the user to confirm manually or perform a gesture.
3. If a passkey is enrolled in the web app, the browser requests user verification over a challenge derived from the record fields.
4. The app signs the canonical record with Ed25519 and saves the record locally.

## Record format

Version \`os-intent-v2\` contains these signed fields:

\`version, purpose, document_sha256, gesture, timestamp, device_attestation, public_key, watermark, nonce, confirmation, challenge\`

The \`signature\` field contains the Ed25519 signature over canonical JSON: sorted keys, no whitespace, UTF-8, all values strings. Binary values use unpadded base64url.

- \`confirmation\` is \`camera\`, \`manual\`, or \`demo\`.
- \`nonce\` is 16 random bytes, encoded.
- \`challenge\` is empty or a verifier-issued single-use value.
- \`device_attestation\` is \`none\` or a JSON string containing a WebAuthn assertion and the enrolled credential's public key. This records user verification by that passkey; it is not a hardware manufacturer attestation.

Python can also verify legacy \`os-intent-v1\` records, which lacked \`nonce\`, \`confirmation\`, and \`challenge\`. Legacy records did not reliably distinguish simulated and actual gestures.

The C++ verifier checks the Ed25519 signature, trusted signing key when supplied, document hash, and demo status. It does not separately validate nested passkey assertions or consume challenges.

## Security boundaries

A valid signature authenticates the signer only when the verifier compares it with a trusted public key. Without single-use challenge checking, verification establishes document integrity but does not prevent a valid record from being presented again.

The web server binds to loopback, requires a random session token, checks Host and Origin headers, and limits request sizes. The local operating-system account remains trusted; compromising that account or the unlocked process compromises access to the signing key.

Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — Created 2026-10-11

Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — Created 2026-10-11

# Optimal Signature

Optimal Signature 1.0.0 lets you sign any file and later verify the signature. It includes a local web app and a command-line interface. It runs on your computer without an account or an online service. The original file is not changed; signing creates a separate \`.sig.json\` record.

Viorel Badescu, an individual, is the sole owner of this software. The software is **sold as-is**, without warranty. See [LICENSE](LICENSE).

## What a signature records

- The SHA-256 hash of the exact file that was signed.
- The time, purpose, and public key of the signer.
- How the signer confirmed: manual confirmation, a camera gesture, or a simulated demo.
- Optionally, confirmation by a device passkey (fingerprint, face recognition, or device PIN) in the web app.

Private keys are stored encrypted with a passphrase. Documents, camera frames, and biometric templates are not saved by the app. Signing history stores only the file name and the signature record.

## Install

Python 3.10 or newer is required on Windows, macOS, or Linux.

### From the Python wheel

Download \`optimal_signature-1.0.0-py3-none-any.whl\`. The first installation needs internet access to install the \`cryptography\` dependency.

macOS / Linux:
\`\`\`bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install optimal_signature-1.0.0-py3-none-any.whl
optimal-signature serve --open
\`\`\`

Windows (PowerShell):
\`\`\`powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .\optimal_signature-1.0.0-py3-none-any.whl
optimal-signature serve --open
\`\`\`

### From source

\`\`\`bash
cd optimal-signature-1.0.0
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./python
optimal-signature serve --open
\`\`\`

On Windows, activate the environment as shown above. Installation directly from a source folder builds the package and needs the setuptools build dependency, which pip normally downloads.

### Linux executable

\`\`\`bash
chmod +x optimal-signature-1.0.0-linux-x86_64
./optimal-signature-1.0.0-linux-x86_64 serve --open
\`\`\`

This executable bundles Python and the signing dependencies. It is for 64-bit x86 Linux and does not include optional camera support. It is not code-signed.

### Offline installation on Linux

Unzip \`optimal-signature-1.0.0-offline-linux-x86_64.zip\`, enter the extracted folder, create and activate a virtual environment as shown above, then run:

\`\`\`bash
python -m pip install --no-index --find-links . optimal_signature-1.0.0-py3-none-any.whl
optimal-signature serve --open
\`\`\`

This bundle is for Python 3.13 on 64-bit x86 Linux. It includes the signing dependencies, but not the optional camera dependencies.

## Use the web app

1. Run \`optimal-signature\` or \`optimal-signature serve --open\`. If the browser does not open, copy the full address printed in the terminal, including the part after \`#\`.
2. Create a signing key with a passphrase of at least 10 characters, or unlock your existing key.
3. In **Sign**, choose a file, choose a confirmation method, and select **Start signing**.
4. Confirm your intent. Download the signature record and give it, together with the original file, to the person who needs to verify it.
5. Download or copy your **public key** and give it to verifiers. Never share your private key or passphrase.
6. In **Verify**, choose the original file and its signature record, and enter the signer's public key.

The app listens only on \`127.0.0.1\`. Use \`localhost\`, as printed, because browser passkeys do not work with an IP address. The web app locks after 15 minutes without an unlocked action. Press Ctrl+C in the terminal to stop it. If port 8765 is occupied, run \`optimal-signature serve --port 0 --open\`.

To verify someone else's signature without creating a key, choose **Verify a signature without unlocking**.

### Optional camera confirmation

With the virtual environment active, whether you installed from source or from the wheel:

```bash
python -m pip install "mediapipe>=0.10.14" "opencv-contrib-python>=4.8"
optimal-signature download-model
```

From source, `python -m pip install "./python[camera]"` is equivalent.

The model download is 3.8 MB and is checked against a fixed SHA-256 checksum. After downloading, camera detection works offline. The camera must be attached to the computer running the app. Available gestures are left wink, right wink, nostril flare, open mouth, smile, and pucker. The gesture must appear in three consecutive frames with only one face visible. Ear movement is not supported.

### Optional passkey

Open **Passkey and camera** in the web app and select **Add passkey**. Thereafter, every signature made in the web app requires that passkey. Removing the passkey also requires authenticating with it.

The command-line interface protects access to the key with its passphrase and does not use the web app's passkey. Its records truthfully show whether a passkey was used. Anyone with the encrypted key and its passphrase could also use the key through the command line.

## Use the command line

\`\`\`bash
optimal-signature demo
optimal-signature keygen
optimal-signature public-key

# Confirm a file by typing SIGN when prompted
optimal-signature sign contract.pdf --out contract.sig.json

# Confirm with a random camera gesture
optimal-signature sign contract.pdf --camera --out contract-camera.sig.json

# Verify with the expected signer's public key
optimal-signature verify contract.sig.json --document contract.pdf \
  --trusted-key ~/.optimal-signature/signing-key.pem.pub

optimal-signature history
optimal-signature --help
\`\`\`

\`python -m optimal_signature\` is equivalent to \`optimal-signature\`. If verification omits \`--trusted-key\`, it checks against your own local public key. Use \`--any-signer\` only to check integrity when you have not established who the signer is.

### Single-use requests

The recipient issues a challenge for a specific file and sends it to the signer:

\`\`\`bash
# Recipient
optimal-signature challenge --document contract.pdf --purpose contract

# Signer
optimal-signature sign contract.pdf --challenge PASTE_CHALLENGE --out signed.sig.json

# Recipient
optimal-signature verify signed.sig.json --document contract.pdf \
  --trusted-key signer.pub --consume-challenge
\`\`\`

The challenge expires after 10 minutes by default and can be consumed only once, on the recipient's computer that issued it. The web app supports the same challenges.

### Automation and exit codes

For noninteractive automation, \`--passphrase-env\` reads \`OPTIMAL_SIGNATURE_PASSPHRASE\` from the environment. Without that option, the app prompts for the passphrase. Noninteractive signing requires \`--camera\` or \`--demo\`; \`--manual\` requires a person at a terminal.

Exit codes: \`0\` success, \`1\` error or invalid signature, \`2\` invalid command or unconfirmed intent, \`130\` cancelled.

Demo records are rejected by verification unless \`--allow-demo\` is given. Records created by the earlier 0.1 version can still be verified and are identified as legacy records.

## Data, backup, and deletion

Default data directory: \`~/.optimal-signature\`. Change it with the global option \`optimal-signature --data-dir PATH ...\` or the environment variable \`OPTIMAL_SIGNATURE_HOME\`.

| File | Contents |
|---|---|
| \`signing-key.pem\` | Passphrase-encrypted Ed25519 private key |
| \`signing-key.pem.pub\` | Public key to share |
| \`passkey.json\` | Optional passkey public credential |
| \`history.sqlite3\` | File names, signature records, and verification challenges |
| \`face_landmarker.task\` | Optional camera model |

Back up the encrypted private key and its public key. There is no passphrase recovery. Clearing history does not delete signature files that you saved separately.

The only network request made by the app itself is the optional download of the camera model from Google. Browser and operating-system passkey services operate separately.

## Limitations

- Optimal Signature produces a separate JSON signature record. It does not embed signatures into PDFs and does not create blockchain transactions itself.
- It is a single-user local application, not a hosted multi-user signing service. Do not expose its web server to the internet.
- A cryptographic signature proves which key signed a record. Verifiers must obtain the signer's public key through a trusted channel. The software does not provide a certificate authority.
- Camera gestures show a response to a prompt; they are not certified liveness detection and do not by themselves prove a person's identity.
- The maximum file size is 25 MiB.
- This software does not guarantee that a signature meets the legal requirements of every transaction or jurisdiction.

## Verify downloads

Place the downloaded files and \`SHA256SUMS\` in one folder.
\`\`\`bash
sha256sum -c SHA256SUMS              # Linux
shasum -a 256 -c SHA256SUMS          # macOS
\`\`\`
Windows PowerShell:
\`\`\`powershell
Get-FileHash .\optimal_signature-1.0.0-py3-none-any.whl -Algorithm SHA256
\`\`\`
Compare the result with the corresponding line in \`SHA256SUMS\`.

## Development and tests

\`\`\`bash
python -m pip install -e "./python[test]"
python -m pytest -q python

# Optional C++17 core (Debian/Ubuntu: apt install build-essential cmake libsodium-dev)
cmake -S cpp -B build
cmake --build build
ctest --test-dir build --output-on-failure
\`\`\`

If Ninja is your build tool, configure with \`cmake -S cpp -B build -G Ninja\`.

The C++ program creates demo records and verifies records from both implementations:
\`\`\`bash
./build/optsig-cli contract.pdf smile > demo.sig.json
./build/optsig-cli --verify contract.sig.json contract.pdf PUBLIC_KEY
\`\`\`
The Linux C++ download requires the libsodium 23 runtime library. Use the Python app for full verification, including passkey assertions and single-use challenges.

Build release files from a committed checkout:
\`\`\`bash
python -m pip install build
python scripts/build_release.py --output ../optimal-signature-release
\`\`\`
See [ARCHITECTURE.md](ARCHITECTURE.md) for the record format and design.

Uninstall the Python package with \`python -m pip uninstall optimal-signature\`. Your data directory remains until you delete it yourself.

Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — Created 2026-10-11

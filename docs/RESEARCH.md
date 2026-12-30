Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — Created 2026-10-11

# Research notes (Oct 2026)
- **WebAuthn / passkeys:** The authenticator verifies the user locally (biometric/PIN) and returns a public-key signature over the site's challenge; biometric data never leaves the device. W3C WebAuthn Level 3 — https://www.w3.org/TR/webauthn-3/ ; FIDO passkeys — https://fidoalliance.org/passkeys/
- **Facial actions / liveness:** MediaPipe Face Landmarker outputs 52 blendshape scores (eyeBlinkLeft/Right, noseSneerLeft/Right, jawOpen, mouthSmile...) — https://ai.google.dev/edge/mediapipe/solutions/vision/face_landmarker . Gesture detection ≠ anti-spoof liveness; see ISO/IEC 30107-3 (presentation attack detection).
- **E-SIGN Act (15 U.S.C. §7001 et seq.) & UETA §7/§9:** an e-signature is a sound, symbol or process attached to a record and "executed or adopted by a person with the intent to sign"; attribution can be shown by security procedures; consumer consent/disclosure rules apply. https://www.law.cornell.edu/uscode/text/15/7001 , https://www.uniformlaws.org/committees/community-home?CommunityKey=2c04b76c-2b7d-4399-977e-d5876ba7e034 , definitions at 15 U.S.C. §7006 https://www.law.cornell.edu/uscode/text/15/7006
- **Blockchain:** Ethereum signs with secp256k1 ECDSA; EIP-712 defines hashing of typed structured data for human-readable signing — https://eips.ethereum.org/EIPS/eip-712
- **Privacy:** Illinois BIPA (740 ILCS 14) and GDPR Art. 9 treat biometric data as sensitive — design to never store raw biometrics or face frames.

Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — Created 2026-10-11

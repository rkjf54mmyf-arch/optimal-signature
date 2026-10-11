# Contributing
This project is currently private/proprietary to Viorel Badescu. Contributions are by invitation only until a license is chosen.
- Run `cd python && pytest` and `cd cpp && cmake -S . -B build && cmake --build build && ctest --test-dir build` before submitting.
- Keep the canonical record format identical across Python and C++.
- Never add code that stores or transmits raw biometric data or camera frames.
- Watermark text lives in one constant per language; do not hard-code it elsewhere.

---
*Optimal Signature System — created by Viorel Badescu*

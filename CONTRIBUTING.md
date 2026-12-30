Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — Created 2026-10-11

# Contributing

This project is proprietary and solely owned by Viorel Badescu, an individual. Contributions are by invitation only.

- Run \`python -m pytest -q python\` before submitting changes.
- Run \`cmake -S cpp -B build && cmake --build build && ctest --test-dir build\` for C++ changes.
- Keep the canonical record format identical across Python and C++.
- Never store or transmit raw biometric data or camera frames.
- The watermark embedded in signature records is defined once in each language: \`python/optimal_signature/watermark.py\` and \`cpp/include/optsig.hpp\`. Keep these two constants synchronized.
- Include the owner's watermark and original creation date at the top and bottom of every document.

Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com — Created 2026-10-11

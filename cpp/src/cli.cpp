// Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
// optsig-cli: demo sign/verify of an intent record (mock gesture).
#include "optsig.hpp"
#include <ctime>
#include <fstream>
#include <iostream>
#include <sstream>
using namespace optsig;
int main(int argc, char** argv) {
  std::cout << WATERMARK << "\n";
  if (!init()) return 3;
  if (argc < 2) { std::cerr << "usage: optsig-cli <document> [gesture]\n"; return 1; }
  std::ifstream in(argv[1], std::ios::binary); std::stringstream ss; ss << in.rdbuf();
  KeyPair kp = generate_keypair();
  Fields f{{"version", "os-intent-v1"}, {"purpose", "contract"}, {"document_sha256", sha256_hex(ss.str())},
           {"gesture", argc > 2 ? argv[2] : "wink_left"}, {"timestamp", std::to_string(std::time(nullptr))},
           {"device_attestation", "PLACEHOLDER-webauthn-attestation"}, {"public_key", b64url(kp.pk)}, {"watermark", WATERMARK}};
  std::string c = canonicalize(f);
  auto sig = sign(c, kp);
  std::cout << "canonical: " << c << "\nsignature: " << b64url(sig) << "\nverify: "
            << (verify(c, sig, kp.pk) ? "VALID" : "INVALID") << "\n";
  return 0;
}

// Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
#include "optsig.hpp"
#include <cstdio>
#include <cstring>
using namespace optsig;
static int fails = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL: %s\n", #x); ++fails; } } while (0)
int main() {
  std::printf("%s\n", WATERMARK);
  CHECK(init());
  CHECK(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK(canonicalize({{"b", "1"}, {"a", "2\"x"}}) == "{\"a\":\"2\\\"x\",\"b\":\"1\"}");
  CHECK(std::strstr(WATERMARK, "Viorel Badescu") != nullptr);
  KeyPair kp = generate_keypair();
  auto s = sign("msg", kp);
  CHECK(verify("msg", s, kp.pk));
  CHECK(!verify("msh", s, kp.pk));
  CHECK(unb64url(b64url(kp.pk)) == kp.pk);
  std::printf(fails ? "TESTS FAILED\n" : "ALL TESTS PASSED\n");
  return fails ? 1 : 0;
}

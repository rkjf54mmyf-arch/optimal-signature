// Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
#include "optsig.hpp"
#include <sodium.h>
#include <cstdio>
namespace optsig {
bool init() { return sodium_init() >= 0; }
static std::string esc(const std::string& s) {
  std::string o = "\"";
  for (unsigned char c : s) {
    if (c == '"') o += "\\\""; else if (c == '\\') o += "\\\\";
    else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
    else if (c == '\b') o += "\\b"; else if (c == '\f') o += "\\f";
    else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
    else o += (char)c;
  }
  return o + "\"";
}
std::string canonicalize(const Fields& f) {
  std::string o = "{"; bool first = true;
  for (auto& kv : f) { if (!first) o += ","; first = false; o += esc(kv.first) + ":" + esc(kv.second); }
  return o + "}";
}
std::string sha256_hex(const std::string& d) {
  unsigned char h[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(h, (const unsigned char*)d.data(), d.size());
  char hex[2 * sizeof h + 1]; sodium_bin2hex(hex, sizeof hex, h, sizeof h); return hex;
}
KeyPair generate_keypair() {
  KeyPair k; k.pk.resize(crypto_sign_PUBLICKEYBYTES); k.sk.resize(crypto_sign_SECRETKEYBYTES);
  crypto_sign_keypair(k.pk.data(), k.sk.data()); return k;
}
std::vector<unsigned char> sign(const std::string& m, const KeyPair& k) {
  std::vector<unsigned char> s(crypto_sign_BYTES);
  crypto_sign_detached(s.data(), nullptr, (const unsigned char*)m.data(), m.size(), k.sk.data()); return s;
}
bool verify(const std::string& m, const std::vector<unsigned char>& s, const std::vector<unsigned char>& pk) {
  if (s.size() != crypto_sign_BYTES || pk.size() != crypto_sign_PUBLICKEYBYTES) return false;
  return crypto_sign_verify_detached(s.data(), (const unsigned char*)m.data(), m.size(), pk.data()) == 0;
}
std::string b64url(const std::vector<unsigned char>& b) {
  const int v = sodium_base64_VARIANT_URLSAFE_NO_PADDING;
  std::string o(sodium_base64_ENCODED_LEN(b.size(), v), '\0');
  sodium_bin2base64(&o[0], o.size(), b.data(), b.size(), v); o.resize(std::char_traits<char>::length(o.c_str())); return o;
}
std::vector<unsigned char> unb64url(const std::string& s) {
  std::vector<unsigned char> o(s.size()); size_t n = 0;
  if (sodium_base642bin(o.data(), o.size(), s.c_str(), s.size(), nullptr, &n, nullptr, sodium_base64_VARIANT_URLSAFE_NO_PADDING) != 0) return {};
  o.resize(n); return o;
}
}

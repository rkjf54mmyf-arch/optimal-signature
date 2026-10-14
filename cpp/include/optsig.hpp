// Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
// Optimal Signature core: canonicalization, SHA-256, Ed25519 (libsodium).
#pragma once
#include <map>
#include <string>
#include <vector>
namespace optsig {
// Single source of truth for the watermark (keep in sync with python/optimal_signature/watermark.py).
inline const char* WATERMARK = "Optimal Signature System \xE2\x80\x94 created by Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com \xE2\x80\x94 2026-10-11";
using Fields = std::map<std::string, std::string>;
bool init();
// Same canonical form as Python: {"k":"v",...} sorted keys, JSON string escaping.
std::string canonicalize(const Fields& f);
std::string sha256_hex(const std::string& data);
struct KeyPair { std::vector<unsigned char> pk, sk; };
KeyPair generate_keypair();
std::vector<unsigned char> sign(const std::string& msg, const KeyPair& kp);
bool verify(const std::string& msg, const std::vector<unsigned char>& sig, const std::vector<unsigned char>& pk);
std::string b64url(const std::vector<unsigned char>& b);
std::vector<unsigned char> unb64url(const std::string& s);
}

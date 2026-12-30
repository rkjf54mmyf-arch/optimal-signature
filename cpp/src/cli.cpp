// Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
// optsig-cli: C++ demo signing and verification of Python signature records.
#include "optsig.hpp"
#include <ctime>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <sodium.h>
using namespace optsig;

static std::string read_file(const std::string& path, size_t limit) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec)) throw std::runtime_error("file not found: " + path);
  std::ifstream in(path, std::ios::binary);
  if (!in) throw std::runtime_error("could not read: " + path);
  std::string out;
  char buf[8192];
  while (in.read(buf, sizeof buf) || in.gcount() > 0) {
    out.append(buf, static_cast<size_t>(in.gcount()));
    if (out.size() > limit) throw std::runtime_error("file is too large: " + path);
  }
  if (in.bad()) throw std::runtime_error("could not read: " + path);
  return out;
}

struct Parser {
  const std::string& s;
  size_t i = 0;
  void ws() { while (i < s.size() && (s[i]==' ' || s[i]=='\n' || s[i]=='\r' || s[i]=='\t')) ++i; }
  void expect(char c) {
    ws();
    if (i >= s.size() || s[i] != c) throw std::runtime_error("invalid JSON record");
    ++i;
  }
  unsigned hex4() {
    unsigned v = 0;
    for (int n=0; n<4; ++n) {
      if (i >= s.size()) throw std::runtime_error("invalid Unicode escape");
      char c=s[i++]; unsigned d;
      if(c>='0'&&c<='9') d=c-'0';
      else if(c>='a'&&c<='f') d=c-'a'+10;
      else if(c>='A'&&c<='F') d=c-'A'+10;
      else throw std::runtime_error("invalid Unicode escape");
      v=v*16+d;
    }
    return v;
  }
  static void utf8(std::string& o, unsigned cp) {
    if(cp<=0x7f) o+=(char)cp;
    else if(cp<=0x7ff){o+=(char)(0xc0|(cp>>6));o+=(char)(0x80|(cp&63));}
    else if(cp<=0xffff){o+=(char)(0xe0|(cp>>12));o+=(char)(0x80|((cp>>6)&63));o+=(char)(0x80|(cp&63));}
    else {o+=(char)(0xf0|(cp>>18));o+=(char)(0x80|((cp>>12)&63));o+=(char)(0x80|((cp>>6)&63));o+=(char)(0x80|(cp&63));}
  }
  std::string str() {
    expect('"'); std::string o;
    while(i<s.size()) {
      unsigned char c=s[i++];
      if(c=='"') return o;
      if(c<0x20) throw std::runtime_error("invalid control character");
      if(c!='\\') {o+=(char)c;continue;}
      if(i>=s.size()) throw std::runtime_error("invalid escape");
      char e=s[i++];
      switch(e) {
        case '"':o+='"';break; case '\\':o+='\\';break; case '/':o+='/';break;
        case 'b':o+='\b';break; case 'f':o+='\f';break; case 'n':o+='\n';break;
        case 'r':o+='\r';break; case 't':o+='\t';break;
        case 'u': {
          unsigned cp=hex4();
          if(cp>=0xd800 && cp<=0xdbff) {
            if(i+2>s.size() || s[i]!='\\' || s[i+1]!='u') throw std::runtime_error("invalid Unicode surrogate");
            i+=2; unsigned lo=hex4();
            if(lo<0xdc00 || lo>0xdfff) throw std::runtime_error("invalid Unicode surrogate");
            cp=0x10000+((cp-0xd800)<<10)+(lo-0xdc00);
          } else if(cp>=0xdc00 && cp<=0xdfff) throw std::runtime_error("invalid Unicode surrogate");
          utf8(o,cp);break;
        }
        default: throw std::runtime_error("invalid escape");
      }
    }
    throw std::runtime_error("unterminated JSON string");
  }
  Fields parse() {
    Fields f; expect('{'); ws();
    if(i<s.size() && s[i]=='}'){++i;}
    else while(true) {
      std::string k=str(); expect(':'); std::string v=str();
      if(!f.emplace(k,v).second) throw std::runtime_error("duplicate JSON field");
      ws();
      if(i<s.size() && s[i]==','){++i;continue;}
      expect('}');break;
    }
    ws(); if(i!=s.size()) throw std::runtime_error("unexpected data after JSON record");
    return f;
  }
};

static int verify_record(int argc, char** argv) {
  if(argc<4 || argc>6) throw std::runtime_error("usage: optsig-cli --verify <record> <document> [trusted-public-key]");
  Fields f=Parser{read_file(argv[2],128*1024)}.parse();
  std::set<std::string> expected{"version","purpose","document_sha256","gesture","timestamp",
                                  "device_attestation","public_key","watermark","signature"};
  if(f["version"]=="os-intent-v2") expected.insert({"nonce","confirmation","challenge"});
  else if(f["version"]!="os-intent-v1") throw std::runtime_error("unsupported record version");
  std::set<std::string> actual;
  for(auto& kv:f) actual.insert(kv.first);
  if(actual!=expected) throw std::runtime_error("record fields are missing or unexpected");
  std::string signature=f["signature"]; f.erase("signature");
  // Decode with the same strict base64url encoding used by Python.
  auto sig=unb64url(signature), pk=unb64url(f["public_key"]);
  if(b64url(sig)!=signature || b64url(pk)!=f["public_key"] || !verify(canonicalize(f),sig,pk))
    throw std::runtime_error("signature is invalid");
  if(f["document_sha256"]!=sha256_hex(read_file(argv[3],25*1024*1024)))
    throw std::runtime_error("document does not match the signed record");
  bool allowed=false, trusted=false;
  for(int i=4;i<argc;++i) {
    if(std::string(argv[i])=="--allow-demo") allowed=true;
    else {
      if(trusted) throw std::runtime_error("invalid trusted key option");
      if(std::string(argv[i])!=f["public_key"]) throw std::runtime_error("record was signed by a different key");
      trusted=true;
    }
  }
  if(f["version"]=="os-intent-v2" && f["confirmation"]=="demo" && !allowed)
    throw std::runtime_error("demo record");
  std::cout << (trusted ? "VALID\n" : "VALID SIGNATURE (signer identity not checked)\n");
  if(f["version"]=="os-intent-v1") std::cout<<"Note: legacy v1 record\n";
  if(f["version"]=="os-intent-v2" && f["confirmation"]=="demo") std::cout<<"Note: demo record\n";
  std::cout<<"Checked the Ed25519 signature and document. Single-use challenges and nested passkey assertions are not separately checked by the C++ verifier.\n";
  return 0;
}

int main(int argc,char** argv) {
  if(!init()) return 3;
  try {
    if(argc<2) {
      std::cerr<<"usage: optsig-cli <document> [gesture]\n"
                  "       optsig-cli --verify <record> <document> [trusted-public-key] [--allow-demo]\n";
      return 1;
    }
    std::string first=argv[1];
    if(first=="--help" || first=="-h") {
      std::cout<<"usage: optsig-cli <document> [gesture]\n"
                 "       optsig-cli --verify <record> <document> [trusted-public-key] [--allow-demo]\n";
      return 0;
    }
    if(first=="--verify") return verify_record(argc,argv);
    if(argc>3) throw std::runtime_error("too many arguments");
    std::string gesture=argc>2?argv[2]:"wink_left";
    const std::set<std::string> gestures{"wink_left","wink_right","nostril_flare","mouth_open","smile","pucker"};
    if(!gestures.count(gesture)) throw std::runtime_error("unsupported gesture: "+gesture);
    std::string doc=read_file(first,25*1024*1024);
    KeyPair kp=generate_keypair();
    std::vector<unsigned char> nonce(16); randombytes_buf(nonce.data(),nonce.size());
    Fields f{{"version","os-intent-v2"},{"purpose","contract"},{"document_sha256",sha256_hex(doc)},
      {"gesture",gesture},{"timestamp",std::to_string(std::time(nullptr))},
      {"device_attestation","none"},{"public_key",b64url(kp.pk)},{"watermark",WATERMARK},
      {"nonce",b64url(nonce)},{"confirmation","demo"},{"challenge",""}};
    auto sig=sign(canonicalize(f),kp);
    sodium_memzero(kp.sk.data(),kp.sk.size());
    f["signature"]=b64url(sig);
    std::cerr<<WATERMARK<<"\nDemo record created with a temporary key.\n";
    std::cout<<canonicalize(f)<<"\n";
    return 0;
  } catch(const std::exception& e) {
    std::cerr<<"INVALID: "<<e.what()<<"\n";
    return 1;
  }
}

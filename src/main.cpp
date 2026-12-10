// SPDX-License-Identifier: CPAL-1.0
// Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.
#include "app.hpp"
#include "transport.hpp"
#include <csignal>
#include <exception>
#include <iostream>
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <zstd.h>

static void help(){std::cout<<R"HELP(Shard Rush 0.4.0 — SRP/3 native Linux file transfer
Copyright (c) 2026 Blaine Bouvier • CPAL-1.0
https://github.com/WebWalker3D/Shard-Rush

Usage:
  shardrush keygen --cert CERT --key KEY --token-file TOKEN
  shardrush serve --dir DIR [--host 127.0.0.1] [--port 8737]
  shardrush send FILE HOST [--name REMOTE_NAME]
  shardrush receive HOST REMOTE_NAME --output FILE
  shardrush download URL --output FILE [--sha256 EXPECTED_HEX]
  shardrush version

Peer authentication (required):
  --token-file FILE           Shared secret, or set SHARDRUSH_TOKEN
  --cert FILE --key FILE      Server TLS certificate and private key
  --pin SHA256               Client: pin the server certificate
  --ca FILE                  Client: trust a CA (hostname must match)
  --plain                    Explicit unencrypted trusted-network mode

Performance:
  --protocol auto|1|2|3      SRP/3 explicit opt-in; auto negotiates SRP/1 or SRP/2
  --basis FILE               SRP/2 receiver-local basis for file reconstruction
  --streams auto|N           Adaptive lanes or fixed count
  --max-streams N            Adaptive ceiling (default 8)
  --chunk-size 4MiB          Independently verified shard size
  --window 8                 Peer shards per pipeline batch
  --compression auto|off|on  Peer Zstandard selection
  --congestion NAME          Peer per-socket Linux TCP algorithm
  --transport tcp|auto|quic  Peer transport (default tcp; QUIC experimental). auto tries QUIC and
                             falls back to TCP; quic requires it. A server
                             listens for QUIC only with auto or quic.
  --timeout SECONDS          Operation timeout (default 60)
  --json                     Final machine-readable result on stdout
  --quiet                    Suppress progress

Transfers resume saved partials when the same command is rerun.
Completed destination files are never silently overwritten.
SRP/3 adds adaptive grants, lane recovery and Merkle manifests over TCP.
SRP/2 and SRP/1 remain compatible.
Public downloads use standards-compatible HTTP(S).
See README.md, docs/PROTOCOL.md and docs/BENCHMARKS.md.
)HELP";}
int main(int argc,char** argv){
  std::signal(SIGPIPE,SIG_IGN);
  if(argc<2){help();return 0;}
  std::string command=argv[1];sr::Args args;for(int i=2;i<argc;++i)args.emplace_back(argv[i]);
  if(command=="--help"||command=="help"||command=="-h"){help();return 0;}
  for(const auto& a:args)if(a=="--help"||a=="-h"){help();return 0;}
  if(command=="version"||command=="--version"){auto* curl=curl_version_info(CURLVERSION_NOW);std::cout<<"Shard Rush 0.4.0 (SRP/3 opt-in, SRP/2 and SRP/1 compatible)\nCopyright (c) 2026 Blaine Bouvier | CPAL-1.0\nhttps://github.com/WebWalker3D/Shard-Rush\n"<<OpenSSL_version(OPENSSL_VERSION)<<" (peer QUIC "<<(sr::quic_available()?"yes":"no")<<")\nlibcurl "<<curl->version<<" (HTTP/2 "<<((curl->features&CURL_VERSION_HTTP2)?"yes":"no")<<", HTTP/3 "<<((curl->features&CURL_VERSION_HTTP3)?"yes":"no")<<")\nzstd "<<ZSTD_versionString()<<'\n';return 0;}
  try{
    if(command=="keygen")return sr::keygen_main(args);
    if(command=="serve"||command=="send"||command=="receive")return sr::peer_main(command,args);
    if(command=="download")return sr::download_main(args);
    std::cerr<<"shardrush: unknown command '"<<command<<"' (use --help)\n";return 2;
  }catch(const std::exception& e){std::cerr<<"shardrush: "<<e.what()<<'\n';return 1;}
}

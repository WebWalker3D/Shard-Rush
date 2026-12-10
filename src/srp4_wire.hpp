// SPDX-License-Identifier: CPAL-1.0
// Private SRP/4 wire primitives. No legacy protocol or journal shares these.
#pragma once
#include "srp4.hpp"
#include <algorithm>
#include <cstring>
#include <limits>
#include <openssl/crypto.h>

namespace sr::v4::detail {
constexpr uint8_t Offer=51, Demand=52, Descriptor=53, Decision=54, Data=55;
constexpr uint8_t SealRequest=56, Seal=57, Receipt=58, ReceiptAck=59, Close=60, CloseAck=61;
constexpr uint64_t MaxBlock=64ULL*1024*1024, MaxChunks=1ULL<<20;
constexpr size_t MaxRead=8ULL*1024*1024, PayloadBudget=128ULL*1024*1024;

template<size_t N> void domain(Encoder& e,const char (&text)[N]) {
  e.bytes(text,N); // sizeof includes the one required trailing NUL.
}
inline Digest digest_bytes(const Bytes& b) {
  if(b.size()!=32) throw Error("invalid SRP/4 digest length");
  Digest out{};std::copy(b.begin(),b.end(),out.begin());return out;
}
inline Digest mac(const void* key,size_t key_size,const Bytes& prefix,
                  const void* suffix=nullptr,size_t suffix_size=0) {
  using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
  using Ctx=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
  Key p(EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC,nullptr,
        static_cast<const uint8_t*>(key),key_size),EVP_PKEY_free);
  Ctx ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
  Digest result{};size_t length=result.size();
  if(!p || !ctx || EVP_DigestSignInit(ctx.get(),nullptr,EVP_sha256(),nullptr,p.get())!=1 ||
     EVP_DigestSignUpdate(ctx.get(),prefix.data(),prefix.size())!=1 ||
     (suffix_size && EVP_DigestSignUpdate(ctx.get(),suffix,suffix_size)!=1) ||
     EVP_DigestSignFinal(ctx.get(),result.data(),&length)!=1 || length!=32)
    throw Error("SRP/4 HMAC failed");
  return result;
}
inline Digest open_tag(const std::string& token,const Bytes& body) {
  Encoder e;domain(e,"SRP/4 open");
  return mac(token.data(),token.size(),e.data,body.data(),body.size());
}
inline Digest session_key(const std::string& token,const Bytes& client_nonce,
                          const Bytes& server_nonce,const Bytes& open_body) {
  if(client_nonce.size()!=32 || server_nonce.size()!=32) throw Error("invalid SRP/4 nonce");
  Encoder e;domain(e,"SRP/4 session");e.bytes(client_nonce.data(),32);e.bytes(server_nonce.data(),32);
  auto h=sha256(open_body.data(),open_body.size());e.bytes(h.data(),32);
  return mac(token.data(),token.size(),e.data);
}

struct Geometry {
  uint64_t size=0, block=0, count=0;
  Geometry()=default;
  Geometry(uint64_t bytes,uint64_t unit):size(bytes),block(unit) {
    if(block<4096 || block>MaxBlock || size>uint64_t(std::numeric_limits<off_t>::max()))
      throw Error("SRP/4 size or block geometry is unsupported (4KiB..64MiB blocks)");
    count=size/block+(size%block!=0);
    if(count>MaxChunks) throw Error("SRP/4 catalog exceeds 1048576 chunks");
  }
  uint64_t offset(uint64_t i) const {
    if(i>=count) throw Error("SRP/4 chunk outside source");
    return i*block;
  }
  uint64_t length(uint64_t i) const {return std::min(block,size-offset(i));}
};
inline Digest chunk_digest(const Bytes& bytes) {
  Encoder e;domain(e,"SRP/4 chunk");e.u64(bytes.size());
  Hash h;h.update(e.data.data(),e.data.size());h.update(bytes.data(),bytes.size());return h.finish();
}
inline Digest node(const Digest& left,const Digest& right) {
  Encoder e;domain(e,"SRP/4 node");e.bytes(left.data(),32);e.bytes(right.data(),32);
  return sha256(e.data.data(),e.data.size());
}
inline Digest manifest(const Geometry& g,const std::vector<Digest>& hashes) {
  if(hashes.size()!=g.count) throw Error("incomplete SRP/4 catalog");
  // A logarithmic frontier avoids another full catalog allocation at sealing.
  std::array<Digest,21> frontier{};uint64_t occupied=0;
  for(uint64_t i=0;i<g.count;++i) {
    Encoder e;domain(e,"SRP/4 leaf");e.u64(i);e.u64(g.offset(i));e.u64(g.length(i));
    e.bytes(hashes[i].data(),32);auto hash=sha256(e.data.data(),e.data.size());
    unsigned level=0;
    while(occupied&(1ULL<<level)) {hash=node(frontier[level],hash);occupied&=~(1ULL<<level);++level;}
    frontier[level]=hash;occupied|=1ULL<<level;
  }
  Digest root{};int height=-1;
  for(unsigned level=0;level<frontier.size();++level) if(occupied&(1ULL<<level)) {
    if(height<0) {root=frontier[level];height=int(level);}
    else {
      while(height<int(level)) {root=node(root,root);++height;}
      root=node(frontier[level],root);height=int(level)+1;
    }
  }
  if(height<0) {Encoder e;domain(e,"SRP/4 empty");root=sha256(e.data.data(),e.data.size());}
  Encoder e;domain(e,"SRP/4 merkle seal");e.u64(g.size);e.u64(g.block);e.u64(g.count);e.bytes(root.data(),32);
  return sha256(e.data.data(),e.data.size());
}
inline void require(const Frame& f,uint8_t type,uint64_t id=0,uint64_t offset=0) {
  if(f.header.type!=type || f.header.flags || f.header.id!=id || f.header.offset!=offset)
    throw Error("unexpected SRP/4 message, index, or flags");
}
inline void empty(const Frame& f) {
  if(!f.payload.empty()) throw Error("unexpected SRP/4 payload");
}

class Session {
  Channel& channel_;
  Digest key_;
  uint8_t direction_;
  uint64_t sent_=0,received_=0,wire_=0;
  Digest tag(const Header& h,uint8_t direction,uint64_t sequence,
             const uint8_t* body,size_t length) const {
    Encoder e;domain(e,"SRP/4 frame");e.u8(direction);e.u64(sequence);e.u8(h.type);
    e.u32(h.flags);e.u64(h.id);e.u64(h.offset);e.u64(length);
    return mac(key_.data(),key_.size(),e.data,body,length);
  }
public:
  Session(Channel& channel,const Digest& key,bool client,uint64_t open_bytes):
    channel_(channel),key_(key),direction_(client?1:2),wire_(open_bytes) {}
  ~Session() {OPENSSL_cleanse(key_.data(),key_.size());}
  void send(uint8_t type,uint64_t id=0,uint64_t offset=0,const Bytes& body={}) {
    if(sent_==UINT64_MAX) throw Error("SRP/4 sequence exhausted");
    Header h{type,0,id,offset,body.size()+40};
    auto signature=tag(h,direction_,sent_,body.data(),body.size());
    Encoder sequence;sequence.u64(sent_);
    if(body.size()<=256) {
      auto envelope=std::move(sequence.data);envelope.insert(envelope.end(),body.begin(),body.end());
      envelope.insert(envelope.end(),signature.begin(),signature.end());channel_.send(type,id,offset,envelope);
    } else {
      channel_.send_header(h);channel_.write(sequence.data.data(),sequence.data.size());
      channel_.write(body.data(),body.size());channel_.write(signature.data(),signature.size());
    }
    ++sent_;wire_+=32+h.length;
  }
  Frame authenticate(Frame f) {
    if(f.payload.size()<40 || f.header.flags || received_==UINT64_MAX)
      throw Error("invalid SRP/4 authenticated envelope");
    Decoder d(f.payload);auto sequence=d.u64();
    auto length=f.payload.size()-40;
    auto expected=tag(f.header,3-direction_,sequence,f.payload.data()+8,length);
    if(sequence!=received_ || CRYPTO_memcmp(expected.data(),f.payload.data()+8+length,32)!=0)
      throw Error("SRP/4 frame authentication or sequence failed");
    ++received_;wire_+=32+f.payload.size();
    // Strip in-place so an incoming block never creates another block-sized copy.
    f.payload.erase(f.payload.begin(),f.payload.begin()+8);f.payload.resize(length);
    return f;
  }
  Frame receive(uint64_t limit=256) {
    // Permit the bounded legacy fatal-error envelope even when a decision or
    // empty acknowledgment is expected. Inspect its header before allocating:
    // a DATA allowance must never enlarge an unauthenticated error payload.
    const auto frame_limit=std::max<uint64_t>(limit+40,4096);
    auto header=channel_.receive_header(frame_limit);
    if(header.type==4) {
      if(header.length>4096) throw Error("SRP/4 fatal error exceeds 4096 bytes");
      auto message=channel_.receive_payload(header,4096);
      throw Error("peer: "+std::string(message.begin(),message.end()));
    }
    // Authenticate native frames before their smaller type-specific body bound.
    auto frame=authenticate(Frame{header,channel_.receive_payload(header,frame_limit)});
    if(frame.payload.size()>limit) throw Error("SRP/4 message exceeds its type-specific limit");
    return frame;
  }
  Frame expect(uint8_t type,uint64_t limit=256,uint64_t id=0,uint64_t offset=0) {
    auto f=receive(limit);require(f,type,id,offset);return f;
  }
  uint64_t wire_bytes() const {return wire_;}
};
}

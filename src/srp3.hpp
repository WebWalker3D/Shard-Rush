// SPDX-License-Identifier: CPAL-1.0
// Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.
#pragma once
#include "transport.hpp"
#include <algorithm>
#include <cmath>

namespace sr::v3 {
constexpr uint8_t MaxAttempts=4;
struct WindowChoice {uint32_t batch,depth;};
// Receiver-local bounded controller, with no peer-provided rate estimates.
class LaneWindow {
  uint32_t maximum_,depth_;
  double rate_=0;
public:
  LaneWindow(uint32_t maximum,uint32_t depth):maximum_(maximum),depth_(depth){}
  void observe(uint64_t bytes,double elapsed) {
    if(!bytes || !std::isfinite(elapsed) || elapsed<=0)return;
    const double sample=double(bytes)/std::max(0.001,elapsed);
    rate_=rate_==0?sample:0.75*rate_+0.25*sample;
  }
  WindowChoice choose(uint64_t remaining,uint32_t lanes,uint64_t chunk,double rtt) const {
    lanes=std::max(1u,lanes);
    if(remaining<=2ULL*lanes)return {1,1};
    const uint32_t depth=std::min(depth_,std::max(1u,uint32_t(std::min<uint64_t>(depth_,remaining/lanes))));
    const auto share=std::max<uint64_t>(1,remaining/(uint64_t(lanes)*depth));
    const uint32_t cap=uint32_t(std::min<uint64_t>(maximum_,share));
    if(rate_<=0 || !chunk)return {cap,depth};
    const double horizon=0.05+2*std::clamp(rtt,0.0,2.0);
    const auto desired=uint32_t(std::clamp(std::ceil(rate_*horizon/double(chunk)/depth),1.0,double(cap)));
    return {desired,depth};
  }
};
// SHA-256 domain-separated tree. Geometry and leaf positions are committed.
inline Digest manifest(uint64_t size,uint64_t chunk,const std::vector<Digest>& hashes) {
  std::vector<Digest> level;level.reserve(hashes.size());
  for(size_t i=0;i<hashes.size();++i) {
    Encoder e;e.u8(0);e.u64(i);e.bytes(hashes[i].data(),32);level.push_back(sha256(e.data.data(),e.data.size()));
  }
  if(level.empty()){uint8_t tag=2;level.push_back(sha256(&tag,1));}
  while(level.size()>1) {
    std::vector<Digest> next;next.reserve((level.size()+1)/2);
    for(size_t i=0;i<level.size();i+=2) {
      const auto& right=level[std::min(i+1,level.size()-1)];
      uint8_t tag=1;Hash h;h.update(&tag,1);h.update(level[i].data(),32);h.update(right.data(),32);next.push_back(h.finish());
    }
    level=std::move(next);
  }
  constexpr char domain[]="SRP/3 merkle manifest\0";
  Hash h;h.update(domain,sizeof(domain)-1);
  Encoder e;e.u64(size);e.u64(chunk);e.u64(hashes.size());h.update(e.data.data(),e.data.size());h.update(level.front().data(),32);return h.finish();
}
}

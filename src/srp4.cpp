// SPDX-License-Identifier: CPAL-1.0
#include "srp4_storage.hpp"
#include <filesystem>
#include <iostream>
#include <list>
#include <mutex>
#include <optional>

namespace sr::v4 {
namespace {
using namespace detail;
std::mutex output_mutex;

struct Settings {
  TransportOptions transport;
  uint16_t port=8737;
  uint64_t block=4ULL*1024*1024;
  bool json=false,quiet=false;
};
Settings settings(const Options& o,bool server,bool reader=false) {
  if(reader) {
    const std::set<std::string> supported={"host","name","port","token-file","pin","ca",
      "plain","timeout","chunk-size","cache"};
    for(const auto& item:o.values) if(!supported.count(item.first))
      throw Error("unsupported peer source option --"+item.first);
    if(!o.positional.empty()) throw Error("peer source accepts named options only");
  }
  if(o.has("basis")) throw Error("SRP/4 does not support --basis");
  if(o.get("transport","tcp")!="tcp") throw Error("SRP/4 currently requires TCP");
  const bool explicit_profile=!server || o.get("protocol","auto")=="4";
  if(o.has("streams") && o.get("streams")!="1") throw Error("SRP/4 supports only --streams 1");
  for(const std::string key:{"max-streams","window"}) {
    if(o.has(key) && (o.number(key,1)<1 || (explicit_profile && o.number(key,1)!=1)))
      throw Error("SRP/4 supports only --"+key+" 1");
  }
  if(o.has("compression") && o.get("compression")!="off")
    throw Error("SRP/4 currently supports only --compression off");
  Settings s;s.transport=transport_options(o,server);
  auto port=o.number("port",8737);
  if(port==0 || port>65535) throw Error("port must be between 1 and 65535");
  s.port=uint16_t(port);
  s.block=parse_size(o.get("chunk-size",server?"64MiB":"4MiB"));
  (void)Geometry(0,s.block);
  s.json=o.has("json");s.quiet=o.has("quiet");return s;
}
bool same_stamp(const struct stat& a,const struct stat& b) {
  return a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_size==b.st_size &&
    a.st_mtim.tv_sec==b.st_mtim.tv_sec && a.st_mtim.tv_nsec==b.st_mtim.tv_nsec &&
    a.st_ctim.tv_sec==b.st_ctim.tv_sec && a.st_ctim.tv_nsec==b.st_ctim.tv_nsec;
}

class Origin {
  Fd file_;
  struct stat initial_{};
  Geometry geometry_;
  Digest generation_{};
  std::vector<Digest> hashes_;
  std::vector<uint8_t> known_;
  uint64_t known_count_=0;
public:
  Origin(int fd,uint64_t block,const std::string& token):file_(fd) {
    if(fd<0) throw Error(errno_text("open SRP/4 source"));
    if(fstat(fd,&initial_)<0) throw Error(errno_text("stat SRP/4 source"));
    if(!S_ISREG(initial_.st_mode) || initial_.st_size<0) throw Error("SRP/4 source must be a regular file");
    geometry_=Geometry(uint64_t(initial_.st_size),block);
    Encoder e;domain(e,"SRP/4 generation");
    e.u64(initial_.st_dev);e.u64(initial_.st_ino);e.u64(initial_.st_size);
    e.u64(initial_.st_mtim.tv_sec);e.u64(initial_.st_mtim.tv_nsec);
    e.u64(initial_.st_ctim.tv_sec);e.u64(initial_.st_ctim.tv_nsec);e.u64(block);
    generation_=mac(token.data(),token.size(),e.data);
    hashes_.resize(geometry_.count);known_.resize(geometry_.count,0);
  }
  const Geometry& geometry() const {return geometry_;}
  const Digest& generation() const {return generation_;}
  void unchanged() const {
    struct stat st{};
    if(fstat(file_.get(),&st)<0) throw Error(errno_text("stat SRP/4 source"));
    if(!same_stamp(initial_,st)) throw Error("SRP/4 source changed; generation aborted");
  }
  Bytes read(uint64_t index) {
    unchanged();
    Bytes bytes(geometry_.length(index));
    pread_all(file_.get(),bytes.data(),bytes.size(),geometry_.offset(index));
    auto digest=chunk_digest(bytes);unchanged();
    if(known_[index] && hashes_[index]!=digest) throw Error("SRP/4 immutable source descriptor changed");
    if(!known_[index]) {known_[index]=1;++known_count_;hashes_[index]=digest;}
    return bytes;
  }
  Bytes descriptor(uint64_t index) const {
    Encoder e;e.bytes(generation_.data(),32);e.u64(geometry_.size);e.u64(geometry_.block);e.u64(geometry_.count);
    e.u64(index);e.u64(geometry_.offset(index));e.u64(geometry_.length(index));e.bytes(hashes_[index].data(),32);
    return std::move(e.data);
  }
  Digest seal() const {
    unchanged();
    if(known_count_!=geometry_.count) throw Error("SRP/4 seal requested before the complete catalog");
    auto result=manifest(geometry_,hashes_);unchanged();return result;
  }
};

struct Opening {
  uint8_t mode=0;
  std::string name;
  uint64_t block=0,size=0;
  Bytes nonce,body;
  Digest generation{};
};
Opening decode_open(const Frame& frame,const std::string& token) {
  require(frame,Open);
  if(frame.payload.size()<32 || frame.payload.size()>512) throw Error("invalid SRP/4 opening size");
  Opening result;result.body.assign(frame.payload.begin(),frame.payload.end()-32);
  auto expected=open_tag(token,result.body);
  if(CRYPTO_memcmp(expected.data(),frame.payload.data()+result.body.size(),32)!=0)
    throw Error("SRP/4 OPEN authentication failed");
  Decoder d(result.body);result.mode=d.u8();result.name=d.string(180);result.block=d.u64();result.nonce=d.bytes(32);
  if(result.mode==1) {result.size=d.u64();result.generation=digest_bytes(d.bytes(32));}
  else if(result.mode!=2) throw Error("invalid SRP/4 opening mode");
  d.end();leaf_name(result.name);(void)Geometry(result.size,result.block);return result;
}
Bytes seal_body(const Geometry& g,const Digest& generation,const Digest& root) {
  Encoder e;e.bytes(generation.data(),32);e.u64(g.size);e.u64(g.block);e.u64(g.count);e.bytes(root.data(),32);
  return std::move(e.data);
}
Bytes receipt_body(const Digest& root,const SourceStats& stats) {
  Encoder e;e.bytes(root.data(),32);e.u64(stats.fetched_bytes);e.u64(stats.verified_bytes);
  e.u64(stats.reused_bytes);e.u64(stats.requests);return std::move(e.data);
}
struct Outcome {bool published=false,sealed=false;Digest root{};SourceStats stats;};
Outcome origin_loop(Session& session,Origin& source) {
  Outcome result;const auto& g=source.geometry();
  while(true) {
    auto request=session.receive();
    switch(request.header.type) {
      case Demand: {
        const auto index=request.header.id;const auto offset=g.offset(index);
        require(request,Demand,index,offset);empty(request);
        auto bytes=source.read(index);
        session.send(Descriptor,index,offset,source.descriptor(index));
        auto decision=session.expect(Decision,1,index,offset);
        if(decision.payload.size()!=1 || decision.payload[0]>1) throw Error("invalid SRP/4 data decision");
        source.unchanged();
        if(decision.payload[0]) session.send(Data,index,offset,bytes);
        ++result.stats.requests;
        if(decision.payload[0]) result.stats.fetched_bytes+=bytes.size();
        else result.stats.reused_bytes+=bytes.size();
        break;
      }
      case SealRequest: {
        require(request,SealRequest);empty(request);result.root=source.seal();result.sealed=true;
        session.send(Seal,0,0,seal_body(g,source.generation(),result.root));break;
      }
      case Receipt: {
        require(request,Receipt);
        Decoder d(request.payload);auto root=digest_bytes(d.bytes(32));SourceStats stats;
        stats.fetched_bytes=d.u64();stats.verified_bytes=d.u64();stats.reused_bytes=d.u64();stats.requests=d.u64();d.end();
        if(!result.sealed || root!=result.root || stats.verified_bytes!=g.size ||
           stats.fetched_bytes!=result.stats.fetched_bytes || stats.reused_bytes!=result.stats.reused_bytes ||
           stats.requests!=result.stats.requests)
          throw Error("invalid SRP/4 publication receipt");
        result.stats=stats;result.published=true;session.send(ReceiptAck);return result;
      }
      case Close:
        require(request,Close);empty(request);session.send(CloseAck);return result;
      default: throw Error("unexpected SRP/4 origin request");
    }
  }
}

class Receiver {
  Session& session_;
  Geometry geometry_;
  Digest generation_;
  Target* target_;
  DiskCache* disk_cache_;
  std::vector<Digest> hashes_;
  std::vector<uint8_t> described_,verified_;
  SourceStats stats_;
  struct Entry {std::shared_ptr<Bytes> bytes;std::list<uint64_t>::iterator age;};
  std::map<uint64_t,Entry> cache_;
  std::list<uint64_t> age_;
  size_t resident_=0;
  std::optional<Digest> seal_;

  std::shared_ptr<Bytes> acquire(uint64_t index) {
    auto cached=cache_.find(index);
    if(cached!=cache_.end()) {
      age_.splice(age_.begin(),age_,cached->second.age);return cached->second.bytes;
    }
    const auto offset=geometry_.offset(index),length=geometry_.length(index);
    session_.send(Demand,index,offset);++stats_.requests;
    auto frame=session_.expect(Descriptor,112,index,offset);Decoder d(frame.payload);
    auto generation=digest_bytes(d.bytes(32));auto size=d.u64(),block=d.u64(),count=d.u64();
    auto described_index=d.u64(),described_offset=d.u64(),described_length=d.u64();
    auto digest=digest_bytes(d.bytes(32));d.end();
    if(generation!=generation_ || size!=geometry_.size || block!=geometry_.block || count!=geometry_.count ||
       described_index!=index || described_offset!=offset || described_length!=length)
      throw Error("SRP/4 descriptor generation or geometry changed");
    if(described_[index] && hashes_[index]!=digest) throw Error("SRP/4 immutable descriptor rewritten");
    hashes_[index]=digest;described_[index]=1;
    Bytes bytes;
    if(target_) bytes=target_->hint(index,digest);
    else if(disk_cache_) bytes=disk_cache_->hint(index,length,digest);
    if(!bytes.empty()) {
      session_.send(Decision,index,offset,Bytes{0});stats_.reused_bytes+=bytes.size();
    } else {
      session_.send(Decision,index,offset,Bytes{1});
      auto data=session_.expect(Data,length,index,offset);bytes=std::move(data.payload);
      stats_.fetched_bytes+=bytes.size();
      if(bytes.size()!=length || chunk_digest(bytes)!=digest)
        throw Error("SRP/4 chunk digest mismatch");
      if(target_) target_->store(index,bytes,digest);
      else if(disk_cache_) disk_cache_->store(index,bytes);
    }
    if(!verified_[index]) {verified_[index]=1;stats_.verified_bytes+=length;}
    // Keep total resident cached payload <=128 MiB. Callers only retain the
    // returned shared block while copying a bounded request or completing it.
    while(resident_+bytes.size()>PayloadBudget && !age_.empty()) {
      auto oldest=cache_.find(age_.back());resident_-=oldest->second.bytes->size();
      age_.pop_back();cache_.erase(oldest);
    }
    auto result=std::make_shared<Bytes>(std::move(bytes));resident_+=result->size();
    age_.push_front(index);cache_.emplace(index,Entry{result,age_.begin()});return result;
  }
public:
  Receiver(Session& session,const Geometry& g,const Digest& generation,Target* target=nullptr,DiskCache* disk=nullptr):
    session_(session),geometry_(g),generation_(generation),target_(target),disk_cache_(disk),
    hashes_(g.count),described_(g.count,0),verified_(g.count,0) {}
  Bytes read(uint64_t offset,size_t length) {
    if(length>MaxRead) throw Error("verified reads are limited to 8 MiB");
    if(offset>geometry_.size || length>geometry_.size-offset) throw Error("verified read outside source bounds");
    Bytes result(length);size_t copied=0;
    while(copied<length) {
      const auto position=offset+copied,index=position/geometry_.block;
      const auto within=position-geometry_.offset(index);auto block=acquire(index);
      const auto amount=std::min<size_t>(length-copied,block->size()-within);
      std::copy_n(block->data()+within,amount,result.data()+copied);copied+=amount;
    }
    return result;
  }
  Digest complete() {
    if(seal_) return *seal_;
    for(uint64_t i=0;i<geometry_.count;++i) if(!verified_[i]) (void)acquire(i);
    if(stats_.verified_bytes!=geometry_.size) throw Error("incomplete SRP/4 verified coverage");
    session_.send(SealRequest);auto frame=session_.expect(Seal,88);Decoder d(frame.payload);
    auto generation=digest_bytes(d.bytes(32));auto size=d.u64(),block=d.u64(),count=d.u64();
    auto root=digest_bytes(d.bytes(32));d.end();
    if(generation!=generation_ || size!=geometry_.size || block!=geometry_.block || count!=geometry_.count ||
       root!=manifest(geometry_,hashes_)) throw Error("SRP/4 final Merkle seal mismatch");
    seal_=root;return root;
  }
  SourceStats stats() const {return stats_;}
  void publication_receipt() {
    if(!seal_) throw Error("SRP/4 publication requires a verified final seal");
    session_.send(Receipt,0,0,receipt_body(*seal_,stats_));empty(session_.expect(ReceiptAck,0));
  }
};

struct Remote {
  std::unique_ptr<Channel> channel;
  std::unique_ptr<Session> session;
  Geometry geometry;
  Digest generation{};
};
Remote open_remote(const Settings& s,const std::string& host,const std::string& name,Origin* origin=nullptr) {
  if(host.empty()) throw Error("peer source requires --host");
  leaf_name(name);Remote result;
  result.channel=connect_channel(host,s.port,s.transport);
  const auto nonce=random_bytes(32);
  Encoder opening;opening.u8(origin?1:2);opening.string(name);opening.u64(s.block);opening.bytes(nonce.data(),32);
  if(origin) {opening.u64(origin->geometry().size);opening.bytes(origin->generation().data(),32);}
  auto signature=open_tag(s.transport.token,opening.data);
  Bytes payload=opening.data;payload.insert(payload.end(),signature.begin(),signature.end());
  result.channel->send(Open,0,0,payload);result.channel->use_v4();
  auto raw=result.channel->receive(512);
  if(raw.header.type!=Offer || raw.payload.size()!=128) throw Error("invalid SRP/4 offer");
  Bytes server_nonce(raw.payload.begin()+8,raw.payload.begin()+40);
  auto key=session_key(s.transport.token,nonce,server_nonce,opening.data);
  result.session=std::make_unique<Session>(*result.channel,key,true,32+payload.size());
  auto offer=result.session->authenticate(std::move(raw));require(offer,Offer);Decoder d(offer.payload);
  (void)d.bytes(32);result.generation=digest_bytes(d.bytes(32));auto size=d.u64(),block=d.u64(),count=d.u64();d.end();
  result.geometry=Geometry(size,block);
  if(block!=s.block || count!=result.geometry.count ||
     (origin && (size!=origin->geometry().size || result.generation!=origin->generation())))
    throw Error("SRP/4 offer changed requested geometry or generation");
  return result;
}

class PeerSource final:public VerifiedSource {
  Remote remote_;
  std::unique_ptr<DiskCache> disk_;
  std::unique_ptr<Receiver> receiver_;
  bool failed_=false;
public:
  explicit PeerSource(const Options& options) {
    auto s=settings(options,false,true);
    remote_=open_remote(s,options.get("host"),options.get("name"));
    if(options.has("cache")) disk_=std::make_unique<DiskCache>(options.get("cache"),remote_.generation);
    receiver_=std::make_unique<Receiver>(*remote_.session,remote_.geometry,remote_.generation,nullptr,disk_.get());
  }
  ~PeerSource() override {
    if(!failed_) {
      try {
        // An absolute deadline also bounds a peer that keeps trickling bytes.
        remote_.channel->set_deadline(monotonic_seconds()+1);
        remote_.channel->set_timeout(1);remote_.session->send(Close);
        empty(remote_.session->expect(CloseAck,0));
      } catch(...) {}
    }
  }
  SourceInfo info() const override {
    return {remote_.geometry.size,remote_.geometry.block,"srp4-generation:"+hex(remote_.generation),
            "origin-authorized-generation"};
  }
  Bytes read_verified(uint64_t offset,size_t length) override {
    if(failed_) throw Error("peer source is closed after a verification failure");
    try {return receiver_->read(offset,length);}
    catch(...) {failed_=true;remote_.channel->shutdown();throw;}
  }
  void complete() override {
    if(failed_) throw Error("peer source is closed after a verification failure");
    try {(void)receiver_->complete();}
    catch(...) {failed_=true;remote_.channel->shutdown();throw;}
  }
  SourceStats stats() const override {return receiver_->stats();}
};

void report(const Settings& s,const Geometry& g,const Digest& generation,const Outcome& result,
            uint64_t wire,const std::string& direction,double started) {
  const double elapsed=std::max(0.000001,monotonic_seconds()-started);
  std::lock_guard<std::mutex> lock(output_mutex);
  if(s.json) {
    std::cout<<"{\"protocol\":4,\"direction\":\""<<json_escape(direction)<<"\",\"logical_bytes\":"<<g.size
      <<",\"wire_bytes\":"<<wire<<",\"fetched_bytes\":"<<result.stats.fetched_bytes
      <<",\"verified_bytes\":"<<result.stats.verified_bytes<<",\"reused_bytes\":"<<result.stats.reused_bytes
      <<",\"resumed_bytes\":"<<result.stats.reused_bytes<<",\"requests\":"<<result.stats.requests
      <<",\"literal_bytes\":"<<result.stats.fetched_bytes<<",\"basis_bytes\":0,\"repeat_bytes\":0,\"zero_bytes\":0"
      <<",\"streams\":1,\"window\":1,\"transport\":\"tcp\",\"compression\":\"off\",\"retry_shards\":0"
      <<",\"recovered_lanes\":0,\"complete\":"<<(result.sealed?"true":"false")
      <<",\"published\":"<<(result.published?"true":"false")<<",\"seconds\":"<<elapsed
      <<",\"mib_per_second\":"<<double(g.size)/1048576/elapsed
      <<",\"identity\":\"srp4-generation:"<<hex(generation)<<"\",\"trust\":\"origin-authorized-generation\""
      <<",\"manifest_kind\":\"merkle-v4\",\"manifest_sha256\":\""<<(result.sealed?hex(result.root):"")<<"\"}\n";
  } else if(!s.quiet) {
    if(result.published) std::cout<<direction<<" committed "<<g.size<<" bytes";
    else std::cout<<direction<<" served "<<result.stats.fetched_bytes<<" literal bytes from a "<<g.size<<" byte source";
    std::cout<<" with SRP/4 in "<<elapsed<<" s (1 stream, "<<result.stats.reused_bytes<<" reused bytes)\n";
    if(result.sealed) std::cout<<"manifest SHA-256: "<<hex(result.root)<<'\n';
  }
}
}

std::unique_ptr<VerifiedSource> open_peer_source(const Options& options) {
  return std::make_unique<PeerSource>(options);
}
void validate_server_options(const Options& options) {
  (void)settings(options,true);
  for(const std::string key:{"name","output","cache"}) if(options.has(key))
    throw Error("unsupported SRP/4 server option --"+key);
}

int client(const std::string& command,const Options& options,double started) {
  const bool sending=command=="send";
  if(command!="send" && command!="receive") throw Error("unknown SRP/4 command");
  if(options.positional.size()!=2) throw Error(sending?"send requires FILE HOST":"receive requires HOST REMOTE_NAME");
  auto s=settings(options,false);
  for(const std::string key:{"dir","once","host","cert","key","cache"}) if(options.has(key))
    throw Error("unsupported SRP/4 client option --"+key);
  if(sending && options.has("output")) throw Error("SRP/4 send does not accept --output");
  if(!sending && options.has("name")) throw Error("SRP/4 receive takes its remote name as an argument");
  std::unique_ptr<Origin> source;
  std::string host,name;
  if(sending) {
    source=std::make_unique<Origin>(open(options.positional[0].c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK),
                                    s.block,s.transport.token);
    host=options.positional[1];name=options.get("name",std::filesystem::path(options.positional[0]).filename().string());
  } else {
    host=options.positional[0];name=options.positional[1];
    if(options.get("output").empty()) throw Error("receive requires --output FILE");
  }
  auto remote=open_remote(s,host,name,source.get());
  try {
    Outcome result;
    if(sending) {
      result=origin_loop(*remote.session,*source);
      if(!result.published) throw Error("SRP/4 upload ended without publication");
    } else {
      auto output=std::filesystem::path(options.get("output")),parent=output.parent_path();
      if(parent.empty()) parent=".";
      Target target(open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),output.filename().string(),
                    remote.geometry,remote.generation);
      Receiver receiver(*remote.session,remote.geometry,remote.generation,&target);
      result.root=receiver.complete();result.sealed=true;result.stats=receiver.stats();
      target.publish();result.published=true;receiver.publication_receipt();
    }
    report(s,remote.geometry,remote.generation,result,remote.session->wire_bytes(),command,started);
  } catch(const std::exception& e) {
    try {send_error(*remote.channel,e.what());} catch(...) {}
    remote.channel->shutdown();throw;
  }
  return 0;
}

void serve(Channel& channel,int directory,const Options& options,const Frame& first,double started) {
  channel.use_v4();
  if(channel.quic()) throw Error("SRP/4 currently requires TCP");
  if(options.get("protocol","auto")!="auto" && options.get("protocol")!="4")
    throw Error("requested protocol disabled: SRP/4");
  validate_server_options(options);auto s=settings(options,true);
  auto opening=decode_open(first,s.transport.token);
  if(opening.block>s.block) throw Error("SRP/4 requested chunk-size exceeds server limit");
  std::unique_ptr<Origin> source;
  Geometry geometry(opening.size,opening.block);Digest generation=opening.generation;
  if(opening.mode==2) {
    source=std::make_unique<Origin>(openat(directory,opening.name.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK),
                                    opening.block,s.transport.token);
    geometry=source->geometry();generation=source->generation();
  }
  std::unique_ptr<Target> target;
  if(opening.mode==1) target=std::make_unique<Target>(dup(directory),opening.name,geometry,generation);
  const auto nonce=random_bytes(32);
  const auto key=session_key(s.transport.token,opening.nonce,nonce,opening.body);
  Session session(channel,key,false,32+first.payload.size());
  Encoder offer;offer.bytes(nonce.data(),32);offer.bytes(generation.data(),32);
  offer.u64(geometry.size);offer.u64(geometry.block);offer.u64(geometry.count);session.send(Offer,0,0,offer.data);
  Outcome result;
  if(source) result=origin_loop(session,*source);
  else {
    Receiver receiver(session,geometry,generation,target.get());
    result.root=receiver.complete();result.sealed=true;result.stats=receiver.stats();
    target->publish();result.published=true;receiver.publication_receipt();
  }
  report(s,geometry,generation,result,session.wire_bytes(),source?"send":"receive",started);
}
}

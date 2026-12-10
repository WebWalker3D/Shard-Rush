// SPDX-License-Identifier: CPAL-1.0
#include "transport.hpp"
#include "srp2.hpp"
#include "srp3.hpp"
#include "srp4.hpp"
#include <deque>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <future>
#include <iostream>
#include <limits>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <set>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <thread>
#include <zstd.h>
#include <openssl/crypto.h>

namespace sr {
namespace {
constexpr uint8_t Open=10, Offer=11, Resume=12, ResumeReply=13, Ready=14;
constexpr uint8_t Lane=15, LaneOk=16, Batch=17, Data=18, Ack=19;
constexpr uint8_t Finish=20, Commit=21, LaneDone=22, LanesFinished=23, BatchSent=24;
constexpr uint8_t ResumeProgress=25, Open2=26, Offer2=27, Lane2=28, PullState2=29;
constexpr uint8_t Open3=32, Offer3=33, Lane3=34, Wait3=35;
constexpr uint16_t Compressed=1;
constexpr uint64_t MaxChunk=4ULL*1024*1024, MaxShards=1ULL<<20;
constexpr uint64_t MaxResumeBytes=8ULL*1024*1024;
constexpr uint64_t ControlLimit=1024*1024;
constexpr uint32_t MaxLanes=32, MaxWindow=32;
constexpr size_t Block=256*1024;
std::mutex output_mutex;

struct Config {
  TransportOptions transport;
  uint16_t port=8737;
  uint64_t chunk=MaxChunk;
  uint32_t initial=2, maximum=8, window=8;
  uint8_t compression=2; // off, on, automatic
  bool automatic=true, json=false, quiet=false;
  uint8_t protocol=0;  // 0 negotiates the highest common version
  std::string basis_path;
};

Config config(const Options& o,bool server) {
  Config c;
  c.transport=transport_options(o,server);
  auto version=o.get("protocol","auto");
  if(version=="1") c.protocol=1;
  else if(version=="2") c.protocol=2;
  else if(version=="3") c.protocol=3;
  else if(version=="4") c.protocol=4;
  else if(version!="auto") throw Error("--protocol must be auto, 1, 2, 3, or 4");
  if(c.protocol==4) v4::validate_server_options(o);
  if(c.protocol==3 && c.transport.transport!="tcp") throw Error("SRP/3 currently requires TCP");
  c.transport.advertise_v2=c.protocol!=1;
  c.basis_path=o.get("basis");
  if(o.has("basis") && c.basis_path.empty()) throw Error("--basis needs a local filename");
  if(c.protocol==1 && !c.basis_path.empty()) throw Error("--basis requires SRP/2");
  auto port=o.number("port",8737);
  if(port==0 || port>65535) throw Error("port must be between 1 and 65535");
  c.port=uint16_t(port);
  c.chunk=parse_size(o.get("chunk-size","4MiB"));
  if(c.chunk<4096 || c.chunk>(c.protocol==4?64ULL*1024*1024:MaxChunk))
    throw Error(c.protocol==4?"SRP/4 chunk-size must be between 4KiB and 64MiB":"chunk-size must be between 4KiB and 4MiB");
  auto maximum=o.number("max-streams",8), window=o.number("window",8);
  if(maximum<1 || maximum>MaxLanes) throw Error("max-streams must be between 1 and 32");
  if(window<1 || window>MaxWindow) throw Error("window must be between 1 and 32");
  c.maximum=uint32_t(maximum); c.window=uint32_t(window);
  c.automatic=o.get("streams","auto")=="auto";
  auto streams=c.automatic ? std::min<uint64_t>(2,maximum) : o.number("streams",1);
  if(streams<1 || streams>maximum) throw Error("streams must be between 1 and max-streams, or auto");
  c.initial=uint32_t(streams);
  auto compression=o.get("compression","auto");
  if(compression=="off") c.compression=0;
  else if(compression=="on") c.compression=1;
  else if(compression!="auto") throw Error("compression must be auto, off, or on");
  c.json=o.has("json"); c.quiet=o.has("quiet");
  return c;
}

void require_header(const Header& h,uint8_t type,bool zero=true) {
  if(h.type!=type || h.flags!=0 || (zero && (h.id!=0 || h.offset!=0)))
    throw Error("unexpected SRP message or unsupported flags");
}
Frame expect(Channel& ch,uint8_t type,uint64_t limit=ControlLimit,bool zero=true) {
  auto f=ch.receive(std::max<uint64_t>(limit,4096));
  if(f.payload.size()>limit)throw Error("SRP message exceeds its type-specific limit");
  require_header(f.header,type,zero); return f;
}
void check_leaf(const std::string& name) {
  if(!safe_leaf(name) || name.empty() || name.front()=='.' || name.size()>180)
    throw Error("remote name must be a visible leaf filename of at most 180 bytes");
}
void regular_private(int fd,const std::string& what) {
  struct stat st{};
  if(fstat(fd,&st)<0) throw Error(errno_text("stat "+what));
  if(!S_ISREG(st.st_mode) || st.st_nlink!=1 || st.st_uid!=geteuid())
    throw Error(what+" must be a private regular file with one link");
}
bool same_source(const struct stat& a,const struct stat& b) {
  return a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_size==b.st_size &&
    a.st_mtim.tv_sec==b.st_mtim.tv_sec && a.st_mtim.tv_nsec==b.st_mtim.tv_nsec &&
    a.st_ctim.tv_sec==b.st_ctim.tv_sec && a.st_ctim.tv_nsec==b.st_ctim.tv_nsec;
}

struct Geometry {
  uint64_t size=0, chunk=MaxChunk, count=0;
  Geometry()=default;
  Geometry(uint64_t size_,uint64_t chunk_):size(size_),chunk(chunk_) {
    if(chunk<4096 || chunk>MaxChunk || size>uint64_t(std::numeric_limits<off_t>::max()))
      throw Error("unsupported file size or shard size");
    count=size/chunk+(size%chunk!=0);
    if(count>MaxShards) throw Error("file needs too many shards; maximum is 1048576");
  }
  uint64_t offset(uint64_t i) const {
    if(i>=count) throw Error("shard index outside file");
    return i*chunk;
  }
  uint64_t length(uint64_t i) const {return std::min(chunk,size-offset(i));}
};

struct Source {
  Fd fd;
  struct stat initial{};
  explicit Source(int raw):fd(raw) {
    if(raw<0) throw Error(errno_text("open source"));
    if(fstat(fd.get(),&initial)<0) throw Error(errno_text("stat source"));
    if(!S_ISREG(initial.st_mode) || initial.st_size<0) throw Error("source must be a regular file");
  }
  void unchanged() const {
    struct stat current{};
    if(fstat(fd.get(),&current)<0) throw Error(errno_text("stat source"));
    if(!same_source(initial,current)) throw Error("source changed during transfer; no destination committed");
  }
};

struct Target {
  Fd directory,lock,file,journal;
  std::string leaf,part,state,guard;
  Geometry geometry;
  std::vector<Digest> hints;
  std::vector<uint8_t> hinted;
  bool published=false;

  Target(int directory_fd,std::string name,const Geometry& g,bool sparse=false):
      directory(directory_fd),leaf(std::move(name)),geometry(g),hints(g.count),hinted(g.count,0) {
    if(directory.get()<0) throw Error(errno_text("open destination directory"));
    check_leaf(leaf);
    part="."+leaf+".srp.part"; state="."+leaf+".srp.state"; guard="."+leaf+".srp.lock";
    lock.reset(openat(directory.get(),guard.c_str(),O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600));
    if(lock.get()<0) throw Error(errno_text("open transfer lock"));
    regular_private(lock.get(),"transfer lock");
    if(flock(lock.get(),LOCK_EX|LOCK_NB)<0) throw Error("another transfer owns this destination");
    struct stat st{};
    if(fstatat(directory.get(),leaf.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0)
      throw Error("destination exists; refusing to overwrite "+leaf);
    if(errno!=ENOENT) throw Error(errno_text("check destination"));
    bool had_part=fstatat(directory.get(),part.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0;
    if(!had_part && errno!=ENOENT) throw Error(errno_text("check partial"));
    if(had_part && (!S_ISREG(st.st_mode) || uint64_t(st.st_size)!=g.size))
      throw Error("existing partial has incompatible size or type; preserved");
    file.reset(openat(directory.get(),part.c_str(),O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600));
    if(file.get()<0) throw Error(errno_text("open partial"));
    regular_private(file.get(),"partial");
    if(!had_part && ftruncate(file.get(),off_t(g.size))<0) throw Error(errno_text("size partial"));
    if(!sparse && !had_part && g.size>0 && fallocate(file.get(),0,0,off_t(g.size))<0 && errno!=EOPNOTSUPP && errno!=ENOSYS)
      throw Error(errno_text("allocate destination space"));
    journal.reset(openat(directory.get(),state.c_str(),O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600));
    if(journal.get()<0) throw Error(errno_text("open resume journal"));
    regular_private(journal.get(),"resume journal");
    if(fstat(journal.get(),&st)<0) throw Error(errno_text("stat resume journal"));
    Encoder header; header.bytes("SRPST001",8); header.u64(g.size); header.u64(g.chunk);
    if(st.st_size==0) {
      write_all_fd(journal.get(),header.data.data(),header.data.size());
    } else {
      if(st.st_size<24 || uint64_t(st.st_size)>128ULL*1024*1024)
        throw Error("resume journal has invalid size; preserved");
      Bytes bytes(24); pread_all(journal.get(),bytes.data(),bytes.size(),0);
      if(bytes!=header.data) throw Error("resume journal geometry differs; preserved");
      for(uint64_t p=24;p+40<=uint64_t(st.st_size);p+=40) {
        Bytes record(40); pread_all(journal.get(),record.data(),record.size(),p);
        Decoder d(record); auto i=d.u64(); auto hash=d.bytes(32);
        if(i<g.count && had_part) {std::copy(hash.begin(),hash.end(),hints[i].begin()); hinted[i]=1;}
      }
      // An interrupted record is discarded, allowing future records to align.
      if(ftruncate(journal.get(),24+((st.st_size-24)/40)*40)<0)
        throw Error(errno_text("truncate incomplete journal record"));
    }
    if(lseek(journal.get(),0,SEEK_END)<0) throw Error(errno_text("seek resume journal"));
  }
  bool has_resume() const {
    return std::find(hinted.begin(),hinted.end(),uint8_t(1))!=hinted.end();
  }
  void remember(uint64_t i,const Digest& hash) {
    Encoder e; e.u64(i); e.bytes(hash.data(),hash.size());
    write_all_fd(journal.get(),e.data.data(),e.data.size());
  }
  void publish() {
    if(fdatasync(file.get())<0) throw Error(errno_text("sync completed file"));
    // linkat is an atomic no-overwrite operation on the same filesystem.
    if(linkat(directory.get(),part.c_str(),directory.get(),leaf.c_str(),0)<0)
      throw Error(errno_text("publish completed file without overwrite"));
    published=true;
    if(fsync(directory.get())<0) throw Error(errno_text("sync published directory"));
    if(unlinkat(directory.get(),part.c_str(),0)<0) throw Error(errno_text("remove published partial"));
    if(unlinkat(directory.get(),state.c_str(),0)<0) throw Error(errno_text("remove resume journal"));
    if(fsync(directory.get())<0) throw Error(errno_text("sync completion cleanup"));
  }
};

struct Transfer {
  Geometry g;
  Config cfg;
  bool sender=false;
  std::unique_ptr<Source> source;
  std::unique_ptr<Target> target;
  std::unique_ptr<Source> basis;
  bool use_basis=false, inline_lane=false, anchored=false;
  const char* transport="tcp";  // of the control connection
  std::shared_ptr<v2::Anchors> anchors=v2::make_anchors();
  std::atomic<uint64_t> literal_bytes{0},basis_bytes{0},repeat_bytes{0},zero_bytes{0};
  std::vector<Digest> hashes;
  std::vector<uint8_t> state; // missing, verified, assigned
  std::vector<uint32_t> owner;
  std::vector<uint8_t> attempts;
  std::deque<uint64_t> retries;
  std::atomic<uint64_t> retry_shards{0}, recovered_lanes{0};
  std::mutex mutex;
  std::condition_variable changed;
  std::string failure;
  std::set<Channel*> lane_channels;
  std::set<uint32_t> lane_ids;
  uint64_t retired_progress=0;
  bool quic_lanes=false;
  uint64_t cursor=0;
  std::atomic<uint64_t> verified{0},verified_count{0},wire{0},resumed{0};
  std::atomic<uint32_t> lanes{0},live{0};
  std::atomic<uint32_t> desired_lanes{1};
  bool manage_lanes=false;
  std::atomic<bool> aborted{false},closing{false};
  Bytes session,secret;
  double start=0;
  Transfer(const Geometry& geo,const Config& c,bool send,double started):g(geo),cfg(c),sender(send),
    hashes(geo.count),state(geo.count,0),owner(c.protocol==3?geo.count:0,MaxLanes),
    attempts(c.protocol==3?geo.count:0,0),desired_lanes(c.initial),session(random_bytes(16)),secret(random_bytes(32)),start(started) {}

  void fail(const std::string& why) {
    std::lock_guard<std::mutex> l(mutex);
    if(!aborted.exchange(true)) failure=why;
    for(auto* channel:lane_channels) channel->shutdown();
    changed.notify_all();
  }
  void check() {
    if(aborted.load()) {std::lock_guard<std::mutex> l(mutex); throw Error(failure.empty()?"transfer aborted":failure);}
  }
  void add_lane(uint32_t id,Channel* channel) {
    std::lock_guard<std::mutex> l(mutex);
    if(aborted || closing || id>=cfg.maximum || !lane_ids.insert(id).second)
      throw Error("invalid, duplicate, or expired data lane");
    lane_channels.insert(channel); ++lanes; ++live;
    if(channel->quic()) quic_lanes=true;
  }
  void remove_lane(Channel* channel,uint32_t lane=MaxLanes,bool recover=false) {
    std::lock_guard<std::mutex> l(mutex);
    retired_progress+=socket_progress(channel->tcp_fd()).bytes;
    if(recover && cfg.protocol==3 && !sender) {
      ++recovered_lanes;
      // The worker has unwound: no old receiver writes can race the retry.
      for(uint64_t i=0;i<g.count;++i) if(state[i]==2 && owner[i]==lane) {
        state[i]=0;owner[i]=MaxLanes;retries.push_back(i);++retry_shards;
      }
    }
    lane_channels.erase(channel); --live; changed.notify_all();
  }
  struct Progress {uint64_t bytes=0; double rtt=0;};
  // Kernel byte counts move continuously, unlike shard verification, which
  // advances a whole shard at a time and makes one-second samples noisy.
  static Progress socket_progress(int fd) {
    if(fd<0) return {};  // QUIC lanes: progress falls back to verified bytes.
    // Read the kernel's struct tcp_info by its fixed ABI offsets: older C
    // library headers (glibc 2.39) omit the byte counters. Kernels too old to
    // report them return a shorter struct, and progress falls back to
    // verified bytes.
    constexpr size_t RttOffset=68,AckedOffset=120,ReceivedOffset=128;
    std::array<uint8_t,232> info{};
    socklen_t length=info.size();
    if(getsockopt(fd,IPPROTO_TCP,TCP_INFO,info.data(),&length)<0 || length<ReceivedOffset+8) return {};
    uint32_t rtt;uint64_t acked,received;
    std::memcpy(&rtt,info.data()+RttOffset,4);
    std::memcpy(&acked,info.data()+AckedOffset,8);
    std::memcpy(&received,info.data()+ReceivedOffset,8);
    return {acked+received,rtt/1e6};
  }
  Progress transport_progress() {
    std::lock_guard<std::mutex> l(mutex);
    Progress total{retired_progress,0};
    for(auto* channel:lane_channels) {
      auto p=socket_progress(channel->tcp_fd());
      total.bytes+=p.bytes; total.rtt=std::max(total.rtt,p.rtt);
    }
    return total;
  }
  bool complete() const {return verified_count.load()==g.count;}
  // Lowest offset that a future grant can start at.
  uint64_t frontier() {
    std::lock_guard<std::mutex> l(mutex);
    return cursor<g.count ? g.offset(cursor) : g.size;
  }
  std::vector<uint64_t> grant(uint32_t limit=MaxWindow,uint32_t lane=MaxLanes) {
    std::lock_guard<std::mutex> l(mutex);
    if(aborted) throw Error(failure);
    std::vector<uint64_t> out;
    auto assign=[&](uint64_t i) {
      if(state[i]!=0)return;
      if(cfg.protocol==3) {
        if(lane>=MaxLanes || attempts[i]>=v3::MaxAttempts)throw Error("SRP/3 shard retry budget exhausted");
        ++attempts[i];owner[i]=lane;
      }
      state[i]=2;out.push_back(i);
    };
    while(!retries.empty() && out.size()<std::min(cfg.window,limit)) {
      auto i=retries.front();retries.pop_front();assign(i);
    }
    while(cursor<g.count && out.size()<std::min(cfg.window,limit))assign(cursor++);
    return out;
  }
  void reserve(const std::vector<uint64_t>& ids) {
    std::lock_guard<std::mutex> l(mutex);
    std::set<uint64_t> seen;
    for(auto i:ids) {
      if(i>=g.count || !seen.insert(i).second)throw Error("duplicate or invalid shard grant");
      if(cfg.protocol==3) {
        if(attempts[i]>=v3::MaxAttempts)throw Error("SRP/3 shard retry budget exhausted");
        ++attempts[i];if(state[i]!=1)state[i]=2;
      } else {
        if(state[i]!=0)throw Error("duplicate or invalid shard grant");
        state[i]=2;
      }
    }
  }
  void done(uint64_t i,const Digest& hash,bool resumed_chunk=false) {
    std::lock_guard<std::mutex> l(mutex);
    if(i>=g.count)throw Error("invalid verified shard");
    if(state[i]==1) {
      if(cfg.protocol==3 && sender && !resumed_chunk && hashes[i]==hash)return;
      throw Error("duplicate or inconsistent verified shard");
    }
    if(target && !resumed_chunk) target->remember(i,hash);
    hashes[i]=hash; state[i]=1; verified+=g.length(i); ++verified_count;
    if(cfg.protocol==3)owner[i]=MaxLanes;
    if(resumed_chunk) resumed+=g.length(i);
    changed.notify_all();
  }
  Digest manifest() {
    check(); if(!complete()) throw Error("transfer is incomplete");
    if(cfg.protocol==3)return v3::manifest(g.size,g.chunk,hashes);
    Hash h; constexpr char domain[]="SRP/1 ordered shard manifest\0";
    constexpr char domain2[]="SRP/2 ordered shard manifest\0";
    if(cfg.protocol==2) h.update(domain2,sizeof(domain2)-1);
    else h.update(domain,sizeof(domain)-1);
    Encoder e; e.u64(g.size); e.u64(g.chunk); e.u64(g.count); h.update(e.data.data(),e.data.size());
    for(const auto& digest:hashes) h.update(digest.data(),digest.size());
    return h.finish();
  }
};

Bytes digest_payload(const Digest& d) {return Bytes(d.begin(),d.end());}
Digest parse_digest(const Bytes& b) {
  if(b.size()!=32) throw Error("invalid manifest digest length");
  Digest d{};std::copy(b.begin(),b.end(),d.begin());return d;
}

Frame resume_wait(Channel& channel,uint8_t expected) {
  for(;;) {
    auto f=channel.receive(ControlLimit);
    if(f.header.type==ResumeProgress) {
      require_header(f.header,ResumeProgress);
      if(!f.payload.empty())throw Error("resume progress must have an empty payload");
      channel.send(ResumeProgress,0,0);
      continue;
    }
    require_header(f.header,expected);
    return f;
  }
}
void resume_progress(Channel& channel) {
  channel.send(ResumeProgress,0,0);
  expect(channel,ResumeProgress,0);
}

// A resume record is trusted only after fresh local and source reads agree.
void receiver_resume(Channel& channel,Transfer& t) {
  auto& dest=*t.target;
  std::vector<uint64_t> ids;
  std::vector<Digest> hashes;
  uint64_t pending_bytes=0;
  const double interval=t.cfg.transport.timeout/4.0;
  double last_message=monotonic_seconds();
  auto exchange=[&] {
    Encoder e; e.u32(uint32_t(ids.size()));
    for(size_t k=0;k<ids.size();++k) {e.u64(ids[k]); e.bytes(hashes[k].data(),32);}
    channel.send(Resume,0,0,e.data);
    auto f=resume_wait(channel,ResumeReply); Decoder d(f.payload);
    if(d.u32()!=ids.size()) throw Error("invalid resume reply count");
    for(size_t k=0;k<ids.size();++k) {
      if(d.u64()!=ids[k]) throw Error("resume reply index mismatch");
      auto accepted=d.u8(); if(accepted>1) throw Error("invalid resume reply");
      if(accepted) t.done(ids[k],hashes[k],true);
    }
    d.end(); ids.clear();hashes.clear();pending_bytes=0;last_message=monotonic_seconds();
  };
  auto timed_progress=[&] {
    if(monotonic_seconds()-last_message<interval)return;
    if(!ids.empty())exchange();
    else {resume_progress(channel);last_message=monotonic_seconds();}
  };
  for(uint64_t i=0;i<t.g.count;++i) if(dest.hinted[i]) {
    timed_progress();
    auto current=hash_region(dest.file.get(),t.g.offset(i),t.g.length(i));
    if(current==dest.hints[i]) {
      if(t.g.length(i)>MaxResumeBytes-pending_bytes)exchange();
      ids.push_back(i);hashes.push_back(current);pending_bytes+=t.g.length(i);
      if(ids.size()==1024 || pending_bytes>=MaxResumeBytes)exchange();
    }
    timed_progress();
  }
  if(!ids.empty()) exchange();
  exchange(); // Empty batch terminates resume negotiation.
}
void sender_resume(Channel& channel,Transfer& t) {
  uint64_t examined=0;
  std::vector<uint8_t> seen(t.g.count,0);
  for(;;) {
    auto f=resume_wait(channel,Resume);Decoder d(f.payload);auto count=d.u32();
    if(count>1024 || count>t.g.count-examined) throw Error("invalid resume request count");
    std::vector<uint64_t> ids;ids.reserve(count);
    std::vector<Digest> supplied;supplied.reserve(count);
    uint64_t requested_bytes=0;
    // Validate the complete grant before spending any time reading source data.
    for(uint32_t k=0;k<count;++k) {
      auto i=d.u64();auto bytes=d.bytes(32);
      if(i>=t.g.count || seen[i]) throw Error("invalid or duplicate resume shard");
      auto length=t.g.length(i);
      if(length>MaxResumeBytes-requested_bytes)throw Error("resume batch exceeds 8MiB source work limit");
      requested_bytes+=length;seen[i]=1;++examined;
      Digest digest{};std::copy(bytes.begin(),bytes.end(),digest.begin());
      ids.push_back(i);supplied.push_back(digest);
    }
    d.end();
    Encoder reply;reply.u32(count);
    double last_message=monotonic_seconds();
    for(uint32_t k=0;k<count;++k) {
      auto i=ids[k];
      auto hash=hash_region(t.source->fd.get(),t.g.offset(i),t.g.length(i));
      bool equal=CRYPTO_memcmp(hash.data(),supplied[k].data(),32)==0;
      reply.u64(i);reply.u8(equal?1:0);
      if(equal) t.done(i,hash,true);
      if(k+1<count && monotonic_seconds()-last_message>=t.cfg.transport.timeout/4.0) {
        resume_progress(channel);last_message=monotonic_seconds();
      }
    }
    channel.send(ResumeReply,0,0,reply.data);
    if(count==0) break;
  }
  t.source->unchanged();
}

bool worth_compressing(const Bytes& raw) {
  if(raw.size()<1024) return false;
  Bytes sample;size_t block=std::min<size_t>(8192,raw.size()/3);
  sample.insert(sample.end(),raw.begin(),raw.begin()+block);
  auto middle=raw.size()/2-block/2;
  sample.insert(sample.end(),raw.begin()+middle,raw.begin()+middle+block);
  sample.insert(sample.end(),raw.end()-block,raw.end());
  Bytes compressed(ZSTD_compressBound(sample.size()));
  size_t n=ZSTD_compress(compressed.data(),compressed.size(),sample.data(),sample.size(),1);
  return !ZSTD_isError(n) && n*100<sample.size()*90;
}

Digest send_shard(Channel& ch,Transfer& t,uint64_t i) {
  t.check();auto length=t.g.length(i),offset=t.g.offset(i);
  Bytes raw(static_cast<size_t>(length));
  pread_all(t.source->fd.get(),raw.data(),raw.size(),offset);
  Bytes encoded;
  bool compressed=t.cfg.compression==1 || (t.cfg.compression==2 && worth_compressing(raw));
  if(compressed) {
    encoded.resize(ZSTD_compressBound(raw.size()));
    auto n=ZSTD_compress(encoded.data(),encoded.size(),raw.data(),raw.size(),1);
    if(ZSTD_isError(n)) throw Error(std::string("zstd compression: ")+ZSTD_getErrorName(n));
    encoded.resize(n);
    if(t.cfg.compression==2 && n*100>=raw.size()*95) {encoded.clear();compressed=false;}
  }
  const auto& body=compressed?encoded:raw;
  ch.send_header({Data,uint16_t(compressed?Compressed:0),i,offset,uint64_t(body.size()+32)});
  Hash h;
  if(compressed) {
    h.update(raw.data(),raw.size());ch.write(body.data(),body.size());
  } else {
    for(size_t p=0;p<raw.size();p+=Block) {
      auto n=std::min(Block,raw.size()-p); h.update(raw.data()+p,n);ch.write(raw.data()+p,n);
    }
  }
  auto digest=h.finish();ch.write(digest.data(),digest.size());
  t.wire+=32+body.size()+32;
  return digest;
}

Digest receive_shard(Channel& ch,Transfer& t,uint64_t i) {
  t.check();auto length=t.g.length(i),offset=t.g.offset(i);
  auto h=ch.receive_header(ZSTD_compressBound(size_t(t.g.chunk))+32);
  if(h.type==4) {auto b=ch.receive_payload(h,4096);throw Error(std::string(b.begin(),b.end()));}
  if(h.type!=Data || h.id!=i || h.offset!=offset || (h.flags&~Compressed) || h.length<32)
    throw Error("invalid DATA frame");
  uint64_t encoded_size=h.length-32;
  Hash hash;
  if(h.flags&Compressed) {
    if(t.cfg.compression==0) throw Error("compressed data was not negotiated");
    Bytes encoded(static_cast<size_t>(encoded_size));ch.read(encoded.data(),encoded.size());
    auto frame_size=ZSTD_findFrameCompressedSize(encoded.data(),encoded.size());
    auto content_size=ZSTD_getFrameContentSize(encoded.data(),encoded.size());
    if(ZSTD_isError(frame_size) || frame_size!=encoded.size() || content_size!=length)
      throw Error("invalid or oversized zstd shard");
    Bytes raw(static_cast<size_t>(length));
    ZSTD_DCtx* context=ZSTD_createDCtx();if(!context) throw Error("cannot allocate zstd decoder");
    auto setting=ZSTD_DCtx_setParameter(context,ZSTD_d_windowLogMax,23);
    auto n=ZSTD_isError(setting)?setting:ZSTD_decompressDCtx(context,raw.data(),raw.size(),encoded.data(),encoded.size());
    ZSTD_freeDCtx(context);
    if(ZSTD_isError(n) || n!=raw.size()) throw Error("zstd shard length mismatch");
    hash.update(raw.data(),raw.size());pwrite_all(t.target->file.get(),raw.data(),raw.size(),offset);
  } else {
    if(encoded_size!=length) throw Error("raw shard length mismatch");
    Bytes buffer(std::min<uint64_t>(Block,length));
    for(uint64_t p=0;p<length;p+=buffer.size()) {
      auto n=size_t(std::min<uint64_t>(buffer.size(),length-p));
      ch.read(buffer.data(),n);hash.update(buffer.data(),n);pwrite_all(t.target->file.get(),buffer.data(),n,offset+p);
    }
  }
  Digest supplied{};ch.read(supplied.data(),supplied.size());auto actual=hash.finish();
  if(CRYPTO_memcmp(actual.data(),supplied.data(),32)!=0) throw Error("shard SHA-256 mismatch");
  t.wire+=32+h.length;return actual;
}

Bytes batch_payload(const std::vector<uint64_t>& ids) {
  Encoder e;e.u32(uint32_t(ids.size()));for(auto i:ids)e.u64(i);return e.data;
}
std::vector<uint64_t> parse_batch(const Bytes& payload,uint32_t maximum) {
  Decoder d(payload);auto count=d.u32();if(count>maximum)throw Error("work batch exceeds negotiated window");
  std::vector<uint64_t> ids;ids.reserve(count);for(uint32_t k=0;k<count;++k)ids.push_back(d.u64());d.end();return ids;
}
void sender_lane(Channel& ch,Transfer& t,uint32_t lane_id) {
  uint64_t last=0;
  for(;;) {
    t.check();auto request=expect(ch,Batch,4+8*MaxWindow,false);
    if(request.header.offset!=0 || request.header.id<=last) throw Error("invalid batch sequence");
    last=request.header.id;auto ids=parse_batch(request.payload,t.cfg.window);
    if(ids.empty()) {ch.send(LaneDone,last,0);return;}
    t.reserve(ids);
    std::vector<Digest> hashes;hashes.reserve(ids.size());
    for(auto i:ids) hashes.push_back(send_shard(ch,t,i));
    ch.send(BatchSent,last,0,Bytes{uint8_t(t.manage_lanes && lane_id>=t.desired_lanes.load())});
    auto ack=expect(ch,Ack,4+8*MaxWindow,false);
    if(ack.header.id!=last || ack.header.offset!=0 || parse_batch(ack.payload,t.cfg.window)!=ids)
      throw Error("invalid verified batch acknowledgement");
    for(size_t k=0;k<ids.size();++k)t.done(ids[k],hashes[k]);
  }
}
void receiver_lane(Channel& ch,Transfer& t,uint32_t lane_id) {
  uint64_t sequence=0;
  bool retire=false;
  for(;;) {
    t.check();
    auto ids=retire?std::vector<uint64_t>{}:t.grant();ch.send(Batch,++sequence,0,batch_payload(ids));
    if(ids.empty()) {
      auto end=expect(ch,LaneDone,0,false);
      if(end.header.id!=sequence || end.header.offset!=0) throw Error("invalid data lane completion");
      return;
    }
    for(auto i:ids) {auto hash=receive_shard(ch,t,i);t.done(i,hash);}
    auto sent=expect(ch,BatchSent,1,false);
    if(sent.header.id!=sequence || sent.header.offset!=0 || sent.payload.size()!=1 || sent.payload[0]>1)
      throw Error("invalid batch completion marker");
    retire=sent.payload[0] || (t.manage_lanes && lane_id>=t.desired_lanes.load());
    ch.send(Ack,sequence,0,batch_payload(ids));
  }
}
// Grants are ordered per lane. A new grant can already be waiting at the
// sender when its last recipe finishes. The empty grant acknowledges receipt
// of every preceding batch on this lane.
std::vector<v2::Piece> pieces(const Geometry& geometry,const std::vector<uint64_t>& ids) {
  std::vector<v2::Piece> result;
  result.reserve(ids.size());
  for(auto i:ids) result.push_back({i,geometry.offset(i),geometry.length(i)});
  return result;
}

void accept_result(Transfer& t,const std::vector<uint64_t>& ids,const v2::Result& batch) {
  if(batch.hashes.size()!=ids.size()) throw Error("incomplete SRP/2 batch");
  for(size_t k=0;k<ids.size();++k) t.done(ids[k],batch.hashes[k]);
  t.wire+=batch.stats.wire_bytes;
  t.literal_bytes+=batch.stats.literal_bytes;
  t.basis_bytes+=batch.stats.basis_bytes;
  t.repeat_bytes+=batch.stats.repeat_bytes;
  t.zero_bytes+=batch.stats.zero_bytes;
}

void recipe_sender(Channel& ch,Transfer& t,uint32_t lane_id) {
  uint64_t sequence=0;
  for(;;) {
    t.check();
    auto request=expect(ch,Batch,4+8*MaxWindow,false);
    if(request.header.id!=++sequence || request.header.offset!=0) throw Error("invalid SRP/2 grant sequence");
    auto ids=parse_batch(request.payload,t.cfg.window);
    if(ids.empty()) {ch.send(LaneDone,sequence,0);return;}
    t.reserve(ids);
    auto batch=v2::send_batch(ch,t.source->fd.get(),pieces(t.g,ids),t.cfg.compression,t.use_basis,
                              t.anchored?t.anchors.get():nullptr);
    accept_result(t,ids,batch);
    bool retire=t.manage_lanes && lane_id>=t.desired_lanes.load();
    ch.send(BatchSent,sequence,0,Bytes{uint8_t(retire)});
  }
}

void recipe_receiver(Channel& ch,Transfer& t,uint32_t lane_id) {
  struct Grant {uint64_t sequence;std::vector<uint64_t> ids;uint64_t tile_bytes;};
  std::deque<Grant> pending;
  bool exhausted=false,retire=false;
  uint64_t sequence=0;
  // Anchored tiles travel right behind each grant, so basis lanes can pipeline
  // like fresh ones. Unacknowledged tile frames stay far below any socket
  // buffer, so neither peer can block writing while the other also writes.
  const bool anchored=t.use_basis && t.anchored;
  const size_t depth=anchored?8:(t.use_basis?1:3);
  constexpr uint64_t TileBudget=48*1024;
  uint64_t tile_bytes=0;
  const int basis_fd=t.basis?t.basis->fd.get():-1;
  for(;;) {
    t.check();
    while(!retire && !exhausted && pending.size()<depth && (pending.empty() || tile_bytes<TileBudget)) {
      // Leave ungranted work for every lane the peer may still add, including
      // lanes still authenticating, rather than queueing it on the first lanes.
      uint64_t remaining=t.g.count-t.verified_count.load();
      auto sharing=uint32_t(std::max<uint64_t>(1,std::min<uint64_t>(t.cfg.window,
          remaining/(depth*std::max(t.cfg.maximum,t.cfg.initial)))));
      auto ids=t.grant(sharing);
      if(ids.empty()) {exhausted=true;break;}
      ch.send(Batch,++sequence,0,batch_payload(ids));
      uint64_t sent=0;
      if(anchored) {
        sent=v2::advertise(ch,basis_fd,pieces(t.g,ids),*t.anchors,lane_id,t.frontier());
        t.wire+=sent;tile_bytes+=sent;
      }
      pending.push_back({sequence,std::move(ids),sent});
    }
    if(pending.empty()) break;
    auto grant=std::move(pending.front());pending.pop_front();
    tile_bytes-=grant.tile_bytes;
    auto batch=v2::receive_batch(ch,t.target->file.get(),basis_fd,pieces(t.g,grant.ids),
                                 t.cfg.compression,t.use_basis,anchored?t.anchors.get():nullptr);
    accept_result(t,grant.ids,batch);
    auto sent=expect(ch,BatchSent,1,false);
    if(sent.header.id!=grant.sequence || sent.header.offset!=0 ||
       sent.payload.size()!=1 || sent.payload[0]>1) throw Error("invalid SRP/2 batch marker");
    retire=retire || sent.payload[0] || (t.manage_lanes && lane_id>=t.desired_lanes.load());
  }
  ch.send(Batch,++sequence,0,batch_payload({}));
  auto end=expect(ch,LaneDone,0,false);
  if(end.header.id!=sequence || end.header.offset!=0) throw Error("invalid SRP/2 lane completion");
}

void record_stats(Transfer& t,const v2::Stats& stats) {
  t.wire+=stats.wire_bytes;t.literal_bytes+=stats.literal_bytes;t.basis_bytes+=stats.basis_bytes;
  t.repeat_bytes+=stats.repeat_bytes;t.zero_bytes+=stats.zero_bytes;
}

void recipe_sender3(Channel& ch,Transfer& t) {
  uint64_t sequence=0;
  for(;;) {
    t.check();auto request=ch.receive(4096);
    if(request.header.type==Wait3) {
      require_header(request.header,Wait3);
      if(!request.payload.empty())throw Error("invalid SRP/3 WAIT");
      continue;
    }
    require_header(request.header,Batch,false);
    if(request.header.id!=++sequence || request.header.offset!=0)throw Error("invalid SRP/3 grant sequence");
    auto ids=parse_batch(request.payload,t.cfg.window);
    if(ids.empty()){ch.send(LaneDone,sequence,0);return;}
    t.reserve(ids);
    v2::send_batch(ch,t.source->fd.get(),pieces(t.g,ids),t.cfg.compression,t.use_basis,
      t.anchored?t.anchors.get():nullptr,[&](uint64_t id,const Digest& hash,const v2::Stats&){t.done(id,hash);});
    ch.send(BatchSent,sequence,0,Bytes{0});
  }
}

void recipe_receiver3(Channel& ch,Transfer& t,uint32_t lane_id) {
  struct Grant {uint64_t sequence;std::vector<uint64_t> ids;uint64_t tile_bytes;};
  std::deque<Grant> pending;
  uint64_t sequence=0,tile_bytes=0;
  constexpr uint64_t TileBudget=48*1024;
  const bool anchored=t.use_basis && t.anchored;
  const uint32_t max_depth=anchored?8:(t.use_basis?1:4);
  const int basis_fd=t.basis?t.basis->fd.get():-1;
  v3::LaneWindow window(t.cfg.window,max_depth);
  for(;;) {
    t.check();
    auto rtt=Transfer::socket_progress(ch.tcp_fd()).rtt;
    const auto remaining=t.g.count-t.verified_count.load();
    const auto choice=window.choose(remaining,std::max(1u,t.cfg.maximum),t.g.chunk,rtt);
    while(pending.size()<choice.depth && (pending.empty() || tile_bytes<TileBudget)) {
      auto ids=t.grant(choice.batch,lane_id);
      if(ids.empty())break;
      ch.send(Batch,++sequence,0,batch_payload(ids));
      uint64_t sent=0;
      if(anchored) {
        sent=v2::advertise(ch,basis_fd,pieces(t.g,ids),*t.anchors,lane_id,
          std::min(t.frontier(),t.g.offset(*std::min_element(ids.begin(),ids.end()))));
        t.wire+=sent;tile_bytes+=sent;
      }
      pending.push_back({sequence,std::move(ids),sent});
    }
    if(pending.empty()) {
      if(t.complete())break;
      // Retain idle lanes as rescue capacity; WAIT does not acknowledge work.
      ch.send(Wait3,0,0);
      std::unique_lock<std::mutex> lock(t.mutex);
      t.changed.wait_for(lock,std::chrono::milliseconds(200));
      continue;
    }
    auto grant=std::move(pending.front());pending.pop_front();tile_bytes-=grant.tile_bytes;
    auto start=monotonic_seconds();uint64_t logical=0;
    auto batch=v2::receive_batch(ch,t.target->file.get(),basis_fd,pieces(t.g,grant.ids),
      t.cfg.compression,t.use_basis,anchored?t.anchors.get():nullptr,
      [&](uint64_t id,const Digest& hash,const v2::Stats& stats){t.done(id,hash);record_stats(t,stats);logical+=t.g.length(id);});
    if(batch.hashes.size()!=grant.ids.size())throw Error("incomplete SRP/3 batch");
    auto sent=expect(ch,BatchSent,1,false);
    if(sent.header.id!=grant.sequence || sent.header.offset!=0 || sent.payload!=Bytes{0})
      throw Error("invalid SRP/3 batch marker");
    window.observe(logical,monotonic_seconds()-start);
  }
  ch.send(Batch,++sequence,0,batch_payload({}));
  auto end=expect(ch,LaneDone,0,false);
  if(end.header.id!=sequence || end.header.offset!=0)throw Error("invalid SRP/3 lane completion");
}

void transfer_lane(Channel& ch,Transfer& t,uint32_t id) {
  if(t.cfg.protocol==3) {
    if(t.sender)recipe_sender3(ch,t);else recipe_receiver3(ch,t,id);
    return;
  }
  if(t.cfg.protocol==2) {
    if(t.sender) recipe_sender(ch,t,id);
    else recipe_receiver(ch,t,id);
  } else {
    if(t.sender) sender_lane(ch,t,id);
    else receiver_lane(ch,t,id);
  }
}

void run_lane(std::unique_ptr<Channel> ch,const std::shared_ptr<Transfer>& t,uint32_t id,bool registered=false) {
  bool attached=registered;
  try {
    if(!attached) {t->add_lane(id,ch.get());attached=true;}
    transfer_lane(*ch,*t,id);
  } catch(const std::exception& e) {
    if(attached && t->cfg.protocol==3 && !t->aborted && dynamic_cast<const NetworkError*>(&e)) {
      ch->shutdown();t->remove_lane(ch.get(),id,true);return;
    }
    try{send_error(*ch,e.what());}catch(...){}
    t->fail(e.what());
  }
  if(attached)t->remove_lane(ch.get());
}

// A lane connected during session setup. With the one-round-trip handshake it
// may already have sent LANE2 for its index, before the OFFER arrived.
struct SpareLane {std::unique_ptr<Channel> channel;bool announced=false;};
using Spare=std::future<SpareLane>;

void run_client_lanes(const std::string& host,const std::shared_ptr<Transfer>& t,std::vector<Spare>& spare) {
  if(t->complete())return;
  std::vector<std::thread> threads;
  struct JoinThreads {
    std::vector<std::thread>& threads;
    ~JoinThreads(){for(auto& thread:threads)if(thread.joinable())thread.join();}
  } joiner{threads};
  uint32_t launched=0;
  auto launch=[&] {
    uint32_t id=launched++;
    t->desired_lanes=launched;
    Spare ready;
    if(id<spare.size()) ready=std::move(spare[id]);
    try {threads.emplace_back([&,id,ready=std::move(ready)]() mutable {
      try {
        // A lane connected during session setup skips its own handshakes.
        SpareLane lane;
        if(ready.valid()) try {lane=ready.get();} catch(const std::exception&) {lane={};}
        if(!lane.channel) lane={connect_channel(host,t->cfg.port,t->cfg.transport),false};
        auto& ch=lane.channel;
        if(!lane.announced) {
          Encoder e;e.bytes(t->session.data(),16);e.bytes(t->secret.data(),32);e.u32(id);
          ch->send(t->cfg.protocol==3?Lane3:(t->cfg.protocol==2?Lane2:Lane),0,0,e.data);
          if(t->cfg.protocol==3)ch->use_v3();else if(t->cfg.protocol==2)ch->use_v2();
        }
        expect(*ch,LaneOk,0);
        run_lane(std::move(ch),t,id);
      } catch(const std::exception& e) {t->fail(e.what());}
    });} catch(const std::exception& e) {t->fail(e.what());throw;}
  };
  uint32_t initial=std::min<uint64_t>(t->cfg.initial,t->g.count-t->verified_count.load());
  for(uint32_t i=0;i<initial;++i)launch();
  // Automatic lanes probe in doubling steps. Each step settles before it is
  // measured, so lanes still authenticating or ramping up on a long path are
  // not judged early. A step stays only if it adds at least 10% throughput.
  // Windows span at least 2 s: kernel counts briefly overstate new lanes while
  // their receive buffers fill, and a longer window dilutes that fixed burst.
  bool probing=t->cfg.automatic && launched<t->cfg.maximum;
  // Basis transfers move little data per verified byte, so judge them by file
  // progress; otherwise by kernel byte counts, which advance continuously.
  bool kernel_counts=!t->use_basis;
  uint32_t kept=launched;
  double kept_rate=0;
  double phase_start=monotonic_seconds(),window_start=0;
  uint64_t window_bytes=0,window_verified=0;
  bool measuring=false;
  auto progress_bytes=[&](const Transfer::Progress& p) {
    return kernel_counts ? p.bytes : t->verified.load();
  };
  for(;;) {
    std::unique_lock<std::mutex> lock(t->mutex);
    t->changed.wait_for(lock,std::chrono::milliseconds(100));lock.unlock();
    if(t->aborted || (t->complete() && t->live==0)) break;
    auto now=monotonic_seconds();
    if(probing) {
      auto p=t->transport_progress();
      // New lanes need several round trips for TCP, TLS and authentication
      // before they carry data.
      const double settle=std::max(0.5,4*p.rtt),period=std::max(2.0,4*p.rtt);
      if(!measuring && now-phase_start>=settle) {
        measuring=true;window_start=now;window_bytes=progress_bytes(p);window_verified=t->verified.load();
      } else if(measuring && now-window_start>=period) {
        // Fall back to verified bytes if this kernel does not report TCP byte counts.
        if(kernel_counts && p.bytes==window_bytes && t->verified.load()>window_verified) {
          kernel_counts=false;
          measuring=false;phase_start=now;
          continue;
        }
        double rate=double(progress_bytes(p)-window_bytes)/(now-window_start);
        measuring=false;phase_start=now;
        if(kept_rate>0 && rate<kept_rate*1.10) {
          probing=false;
          // The added lanes drain their batches, then perform the normal end exchange.
          t->desired_lanes=kept;
        } else {
          kept=launched;kept_rate=rate;
          double remaining=double(t->g.size-t->verified.load());
          if(launched<t->cfg.maximum && rate>0 && remaining>rate*(settle+period)) {
            uint32_t add=std::min(launched,t->cfg.maximum-launched);
            for(uint32_t i=0;i<add;++i)launch();
          } else probing=false;
        }
      }
    }
    // All successful workers finish only after the receiver exhausts its queue.
    if(t->live==0 && t->lanes==launched && !t->complete()) {t->fail("data lanes ended before file completion");break;}
  }
  for(auto& thread:threads)thread.join();
  t->check();if(!t->complete())throw Error("data transfer incomplete");
}

void wait_server_sender(Transfer& t) {
  auto deadline=monotonic_seconds()+t.cfg.transport.timeout;
  uint64_t last=t.verified.load();
  for(;;) {
    t.check();if(t.complete() && t.live==0)return;
    std::unique_lock<std::mutex> lock(t.mutex);t.changed.wait_for(lock,std::chrono::milliseconds(100));lock.unlock();
    auto progress=t.verified.load();
    // A slow but active shard may take longer than the inactivity timeout.
    // Live workers enforce socket read/write timeouts themselves; shard ACKs
    // are not a network liveness clock.
    if(progress!=last || t.live.load()>0) {last=progress;deadline=monotonic_seconds()+t.cfg.transport.timeout;}
    if(monotonic_seconds()>deadline)throw Error("transfer progress timeout");
  }
}
Digest sender_finish(Channel& control,Transfer& t) {
  t.check();t.source->unchanged();auto digest=t.manifest();
  control.send(Finish,0,0,digest_payload(digest));
  auto f=expect(control,Commit,t.cfg.protocol==3?88:32);
  if(t.cfg.protocol==3) {
    Decoder d(f.payload);
    if(parse_digest(d.bytes(32))!=digest)throw Error("COMMIT manifest mismatch");
    auto wire=d.u64(),literal=d.u64(),basis=d.u64(),repeat=d.u64(),zero=d.u64(),retry=d.u64(),lanes=d.u64();d.end();
    uint64_t remaining=t.g.size-t.resumed.load();
    for(auto count:{literal,basis,repeat,zero}){if(count>remaining)throw Error("invalid SRP/3 COMMIT accounting");remaining-=count;}
    if(remaining || retry>t.g.count*v3::MaxAttempts || lanes>t.cfg.maximum)throw Error("invalid SRP/3 COMMIT accounting");
    t.wire=wire;t.literal_bytes=literal;t.basis_bytes=basis;t.repeat_bytes=repeat;t.zero_bytes=zero;t.retry_shards=retry;t.recovered_lanes=lanes;
  } else if(parse_digest(f.payload)!=digest)throw Error("COMMIT manifest mismatch");
  return digest;
}
Digest receiver_finish(Channel& control,Transfer& t) {
  auto finish=expect(control,Finish,32);t.check();
  auto digest=t.manifest();if(parse_digest(finish.payload)!=digest)throw Error("final ordered manifest mismatch");
  t.closing=true;
  if(t.basis) t.basis->unchanged();
  t.target->publish();
  if(t.cfg.protocol==3) {
    Encoder e;e.bytes(digest.data(),digest.size());e.u64(t.wire);e.u64(t.literal_bytes);e.u64(t.basis_bytes);
    e.u64(t.repeat_bytes);e.u64(t.zero_bytes);e.u64(t.retry_shards);e.u64(t.recovered_lanes);control.send(Commit,0,0,e.data);
  } else control.send(Commit,0,0,digest_payload(digest));
  return digest;
}
void report(const Transfer& t,const Digest& manifest,const std::string& direction) {
  double elapsed=std::max(0.000001,monotonic_seconds()-t.start);
  double speed=double(t.g.size)/elapsed/(1024*1024);
  std::lock_guard<std::mutex> lock(output_mutex);
  if(t.cfg.json) {
    std::cout<<"{\"protocol\":"<<int(t.cfg.protocol);
    if(t.cfg.protocol>=2) std::cout<<",\"basis_bytes\":"<<t.basis_bytes<<",\"repeat_bytes\":"<<t.repeat_bytes
      <<",\"zero_bytes\":"<<t.zero_bytes<<",\"literal_bytes\":"<<t.literal_bytes;
    if(t.cfg.protocol==3)std::cout<<",\"retry_shards\":"<<t.retry_shards<<",\"recovered_lanes\":"<<t.recovered_lanes<<",\"manifest_kind\":\"merkle-v3\"";
    std::cout<<",\"direction\":\""<<json_escape(direction)<<"\",\"bytes\":"<<t.g.size
      <<",\"logical_bytes\":"<<t.g.size<<",\"wire_bytes\":"<<t.wire
      <<",\"resumed_bytes\":"<<t.resumed<<",\"seconds\":"<<elapsed
      <<",\"mib_per_second\":"<<speed<<",\"streams\":"<<t.lanes
      <<",\"transport\":\""<<(t.quic_lanes||std::string(t.transport)=="quic"?"quic":"tcp")<<"\""
      <<",\"manifest_sha256\":\""<<json_escape(hex(manifest))<<"\"}\n";
  } else if(!t.cfg.quiet) {
    std::cout<<direction<<" committed "<<t.g.size<<" bytes in "<<elapsed<<" s ("<<speed
      <<" MiB/s, SRP/"<<int(t.cfg.protocol)<<", "<<t.lanes<<" streams, "<<t.resumed<<" resumed bytes)\n"
      <<"manifest SHA-256: "<<hex(manifest)<<"\n";
  }
}

Encoder offer_payload(const Transfer& t) {
  Encoder e;e.u64(t.g.size);e.u64(t.g.chunk);e.u32(t.cfg.maximum);e.u32(t.cfg.window);e.u8(t.cfg.compression);
  e.bytes(t.session.data(),16);e.bytes(t.secret.data(),32);return e;
}

std::unique_ptr<Source> open_basis(const std::string& path) {
  if(path.empty()) return nullptr;
  auto leaf=std::filesystem::path(path).filename().string();
  // A partial, journal, or lock is mutable during the transfer and cannot
  // serve as the immutable basis. Target also rejects writable hard links.
  for(const std::string suffix:{".srp.part",".srp.state",".srp.lock"}) {
    if(!leaf.empty() && leaf.front()=='.' && leaf.size()>=suffix.size() &&
       leaf.compare(leaf.size()-suffix.size(),suffix.size(),suffix)==0)
      throw Error("basis cannot be a transfer sidecar");
  }
  int fd=open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  if(fd<0) throw Error(errno_text("open basis "+path));
  return std::make_unique<Source>(fd);
}

void inline_transfer(Channel& channel,Transfer& t) {
  if(t.complete()) return;
  t.lanes=1;
  transfer_lane(channel,t,0);
}

int client(const std::string& command,const Options& options,const Config& original,double started) {
  bool sending=command=="send";
  if(options.positional.size()!=2)throw Error(sending?"send requires FILE HOST":"receive requires HOST REMOTE_NAME");
  std::string host=options.positional[sending?1:0];
  std::string name;
  std::unique_ptr<Source> source;
  if(sending) {
    source=std::make_unique<Source>(open(options.positional[0].c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));
    name=options.get("name",std::filesystem::path(options.positional[0]).filename().string());
  } else name=options.positional[1];
  check_leaf(name);
  std::string output=options.get("output");
  if(!sending && output.empty())throw Error("receive requires --output FILE");
  if(sending && !original.basis_path.empty())
    throw Error("--basis is a receiver-side path; set it on serve for an upload");
  auto basis=open_basis(original.basis_path);
  // Start the first data lanes' TCP, TLS and token handshakes alongside the
  // control connection; on a long path this hides several round trips.
  std::vector<Spare> spare;
  const bool fixed_single=!original.automatic && original.initial==1;
  const bool many_shards=!sending || uint64_t(source->initial.st_size)>original.chunk;
  // With the one-round-trip handshake the client names the session, so lanes
  // that will start at once can announce themselves before the OFFER arrives.
  // A server hands work to every announced lane, so later lanes wait to announce.
  const Bytes chosen_session=random_bytes(16),chosen_secret=random_bytes(32);
  const uint32_t announce=(original.protocol==1 || original.protocol==3) ? 0 : std::min(original.initial,original.maximum);
  // Automatic mode may double to four lanes; having them ready makes that step free.
  const uint32_t ready_lanes=std::min(original.automatic?4u:original.initial,original.maximum);
  if(!fixed_single && original.maximum>1 && many_shards)
    for(uint32_t i=0;i<ready_lanes;++i)
      spare.push_back(std::async(std::launch::async,
        [host,port=original.port,transport=original.transport,i,announce,chosen_session,chosen_secret] {
          SpareLane lane{connect_channel(host,port,transport),false};
          if(lane.channel->fast() && i<announce) {
            Encoder e;e.bytes(chosen_session.data(),16);e.bytes(chosen_secret.data(),32);e.u32(i);
            lane.channel->send(Lane2,0,0,e.data);
            lane.channel->use_v2();
            lane.announced=true;
          }
          return lane;
        }));
  auto channel=connect_channel(host,original.port,original.transport);
  uint8_t version=original.protocol;
  if(!version) version=channel->peer_v2()?2:1;
  if(version>=2 && !channel->peer_v2()) throw Error("server does not advertise SRP/2");
  if(basis && version<2) throw Error("receiver basis requires an SRP/2 server");
  Encoder opening;opening.u8(sending?1:2);opening.string(name);opening.u64(original.chunk);
  opening.u32(original.initial);opening.u32(original.maximum);opening.u32(original.window);opening.u8(original.compression);
  if(sending) opening.u64(uint64_t(source->initial.st_size));
  bool single=!original.automatic && original.initial==1;
  // Bit 2 offers anchored basis tiles, only to a server that advertised them.
  const bool tiles=version>=2 && channel->peer_tiles();
  // Bit 3: one-round-trip open. The client names the session and says whether a
  // pull may resume, so the server can answer OFFER and READY together.
  const bool fast_open=version>=2 && channel->fast();
  bool may_resume=false;
  if(fast_open && !sending) {
    auto path=std::filesystem::path(output);
    auto journal=path.parent_path()/("."+path.filename().string()+".srp.state");
    may_resume=std::filesystem::exists(journal);
  }
  if(version>=2) opening.u8(uint8_t((basis?1:0)|(single?2:0)|(tiles?4:0)|(fast_open?8:0)));
  if(fast_open) {
    opening.bytes(chosen_session.data(),16);opening.bytes(chosen_secret.data(),32);opening.u8(uint8_t(may_resume));
  }
  channel->send(version==3?Open3:(version==2?Open2:Open),0,0,opening.data);
  if(version==3)channel->use_v3();else if(version==2)channel->use_v2();
  auto offer=expect(*channel,version==3?Offer3:(version==2?Offer2:Offer));Decoder d(offer.payload);
  auto size=d.u64(),chunk=d.u64();auto maximum=d.u32(),window=d.u32();auto compression=d.u8();
  auto session=d.bytes(16),secret=d.bytes(32);
  if(fast_open && (session!=chosen_session || secret!=chosen_secret)) throw Error("server changed the session");
  uint8_t flags=version>=2?d.u8():0;
  if(flags>15 || (!sending && bool(flags&1)!=bool(basis)) || (!sending && (flags&2)) ||
     ((flags&8) && (!tiles || !(flags&1))))
    throw Error("invalid SRP/2 offer features");
  d.end();
  if(chunk!=original.chunk || maximum<1 || maximum>original.maximum || window<1 || window>original.window || compression>2)
    throw Error("invalid negotiated transfer parameters");
  if(compression!=original.compression)throw Error("server changed requested compression mode");
  if(sending && size!=uint64_t(source->initial.st_size))throw Error("server changed upload size");
  if(!original.automatic && original.initial>maximum)throw Error("server stream cap below requested fixed stream count");
  Config c=original;c.protocol=version;c.maximum=maximum;c.initial=std::min(c.initial,maximum);c.window=window;
  // Anchored basis transfers are short and CPU-bound per lane (hashing and
  // reconstruction), too short for probing; start them on four lanes.
  if(c.automatic && (flags&8)) c.initial=std::min(4u,maximum);
  auto t=std::make_shared<Transfer>(Geometry(size,chunk),c,sending,started);
  t->manage_lanes=c.automatic;
  t->transport=channel->quic()?"quic":"tcp";
  t->session=std::move(session);t->secret=std::move(secret);t->source=std::move(source);
  t->use_basis=flags&1;
  t->anchored=flags&8;
  t->basis=std::move(basis);
  t->inline_lane=flags&4;
  if(version>=2 && t->inline_lane!=(single || maximum==1 || t->g.count<=1))
    throw Error("invalid SRP/2 inline-mode selection");
  if(sending) {
    if(version==1 || (flags&2)) sender_resume(*channel,*t);
  } else {
    auto path=std::filesystem::path(output);
    auto parent=path.parent_path();if(parent.empty()) parent=".";
    t->target=std::make_unique<Target>(open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),
                                       path.filename().string(),t->g,version>=2);
    bool resume=t->target->has_resume();
    if(fast_open && !may_resume && resume) throw Error("a partial transfer appeared while opening; rerun to resume it");
    if(version>=2 && !(fast_open && !may_resume)) channel->send(PullState2,0,0,Bytes{uint8_t(resume)});
    if(version==1 || resume) receiver_resume(*channel,*t);
  }
  expect(*channel,Ready,0);
  try {
    if(t->inline_lane) inline_transfer(*channel,*t);
    else {
      run_client_lanes(host,t,spare);
      channel->send(LanesFinished,0,0);
    }
    auto digest=sending?sender_finish(*channel,*t):receiver_finish(*channel,*t);
    report(*t,digest,command);
  } catch(const std::exception& e) {
    t->fail(e.what());try{send_error(*channel,e.what());}catch(...){}
    channel.reset();spare.clear();drain_closing_channels();
    throw;
  }
  channel.reset();spare.clear();drain_closing_channels();
  return 0;
}

struct Server {
  Config config;
  Options raw_options;
  Fd root;
  std::mutex mutex;
  std::map<std::string,std::shared_ptr<Transfer>> sessions;
  std::condition_variable session_added;
  std::atomic<bool> attempted_once{false},failed_once{false};
  std::atomic<bool> finished_once{false};
  std::atomic<uint32_t> controls{0};
  bool once=false;
  Server(Config c,const Options& options,int directory,bool single):
      config(std::move(c)),raw_options(options),root(directory),once(single) {
    if(root.get()<0)throw Error(errno_text("open server directory"));
  }
  void lane(std::unique_ptr<Channel>& ch,const Frame& f) {
    const bool v3=f.header.type==Lane3;
    bool v2=v3 || f.header.type==Lane2;
    require_header(f.header,v3?Lane3:(v2?Lane2:Lane));
    if(v3)ch->use_v3();else if(v2)ch->use_v2();
    Decoder d(f.payload);
    auto id=d.bytes(16),secret=d.bytes(32);auto index=d.u32();d.end();
    std::shared_ptr<Transfer> t;
    {
      // A one-round-trip client announces lanes before its OPEN is processed.
      std::unique_lock<std::mutex> lock(mutex);
      const auto key=hex(id.data(),id.size());
      const bool waited=session_added.wait_for(lock,std::chrono::seconds(std::min(10,config.transport.timeout)),
        [&] {return sessions.count(key)!=0;});
      if(!waited)throw Error("unknown or expired transfer session");
      t=sessions[key];
    }
    // A client may announce lanes before learning the transfer runs inline.
    if(t->inline_lane && v2) return;
    if((v3 && ch->quic()) || t->cfg.protocol!=(v3?3:(v2?2:1)) || t->inline_lane) throw Error("data lane does not match session mode");
    if(CRYPTO_memcmp(t->secret.data(),secret.data(),32)!=0)throw Error("invalid data lane secret");
    t->add_lane(index,ch.get());
    try{ch->send(LaneOk,0,0);}catch(...) {t->remove_lane(ch.get());throw;}
    run_lane(std::move(ch),t,index,true);
  }
  void control(std::unique_ptr<Channel>& ch,const Frame& f) {
    const bool v3=f.header.type==Open3;
    bool v2=v3 || f.header.type==Open2;
    require_header(f.header,v3?Open3:(v2?Open2:Open));
    if(v3)ch->use_v3();else if(v2)ch->use_v2();
    if(v3 && ch->quic())throw Error("SRP/3 currently requires TCP");
    if(config.protocol!=0 && config.protocol!=(v3?3:(v2?2:1)))throw Error("requested protocol disabled");
    Decoder d(f.payload);auto mode=d.u8();auto name=d.string(180);
    check_leaf(name);auto chunk=d.u64();auto initial=d.u32(),maximum=d.u32(),window=d.u32();auto compression=d.u8();
    uint64_t size=mode==1?d.u64():0;
    uint8_t flags=v2?d.u8():0;
    if(flags>15 || (mode==1 && (flags&1)) || ((flags&2) && initial!=1) || ((flags&8) && !ch->fast()))
      throw Error("invalid SRP/2 opening options");
    Bytes chosen_session,chosen_secret;
    bool may_resume=true;
    if(flags&8) {chosen_session=d.bytes(16);chosen_secret=d.bytes(32);auto hint=d.u8();
      if(hint>1) throw Error("invalid SRP/2 opening options");
      may_resume=hint;}
    d.end();
    if((mode!=1 && mode!=2) || initial<1 || initial>maximum || maximum>MaxLanes || maximum<1 || window<1 || window>MaxWindow || compression>2)
      throw Error("invalid transfer negotiation");
    if(controls.fetch_add(1)>=4) {--controls;throw Error("server has too many active transfers");}
    struct ControlGuard {std::atomic<uint32_t>& count;~ControlGuard(){--count;}} guard{controls};
    double started=monotonic_seconds();Config c=config;c.protocol=v3?3:(v2?2:1);c.chunk=chunk;c.maximum=std::min(maximum,config.maximum);
    c.initial=std::min(initial,c.maximum);c.window=std::min(window,config.window);c.compression=compression;
    std::unique_ptr<Source> source;
    if(mode==2) {source=std::make_unique<Source>(openat(root.get(),name.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));size=uint64_t(source->initial.st_size);}
    auto t=std::make_shared<Transfer>(Geometry(size,chunk),c,mode==2,started);t->source=std::move(source);
    t->transport=ch->quic()?"quic":"tcp";
    if(flags&8) {t->session=chosen_session;t->secret=chosen_secret;}
    if(mode==1) {
      if(v2) t->basis=open_basis(c.basis_path);
      t->target=std::make_unique<Target>(dup(root.get()),name,t->g,v2);
    }
    t->use_basis=bool(t->basis) || bool(flags&1);
    t->anchored=t->use_basis && (flags&4) && config.transport.advertise_v2;
    t->inline_lane=v2 && ((flags&2) || c.maximum==1 || t->g.count<=1);
    auto key=hex(t->session.data(),t->session.size());
    {std::lock_guard<std::mutex> lock(mutex);if(sessions.count(key)) throw Error("transfer session already in use");}
    try {
      bool resume=t->target && t->target->has_resume();
      auto offer=offer_payload(*t);
      if(v2) offer.u8(uint8_t(t->use_basis)|(resume?2:0)|(t->inline_lane?4:0)|(t->anchored?8:0));
      ch->send(v3?Offer3:(v2?Offer2:Offer),0,0,offer.data);
      if(v2 && t->sender && !may_resume) resume=false;
      else if(v2 && t->sender) {
        auto reply=expect(*ch,PullState2,1);
        if(reply.payload.size()!=1 || reply.payload[0]>1) throw Error("invalid pull resume state");
        resume=reply.payload[0];
      }
      if(!v2 || resume) {
        if(t->sender) sender_resume(*ch,*t);else receiver_resume(*ch,*t);
      }
      {
        // Inline sessions are listed too, so a lane announced for one fails at once.
        std::lock_guard<std::mutex> lock(mutex);sessions.emplace(key,t);
      }
      session_added.notify_all();
      ch->send(Ready,0,0);
      Digest digest{};
      if(t->inline_lane) inline_transfer(*ch,*t);
      else {
        wait_server_sender(*t);
        expect(*ch,LanesFinished,0);
      }
      t->closing=true;
      if(t->sender) digest=sender_finish(*ch,*t);
      else digest=receiver_finish(*ch,*t);
      report(*t,digest,t->sender?"send":"receive");
    } catch(const std::exception& e) {
      t->fail(e.what());{std::lock_guard<std::mutex> lock(mutex);sessions.erase(key);}
      throw;
    }
    {std::lock_guard<std::mutex> lock(mutex);sessions.erase(key);}
  }
  void connection(std::unique_ptr<Channel> ch) {
    bool owns_once=false;
    try {
      Frame first;
      // Clients may pre-connect authenticated lanes and close unused ones.
      try {first=ch->receive(ControlLimit);} catch(const std::exception&) {return;}
      if(first.header.type==Open || first.header.type==Open2 || first.header.type==Open3 || first.header.type==v4::Open) {
        if(once) {
          bool expected=false;
          if(!attempted_once.compare_exchange_strong(expected,true))
            throw Error("one-shot server already accepted its OPEN attempt");
          owns_once=true;failed_once=true;
        }
        if(first.header.type==v4::Open) {
          if(controls.fetch_add(1)>=4) {--controls;throw Error("server has too many active transfers");}
          struct ControlGuard {std::atomic<uint32_t>& count;~ControlGuard(){--count;}} guard{controls};
          v4::serve(*ch,root.get(),raw_options,first,monotonic_seconds());
        } else control(ch,first);
        if(owns_once)failed_once=false;
      }
      else if(first.header.type==Lane || first.header.type==Lane2 || first.header.type==Lane3)lane(ch,first);
      else throw Error("expected OPEN or LANE after authentication");
    } catch(const std::exception& e) {
      if(ch)try{send_error(*ch,e.what());}catch(...){}
      std::lock_guard<std::mutex> lock(output_mutex);
      if(!config.quiet)std::cerr<<"peer connection: "<<e.what()<<"\n";
    }
    if(owns_once)finished_once=true;
  }
};

int serve(const Options& options,const Config& config) {
  if(!options.positional.empty())throw Error("serve accepts options only");
  auto directory=options.get("dir");if(directory.empty())throw Error("serve requires --dir DIR");
  if(!config.basis_path.empty()) (void)open_basis(config.basis_path);
  Server server(config,options,open(directory.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),options.has("once"));
  const auto host=options.get("host","127.0.0.1");
  const auto& mode=config.transport.transport;
  Fd listener(mode=="quic" ? -1 : listen_tcp(host,config.port));
  // QUIC listens on the same port number over UDP. In auto mode a build or
  // port without QUIC simply serves TCP.
  std::unique_ptr<QuicServer> quic;
  std::mutex quic_mutex;
  std::vector<std::future<void>> quic_workers;
  if(mode!="tcp" && !config.transport.plain) {
    try {
      quic=std::make_unique<QuicServer>(host,config.port,config.transport,[&](std::unique_ptr<Channel> channel) {
        std::lock_guard<std::mutex> lock(quic_mutex);
        quic_workers.push_back(std::async(std::launch::async,[&server,channel=std::move(channel)]() mutable {
          try {authenticate_accepted(*channel,server.config.transport);}
          catch(const std::exception& e) {
            if(!server.config.quiet) {std::lock_guard<std::mutex> lock(output_mutex);std::cerr<<"authentication: "<<e.what()<<"\n";}
            return;
          }
          server.connection(std::move(channel));
        }));
      });
    } catch(const std::exception& e) {
      if(mode=="quic") throw;
      if(!config.quiet && quic_available()) std::cerr<<"QUIC unavailable: "<<e.what()<<"\n";
    }
  }
  if(!config.quiet)std::cerr<<"listening on "<<host<<":"<<config.port<<(quic?(listener.get()>=0?" (TCP and QUIC)":" (QUIC)"):"")<<"\n";
  std::vector<std::future<void>> workers;
  auto prune=[](std::vector<std::future<void>>& list) {
    list.erase(std::remove_if(list.begin(),list.end(),[](auto& worker) {
      if(worker.wait_for(std::chrono::seconds(0))==std::future_status::ready){worker.get();return true;}return false;
    }),list.end());
  };
  while(!server.finished_once) {
    prune(workers);
    {std::lock_guard<std::mutex> lock(quic_mutex);prune(quic_workers);}
    if(listener.get()<0) {std::this_thread::sleep_for(std::chrono::milliseconds(200));continue;}
    struct pollfd pfd{listener.get(),POLLIN,0};
    int ready=poll(&pfd,1,200);
    if(ready<0) {if(errno==EINTR)continue;throw Error(errno_text("poll listener"));}
    if(ready==0)continue;
    if(workers.size()>=64) {std::this_thread::sleep_for(std::chrono::milliseconds(10));continue;}
    try {
      int accepted=accept4(listener.get(),nullptr,nullptr,SOCK_CLOEXEC);
      if(accepted<0) {if(errno==EINTR)continue;throw Error(errno_text("accept connection"));}
      workers.push_back(std::async(std::launch::async,[&server,accepted] {
        try {auto ch=accept_channel(accepted,server.config.transport);server.connection(std::move(ch));}
        catch(const std::exception& e) {
          if(!server.config.quiet) {std::lock_guard<std::mutex> lock(output_mutex);std::cerr<<"authentication: "<<e.what()<<"\n";}
        }
      }));
    } catch(const std::exception& e) {if(!config.quiet)std::cerr<<"accept: "<<e.what()<<"\n";}
  }
  listener.reset();for(auto& worker:workers)worker.get();
  {std::vector<std::future<void>> pending;
   {std::lock_guard<std::mutex> lock(quic_mutex);pending.swap(quic_workers);}
   for(auto& worker:pending)worker.get();}
  quic.reset();
  drain_closing_channels();
  return server.once && server.failed_once.load() ? 1 : 0;
}
} // namespace

int peer_main(const std::string& command,const Args& args) {
  double started=monotonic_seconds();
  auto options=parse_options(args,{"plain","once","json","quiet","help"});
  const std::set<std::string> known={"dir","host","port","once","name","output","streams","max-streams",
    "chunk-size","window","compression","protocol","basis","plain","cert","key","pin","ca","token-file","timeout","json","quiet","congestion","transport","help"};
  for(const auto& pair:options.values)if(!known.count(pair.first))throw Error("unknown peer option --"+pair.first);
  // Explicit SRP/4 must dispatch before any legacy lane preconnections.
  if((command=="send" || command=="receive") && options.get("protocol")=="4")
    return v4::client(command,options,started);
  auto c=config(options,command=="serve");
  if(command=="serve")return serve(options,c);
  if(command=="send" || command=="receive")return client(command,options,c,started);
  throw Error("unknown peer command");
}
} // namespace sr

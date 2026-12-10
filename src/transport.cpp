// SPDX-License-Identifier: CPAL-1.0
// Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.
#include "transport.hpp"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cctype>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#define SR_QUIC 1
#include <openssl/quic.h>
#endif

namespace sr {
namespace {
std::string ssl_error(const std::string& prefix) {
  unsigned long e=ERR_get_error();
  if(!e)return prefix+": connection failed or closed";
  char buf[256];ERR_error_string_n(e,buf,sizeof(buf));return prefix+": "+buf;
}
void socket_options(int fd,const TransportOptions& o) {
  timeval t{std::max(1,o.timeout),0};
  if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t))<0||setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t))<0)throw Error(errno_text("socket timeout"));
  int one=1;setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
  setsockopt(fd,SOL_SOCKET,SO_KEEPALIVE,&one,sizeof(one));
  if(!o.congestion.empty()&&setsockopt(fd,IPPROTO_TCP,TCP_CONGESTION,o.congestion.data(),o.congestion.size())<0)throw Error(errno_text("TCP congestion algorithm "+o.congestion));
}
Digest auth_digest(const std::string& token,const std::string& role,const Bytes& a,const Bytes& b) {
  Bytes message(role.begin(),role.end());message.insert(message.end(),a.begin(),a.end());message.insert(message.end(),b.begin(),b.end());
  Digest out{};unsigned len=0;
  if(!HMAC(EVP_sha256(),token.data(),static_cast<int>(token.size()),message.data(),message.size(),out.data(),&len)||len!=32)throw Error("authentication HMAC failed");
  return out;
}
constexpr uint8_t FastProof=30, FastProofOk=31;
void authenticate(Channel& c,const TransportOptions& o,bool server) {
  const std::string client_domain="SRP1 client authentication v1";
  const std::string server_domain="SRP1 server authentication v1";
  if(c.fast()) {
    // Each TLS session exports a unique value, so it replaces the server's
    // challenge: proofs cannot be replayed on another connection.
    const auto exported=c.exporter();
    const Bytes binding(exported.begin(),exported.end());
    const Digest client=auth_digest(o.token,"SRP fast client authentication v1",binding,{});
    const Digest proof=auth_digest(o.token,"SRP fast server authentication v1",binding,{});
    if(server) {
      Frame f=c.receive(1024);
      if(f.header.type!=FastProof||f.header.flags||f.header.id||f.header.offset||f.payload.size()!=32||
         CRYPTO_memcmp(client.data(),f.payload.data(),32)!=0) {send_error(c,"authentication failed");throw Error("authentication failed");}
      c.send(FastProofOk,0,0,Bytes(proof.begin(),proof.end()));
    } else {
      // Do not wait: the server's proof is checked before the first frame is read.
      c.send(FastProof,0,0,Bytes(client.begin(),client.end()));
      c.expect_server_proof(proof);
    }
    c.set_peer_v2(true);
    c.set_peer_tiles(true);
    return;
  }
  constexpr std::array<uint8_t,8> capabilities{'S','R','P','2',0,'C','A','P'};
  // Released 0.2.0 clients compare only the first eight bytes. The next eight
  // advertise anchored basis tiles; 16 random server bytes and the client's
  // 32-byte nonce still make every proof fresh.
  constexpr std::array<uint8_t,8> tiles{'T','I','L','E','S',0,0,1};
  if(server){
    Bytes nonce=random_bytes(32);
    if(o.advertise_v2) {
      std::copy(capabilities.begin(),capabilities.end(),nonce.begin());
      std::copy(tiles.begin(),tiles.end(),nonce.begin()+8);
    }
    c.send(1,0,0,nonce);
    Frame f=c.receive(1024);
    if(f.header.type!=2||f.header.flags||f.header.id||f.header.offset||f.payload.size()!=64)throw Error("invalid authentication frame");
    Bytes client(f.payload.begin(),f.payload.begin()+32);
    Digest expected=auth_digest(o.token,client_domain,nonce,client);
    if(CRYPTO_memcmp(expected.data(),f.payload.data()+32,32)!=0){send_error(c,"authentication failed");throw Error("authentication failed");}
    Digest proof=auth_digest(o.token,server_domain,nonce,client);c.send(3,0,0,Bytes(proof.begin(),proof.end()));
  }else{
    Frame f=c.receive(1024);
    if(f.header.type!=1||f.header.flags||f.header.id||f.header.offset||f.payload.size()!=32)throw Error("invalid server challenge");
    Bytes nonce=random_bytes(32);Digest proof=auth_digest(o.token,client_domain,f.payload,nonce);
    Bytes payload=nonce;payload.insert(payload.end(),proof.begin(),proof.end());c.send(2,0,0,payload);
    Frame r=c.receive(1024);Digest expected=auth_digest(o.token,server_domain,f.payload,nonce);
    if(r.header.type!=3||r.header.flags||r.header.id||r.header.offset||r.payload.size()!=32||CRYPTO_memcmp(expected.data(),r.payload.data(),32)!=0)throw Error("server authentication failed");
    c.set_peer_v2(std::equal(capabilities.begin(),capabilities.end(),f.payload.begin()));
    c.set_peer_tiles(c.peer_v2() && std::equal(tiles.begin(),tiles.end(),f.payload.begin()+8));
  }
}
void save_new(const std::string& path,const std::string& data,mode_t mode) {
  Fd fd(::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,mode));
  if(fd.get()<0)throw Error(errno_text("create "+path));
  write_all_fd(fd.get(),data.data(),data.size());
  if(::fsync(fd.get())<0)throw Error(errno_text("sync "+path));
  sync_parent(path);
}
std::string bio_string(BIO* b){char* ptr=nullptr;long n=BIO_get_mem_data(b,&ptr);if(n<0)throw Error("PEM serialization failed");return std::string(ptr,n);}
}

bool Options::has(const std::string& key)const{return values.count(key)!=0;}
std::string Options::get(const std::string& key,const std::string& fallback)const{auto i=values.find(key);return i==values.end()?fallback:i->second;}
uint64_t Options::number(const std::string& key,uint64_t fallback)const{return has(key)?parse_size(get(key)):fallback;}
Options parse_options(const Args& args,const std::set<std::string>& extra_flags){
  auto flags=extra_flags;for(auto s:{"help","plain","once","quiet","json","no-preallocate"})flags.insert(s);
  Options o;bool positional=false;
  for(size_t i=0;i<args.size();++i){const auto& arg=args[i];
    if(arg=="--"&&!positional){positional=true;continue;}
    if(!positional&&arg.rfind("--",0)==0){
      auto eq=arg.find('=');std::string key=arg.substr(2,eq==std::string::npos?std::string::npos:eq-2);
      if(key.empty())throw Error("empty option");
      if(o.has(key))throw Error("duplicate --"+key);
      if(eq!=std::string::npos){
        if(flags.count(key))throw Error("--"+key+" is a flag and does not accept a value; omit it to disable it");
        o.values[key]=arg.substr(eq+1);
      }
      else if(flags.count(key))o.values[key]="true";
      else {if(i+1==args.size()||args[i+1].rfind("--",0)==0)throw Error("missing value for --"+key);o.values[key]=args[++i];}
    }else o.positional.push_back(arg);
  }return o;
}
uint64_t parse_size(const std::string& v){
  if(v.empty()||!std::isdigit(static_cast<unsigned char>(v[0])))throw Error("invalid nonnegative integer/size: "+v);
  size_t p=0;uint64_t n=0;while(p<v.size()&&std::isdigit(static_cast<unsigned char>(v[p]))){unsigned d=v[p++]-'0';if(n>(UINT64_MAX-d)/10)throw Error("size overflow");n=n*10+d;}
  std::string suffix=v.substr(p);std::transform(suffix.begin(),suffix.end(),suffix.begin(),[](unsigned char c){return std::tolower(c);});
  uint64_t m=1;
  if(suffix=="k"||suffix=="ki"||suffix=="kib")m=1024ULL;
  else if(suffix=="m"||suffix=="mi"||suffix=="mib")m=1024ULL*1024;
  else if(suffix=="g"||suffix=="gi"||suffix=="gib")m=1024ULL*1024*1024;
  else if(suffix=="t"||suffix=="ti"||suffix=="tib")m=1024ULL*1024*1024*1024;
  else if(suffix=="kb")m=1000ULL;else if(suffix=="mb")m=1000000ULL;else if(suffix=="gb")m=1000000000ULL;
  else if(!suffix.empty()&&suffix!="b")throw Error("invalid size suffix: "+suffix);
  if(n>UINT64_MAX/m)throw Error("size overflow");
  return n*m;
}
std::string errno_text(const std::string& a){return a+": "+std::strerror(errno);}
std::string hex(const uint8_t* p,size_t n){const char* digits="0123456789abcdef";std::string s(n*2,'0');for(size_t i=0;i<n;++i){s[2*i]=digits[p[i]>>4];s[2*i+1]=digits[p[i]&15];}return s;}
std::string hex(const Digest& d){return hex(d.data(),d.size());}
Bytes unhex(const std::string& s){if(s.size()%2)throw Error("invalid hex length");Bytes b(s.size()/2);auto cv=[](unsigned char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;throw Error("invalid hexadecimal value");};for(size_t i=0;i<b.size();++i)b[i]=(cv(s[2*i])<<4)|cv(s[2*i+1]);return b;}
Bytes random_bytes(size_t n){if(n>INT_MAX)throw Error("random request too large");Bytes r(n);if(RAND_bytes(r.data(),n)!=1)throw Error(ssl_error("secure random generator"));return r;}
std::string json_escape(const std::string& s){std::string out;for(unsigned char c:s){if(c=='"'||c=='\\'){out+='\\';out+=c;}else if(c=='\n')out+="\\n";else if(c=='\r')out+="\\r";else if(c=='\t')out+="\\t";else if(c<32){out+="\\u00";uint8_t x=c;out+=hex(&x,1);}else out+=c;}return out;}
double monotonic_seconds(){return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();}
Fd::~Fd(){reset();}Fd::Fd(Fd&& o)noexcept:fd_(o.release()){}Fd& Fd::operator=(Fd&& o)noexcept{if(this!=&o)reset(o.release());return *this;}int Fd::release(){int r=fd_;fd_=-1;return r;}void Fd::reset(int fd){if(fd_>=0)::close(fd_);fd_=fd;}
void pread_all(int fd,void* data,size_t n,uint64_t off){
  if(off>static_cast<uint64_t>(INT64_MAX)||n>static_cast<uint64_t>(INT64_MAX)-off)throw Error("file offset overflow");
  auto* p=static_cast<uint8_t*>(data);while(n){ssize_t k=::pread(fd,p,n,off);if(k<0&&errno==EINTR)continue;if(k<0)throw Error(errno_text("pread"));if(!k)throw Error("source truncated during read");p+=k;n-=k;off+=k;}
}
void pwrite_all(int fd,const void* data,size_t n,uint64_t off){
  if(off>static_cast<uint64_t>(INT64_MAX)||n>static_cast<uint64_t>(INT64_MAX)-off)throw Error("file offset overflow");
  auto* p=static_cast<const uint8_t*>(data);while(n){ssize_t k=::pwrite(fd,p,n,off);if(k<0&&errno==EINTR)continue;if(k<=0)throw Error(errno_text("pwrite"));p+=k;n-=k;off+=k;}
}
void write_all_fd(int fd,const void* data,size_t n){auto* p=static_cast<const uint8_t*>(data);while(n){ssize_t k=::write(fd,p,n);if(k<0&&errno==EINTR)continue;if(k<=0)throw Error(errno_text("write"));p+=k;n-=k;}}
void sync_parent(const std::string& path){auto p=std::filesystem::path(path).parent_path();if(p.empty())p=".";Fd fd(::open(p.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));if(fd.get()<0||::fsync(fd.get())<0)throw Error(errno_text("sync parent directory"));}
bool safe_leaf(const std::string& n){return !n.empty()&&n.size()<=255&&n!="."&&n!=".."&&n.find('/')==std::string::npos&&n.find('\\')==std::string::npos&&n.find('\0')==std::string::npos;}
Hash::Hash(){ctx_=EVP_MD_CTX_new();if(!ctx_||EVP_DigestInit_ex(ctx_,EVP_sha256(),nullptr)!=1){if(ctx_)EVP_MD_CTX_free(ctx_);throw Error("SHA256 initialization failed");}}
Hash::~Hash(){EVP_MD_CTX_free(ctx_);}void Hash::update(const void* p,size_t n){if(EVP_DigestUpdate(ctx_,p,n)!=1)throw Error("SHA256 update failed");}Digest Hash::finish(){Digest d{};unsigned n=0;if(EVP_DigestFinal_ex(ctx_,d.data(),&n)!=1||n!=d.size())throw Error("SHA256 final failed");return d;}
Digest sha256(const void* p,size_t n){Hash h;h.update(p,n);return h.finish();}
Digest hash_region(int fd,uint64_t off,uint64_t n){Hash h;Bytes buf(256*1024);while(n){size_t k=std::min<uint64_t>(n,buf.size());pread_all(fd,buf.data(),k,off);h.update(buf.data(),k);off+=k;n-=k;}return h.finish();}
void Encoder::u8(uint8_t n){data.push_back(n);}void Encoder::u32(uint32_t n){for(int i=3;i>=0;--i)data.push_back(n>>(i*8));}void Encoder::u64(uint64_t n){for(int i=7;i>=0;--i)data.push_back(n>>(i*8));}
void Encoder::bytes(const void* p,size_t n){if(!n)return;auto* b=static_cast<const uint8_t*>(p);data.insert(data.end(),b,b+n);}void Encoder::string(const std::string& s){if(s.size()>UINT32_MAX)throw Error("string too large");u32(s.size());bytes(s.data(),s.size());}
void Decoder::need(size_t n)const{if(n>data_.size()-pos_)throw Error("truncated control frame");}uint8_t Decoder::u8(){need(1);return data_[pos_++];}uint32_t Decoder::u32(){need(4);uint32_t n=0;for(int i=0;i<4;++i)n=(n<<8)|data_[pos_++];return n;}uint64_t Decoder::u64(){need(8);uint64_t n=0;for(int i=0;i<8;++i)n=(n<<8)|data_[pos_++];return n;}Bytes Decoder::bytes(size_t n){need(n);Bytes out(data_.begin()+pos_,data_.begin()+pos_+n);pos_+=n;return out;}std::string Decoder::string(size_t limit){uint32_t n=u32();if(n>limit)throw Error("string exceeds protocol limit");need(n);std::string out(reinterpret_cast<const char*>(data_.data()+pos_),n);pos_+=n;return out;}void Decoder::end()const{if(pos_!=data_.size())throw Error("unexpected control frame suffix");}

TransportOptions transport_options(const Options& o,bool server){
  TransportOptions t;t.plain=o.has("plain");t.transport=o.get("transport","tcp");
  if(t.transport!="auto"&&t.transport!="tcp"&&t.transport!="quic")throw Error("--transport must be auto, tcp or quic");
  if(t.plain&&t.transport=="quic")throw Error("--transport quic requires TLS; remove --plain");
  t.cert=o.get("cert");t.key=o.get("key");t.pin=o.get("pin");t.ca=o.get("ca");t.congestion=o.get("congestion");
  uint64_t timeout=o.number("timeout",60);if(!timeout||timeout>3600)throw Error("--timeout must be 1..3600 seconds");t.timeout=timeout;
  if(o.has("token-file")){std::ifstream f(o.get("token-file"),std::ios::binary);if(!f)throw Error("cannot read token file");std::getline(f,t.token);if(!t.token.empty()&&t.token.back()=='\r')t.token.pop_back();}
  else if(const char* e=std::getenv("SHARDRUSH_TOKEN"))t.token=e;
  if(t.token.size()<16||t.token.size()>4096)throw Error("provide --token-file or SHARDRUSH_TOKEN (16..4096 characters; keygen creates a secure token)");
  if(!t.plain){if(server&&(t.cert.empty()||t.key.empty()))throw Error("TLS server needs --cert and --key (run keygen)");if(!server&&!t.pin.empty()){t.pin.erase(std::remove(t.pin.begin(),t.pin.end(),':'),t.pin.end());auto p=unhex(t.pin);if(p.size()!=32)throw Error("--pin must be a SHA256 certificate fingerprint");t.pin=hex(p.data(),p.size());}}
  return t;
}
namespace {
constexpr unsigned char FastAlpn[]={11,'s','h','a','r','d','r','u','s','h','/','3'};
int select_alpn(SSL*,const unsigned char** out,unsigned char* outlen,const unsigned char* in,unsigned inlen,void* required){
  unsigned char* chosen=nullptr;
  if(SSL_select_next_proto(&chosen,outlen,FastAlpn,sizeof(FastAlpn),in,inlen)!=OPENSSL_NPN_NEGOTIATED)
    return required?SSL_TLSEXT_ERR_ALERT_FATAL:SSL_TLSEXT_ERR_NOACK;
  *out=chosen;
  return SSL_TLSEXT_ERR_OK;
}
bool fast_selected(SSL* ssl){
  const unsigned char* alpn=nullptr;unsigned length=0;
  SSL_get0_alpn_selected(ssl,&alpn,&length);
  return length==sizeof(FastAlpn)-1&&std::memcmp(alpn,FastAlpn+1,length)==0;
}
void client_verification(SSL_CTX* ctx,const TransportOptions& o){
  if(!o.pin.empty())return;
  SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,nullptr);
  if(o.ca.empty()){if(SSL_CTX_set_default_verify_paths(ctx)!=1)throw Error(ssl_error("system trust store"));}
  else if(SSL_CTX_load_verify_locations(ctx,o.ca.c_str(),nullptr)!=1)throw Error(ssl_error("CA file"));
}
void client_identity(SSL* ssl,const TransportOptions& o,const std::string& host,bool require_alpn){
  SSL_set_tlsext_host_name(ssl,host.c_str());
  if((o.fast||require_alpn)&&SSL_set_alpn_protos(ssl,FastAlpn,sizeof(FastAlpn))!=0)throw Error("TLS ALPN setup failed");
  if(o.pin.empty()){
    unsigned char addr[16];
    if(inet_pton(AF_INET,host.c_str(),addr)==1||inet_pton(AF_INET6,host.c_str(),addr)==1){if(X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl),host.c_str())!=1)throw Error("TLS IP verification setup failed");}
    else if(SSL_set1_host(ssl,host.c_str())!=1)throw Error("TLS hostname verification setup failed");
  }
}
void check_pin(SSL* ssl,const TransportOptions& o){
  if(o.pin.empty())return;
  X509* cert=SSL_get1_peer_certificate(ssl);if(!cert)throw Error("server did not send a certificate");Digest d{};unsigned n=0;int ok=X509_digest(cert,EVP_sha256(),d.data(),&n);X509_free(cert);
  Bytes expected=unhex(o.pin);if(ok!=1||n!=32||CRYPTO_memcmp(expected.data(),d.data(),32)!=0)throw Error("server certificate fingerprint does not match --pin");
}
// QUIC connections flush their final frames after their owner is done with
// them, so a closing lane never delays the transfer by a round trip.
struct ClosingThreads {
  std::mutex mutex;
  std::vector<std::thread> threads;
  // Set by a final drain: the protocol already confirmed delivery, so closing
  // connections send their CONNECTION_CLOSE once instead of waiting to flush.
  std::atomic<bool> hurry{false};
  void join() {
    std::vector<std::thread> pending;
    {std::lock_guard<std::mutex> lock(mutex);pending.swap(threads);}
    for(auto& thread:pending) if(thread.joinable()) thread.join();
  }
  void finish() {hurry=true;join();hurry=false;}
  ~ClosingThreads() {join();}  // Also at exit after an error, never std::terminate.
};
ClosingThreads closing;
}
Channel::Channel(int fd):fd_(fd){
  int flags=fcntl(fd,F_GETFL,0);
  if(flags<0||fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0)throw Error(errno_text("nonblocking channel"));
}
Channel::Channel(int fd,SSL_CTX* ctx,SSL* connection,SSL* stream):fd_(fd),ctx_(ctx),ssl_(stream),quic_conn_(connection){
  fast_=fast_selected(connection);
}
Channel::~Channel(){
#ifdef SR_QUIC
  if(quic_conn_){
    SSL* stream=ssl_!=quic_conn_?ssl_:nullptr;
    SSL* connection=quic_conn_;SSL_CTX* ctx=ctx_;int fd=fd_.release();
    std::lock_guard<std::mutex> lock(closing.mutex);
    closing.threads.emplace_back([stream,connection,ctx,fd] {
      SSL_stream_conclude(stream?stream:connection,0);
      // Flush queued frames, then close without waiting in the draining state.
      // Bounded: a vanished peer must not hold the process open.
      SSL_set_blocking_mode(connection,0);
      const double deadline=monotonic_seconds()+5;
      while(SSL_shutdown_ex(connection,SSL_SHUTDOWN_FLAG_RAPID,nullptr,0)!=1 && monotonic_seconds()<deadline &&
            !closing.hurry) {
        SSL_handle_events(connection);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
      }
      if(stream)SSL_free(stream);
      SSL_free(connection);
      SSL_CTX_free(ctx);
      if(fd>=0)::close(fd);
    });
    return;
  }
#endif
  if(ssl_)SSL_free(ssl_);
  if(ctx_)SSL_CTX_free(ctx_);
}
void drain_closing_channels(){closing.finish();}
double Channel::io_deadline() const {
  double d=monotonic_seconds()+timeout_;
  return absolute_deadline_>0?std::min(d,absolute_deadline_):d;
}
void Channel::wait_io(short events,double deadline){
  for(;;){
    double remaining=deadline-monotonic_seconds();
    if(remaining<=0)throw NetworkError("connection operation timed out");
    pollfd p{fd_.get(),events,0};
    int milliseconds=static_cast<int>(std::min(remaining*1000+1,double(INT_MAX)));
    int result=::poll(&p,1,milliseconds);
    if(result<0&&errno==EINTR)continue;
    if(result<0)throw NetworkError(errno_text("poll channel"));
    if(!result)throw NetworkError("connection operation timed out");
    if(p.revents&POLLNVAL)throw NetworkError("channel was closed");
    return;
  }
}
std::unique_ptr<Channel> Channel::bridged(int fd,const Digest& exporter){
  auto c=std::make_unique<Channel>(fd);
  c->bridged_=true;c->bridged_exporter_=exporter;c->fast_=true;
  return c;
}
Digest Channel::exporter() const {
  static const char label[]="EXPORTER-shardrush-token-binding";
  Digest out{};
  if(bridged_)return bridged_exporter_;
  SSL* session=quic_conn_?quic_conn_:ssl_;
  if(!session||SSL_export_keying_material(session,out.data(),out.size(),label,sizeof(label)-1,nullptr,0,0)!=1)
    throw Error(ssl_error("TLS exporter"));
  return out;
}
void Channel::setup_tls(const TransportOptions& o,bool server,const std::string& host){
  ctx_=SSL_CTX_new(server?TLS_server_method():TLS_client_method());if(!ctx_)throw Error(ssl_error("TLS context"));
  if(!SSL_CTX_set_min_proto_version(ctx_,TLS1_3_VERSION)||!SSL_CTX_set_max_proto_version(ctx_,TLS1_3_VERSION))throw Error(ssl_error("TLS1.3 setup"));
  SSL_CTX_set_options(ctx_,SSL_OP_NO_COMPRESSION);
  if(server){if(SSL_CTX_use_certificate_chain_file(ctx_,o.cert.c_str())!=1||SSL_CTX_use_PrivateKey_file(ctx_,o.key.c_str(),SSL_FILETYPE_PEM)!=1||SSL_CTX_check_private_key(ctx_)!=1)throw Error(ssl_error("TLS certificate/key"));
    // Released servers ignore the ALPN offer, which keeps their handshake unchanged.
    if(o.fast&&o.advertise_v2)SSL_CTX_set_alpn_select_cb(ctx_,select_alpn,nullptr);}
  else client_verification(ctx_,o);
  ssl_=SSL_new(ctx_);if(!ssl_)throw Error(ssl_error("TLS allocation"));SSL_set_fd(ssl_,fd_.get());
  SSL_set_mode(ssl_,SSL_MODE_ENABLE_PARTIAL_WRITE|SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER|SSL_MODE_RELEASE_BUFFERS);
  if(!server)client_identity(ssl_,o,host,false);
  const double handshake_deadline=io_deadline();
  for(;;){
    ERR_clear_error();
    int result=server?SSL_accept(ssl_):SSL_connect(ssl_);
    if(result==1)break;
    int error=SSL_get_error(ssl_,result);
    if(error==SSL_ERROR_WANT_READ||error==SSL_ERROR_WANT_WRITE){
      wait_io(error==SSL_ERROR_WANT_READ?POLLIN:POLLOUT,handshake_deadline);
    }else throw Error(ssl_error("TLS handshake"));
  }
  fast_=fast_selected(ssl_);
  if(!server)check_pin(ssl_,o);
}
void Channel::write(const void* data,size_t n){
  auto* p=static_cast<const uint8_t*>(data);
  if(quic_conn_){
    // Blocking QUIC I/O; the connection's idle timeout bounds a silent peer.
    while(n){size_t k=0;ERR_clear_error();
      if(!SSL_write_ex(ssl_,p,n,&k))throw Error(ssl_error("QUIC write"));
      p+=k;n-=k;}
    return;
  }
  double deadline=io_deadline();while(n){ssize_t k;
    if(absolute_deadline_>0&&monotonic_seconds()>=absolute_deadline_)throw Error("authentication deadline exceeded");
    if(ssl_){
      ERR_clear_error();int r=SSL_write(ssl_,p,static_cast<int>(std::min<size_t>(n,INT_MAX)));
      if(r<=0){int error=SSL_get_error(ssl_,r);
        if(error==SSL_ERROR_WANT_READ||error==SSL_ERROR_WANT_WRITE){wait_io(error==SSL_ERROR_WANT_READ?POLLIN:POLLOUT,deadline);continue;}
        const auto reason=ERR_GET_REASON(ERR_peek_last_error());
        if(error==SSL_ERROR_SYSCALL || error==SSL_ERROR_ZERO_RETURN ||
           (error==SSL_ERROR_SSL && reason==SSL_R_UNEXPECTED_EOF_WHILE_READING))
          throw NetworkError(ssl_error("TLS write"));
        throw Error(ssl_error("TLS write"));
      }k=r;
    }else{
      k=::send(fd_.get(),p,n,MSG_NOSIGNAL);
      if(k<0&&errno==EINTR)continue;
      if(k<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){wait_io(POLLOUT,deadline);continue;}
      if(k<=0)throw NetworkError(errno_text("socket write"));
    }
    p+=k;n-=k;deadline=io_deadline();
  }
}
void Channel::read(void* data,size_t n){
  auto* p=static_cast<uint8_t*>(data);
  if(quic_conn_){
    while(n){size_t k=0;ERR_clear_error();
      if(!SSL_read_ex(ssl_,p,n,&k)){
        if(SSL_get_error(ssl_,0)==SSL_ERROR_ZERO_RETURN)throw NetworkError("connection closed before frame completed");
        throw Error(ssl_error("QUIC read"));
      }
      p+=k;n-=k;}
    return;
  }
  double deadline=io_deadline();while(n){ssize_t k;
    if(absolute_deadline_>0&&monotonic_seconds()>=absolute_deadline_)throw Error("authentication deadline exceeded");
    if(ssl_){
      ERR_clear_error();int r=SSL_read(ssl_,p,static_cast<int>(std::min<size_t>(n,INT_MAX)));
      if(r<=0){int error=SSL_get_error(ssl_,r);
        if(error==SSL_ERROR_WANT_READ||error==SSL_ERROR_WANT_WRITE){wait_io(error==SSL_ERROR_WANT_READ?POLLIN:POLLOUT,deadline);continue;}
        const auto reason=ERR_GET_REASON(ERR_peek_last_error());
        if(error==SSL_ERROR_SYSCALL || error==SSL_ERROR_ZERO_RETURN ||
           (error==SSL_ERROR_SSL && reason==SSL_R_UNEXPECTED_EOF_WHILE_READING))
          throw NetworkError(ssl_error("TLS read"));
        throw Error(ssl_error("TLS read"));
      }k=r;
    }else{
      k=::recv(fd_.get(),p,n,0);
      if(k<0&&errno==EINTR)continue;
      if(k<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){wait_io(POLLIN,deadline);continue;}
      if(k<0)throw NetworkError(errno_text("socket read"));
      if(!k)throw NetworkError("connection closed before frame completed");
    }
    p+=k;n-=k;deadline=io_deadline();
  }
}
namespace {
std::array<uint8_t,32> encode_header(const Header& h,uint8_t version) {
  if(h.length>MaxFrame || !h.type) throw Error("invalid outgoing frame");
  std::array<uint8_t,32> bytes{'S','R','P',uint8_t('0'+version),version,h.type,
                                uint8_t(h.flags>>8),uint8_t(h.flags)};
  size_t position=8;
  for(uint64_t value : {h.id,h.offset,h.length}) {
    for(int shift=56;shift>=0;shift-=8) bytes[position++]=uint8_t(value>>shift);
  }
  return bytes;
}
}
void Channel::send_header(const Header& h) {
  auto header=encode_header(h,version_);
  write(header.data(),header.size());
}
void Channel::check_server_proof() {
  // The server's proof was sent with the version-1 envelope before any reply.
  proof_pending_=false;
  std::array<uint8_t,32> bytes{};
  read(bytes.data(),bytes.size());
  uint64_t length=0;
  for(unsigned i=24;i<32;++i) length=(length<<8)|bytes[i];
  if(std::memcmp(bytes.data(),"SRP1",4)||bytes[4]!=1||(bytes[5]!=FastProofOk&&bytes[5]!=4)||length>4096)
    throw Error("invalid server authentication frame");
  Bytes payload(length);
  if(length) read(payload.data(),payload.size());
  if(bytes[5]==4) throw Error("peer: "+std::string(payload.begin(),payload.end()));
  if(payload.size()!=32||CRYPTO_memcmp(expected_proof_.data(),payload.data(),32)!=0)
    throw Error("server authentication failed");
}
Header Channel::receive_header(uint64_t limit) {
  if(proof_pending_) check_server_proof();
  std::array<uint8_t,32> bytes{};
  read(bytes.data(),bytes.size());
  if(std::memcmp(bytes.data(),"SRP",3) || bytes[3]!='0'+version_ ||
     bytes[4]!=version_ || !bytes[5]) throw Error("invalid SRP header or version");
  size_t position=8;
  auto read_u64=[&] {
    uint64_t value=0;
    for(unsigned i=0;i<8;++i) value=(value<<8)|bytes[position++];
    return value;
  };
  Header h{bytes[5],uint16_t((uint16_t(bytes[6])<<8)|bytes[7]),read_u64(),read_u64(),read_u64()};
  if(h.length>MaxFrame || h.length>limit) throw Error("SRP frame exceeds size limit");
  return h;
}
Bytes Channel::receive_payload(const Header& h,uint64_t limit){if(h.length>MaxFrame||h.length>limit)throw Error("SRP payload exceeds limit");Bytes p(h.length);if(!p.empty())read(p.data(),p.size());return p;}
void Channel::send(uint8_t type,uint64_t id,uint64_t offset,const Bytes& payload,uint16_t flags) {
  auto header=encode_header({type,flags,id,offset,payload.size()},version_);
  if(!payload.empty() && payload.size()<=512) {
    // Keep common grants and handshakes in one TCP write / TLS record.
    std::array<uint8_t,544> message;
    std::copy(header.begin(),header.end(),message.begin());
    std::copy(payload.begin(),payload.end(),message.begin()+header.size());
    write(message.data(),header.size()+payload.size());
  } else {
    write(header.data(),header.size());
    if(!payload.empty()) write(payload.data(),payload.size());
  }
}
Frame Channel::receive(uint64_t limit){Frame f;f.header=receive_header(limit);f.payload=receive_payload(f.header,limit);if(f.header.type==4)throw Error("peer: "+std::string(f.payload.begin(),f.payload.end()));return f;}
void Channel::shutdown(){
#ifdef SR_QUIC
  if(quic_conn_){SSL_shutdown_ex(quic_conn_,SSL_SHUTDOWN_FLAG_RAPID|SSL_SHUTDOWN_FLAG_NO_BLOCK,nullptr,0);return;}
#endif
  ::shutdown(fd_.get(),SHUT_RDWR);
}
void send_error(Channel& c,const std::string& msg){std::string m=msg.substr(0,4096);c.send(4,0,0,Bytes(m.begin(),m.end()));}
int listen_tcp(const std::string& host,uint16_t port){
  addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_STREAM;hints.ai_flags=AI_PASSIVE;addrinfo* raw=nullptr;std::string service=std::to_string(port);
  int r=getaddrinfo(host.empty()?nullptr:host.c_str(),service.c_str(),&hints,&raw);if(r)throw Error(std::string("listen address: ")+gai_strerror(r));std::unique_ptr<addrinfo,decltype(&freeaddrinfo)> addrs(raw,freeaddrinfo);
  for(auto* a=raw;a;a=a->ai_next){Fd fd(::socket(a->ai_family,a->ai_socktype|SOCK_CLOEXEC,a->ai_protocol));if(fd.get()<0)continue;int one=1;setsockopt(fd.get(),SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));if(::bind(fd.get(),a->ai_addr,a->ai_addrlen)==0&&::listen(fd.get(),128)==0)return fd.release();}
  throw Error(errno_text("listen on "+host+":"+service));
}
namespace {
std::unique_ptr<Channel> connect_tcp(const std::string& host,uint16_t port,const TransportOptions& o){
  addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_STREAM;addrinfo* raw=nullptr;std::string service=std::to_string(port);
  int r=getaddrinfo(host.c_str(),service.c_str(),&hints,&raw);if(r)throw Error(std::string("host lookup: ")+gai_strerror(r));std::unique_ptr<addrinfo,decltype(&freeaddrinfo)> addrs(raw,freeaddrinfo);
  for(auto* a=raw;a;a=a->ai_next){Fd fd(::socket(a->ai_family,a->ai_socktype|SOCK_CLOEXEC,a->ai_protocol));if(fd.get()<0)continue;
    int flags=fcntl(fd.get(),F_GETFL,0);if(flags<0||fcntl(fd.get(),F_SETFL,flags|O_NONBLOCK)<0)continue;
    r=::connect(fd.get(),a->ai_addr,a->ai_addrlen);
    if(r<0&&errno==EINPROGRESS){pollfd p{fd.get(),POLLOUT,0};do{r=::poll(&p,1,o.timeout*1000);}while(r<0&&errno==EINTR);int e=0;socklen_t sz=sizeof(e);if(r<=0||getsockopt(fd.get(),SOL_SOCKET,SO_ERROR,&e,&sz)<0||e){if(e)errno=e;continue;}}
    else if(r<0)continue;
    if(fcntl(fd.get(),F_SETFL,flags)<0)throw Error(errno_text("socket blocking mode"));
    socket_options(fd.get(),o);
    auto c=std::make_unique<Channel>(fd.release());
    c->set_timeout(o.timeout);c->set_deadline(monotonic_seconds()+o.timeout);
    if(!o.plain)c->setup_tls(o,false,host);
    authenticate(*c,o,false);c->set_deadline(0);return c;
  }throw Error(errno_text("connect to "+host+":"+service));
}
#ifdef SR_QUIC
void udp_buffers(int fd){
  // Large bursts at long-path window sizes; the kernel caps this at rmem_max.
  int size=8<<20;
  setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&size,sizeof(size));
  setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&size,sizeof(size));
}
std::unique_ptr<Channel> connect_quic(const std::string& host,uint16_t port,const TransportOptions& o,const std::atomic<bool>& cancel){
  addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_DGRAM;addrinfo* raw=nullptr;std::string service=std::to_string(port);
  int r=getaddrinfo(host.c_str(),service.c_str(),&hints,&raw);if(r)throw Error(std::string("host lookup: ")+gai_strerror(r));
  std::unique_ptr<addrinfo,decltype(&freeaddrinfo)> addrs(raw,freeaddrinfo);
  std::string failure="no usable address";
  for(auto* a=raw;a;a=a->ai_next){
    Fd fd(::socket(a->ai_family,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0));
    if(fd.get()<0||::connect(fd.get(),a->ai_addr,a->ai_addrlen)<0)continue;
    udp_buffers(fd.get());
    std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(OSSL_QUIC_client_method()),SSL_CTX_free);
    if(!ctx)throw Error(ssl_error("QUIC context"));
    client_verification(ctx.get(),o);
    std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(ctx.get()),SSL_free);
    if(!ssl||!SSL_set_fd(ssl.get(),fd.get()))throw Error(ssl_error("QUIC allocation"));
    std::unique_ptr<BIO_ADDR,decltype(&BIO_ADDR_free)> peer(BIO_ADDR_new(),BIO_ADDR_free);
    bool made=false;
    if(a->ai_family==AF_INET){auto* in=reinterpret_cast<sockaddr_in*>(a->ai_addr);made=BIO_ADDR_rawmake(peer.get(),AF_INET,&in->sin_addr,sizeof(in->sin_addr),in->sin_port);}
    else if(a->ai_family==AF_INET6){auto* in=reinterpret_cast<sockaddr_in6*>(a->ai_addr);made=BIO_ADDR_rawmake(peer.get(),AF_INET6,&in->sin6_addr,sizeof(in->sin6_addr),in->sin6_port);}
    if(!made||!SSL_set1_initial_peer_addr(ssl.get(),peer.get()))throw Error(ssl_error("QUIC peer address"));
    client_identity(ssl.get(),o,host,true);
    SSL_set_feature_request_uint(ssl.get(),SSL_VALUE_QUIC_IDLE_TIMEOUT,uint64_t(o.timeout)*1000);
    if(!SSL_set_blocking_mode(ssl.get(),0))throw Error(ssl_error("QUIC mode"));
    const double deadline=monotonic_seconds()+o.timeout;
    bool connected=false;
    for(;;){
      ERR_clear_error();
      int result=SSL_connect(ssl.get());
      if(result==1){connected=true;break;}
      int error=SSL_get_error(ssl.get(),result);
      if(error!=SSL_ERROR_WANT_READ&&error!=SSL_ERROR_WANT_WRITE){failure=ssl_error("QUIC handshake");break;}
      if(cancel.load())throw Error("QUIC attempt abandoned");
      if(monotonic_seconds()>deadline){failure="QUIC handshake timed out";break;}
      timeval tv{};int infinite=0;int wait=20;
      if(SSL_get_event_timeout(ssl.get(),&tv,&infinite)&&!infinite)
        wait=std::max(0,std::min(wait,int(tv.tv_sec*1000+tv.tv_usec/1000)));
      pollfd p{fd.get(),short(POLLIN|(SSL_net_write_desired(ssl.get())?POLLOUT:0)),0};
      ::poll(&p,1,wait);
      SSL_handle_events(ssl.get());
    }
    if(!connected)continue;
    if(!SSL_set_blocking_mode(ssl.get(),1))throw Error(ssl_error("QUIC mode"));
    check_pin(ssl.get(),o);
    SSL* connection=ssl.release();
    auto c=std::make_unique<Channel>(fd.release(),ctx.release(),connection,connection);
    if(!c->fast())throw Error("QUIC peer did not select shardrush/3");
    c->set_timeout(o.timeout);
    authenticate(*c,o,false);
    return c;
  }
  throw Error("QUIC connect to "+host+":"+service+": "+failure);
}
#endif
}
bool quic_available(){
#ifdef SR_QUIC
  return true;
#else
  return false;
#endif
}
std::unique_ptr<Channel> connect_channel(const std::string& host,uint16_t port,const TransportOptions& o){
  if(o.plain||o.transport=="tcp")return connect_tcp(host,port,o);
#ifndef SR_QUIC
  if(o.transport=="quic")throw Error("this build has no QUIC support (it needs OpenSSL 3.5 or newer)");
  return connect_tcp(host,port,o);
#else
  if(o.transport=="quic"){std::atomic<bool> never{false};return connect_quic(host,port,o,never);}
  // auto: QUIC first; if it is not connected within 250 ms (UDP blocked or a
  // released server), race a TCP connection and keep whichever finishes first.
  struct Race {
    std::mutex mutex;std::condition_variable done;
    std::unique_ptr<Channel> winner;std::string tcp_error;
    bool quic_finished=false,tcp_started=false,tcp_finished=false;
    std::atomic<bool> cancel{false};
  };
  auto race=std::make_shared<Race>();
  auto offer=[race](std::unique_ptr<Channel> channel) {
    std::lock_guard<std::mutex> lock(race->mutex);
    if(!race->winner)race->winner=std::move(channel);
  };
  std::thread([race,offer,host,port,o] {
    try {offer(connect_quic(host,port,o,race->cancel));} catch(const std::exception&) {}
    std::lock_guard<std::mutex> lock(race->mutex);race->quic_finished=true;race->done.notify_all();
  }).detach();
  auto start_tcp=[&] {
    race->tcp_started=true;
    std::thread([race,offer,host,port,o] {
      std::string error;
      try {offer(connect_tcp(host,port,o));} catch(const std::exception& e) {error=e.what();}
      std::lock_guard<std::mutex> lock(race->mutex);race->tcp_error=error;race->tcp_finished=true;race->done.notify_all();
    }).detach();
  };
  std::unique_lock<std::mutex> lock(race->mutex);
  race->done.wait_for(lock,std::chrono::milliseconds(250),[&] {return race->winner||race->quic_finished;});
  while(!race->winner){
    if(!race->tcp_started)start_tcp();
    if(race->tcp_finished&&race->quic_finished)throw Error(race->tcp_error);
    race->done.wait(lock);
  }
  race->cancel=true;
  return std::move(race->winner);
#endif
}
struct QuicServer::State {
  SSL_CTX* ctx=nullptr;SSL* listener=nullptr;Fd fd;
  std::atomic<bool> stop{false};std::thread thread;
  ~State(){
    stop=true;if(thread.joinable())thread.join();
    if(listener)SSL_free(listener);
    if(ctx)SSL_CTX_free(ctx);
  }
};
#ifdef SR_QUIC
namespace {
// One QUIC stream relayed to a worker's socket. All fields belong to the bridge thread.
struct Relay {
  SSL* connection=nullptr;SSL* stream=nullptr;Fd fd;
  Bytes up,down;size_t up_at=0,down_at=0;
  bool worker_done=false,peer_done=false;double close_by=0;
  ~Relay(){if(stream)SSL_free(stream);if(connection)SSL_free(connection);}
};
void run_bridge(QuicServer::State* st,const std::function<void(std::unique_ptr<Channel>)>& accepted){
  std::vector<std::unique_ptr<Relay>> relays;
  Bytes buffer(256*1024);
  while(!st->stop){
    while(SSL* connection=SSL_accept_connection(st->listener,SSL_ACCEPT_CONNECTION_NO_BLOCK)){
      SSL_set_blocking_mode(connection,0);
      auto relay=std::make_unique<Relay>();relay->connection=connection;
      relay->close_by=monotonic_seconds()+60;  // A connection that never opens a stream.
      relays.push_back(std::move(relay));
    }
    const double now=monotonic_seconds();
    for(auto& r:relays){
      if(!r->stream){
        r->stream=SSL_accept_stream(r->connection,SSL_ACCEPT_STREAM_NO_BLOCK);
        if(!r->stream){if(now>r->close_by)r->worker_done=r->peer_done=true;continue;}
        SSL_set_blocking_mode(r->stream,0);
        // Without partial writes a non-blocking write larger than the stream's
        // free send buffer never succeeds.
        SSL_set_mode(r->stream,SSL_MODE_ENABLE_PARTIAL_WRITE);
        int pair[2];
        if(!fast_selected(r->connection)||::socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair)<0){r->worker_done=r->peer_done=true;continue;}
        int flags=fcntl(pair[0],F_GETFL,0);fcntl(pair[0],F_SETFL,flags|O_NONBLOCK);
        r->fd.reset(pair[0]);
        static const char label[]="EXPORTER-shardrush-token-binding";
        Digest exported{};
        if(SSL_export_keying_material(r->connection,exported.data(),exported.size(),label,sizeof(label)-1,nullptr,0,0)!=1){
          ::close(pair[1]);r->worker_done=r->peer_done=true;continue;
        }
        try {accepted(Channel::bridged(pair[1],exported));} catch(...) {r->worker_done=r->peer_done=true;}
      }
      // QUIC to worker. Reading stops while the worker is behind, which lets
      // QUIC flow control slow the sender.
      if(r->down_at==r->down.size()&&!r->peer_done){
        size_t n=0;
        if(SSL_read_ex(r->stream,buffer.data(),buffer.size(),&n)){r->down.assign(buffer.begin(),buffer.begin()+n);r->down_at=0;}
        else {int e=SSL_get_error(r->stream,0);
          if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE){r->peer_done=true;::shutdown(r->fd.get(),SHUT_WR);}}
      }
      if(r->down_at<r->down.size()){
        ssize_t n=::send(r->fd.get(),r->down.data()+r->down_at,r->down.size()-r->down_at,MSG_NOSIGNAL|MSG_DONTWAIT);
        if(n>0)r->down_at+=n;
        else if(n<0&&errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR){r->worker_done=r->peer_done=true;}
      }
      // Worker to QUIC.
      if(r->up_at==r->up.size()&&!r->worker_done){
        ssize_t n=::recv(r->fd.get(),buffer.data(),buffer.size(),MSG_DONTWAIT);
        if(n>0){r->up.assign(buffer.begin(),buffer.begin()+n);r->up_at=0;}
        else if(n==0||(errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR)){
          r->worker_done=true;SSL_stream_conclude(r->stream,0);r->close_by=now+5;
        }
      }
      if(r->up_at<r->up.size()){
        size_t n=0;
        if(SSL_write_ex(r->stream,r->up.data()+r->up_at,r->up.size()-r->up_at,&n))r->up_at+=n;
        else {int e=SSL_get_error(r->stream,0);
          if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE){r->up_at=r->up.size();r->worker_done=r->peer_done=true;}}
      }
    }
    // Finished relays flush, close without draining, and go.
    for(auto it=relays.begin();it!=relays.end();){
      auto& r=*it;
      bool done=r->worker_done&&r->up_at==r->up.size()&&
        (SSL_shutdown_ex(r->connection,SSL_SHUTDOWN_FLAG_RAPID|SSL_SHUTDOWN_FLAG_NO_BLOCK,nullptr,0)==1||now>r->close_by);
      if(done){if(r->fd.get()>=0)::shutdown(r->fd.get(),SHUT_RDWR);it=relays.erase(it);}
      else ++it;
    }
    SSL_handle_events(st->listener);
    std::vector<pollfd> wait{{st->fd.get(),POLLIN,0}};
    for(auto& r:relays) if(r->fd.get()>=0)
      wait.push_back({r->fd.get(),short((r->up_at==r->up.size()&&!r->worker_done?POLLIN:0)|(r->down_at<r->down.size()?POLLOUT:0)),0});
    int milliseconds=5;timeval tv{};int infinite=0;
    if(SSL_get_event_timeout(st->listener,&tv,&infinite)&&!infinite)
      milliseconds=std::max(0,std::min(milliseconds,int(tv.tv_sec*1000+tv.tv_usec/1000)));
    ::poll(wait.data(),wait.size(),milliseconds);
  }
}
}
#endif
QuicServer::QuicServer(const std::string& host,uint16_t port,const TransportOptions& o,
                       std::function<void(std::unique_ptr<Channel>)> accepted):state_(std::make_unique<State>()){
#ifndef SR_QUIC
  (void)host;(void)port;(void)o;(void)accepted;
  throw Error("this build has no QUIC support (it needs OpenSSL 3.5 or newer)");
#else
  addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_DGRAM;hints.ai_flags=AI_PASSIVE;addrinfo* raw=nullptr;std::string service=std::to_string(port);
  int r=getaddrinfo(host.empty()?nullptr:host.c_str(),service.c_str(),&hints,&raw);if(r)throw Error(std::string("listen address: ")+gai_strerror(r));
  std::unique_ptr<addrinfo,decltype(&freeaddrinfo)> addrs(raw,freeaddrinfo);
  for(auto* a=raw;a&&state_->fd.get()<0;a=a->ai_next){
    Fd fd(::socket(a->ai_family,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0));if(fd.get()<0)continue;
    int one=1;setsockopt(fd.get(),SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    if(::bind(fd.get(),a->ai_addr,a->ai_addrlen)==0)state_->fd=std::move(fd);
  }
  if(state_->fd.get()<0)throw Error(errno_text("QUIC listen on "+host+":"+service));
  udp_buffers(state_->fd.get());
  state_->ctx=SSL_CTX_new(OSSL_QUIC_server_method());if(!state_->ctx)throw Error(ssl_error("QUIC context"));
  if(SSL_CTX_use_certificate_chain_file(state_->ctx,o.cert.c_str())!=1||SSL_CTX_use_PrivateKey_file(state_->ctx,o.key.c_str(),SSL_FILETYPE_PEM)!=1||SSL_CTX_check_private_key(state_->ctx)!=1)throw Error(ssl_error("TLS certificate/key"));
  static int required=1;
  SSL_CTX_set_alpn_select_cb(state_->ctx,select_alpn,&required);
  state_->listener=SSL_new_listener(state_->ctx,0);
  if(!state_->listener||!SSL_set_fd(state_->listener,state_->fd.get())||!SSL_set_blocking_mode(state_->listener,0)||!SSL_listen(state_->listener))
    throw Error(ssl_error("QUIC listener"));
  // The idle timeout bounds a silent peer; the client requests the same value.
  SSL_set_feature_request_uint(state_->listener,SSL_VALUE_QUIC_IDLE_TIMEOUT,uint64_t(o.timeout)*1000);
  auto* st=state_.get();
  st->thread=std::thread([st,accepted] {run_bridge(st,accepted);});
#endif
}
QuicServer::~QuicServer()=default;
void authenticate_accepted(Channel& c,const TransportOptions& o){
  c.set_timeout(o.timeout);c.set_deadline(monotonic_seconds()+o.timeout);
  authenticate(c,o,true);c.set_deadline(0);
}
std::unique_ptr<Channel> accept_channel(int fd,const TransportOptions& o){
  auto c=std::make_unique<Channel>(fd);socket_options(c->fd(),o);
  c->set_timeout(o.timeout);c->set_deadline(monotonic_seconds()+o.timeout);
  if(!o.plain)c->setup_tls(o,true);
  authenticate(*c,o,true);c->set_deadline(0);return c;
}

int keygen_main(const Args& args){
  Options o=parse_options(args);std::string certpath=o.get("cert","shardrush-cert.pem"),keypath=o.get("key","shardrush-key.pem"),tokenpath=o.get("token-file","shardrush-token.txt");
  if(!o.positional.empty())throw Error("keygen accepts options only");
  std::set<std::string> paths;for(auto& p:{certpath,keypath,tokenpath}){auto abs=std::filesystem::absolute(p).lexically_normal().string();if(!paths.insert(abs).second)throw Error("certificate, key and token paths must be distinct");struct stat st{};if(lstat(p.c_str(),&st)==0)throw Error("refusing to overwrite "+p);}
  std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)> kctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC,nullptr),EVP_PKEY_CTX_free);EVP_PKEY* rawkey=nullptr;
  if(!kctx||EVP_PKEY_keygen_init(kctx.get())!=1||EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx.get(),NID_X9_62_prime256v1)!=1||EVP_PKEY_keygen(kctx.get(),&rawkey)!=1)throw Error(ssl_error("key generation"));
  std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(rawkey,EVP_PKEY_free);std::unique_ptr<X509,decltype(&X509_free)> cert(X509_new(),X509_free);if(!cert)throw Error("certificate allocation failed");
  X509_set_version(cert.get(),2);Bytes serial=random_bytes(16);serial[0]&=0x7f;BIGNUM* bn=BN_bin2bn(serial.data(),serial.size(),nullptr);ASN1_INTEGER* asn=BN_to_ASN1_INTEGER(bn,nullptr);BN_free(bn);if(!asn)throw Error("certificate serial failed");X509_set_serialNumber(cert.get(),asn);ASN1_INTEGER_free(asn);
  X509_gmtime_adj(X509_getm_notBefore(cert.get()),-300);X509_gmtime_adj(X509_getm_notAfter(cert.get()),365L*24*60*60);X509_set_pubkey(cert.get(),key.get());
  X509_NAME* name=X509_get_subject_name(cert.get());X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,reinterpret_cast<const unsigned char*>("Shard Rush"),-1,-1,0);X509_set_issuer_name(cert.get(),name);
  X509_EXTENSION* ext=X509V3_EXT_conf_nid(nullptr,nullptr,NID_subject_alt_name,const_cast<char*>("DNS:localhost,IP:127.0.0.1,IP:::1"));if(!ext)throw Error(ssl_error("certificate SAN"));X509_add_ext(cert.get(),ext,-1);X509_EXTENSION_free(ext);
  if(X509_sign(cert.get(),key.get(),EVP_sha256())<=0)throw Error(ssl_error("certificate signing"));
  std::unique_ptr<BIO,decltype(&BIO_free)> cb(BIO_new(BIO_s_mem()),BIO_free),kb(BIO_new(BIO_s_mem()),BIO_free);
  if(!cb||!kb||PEM_write_bio_X509(cb.get(),cert.get())!=1||PEM_write_bio_PrivateKey(kb.get(),key.get(),nullptr,nullptr,0,nullptr,nullptr)!=1)throw Error(ssl_error("PEM generation"));
  auto token=random_bytes(32);save_new(keypath,bio_string(kb.get()),0600);save_new(certpath,bio_string(cb.get()),0644);save_new(tokenpath,hex(token.data(),token.size())+"\n",0600);
  Digest digest{};unsigned n=0;if(X509_digest(cert.get(),EVP_sha256(),digest.data(),&n)!=1||n!=32)throw Error("fingerprint generation failed");
  std::cout<<"Certificate SHA256: "<<hex(digest)<<"\n"<<"Client option: --pin "<<hex(digest)<<"\n"<<"Created certificate, private key and token. Keep the key and token private.\n";return 0;
}
}

// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include "app.hpp"
#include <array>
#include <functional>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include <openssl/ssl.h>
#include <openssl/evp.h>

namespace sr {
using Bytes = std::vector<uint8_t>;
using Digest = std::array<uint8_t,32>;
constexpr uint64_t MaxFrame = 64ULL * 1024 * 1024 + 1024;
struct Error : std::runtime_error { using std::runtime_error::runtime_error; };
// Transport failures only; authentication, malformed frames, disk and digest errors remain fatal.
struct NetworkError : Error { using Error::Error; };
struct Options {
  std::map<std::string,std::string> values;
  Args positional;
  bool has(const std::string& key) const;
  std::string get(const std::string& key, const std::string& fallback="") const;
  uint64_t number(const std::string& key, uint64_t fallback) const;
};
Options parse_options(const Args& args, const std::set<std::string>& flags={});
uint64_t parse_size(const std::string& value);
std::string errno_text(const std::string& action);
std::string hex(const uint8_t* data, size_t size);
std::string hex(const Digest& digest);
Bytes unhex(const std::string& text);
Bytes random_bytes(size_t size);
std::string json_escape(const std::string& text);
double monotonic_seconds();

class Fd {
  int fd_=-1;
public:
  explicit Fd(int fd=-1):fd_(fd){}
  ~Fd();
  Fd(const Fd&)=delete; Fd& operator=(const Fd&)=delete;
  Fd(Fd&& other) noexcept; Fd& operator=(Fd&& other) noexcept;
  int get() const {return fd_;}
  int release(); void reset(int fd=-1);
};
void pread_all(int fd, void* data, size_t size, uint64_t offset);
void pwrite_all(int fd, const void* data, size_t size, uint64_t offset);
void write_all_fd(int fd, const void* data, size_t size);
void sync_parent(const std::string& path);
bool safe_leaf(const std::string& name);

class Hash {
  EVP_MD_CTX* ctx_=nullptr;
public:
  Hash(); ~Hash();
  Hash(const Hash&)=delete; Hash& operator=(const Hash&)=delete;
  void update(const void* data, size_t size);
  Digest finish();
};
Digest sha256(const void* data,size_t size);
Digest hash_region(int fd,uint64_t offset,uint64_t size);

struct Encoder {
  Bytes data;
  void u8(uint8_t value); void u32(uint32_t value); void u64(uint64_t value);
  void bytes(const void* value,size_t size); void string(const std::string& value);
};
class Decoder {
  const Bytes& data_; size_t pos_=0;
  void need(size_t size) const;
public:
  explicit Decoder(const Bytes& data):data_(data){}
  uint8_t u8(); uint32_t u32(); uint64_t u64();
  Bytes bytes(size_t size); std::string string(size_t limit=4096);
  void end() const; size_t remaining() const {return data_.size()-pos_;}
};

struct Header {uint8_t type=0; uint16_t flags=0; uint64_t id=0,offset=0,length=0;};
struct Frame {Header header; Bytes payload;};
struct TransportOptions {
  bool plain=false, advertise_v2=true;
  // Offer (client) or accept (server) the one-round-trip handshake over TLS ALPN.
  bool fast=true;
  // tcp (default): never QUIC. auto: QUIC first, TCP if it is not connected
  // within 250 ms. quic: required. OpenSSL 3.5's QUIC carries far less per
  // round trip than TCP on long paths, so QUIC is opt-in.
  std::string transport="tcp";
  std::string token, cert, key, pin, ca, congestion;
  int timeout=60;
};
TransportOptions transport_options(const Options& options, bool server);
class Channel {
  Fd fd_; SSL_CTX* ctx_=nullptr; SSL* ssl_=nullptr;
  // QUIC: the connection object; ssl_ is the stream used for I/O (or the same
  // object when the client uses the connection's default stream).
  SSL* quic_conn_=nullptr;
  // Server QUIC: a local socket bridged to a QUIC stream by the bridge thread.
  bool bridged_=false;
  Digest bridged_exporter_{};
  int timeout_=60;
  uint8_t version_=1;
  bool peer_v2_=false, peer_tiles_=false, fast_=false, proof_pending_=false;
  Digest expected_proof_{};
  void check_server_proof();
  double absolute_deadline_=0;
  double io_deadline() const;
  void wait_io(short events,double deadline);
public:
  explicit Channel(int fd);
  // Takes ownership of a connected QUIC connection and its stream, and one
  // reference to ctx. The UDP socket is owned only when fd >= 0.
  Channel(int fd,SSL_CTX* ctx,SSL* connection,SSL* stream);
  // A worker's end of a QUIC stream bridged through a local socket pair.
  static std::unique_ptr<Channel> bridged(int fd,const Digest& exporter);
  bool quic() const {return quic_conn_!=nullptr||bridged_;}
  // The TCP socket, or -1 for QUIC (whose UDP socket may be shared).
  int tcp_fd() const {return quic()?-1:fd_.get();}
  ~Channel();
  Channel(const Channel&)=delete; Channel& operator=(const Channel&)=delete;
  int fd() const {return fd_.get();}
  bool encrypted() const {return ssl_!=nullptr;}
  void use_v2() {version_=2;}
  void use_v3() {version_=3;}
  void use_v4() {version_=4;}
  void set_peer_v2(bool value) {peer_v2_=value;}
  bool peer_v2() const {return peer_v2_;}
  void set_peer_tiles(bool value) {peer_tiles_=value;}
  // The server supports SRP/2 content-anchored basis tiles (Shard Rush 0.3.0+).
  bool peer_tiles() const {return peer_tiles_;}
  // Both peers selected the one-round-trip handshake: the token proof is bound
  // to this TLS session and the client sends its first frame without waiting.
  bool fast() const {return fast_;}
  Digest exporter() const;
  void expect_server_proof(const Digest& proof) {expected_proof_=proof;proof_pending_=true;}
  void set_timeout(int seconds) {timeout_=seconds;}
  void set_deadline(double deadline) {absolute_deadline_=deadline;}
  void setup_tls(const TransportOptions& options,bool server,const std::string& host="");
  void write(const void* data,size_t size);
  void read(void* data,size_t size);
  void send_header(const Header& h);
  Header receive_header(uint64_t limit=MaxFrame);
  Bytes receive_payload(const Header& h,uint64_t limit=MaxFrame);
  void send(uint8_t type,uint64_t id,uint64_t offset,const Bytes& payload={},uint16_t flags=0);
  Frame receive(uint64_t limit=MaxFrame);
  void shutdown();
};
int listen_tcp(const std::string& host,uint16_t port);
// Whether this build has QUIC (OpenSSL 3.5 or newer).
bool quic_available();
// QUIC server on a UDP port. OpenSSL's QUIC server handles concurrent
// connections well only from one thread, so one bridge thread owns every QUIC
// object and relays each stream through a local socket pair. Each new stream
// is handed to `accepted` as an unauthenticated channel.
class QuicServer {
public:
  struct State;
private:
  std::unique_ptr<State> state_;
public:
  QuicServer(const std::string& host,uint16_t port,const TransportOptions& options,
             std::function<void(std::unique_ptr<Channel>)> accepted);
  ~QuicServer();
};
// Server side: authenticate a channel from QuicServer.
void authenticate_accepted(Channel& channel,const TransportOptions& options);
// Waits for QUIC connections that are closing in the background to flush.
void drain_closing_channels();
std::unique_ptr<Channel> connect_channel(const std::string& host,uint16_t port,const TransportOptions& options);
std::unique_ptr<Channel> accept_channel(int socket,const TransportOptions& options);
void send_error(Channel& channel,const std::string& message);
}

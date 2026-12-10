// SPDX-License-Identifier: CPAL-1.0
#include "transport.hpp"
#include "srp4_wire.hpp"
#include <sys/socket.h>
#include <unistd.h>
#include <thread>
#include <iostream>
#include <functional>
#include <cstring>
#include <atomic>
#include <chrono>
using namespace sr;
void require(bool x,const char* msg){if(!x)throw Error(msg);}
void rejects(const std::function<void()>& f){bool rejected=false;try{f();}catch(const Error&){rejected=true;}require(rejected,"expected rejection");}
int main(){try{
  require(hex(sha256("abc",3))=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA256 vector");
  require(parse_size("4MiB")==4194304,"size parse");
  rejects([]{parse_size("-1");}); rejects([]{parse_size("18446744073709551615GiB");});
  auto o=parse_options({"file","--streams","4","--plain","--chunk-size=4MiB"},{"plain"});
  require(o.positional.size()==1&&o.has("plain")&&o.number("streams",1)==4,"options");
  rejects([]{parse_options({"--plain=false"});});
  rejects([]{parse_options({"--plain=0"});});
  rejects([]{parse_options({"--quiet=false"});});
  Encoder e;e.u8(7);e.u32(0x12345678);e.u64(0x0102030405060708ULL);e.string("abc");
  Decoder d(e.data);require(d.u8()==7&&d.u32()==0x12345678&&d.u64()==0x0102030405060708ULL&&d.string()=="abc","network codec");d.end();rejects([&]{d.u8();});
  require(!safe_leaf("../oops")&&!safe_leaf(".")&&!safe_leaf("/tmp/out")&&safe_leaf("model.gguf"),"safe paths");
  int s[2];require(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0,"socketpair");
  Channel a(s[0]),b(s[1]);Bytes payload(100003,77);
  std::thread sender([&]{a.send(22,42,4194304,payload,1);});
  auto f=b.receive();sender.join();require(f.header.type==22&&f.header.id==42&&f.header.offset==4194304&&f.header.flags==1&&f.payload==payload,"framing roundtrip");
  a.use_v4();b.use_v4();a.send(52,7,4096,Bytes{9});
  auto v4=b.receive();require(v4.header.type==52&&v4.header.id==7&&v4.header.offset==4096&&v4.payload==Bytes{9},"SRP/4 numeric version framing");
  a.use_v3();a.send(52,0,0);rejects([&]{b.receive();});
  int version_pair[2];socketpair(AF_UNIX,SOCK_STREAM,0,version_pair);Channel version_sender(version_pair[0]),version_reader(version_pair[1]);
  version_sender.use_v4();version_sender.send(52,0,0);std::array<uint8_t,32> version_header{};version_reader.read(version_header.data(),version_header.size());
  require(std::memcmp(version_header.data(),"SRP4",4)==0&&version_header[4]==4,"SRP/4 uses numeric version four");
  require(hex(v4::detail::chunk_digest(Bytes{'a','b','c'}))=="e9174d6e752b30201e6794b99a35f640aae3adf4f90e5375c34b06f5af4cb5c6","independent SRP/4 chunk vector");
  std::vector<Digest> catalog={v4::detail::chunk_digest(Bytes(4096,'a')),v4::detail::chunk_digest(Bytes(4096,'b')),v4::detail::chunk_digest(Bytes(3,'c'))};
  require(hex(v4::detail::manifest(v4::detail::Geometry(8195,4096),catalog))=="1d786d16b798f6a21866d26e88a11b6efcb3fb0d896a8329eaf92c17ef8ea737","independent odd SRP/4 seal vector");
  Bytes open_body(64);for(size_t i=0;i<open_body.size();++i)open_body[i]=uint8_t(i);
  require(hex(v4::detail::open_tag("0123456789abcdef0123456789abcdef",open_body))=="b678c67584a95d08605d67cae63340671e201b304e54a8bca7713d26adaaf103","independent OPEN4 authentication vector");
  int auth_pair[2];socketpair(AF_UNIX,SOCK_STREAM,0,auth_pair);Channel auth_sender(auth_pair[0]),auth_reader(auth_pair[1]);auth_sender.use_v4();auth_reader.use_v4();
  Digest auth_key{};for(size_t i=0;i<auth_key.size();++i)auth_key[i]=uint8_t(i);
  Bytes descriptor_body(112);for(size_t i=0;i<descriptor_body.size();++i)descriptor_body[i]=uint8_t(i);
  v4::detail::Session auth_session(auth_sender,auth_key,false,0);auth_session.send(53,7,28672,descriptor_body);
  auto authenticated=auth_reader.receive();require(authenticated.payload.size()==152&&hex(authenticated.payload.data()+120,32)=="58158f815672272154bdc9721cd87f455bd63141661736788fe6a0939e81a7c5","independent descriptor authentication vector");
  int t[2];socketpair(AF_UNIX,SOCK_STREAM,0,t);Channel c(t[0]),z(t[1]);
  std::array<uint8_t,32> bad{};std::memcpy(bad.data(),"SRP1",4);bad[4]=1;bad[5]=22;bad[24]=0x7f;c.write(bad.data(),bad.size());rejects([&]{z.receive();});
  int q[2];socketpair(AF_UNIX,SOCK_STREAM,0,q);Channel errsend(q[0]),errrecv(q[1]);send_error(errsend,"fixture error");rejects([&]{errrecv.receive();});
  int slow[2];socketpair(AF_UNIX,SOCK_STREAM,0,slow);Channel trickle(slow[0]),deadline_reader(slow[1]);
  deadline_reader.set_timeout(1);double start=monotonic_seconds();deadline_reader.set_deadline(start+0.15);
  std::atomic<bool> stop{false};
  std::thread slow_writer([&]{while(!stop){try{uint8_t b=1;trickle.write(&b,1);}catch(...){break;}std::this_thread::sleep_for(std::chrono::milliseconds(20));}});
  bool expired=false;try{uint8_t b[64];deadline_reader.read(b,sizeof(b));}catch(const Error&){expired=true;}
  stop=true;slow_writer.join();require(expired&&monotonic_seconds()-start<0.8,"absolute authentication deadline despite trickle progress");
  std::cout<<"transport: 24 checks passed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}

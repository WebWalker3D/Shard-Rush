// SPDX-License-Identifier: CPAL-1.0
#include "stream.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <optional>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace sr {
namespace {
constexpr size_t MaxRead = 8 * 1024 * 1024, MaxInfo = 24 + 8192;
constexpr size_t MaxPending = 32, MaxProbes = 256;
constexpr double SourceCloseGrace = 1.5, TerminalGrace = 2.0;
constexpr std::array<uint8_t,8> Hello{{'S','R','B','1',0,1,0,0}};
enum Op : uint8_t { Info=1, Read=2, Prefetch=3, Stats=4, Complete=5, Close=6 };
struct Command { uint8_t op=0, status=0; uint64_t id=0, offset=0, length=0; uint32_t payload=0; };

Bytes header(const Command& c, size_t payload) {
    Encoder e; e.bytes("SRB1",4); e.u8(0); e.u8(1); e.u8(c.op); e.u8(c.status);
    e.u64(c.id); e.u64(c.offset); e.u64(c.length); e.u32(uint32_t(payload)); e.u32(0);
    return std::move(e.data);
}
Command decode(const Bytes& bytes) {
    if(bytes.size()!=40 || std::memcmp(bytes.data(),"SRB1",4) || bytes[4]!=0 || bytes[5]!=1)
        throw Error("invalid bridge frame");
    Decoder d(bytes); d.bytes(6); Command c; c.op=d.u8(); c.status=d.u8();
    c.id=d.u64(); c.offset=d.u64(); c.length=d.u64(); c.payload=d.u32();
    if(d.u32()!=0)throw Error("invalid bridge reserved field");
    d.end(); return c;
}
struct Response {
    Bytes head, payload; size_t position=0; double progress=monotonic_seconds();
    Response(Command c, Bytes p={}):head(header(c,p.size())),payload(std::move(p)){}
    explicit Response(Bytes raw):head(std::move(raw)){}
    bool send_to(int fd,double deadline) {
        while(position < head.size()+payload.size()) {
            // Continuous small successful writes must not bypass terminal expiry.
            if(deadline && monotonic_seconds()>=deadline)return false;
            const bool h=position<head.size();
            const uint8_t* ptr=h?head.data()+position:payload.data()+position-head.size();
            size_t size=h?head.size()-position:head.size()+payload.size()-position;
            ssize_t n=::send(fd,ptr,size,MSG_NOSIGNAL);
            if(n<0 && errno==EINTR)continue;
            if(n<0 && (errno==EAGAIN||errno==EWOULDBLOCK))return false;
            if(n<=0)throw Error("local client disconnected");
            position+=size_t(n); progress=monotonic_seconds();
        }
        return true;
    }
};
Response error(Command c,uint8_t status,const char* message) {
    c.status=status; return Response(c,Bytes(message,message+std::strlen(message)));
}
void exact_read(int fd,void* ptr,size_t size) {
    auto* p=static_cast<uint8_t*>(ptr);
    while(size) { ssize_t n=::read(fd,p,size); if(n<0&&errno==EINTR)continue;
        if(n<=0)throw Error("source worker disconnected");
        p+=n; size-=size_t(n); }
}
void exact_send(int fd,const void* ptr,size_t size) {
    const auto* p=static_cast<const uint8_t*>(ptr);
    while(size) { ssize_t n=::send(fd,p,size,MSG_NOSIGNAL); if(n<0&&errno==EINTR)continue;
        if(n<=0)throw Error("source worker write failed");
        p+=n; size-=size_t(n); }
}
void worker_send(int fd,Command c,const Bytes& payload={}) {
    Bytes h=header(c,payload.size()); exact_send(fd,h.data(),h.size());
    if(!payload.empty())exact_send(fd,payload.data(),payload.size());
}
Bytes encode_info(const v4::SourceInfo& info) {
    if(!info.block_size || info.block_size>64ULL*1024*1024 || info.identity.empty()
       ||info.identity.size()>4096||info.trust.empty()||info.trust.size()>4096)
        throw Error("invalid verified source information");
    Encoder e; e.u64(info.size);e.u64(info.block_size);
    e.u32(uint32_t(info.identity.size()));e.u32(uint32_t(info.trust.size()));
    e.bytes(info.identity.data(),info.identity.size());e.bytes(info.trust.data(),info.trust.size());
    return std::move(e.data);
}
bool equal_info(const v4::SourceInfo& a,const v4::SourceInfo& b) {
    return a.size==b.size&&a.block_size==b.block_size&&a.identity==b.identity&&a.trust==b.trust;
}
[[noreturn]] void source_worker(int fd,const std::function<std::unique_ptr<v4::VerifiedSource>()>& factory) {
    std::signal(SIGINT,SIG_DFL); std::signal(SIGTERM,SIG_DFL); std::signal(SIGPIPE,SIG_IGN);
    Command current;current.op=Info;
    try {
        auto source=factory(); if(!source)throw Error("missing verified source");
        const auto identity=source->info(); worker_send(fd,current,encode_info(identity));
        for(;;) {
            Bytes h(40); exact_read(fd,h.data(),h.size()); current=decode(h);
            if(current.status||current.payload)throw Error("invalid source command");
            if(current.op==Close) {
                source.reset();worker_send(fd,current);::close(fd);::_exit(0);
            }
            Bytes payload;
            if(current.op==Read||current.op==Prefetch) {
                if(current.length>MaxRead||current.offset>identity.size||current.length>identity.size-current.offset)
                    throw Error("invalid source range");
                payload=source->read_verified(current.offset,size_t(current.length));
                if(payload.size()!=current.length)throw Error("source returned an inexact range");
                if(current.op==Prefetch)payload.clear();
            } else if(current.op==Stats) {
                const auto s=source->stats();Encoder e;e.u64(s.fetched_bytes);e.u64(s.verified_bytes);
                e.u64(s.reused_bytes);e.u64(s.requests);payload=std::move(e.data);
            } else if(current.op==Complete)source->complete();
            else throw Error("invalid source operation");
            if(!equal_info(identity,source->info()))throw Error("source identity changed");
            worker_send(fd,current,payload);
        }
    } catch(...) {
        try { current.status=3; const std::string message="source verification or I/O failed";
              worker_send(fd,current,Bytes(message.begin(),message.end())); } catch(...) {}
    }
    ::close(fd);::_exit(1);
}

struct PrivateSocket {
    Fd parent, listener;std::string leaf;dev_t device=0;ino_t inode=0;bool bound=false;
    explicit PrivateSocket(const std::string& path) {
        if(path.empty()||path.size()>=sizeof(sockaddr_un{}.sun_path)||path.find('\0')!=std::string::npos)
            throw Error("invalid Unix socket path");
        auto slash=path.rfind('/');std::string directory=slash==std::string::npos?".":path.substr(0,slash);
        if(directory.empty())directory="/";
        leaf=slash==std::string::npos?path:path.substr(slash+1);
        if(leaf.empty()||leaf=="."||leaf=="..")throw Error("invalid Unix socket name");
        if(::mkdir(directory.c_str(),0700)<0&&errno!=EEXIST)throw Error("cannot create private socket parent");
        parent.reset(::open(directory.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
        struct stat st{};
        if(parent.get()<0||::fstat(parent.get(),&st)||st.st_uid!=::geteuid()||(st.st_mode&0077))
            throw Error("socket parent must be an owner-only directory");
        if(::fstatat(parent.get(),leaf.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)
            throw Error("socket path already exists or cannot be inspected");
        listener.reset(::socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0));
        if(listener.get()<0)throw Error("cannot create Unix socket");
        // A held directory descriptor prevents parent pathname substitution.
        std::string pinned="/proc/self/fd/"+std::to_string(parent.get())+"/"+leaf;
        if(pinned.size()>=sizeof(sockaddr_un{}.sun_path))throw Error("socket name too long");
        sockaddr_un address{};address.sun_family=AF_UNIX;std::memcpy(address.sun_path,pinned.c_str(),pinned.size()+1);
        mode_t mask=::umask(0077);int result=::bind(listener.get(),reinterpret_cast<sockaddr*>(&address),sizeof(address));
        ::umask(mask);if(result<0)throw Error("cannot bind private Unix socket");
        if(::fstatat(parent.get(),leaf.c_str(),&st,AT_SYMLINK_NOFOLLOW))throw Error("cannot inspect bound socket");
        device=st.st_dev;inode=st.st_ino;bound=true;
        if(::fchmodat(parent.get(),leaf.c_str(),0600,0)||::listen(listener.get(),4))throw Error("cannot listen on private Unix socket");
    }
    ~PrivateSocket() {
        struct stat st{};
        if(bound&&::fstatat(parent.get(),leaf.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0
           &&st.st_dev==device&&st.st_ino==inode&&S_ISSOCK(st.st_mode))::unlinkat(parent.get(),leaf.c_str(),0);
    }
};
struct Worker {
    Fd channel;pid_t pid=-1;
    void stop() {
        channel.reset();if(pid<0)return;
        ::kill(pid,SIGKILL);int status=0;
        while(::waitpid(pid,&status,0)<0&&errno==EINTR){}
        pid=-1;
    }
    ~Worker(){stop();}
};
volatile sig_atomic_t interrupted=0;
void stop_signal(int){interrupted=1;}
struct SignalGuard {
    struct sigaction old_int{},old_term{};
    SignalGuard(){interrupted=0;struct sigaction action{};action.sa_handler=stop_signal;::sigemptyset(&action.sa_mask);
        ::sigaction(SIGINT,&action,&old_int);::sigaction(SIGTERM,&action,&old_term);}
    ~SignalGuard(){::sigaction(SIGINT,&old_int,nullptr);::sigaction(SIGTERM,&old_term,nullptr);}
};
struct Incoming {
    Bytes bytes=Bytes(40);size_t used=0,wanted=40;Command command;bool got_header=false;
    bool receive(int fd) {
        for(;;) {
            if(used==wanted) {
                if(got_header)return true;
                command=decode(bytes);
                if(command.status>6||command.payload>MaxRead
                   ||(command.status&&command.payload>256))throw Error("invalid worker response bound");
                wanted=command.payload;bytes.assign(wanted,0);used=0;got_header=true;
                if(!wanted)return true;
            }
            ssize_t n=::recv(fd,bytes.data()+used,wanted-used,0);
            if(n<0&&errno==EINTR)continue;
            if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK))return false;
            if(n<=0)throw Error("source worker disconnected");
            used+=size_t(n);
        }
    }
};
}

int run_stream_bridge(const std::string& path,
    const std::function<std::unique_ptr<v4::VerifiedSource>()>& factory) {
    PrivateSocket endpoint(path);SignalGuard signals;Worker worker;
    int pair[2];if(::socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair))throw Error("cannot create source worker channel");
    Fd parent_end(pair[0]),child_end(pair[1]);
    worker.pid=::fork();if(worker.pid<0)throw Error("cannot start source worker");
    if(worker.pid==0) {
        parent_end.reset();endpoint.listener.reset();endpoint.parent.reset();
        source_worker(child_end.get(),factory);
    }
    child_end.reset();worker.channel=std::move(parent_end);
    if(::fcntl(worker.channel.get(),F_SETFL,O_NONBLOCK))throw Error("cannot configure source worker channel");
    Fd client;bool handshake=false,ready=false,busy=false,poisoned=false,completed=false,terminating=false;
    bool closing_gracefully=false;double close_deadline=0,terminal_deadline=0;
    int result=0;uint64_t last_id=0,demand_reads=0,prefetch_completed=0;
    uint64_t size=0,block=0;Bytes info_payload;std::deque<Command> demand;
    std::deque<uint64_t> probes;std::set<uint64_t> pending_probes;
    Command active;Incoming incoming;std::optional<Response> output,terminal;
    std::array<uint8_t,40> input{};size_t input_used=0;double input_started=0,failed_at=0,accepted_at=0;
    auto arm_terminal_deadline=[&]() {
        if(!terminal_deadline)terminal_deadline=monotonic_seconds()+TerminalGrace;
    };
    auto terminate=[&](Response response,int status) {
        arm_terminal_deadline();
        worker.stop();busy=false;demand.clear();probes.clear();pending_probes.clear();
        if(output)terminal.emplace(std::move(response));else output.emplace(std::move(response));
        terminating=true;result=status;
    };
    auto begin=[&](Command command) {
        Bytes h=header(command,0);ssize_t n=::send(worker.channel.get(),h.data(),h.size(),MSG_NOSIGNAL);
        if(n!=ssize_t(h.size()))throw Error("source worker command failed");
        active=command;busy=true;
    };
    for(;;) {
        if(interrupted)return 0;
        // Covers source destruction and every earlier/terminal response together.
        // The source close acknowledgement and write progress never reset it.
        if(terminal_deadline && monotonic_seconds()>=terminal_deadline)return result;
        if(closing_gracefully&&monotonic_seconds()>close_deadline) {
            closing_gracefully=false;terminate(Response(active),0);
        }
        if(!terminal_deadline && output && monotonic_seconds()-output->progress>5)return 1;
        if(input_used && monotonic_seconds()-input_started>5)return 1;
        if(client.get()>=0&&!handshake&&monotonic_seconds()-accepted_at>5)return 1;
        if(poisoned && !busy && !output && demand.empty() && monotonic_seconds()-failed_at>5)return 1;
        if(terminating&&!output) {
            if(terminal){output.emplace(std::move(*terminal));terminal.reset();}
            else return result;
        }
        pollfd fds[3]{{endpoint.listener.get(),POLLIN,0},
                      {client.get(),short((terminating||closing_gracefully?0:POLLIN)|(output?POLLOUT:0)),0},
                      {worker.channel.get(),POLLIN,0}};
        int polled=::poll(fds,3,50);if(polled<0&&errno==EINTR)continue;
        if(polled<0)throw Error("bridge poll failed");
        if(fds[0].revents&POLLIN) {
            for(int attempts=0;attempts<8;++attempts) {
                Fd accepted(::accept4(endpoint.listener.get(),nullptr,nullptr,SOCK_NONBLOCK|SOCK_CLOEXEC));
                if(accepted.get()<0)break;
                struct ucred credentials{};socklen_t n=sizeof(credentials);
                if(client.get()>=0||::getsockopt(accepted.get(),SOL_SOCKET,SO_PEERCRED,&credentials,&n)
                   ||n!=sizeof(credentials)||credentials.uid!=::geteuid())continue;
                client=std::move(accepted);accepted_at=monotonic_seconds();
            }
        }
        if(client.get()>=0 && !terminating && !closing_gracefully && (fds[1].revents&(POLLIN|POLLHUP|POLLERR))) {
            for(int count=0;count<64&&!terminating;++count) {
                size_t wanted=handshake?40:8;
                ssize_t n=::recv(client.get(),input.data()+input_used,wanted-input_used,0);
                if(n<0&&errno==EINTR)continue;
                if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK))break;
                if(n<=0)return 0;
                if(!input_used)input_started=monotonic_seconds();
                input_used+=size_t(n);
                if(input_used<wanted)continue;
                input_used=0;
                if(!handshake) {
                    if(!std::equal(Hello.begin(),Hello.end(),input.begin()))return 1;
                    handshake=true;output.emplace(Bytes(Hello.begin(),Hello.end()));continue;
                }
                Command c;
                try{c=decode(Bytes(input.begin(),input.end()));}
                catch(...){return 1;}
                if(c.op<Info||c.op>Close||c.status||c.payload||!c.id||c.id<=last_id
                   ||((c.op!=Read&&c.op!=Prefetch)&&(c.offset||c.length))) {
                    terminate(error(c,1,"invalid bridge request"),1);break;
                }
                last_id=c.id;
                if(c.op==Close) {
                    arm_terminal_deadline();
                    if(ready&&!busy&&!poisoned) {
                        demand.clear();probes.clear();pending_probes.clear();
                        begin(c);closing_gracefully=true;
                        close_deadline=terminal_deadline-(TerminalGrace-SourceCloseGrace);
                    } else terminate(Response(c),0);
                    break;
                }
                if(demand.size()>=MaxPending){terminate(error(c,4,"bridge command queue is full"),1);break;}
                demand.push_back(c);
            }
        }
        if(output&&client.get()>=0&&(fds[1].revents&POLLOUT)) {
            try{if(output->send_to(client.get(),terminal_deadline))output.reset();}
            catch(...){return 0;}
            if(terminal_deadline && monotonic_seconds()>=terminal_deadline)return result;
        }
        if(!terminating&&worker.channel.get()>=0&&(fds[2].revents&(POLLIN|POLLHUP|POLLERR))) {
            bool received=false;
            try{received=incoming.receive(worker.channel.get());}
            catch(...){poisoned=true;failed_at=monotonic_seconds();worker.stop();
                if(busy&&active.op!=Prefetch){terminate(error(active,3,"source verification or I/O failed"),1);}
                busy=false;}
            if(received) {
                Command response=incoming.command;Bytes payload=std::move(incoming.bytes);incoming=Incoming{};
                if(response.status) {
                    poisoned=true;failed_at=monotonic_seconds();worker.stop();
                    if(busy&&active.op!=Prefetch)terminate(error(active,3,"source verification or I/O failed"),1);
                    busy=false;
                } else if(!ready) {
                    if(response.op!=Info||response.id||payload.size()<24||payload.size()>MaxInfo)
                        throw Error("invalid worker source information");
                    Decoder d(payload);size=d.u64();block=d.u64();auto ni=d.u32(),nt=d.u32();
                    if(!block||block>64ULL*1024*1024||!ni||!nt||ni>4096||nt>4096||d.remaining()!=ni+nt)
                        throw Error("invalid worker source geometry");
                    info_payload=std::move(payload);ready=true;
                } else {
                    if(!busy||response.op!=active.op||response.id!=active.id||response.offset!=active.offset||response.length!=active.length)
                        throw Error("source worker response mismatch");
                    busy=false;
                    if(active.op==Prefetch){pending_probes.erase(active.offset);++prefetch_completed;}
                    else if(active.op==Stats) {
                        if(payload.size()!=32)throw Error("invalid source statistics");
                        Encoder e;e.bytes(payload.data(),payload.size());e.u64(pending_probes.size());
                        e.u64(prefetch_completed);e.u64(demand_reads);e.u64(completed?1:0);
                        output.emplace(active,std::move(e.data));
                    } else if(active.op==Read) {
                        if(payload.size()!=active.length)throw Error("inexact worker read");
                        ++demand_reads;output.emplace(active,std::move(payload));
                    } else if(active.op==Complete) {
                        if(!payload.empty())throw Error("invalid completion response");
                        completed=true;probes.clear();pending_probes.clear();output.emplace(active);
                    } else if(active.op==Close) {
                        if(!payload.empty())throw Error("invalid close response");
                        closing_gracefully=false;terminate(Response(active),0);
                    }
                }
            }
        }
        if(terminating||closing_gracefully||!handshake||(!ready&&!poisoned)||busy||output)continue;
        if(!demand.empty()) {
            Command c=demand.front();demand.pop_front();
            if(poisoned){terminate(error(c,3,"source verification or I/O failed"),1);continue;}
            if(c.op==Info){output.emplace(c,info_payload);continue;}
            if(c.op==Read||c.op==Prefetch) {
                if(c.offset>size||c.length>size-c.offset||(c.op==Read&&c.length>MaxRead)) {
                    output.emplace(error(c,2,"requested range exceeds source bounds"));continue;
                }
            }
            if(c.op==Prefetch) {
                std::set<uint64_t> add;
                if(c.length) {
                    uint64_t last=c.offset+c.length-1,position=c.offset;
                    for(;;) {
                        if(!pending_probes.count(position))add.insert(position);
                        if(add.size()>MaxProbes||last-position<block)break;
                        position+=block;
                    }
                    if(!pending_probes.count(last))add.insert(last);
                }
                if(add.size()>MaxProbes-pending_probes.size()) {
                    output.emplace(error(c,4,"bridge prefetch queue is full"));continue;
                }
                for(uint64_t position:add){pending_probes.insert(position);probes.push_back(position);}
                Encoder e;e.u64(add.size());output.emplace(c,std::move(e.data));continue;
            }
            begin(c);
        } else if(!probes.empty()&&!poisoned) {
            uint64_t position=probes.front();probes.pop_front();
            Command c;c.op=Prefetch;c.offset=position;c.length=1;begin(c);
        }
    }
}
}

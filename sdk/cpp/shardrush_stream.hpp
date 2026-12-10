// SPDX-License-Identifier: CPAL-1.0
// Small synchronous C++ client for the documented local bridge wire v1.
#pragma once
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace shardrush {
struct StreamInfo {uint64_t size=0,block_size=0;std::string identity,trust;};
using StreamStats=std::array<uint64_t,8>;
class StreamClient {
    int fd_=-1;uint64_t next_=1;StreamInfo info_;
    static constexpr size_t MaxRead=8*1024*1024;
    using Bytes=std::vector<uint8_t>;
    static void put(Bytes& out,uint64_t value,unsigned count) {
        for(unsigned i=count;i>0;--i)out.push_back(uint8_t(value>>((i-1)*8)));
    }
    static uint64_t get(const uint8_t* p,unsigned count) {
        uint64_t value=0;for(unsigned i=0;i<count;++i)value=(value<<8)|p[i];return value;
    }
    void send_all(const uint8_t* data,size_t size) {
        while(size){ssize_t n=::send(fd_,data,size,MSG_NOSIGNAL);if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::runtime_error("bridge send failed");
            data+=n;size-=size_t(n);}
    }
    void receive(uint8_t* data,size_t size) {
        while(size){ssize_t n=::recv(fd_,data,size,0);if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::runtime_error("bridge disconnected before a verified response");
            data+=n;size-=size_t(n);}
    }
    Bytes request(uint8_t op,uint64_t offset=0,uint64_t length=0) {
        if(fd_<0||next_==0)throw std::runtime_error("bridge client is closed");
        const uint64_t id=next_++;Bytes h{'S','R','B','1',0,1,op,0};
        put(h,id,8);put(h,offset,8);put(h,length,8);put(h,0,4);put(h,0,4);send_all(h.data(),h.size());
        std::array<uint8_t,40> r{};receive(r.data(),r.size());uint64_t count=get(r.data()+32,4);
        size_t expected=op==1?24+8192:op==2?size_t(length):op==3?8:op==4?64:0;
        if(std::memcmp(r.data(),"SRB1",4)||r[4]!=0||r[5]!=1||r[6]!=op||r[7]>6
           ||get(r.data()+8,8)!=id||get(r.data()+16,8)!=offset||get(r.data()+24,8)!=length
           ||get(r.data()+36,4)||count>(r[7]?256:expected)
           ||(!r[7]&&op!=1&&count!=expected))throw std::runtime_error("invalid bridge response");
        Bytes payload(static_cast<size_t>(count));if(count)receive(payload.data(),payload.size());
        if(r[7])throw std::runtime_error("bridge rejected verified source operation");
        return payload;
    }
public:
    explicit StreamClient(const std::string& path) {
        auto slash=path.rfind('/');std::string directory=slash==std::string::npos?".":path.substr(0,slash);
        if(directory.empty())directory="/";
        struct stat parent{},endpoint{};
        if(path.empty()||path.size()>=sizeof(sockaddr_un{}.sun_path)||path.find('\0')!=std::string::npos
           ||::lstat(directory.c_str(),&parent)||!S_ISDIR(parent.st_mode)||parent.st_uid!=::geteuid()||(parent.st_mode&0077)
           ||::lstat(path.c_str(),&endpoint)||!S_ISSOCK(endpoint.st_mode)||endpoint.st_uid!=::geteuid()||(endpoint.st_mode&0077))
            throw std::runtime_error("bridge path is not private and owned by this user");
        fd_=::socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);if(fd_<0)throw std::runtime_error("bridge socket failed");
        try {
            timeval timeout{120,0};if(::setsockopt(fd_,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))
                ||::setsockopt(fd_,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)))throw std::runtime_error("bridge timeout failed");
            sockaddr_un address{};address.sun_family=AF_UNIX;std::memcpy(address.sun_path,path.c_str(),path.size()+1);
            if(::connect(fd_,reinterpret_cast<sockaddr*>(&address),sizeof(address)))throw std::runtime_error("bridge connect failed");
            const std::array<uint8_t,8> hello{{'S','R','B','1',0,1,0,0}};std::array<uint8_t,8> reply{};
            send_all(hello.data(),hello.size());receive(reply.data(),reply.size());
            if(reply!=hello)throw std::runtime_error("bridge handshake failed");
            auto p=request(1);if(p.size()<24)throw std::runtime_error("short source information");
            info_.size=get(p.data(),8);info_.block_size=get(p.data()+8,8);
            uint64_t ni=get(p.data()+16,4),nt=get(p.data()+20,4);
            if(!info_.block_size||info_.block_size>64*1024*1024||!ni||!nt||ni>4096||nt>4096||p.size()!=24+ni+nt)
                throw std::runtime_error("invalid source information");
            info_.identity.assign(reinterpret_cast<const char*>(p.data()+24),size_t(ni));
            info_.trust.assign(reinterpret_cast<const char*>(p.data()+24+ni),size_t(nt));
        } catch(...){::close(fd_);fd_=-1;throw;}
    }
    ~StreamClient(){if(fd_>=0){try{request(6);}catch(...){}::close(fd_);}}
    StreamClient(const StreamClient&)=delete;StreamClient& operator=(const StreamClient&)=delete;
    const StreamInfo& info()const{return info_;}
    Bytes read_at(uint64_t offset,size_t length) {
        if(offset>info_.size||length>info_.size-offset)throw std::runtime_error("read exceeds source size");
        Bytes output;output.reserve(length);
        do {size_t count=std::min(length,MaxRead);auto bytes=request(2,offset,count);
            output.insert(output.end(),bytes.begin(),bytes.end());offset+=count;length-=count;
        } while(length);
        return output;
    }
    StreamStats stats(){auto p=request(4);StreamStats result{};
        for(size_t i=0;i<result.size();++i)result[i]=get(p.data()+i*8,8);
        return result;}
    void complete(){request(5);}
};
}

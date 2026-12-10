// SPDX-License-Identifier: CPAL-1.0
// Explicit TEST-ONLY source: deterministic bytes, independent per-unit hashes.
#include "stream.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <thread>

class TestSource final:public sr::v4::VerifiedSource {
    static constexpr uint64_t Block=65536,Size=12*Block;
    std::string log_;int delay_,bad_;std::set<uint64_t> seen_;sr::v4::SourceStats stats_;
    sr::Bytes unit(uint64_t index) {
        sr::Bytes data(Block);for(size_t i=0;i<data.size();++i)data[i]=uint8_t(((index*Block+i)*17+3)%251);
        return data;
    }
public:
    TestSource(std::string log,int delay,int bad):log_(std::move(log)),delay_(delay),bad_(bad){}
    sr::v4::SourceInfo info()const override{return {Size,Block,"independent-test-source-v1","test-only independent unit hashes"};}
    sr::Bytes read_verified(uint64_t offset,size_t length)override {
        if(offset>Size||length>Size-offset||length>8*1024*1024)throw sr::Error("test source bounds");
        sr::Bytes result(length);if(!length)return result;
        for(uint64_t index=offset/Block;index<=(offset+length-1)/Block;++index) {
            if(!seen_.count(index)) {
                {std::ofstream log(log_,std::ios::app);log<<"start "<<index<<'\n';}
                std::this_thread::sleep_for(std::chrono::milliseconds(delay_));
                auto correct=unit(index);auto expected=sr::sha256(correct.data(),correct.size());
                auto fetched=unit(index);if(int(index)==bad_)fetched[13]^=1;
                stats_.fetched_bytes+=Block;++stats_.requests;
                if(sr::sha256(fetched.data(),fetched.size())!=expected)throw sr::Error("test digest mismatch, secret must not escape");
                seen_.insert(index);stats_.verified_bytes+=Block;
                {std::ofstream log(log_,std::ios::app);log<<"end "<<index<<'\n';}
            }
            auto data=unit(index);uint64_t begin=std::max(offset,index*Block);
            uint64_t end=std::min<uint64_t>(offset+length,(index+1)*Block);
            std::copy(data.begin()+size_t(begin-index*Block),data.begin()+size_t(end-index*Block),result.begin()+size_t(begin-offset));
        }
        return result;
    }
    void complete()override{for(uint64_t at=0;at<Size;at+=Block)read_verified(at,1);}
    sr::v4::SourceStats stats()const override{return stats_;}
};
int main(int argc,char** argv) {
    try {
        if(argc!=5)throw sr::Error("test bridge arguments");
        std::string path=argv[1],log=argv[2];int delay=std::stoi(argv[3]),bad=std::stoi(argv[4]);
        return sr::run_stream_bridge(path,[=](){return std::make_unique<TestSource>(log,delay,bad);});
    } catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}

// SPDX-License-Identifier: CPAL-1.0
// Interactive test consumer of the public API, without implementation access.
#include "verified_source.hpp"
#include <csignal>
#include <iostream>
#include <sstream>

void stats(const sr::v4::SourceStats& s) {
  std::cout<<"\"fetched_bytes\":"<<s.fetched_bytes<<",\"verified_bytes\":"<<s.verified_bytes
    <<",\"reused_bytes\":"<<s.reused_bytes<<",\"requests\":"<<s.requests;
}
int main(int argc,char** argv) {
  std::signal(SIGPIPE,SIG_IGN);
  try {
    sr::Args args;for(int i=1;i<argc;++i) args.emplace_back(argv[i]);
    auto source=sr::v4::open_peer_source(sr::parse_options(args,{"plain"}));
    auto info=source->info();
    std::cout<<"{\"size\":"<<info.size<<",\"block_size\":"<<info.block_size
      <<",\"identity\":\""<<sr::json_escape(info.identity)<<"\",\"trust\":\""<<sr::json_escape(info.trust)<<"\"}"<<std::endl;
    std::string line;
    while(std::getline(std::cin,line)) {
      std::istringstream request(line);std::string operation;request>>operation;
      if(operation=="quit") break;
      if(operation=="read") {
        uint64_t offset=0,length=0;request>>offset>>length;
        auto bytes=source->read_verified(offset,length);
        std::cout<<"{\"data\":\""<<sr::hex(bytes.data(),bytes.size())<<"\",";stats(source->stats());std::cout<<"}"<<std::endl;
      } else if(operation=="complete") {
        source->complete();std::cout<<"{";stats(source->stats());std::cout<<"}"<<std::endl;
      } else if(operation=="stats") {
        std::cout<<"{";stats(source->stats());std::cout<<"}"<<std::endl;
      } else throw sr::Error("unknown source test command");
    }
    return 0;
  } catch(const std::exception& error) {std::cerr<<error.what()<<'\n';return 1;}
}

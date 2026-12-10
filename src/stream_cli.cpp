// SPDX-License-Identifier: CPAL-1.0
#include "stream.hpp"

namespace sr {
int stream_main(const Args& args) {
    Options options=parse_options(args,{"allow-http"});
    if(!options.positional.empty())throw Error("stream does not accept positional arguments");
    const std::string carrier=options.get("source"),path=options.get("socket");
    if((carrier!="peer"&&carrier!="kairo")||path.empty())
        throw Error("stream requires --source peer|kairo and --socket PATH");
    options.values.erase("source");options.values.erase("socket");
    return run_stream_bridge(path,[carrier,options]() {
        return carrier=="peer"?v4::open_peer_source(options):v4::open_kairo_source(options);
    });
}
}

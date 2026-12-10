// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include "verified_source.hpp"
#include <functional>

namespace sr {
// The factory runs in the dedicated source worker, once per bridge lifetime.
// Injection here permits independent scheduling tests without production fakes.
int run_stream_bridge(const std::string& socket_path,
    const std::function<std::unique_ptr<v4::VerifiedSource>()>& factory);
int stream_main(const Args& args);
}

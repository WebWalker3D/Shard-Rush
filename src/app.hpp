// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include <string>
#include <vector>
namespace sr {
using Args = std::vector<std::string>;
int peer_main(const std::string& command, const Args& args);
int download_main(const Args& args);
int keygen_main(const Args& args);
}

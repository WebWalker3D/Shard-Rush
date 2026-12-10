// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include "verified_source.hpp"

namespace sr::v4 {
constexpr uint8_t Open = 50;
int client(const std::string& command, const Options& options, double started);
void serve(Channel& channel, int directory, const Options& options,
           const Frame& opening, double started);
// Used only for explicitly restricted SRP/4 servers, before starting listeners.
void validate_server_options(const Options& options);
}

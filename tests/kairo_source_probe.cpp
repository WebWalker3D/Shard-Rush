// SPDX-License-Identifier: CPAL-1.0
#include "kairo.hpp"
#include "kairo_internal.hpp"
#include <iostream>

int main(int argc, char** argv) {
    try {
        if (argc != 6) return 2;
        if (std::string(argv[5]) == "closure") {
            auto manifest = sr::kairo::parse_manifest(sr::kairo::read_local(argv[3], sr::kairo::MaxManifest, "manifest"), argv[2]);
            auto selected = sr::kairo::select_closure(manifest, argv[4]);
            std::cout << "{\"entries\":" << selected.size() << "}\n";
            return 0;
        }
        sr::Options options;
        options.values = {{"base-url", argv[1]}, {"manifest-sha256", argv[2]}, {"manifest", argv[3]}, {"timeout", "2"}};
        if (std::string(argv[4]) != "-") options.values["entry"] = argv[4];
        auto source = sr::v4::open_kairo_source(options);
        auto info = source->info();
        if (info.identity.size() > 256) throw sr::Error("source identity exceeds bounded bridge metadata");
        if (!info.size || info.size < 31) throw sr::Error("probe requires a nonempty independent fixture");
        auto first = source->read_verified(0, 31);
        auto original = first;
        first.front() ^= 255;
        if (source->read_verified(0, 31) != original) throw sr::Error("caller mutation changed retained verified bytes");
        source->read_verified(info.size - 1, 1);
        if (std::string(argv[5]) == "poison") {
            bool rejected = false;
            try { source->complete(); } catch (const std::exception&) { rejected = true; }
            if (!rejected) throw sr::Error("contradictory complete digest was accepted");
            rejected = false;
            try { source->read_verified(0, 1); } catch (const std::exception&) { rejected = true; }
            if (!rejected) throw sr::Error("source served cached bytes after fatal integrity failure");
            rejected = false;
            try { source->complete(); } catch (const std::exception&) { rejected = true; }
            if (!rejected) throw sr::Error("poisoned source completed");
            std::cout << "{\"poisoned\":true}\n";
        } else {
            source->complete();
            auto stats = source->stats();
            if (stats.verified_bytes != info.size) throw sr::Error("verified coverage does not match complete source size");
            source->complete();
            if (source->stats().requests != stats.requests) throw sr::Error("completed source repeated acquisition");
            std::cout << "{\"size\":" << info.size << ",\"verified_bytes\":" << stats.verified_bytes << ",\"fetched_bytes\":" << stats.fetched_bytes << "}\n";
        }
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}

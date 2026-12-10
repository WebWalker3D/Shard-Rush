// SPDX-License-Identifier: CPAL-1.0
// Qualified API: ggml-org/llama.cpp 758aae5ae0839f5fffb3aafc3bfa3c1da98269b0.
// Normal eager CPU loading through verified FILE reads; no token-time paging claim.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64
#include "llama.h"
#include "shardrush_stream.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

struct Source {
    std::unique_ptr<shardrush::StreamClient> client;
    off64_t pos = 0;
    off64_t size = 0;
    uint64_t read_calls = 0;
    uint64_t read_bytes = 0;
    uint64_t seek_calls = 0;
    std::string error;
    double first_verified = -1;
    std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
    double elapsed() const { return std::chrono::duration<double>(std::chrono::steady_clock::now()-started).count(); }
};

static ssize_t cookie_read(void * state, char * output, size_t length) {
    auto & src = *static_cast<Source *>(state);
    try {
        ++src.read_calls;
        if (src.pos < 0 || src.pos > src.size) { errno = EINVAL; return -1; }
        length = std::min<uint64_t>(length, uint64_t(src.size - src.pos));
        if (!length) return 0;
        auto verified = src.client->read_at(uint64_t(src.pos), length);
        if (verified.size() != length) throw std::runtime_error("inexact verified read");
        std::memcpy(output, verified.data(), length);
        src.pos += off64_t(length);
        src.read_bytes += length;
        if (src.first_verified < 0) src.first_verified = src.elapsed();
        return ssize_t(length);
    } catch (const std::exception & e) {
        // No C++ exception is allowed to cross a glibc C callback boundary.
        try { src.error = e.what(); } catch (...) {}
        errno = EIO; return -1;
    } catch (...) {
        errno = EIO; return -1;
    }
}

static int cookie_seek(void * state, off64_t * offset, int whence) {
    auto & src = *static_cast<Source *>(state);
    ++src.seek_calls;
    off64_t base;
    if (whence == SEEK_SET) base = 0;
    else if (whence == SEEK_CUR) base = src.pos;
    else if (whence == SEEK_END) base = src.size;
    else { errno = EINVAL; return -1; }
    if ((*offset < 0 && (*offset == INT64_MIN || base < -*offset))
        || (*offset >= 0 && *offset > src.size - base)) { errno = EINVAL; return -1; }
    src.pos = base + *offset;
    *offset = src.pos;
    return 0;
}

static int cookie_close(void *) { return 0; }
struct CloseFile {
    void operator()(FILE* file) const noexcept { if(file) std::fclose(file); }
};

struct LogitsFile {
    int fd;
    explicit LogitsFile(const char* path):fd(::open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600)) {
        if(fd<0)throw std::runtime_error("logits output exists or cannot be created");
    }
    ~LogitsFile(){::close(fd);}
    void write(const char* data,size_t size) {
        while(size){ssize_t n=::write(fd,data,size);if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::runtime_error("logits write failed");
            data+=n;size-=size_t(n);}
    }
};

static void print_stats(const shardrush::StreamStats& stats) {
    const char* names[]={"fetched_bytes","verified_bytes","reused_bytes","requests",
                         "prefetch_pending","prefetch_completed","demand_reads","complete"};
    std::cout<<'{';for(size_t i=0;i<stats.size();++i)std::cout<<(i?",":"")<<'"'<<names[i]<<"\":"<<stats[i];
    std::cout<<'}';
}

static std::string quoted(const std::string & s) {
    std::string result = "\"";
    for (unsigned char c : s) {
        if (c == '\\' || c == '"') { result += '\\'; result += char(c); }
        else if (c < 32) {
            char code[7];
            std::snprintf(code, sizeof(code), "\\u%04x", unsigned(c));
            result += code;
        } else result += char(c);
    }
    return result + '"';
}

static void batch_tokens(llama_batch_ext * batch,
                         const std::vector<llama_token> & ids, llama_pos first) {
    llama_batch_ext_clear(batch);
    for (size_t i = 0; i < ids.size(); ++i) {
        int32_t index = llama_batch_ext_add_token(batch, 0, ids[i]);
        const llama_pos pos = first + llama_pos(i);
        if (index < 0 || !llama_batch_ext_set_pos(batch, index, &pos))
            throw std::runtime_error("batch token failed");
    }
    if (!llama_batch_ext_set_output_logits(batch, int32_t(ids.size() - 1), true))
        throw std::runtime_error("batch output failed");
}

int main(int argc, char ** argv) {
    try {
        if (argc != 4) throw std::runtime_error("usage: llama_srp4 local MODEL LOGITS_FILE | stream SOCKET LOGITS_FILE");
        const std::string mode = argv[1];
        if (mode != "local" && mode != "stream") throw std::runtime_error("invalid mode");
        Source src;
        std::unique_ptr<FILE, CloseFile> stream;
        if (mode == "stream") {
            src.client=std::make_unique<shardrush::StreamClient>(argv[2]);
            if(src.client->info().size>INT64_MAX)throw std::runtime_error("model exceeds FILE offset range");
            src.size=off64_t(src.client->info().size);
            cookie_io_functions_t hooks{};
            hooks.read = cookie_read;
            hooks.seek = cookie_seek;
            hooks.close = cookie_close;
            stream.reset(fopencookie(&src, "r", hooks));
            if (!stream) throw std::runtime_error("fopencookie failed");
            if (::fileno(stream.get()) != -1) throw std::runtime_error("expected descriptor-free stream");
        }
        llama_backend_init();
        auto mp = llama_model_default_params();
        mp.n_gpu_layers = 0;
        mp.load_mode = LLAMA_LOAD_MODE_NONE;
        mp.lazy_mode = LLAMA_LAZY_MODE_OFF;
        mp.check_tensors = true;
        mp.use_extra_bufts = false;
        std::unique_ptr<llama_model, decltype(&llama_model_free)> model(
            mode == "stream" ? llama_model_load_from_file_ptr(stream.get(), mp)
                             : llama_model_load_from_file(argv[2], mp), llama_model_free);
        if (!model || !src.error.empty()) throw std::runtime_error("verified model load failed: " + src.error);
        const double load_seconds=src.elapsed();
        const llama_vocab * vocab = llama_model_get_vocab(model.get());
        const std::string prompt = "Once upon a time";
        const int count = -llama_tokenize(vocab, prompt.data(), int(prompt.size()), nullptr, 0, true, true);
        if (count <= 0) throw std::runtime_error("prompt size failed");
        std::vector<llama_token> prompt_ids(size_t(count), 0);
        if (llama_tokenize(vocab, prompt.data(), int(prompt.size()), prompt_ids.data(), count, true, true) != count)
            throw std::runtime_error("tokenization failed");
        auto cp = llama_context_default_params();
        cp.n_ctx = 128;
        cp.n_batch = 128;
        cp.n_ubatch = 128;
        cp.n_threads = 1;
        cp.n_threads_batch = 1;
        cp.offload_kqv = false;
        cp.op_offload = false;
        std::unique_ptr<llama_context, decltype(&llama_free)> ctx(
            llama_init_from_model(model.get(), cp), llama_free);
        if (!ctx) throw std::runtime_error("context init failed");
        std::unique_ptr<llama_batch_ext, decltype(&llama_batch_ext_free)> batch(
            llama_batch_ext_init(ctx.get()), llama_batch_ext_free);
        if (!batch) throw std::runtime_error("batch init failed");
        std::unique_ptr<llama_sampler, decltype(&llama_sampler_free)> sampler(
            llama_sampler_init_greedy(), llama_sampler_free);
        if (!sampler) throw std::runtime_error("sampler init failed");
        LogitsFile logits_file(argv[3]);
        batch_tokens(batch.get(), prompt_ids, 0);
        llama_pos next_pos = count;
        std::vector<llama_token> generated;
        std::string text;
        const int n_vocab = llama_vocab_n_tokens(vocab);
        double first_result_seconds=-1;
        shardrush::StreamStats first_stats{},complete_stats{};
        for (int i = 0; i < 16; ++i) {
            if (llama_process(ctx.get(), LLAMA_PROCESS_TYPE_DECODE, batch.get()))
                throw std::runtime_error("decode failed");
            const float * logits = llama_get_logits_ith(ctx.get(), -1);
            if (!logits) throw std::runtime_error("logits unavailable");
            logits_file.write(reinterpret_cast<const char *>(logits), n_vocab * sizeof(float));
            if(first_result_seconds<0) {
                first_result_seconds=src.elapsed();
                if(src.client)first_stats=src.client->stats();
            }
            llama_token token = llama_sampler_sample(sampler.get(), ctx.get(), -1);
            generated.push_back(token);
            if (llama_vocab_is_eog(vocab, token)) break;
            std::vector<char> piece(256);
            int n = llama_token_to_piece(vocab, token, piece.data(), int(piece.size()), 0, true);
            if (n < 0) {
                piece.resize(size_t(-n));
                n = llama_token_to_piece(vocab, token, piece.data(), int(piece.size()), 0, true);
            }
            if (n < 0) throw std::runtime_error("token conversion failed");
            text.append(piece.data(), size_t(n));
            batch_tokens(batch.get(), {token}, next_pos++);
        }
        double completion_seconds=-1;
        if(src.client){src.client->complete();completion_seconds=src.elapsed();complete_stats=src.client->stats();}
        std::cout << "{\"mode\":" << quoted(mode) << ",\"prompt\":" << quoted(prompt)
                  << ",\"prompt_tokens\":[";
        for (size_t i = 0; i < prompt_ids.size(); ++i)
            std::cout << (i ? "," : "") << prompt_ids[i];
        std::cout << "],\"generated_tokens\":[";
        for (size_t i = 0; i < generated.size(); ++i)
            std::cout << (i ? "," : "") << generated[i];
        std::cout << "],\"generated_text\":" << quoted(text)
                  << ",\"vocab_size\":" << n_vocab
                  << ",\"cookie_read_calls\":" << src.read_calls
                  << ",\"cookie_read_bytes\":" << src.read_bytes
                  << ",\"cookie_seek_calls\":" << src.seek_calls
                  << ",\"first_verified_range_seconds\":" << src.first_verified
                  << ",\"model_load_seconds\":" << load_seconds
                  << ",\"first_result_seconds\":" << first_result_seconds
                  << ",\"completion_seconds\":" << completion_seconds
                  << ",\"first_result_stats\":";
        print_stats(first_stats);std::cout<<",\"complete_stats\":";print_stats(complete_stats);
        if(src.client)std::cout<<",\"source_identity\":"<<quoted(src.client->info().identity)
                              <<",\"source_trust\":"<<quoted(src.client->info().trust);
        std::cout<<"}\n";
        return 0;
    } catch (const std::exception & e) {
        std::cerr << "llama_srp4: " << e.what() << '\n';
        return 1;
    }
}

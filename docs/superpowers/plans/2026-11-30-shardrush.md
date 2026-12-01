# ShardRush Implementation Plan

> **For agentic workers:** Use the supplied task interfaces and independent file ownership. Root integrates, verifies and reviews all components.

**Goal:** Deliver a working Linux SRP/1 sender/receiver and safe parallel public downloader with reproducible performance evidence.

**Architecture:** Native C++17 modules for authenticated framed TCP/TLS, custom peer scheduling and storage, and HTTP/HTTPS range transfer. Independent modules share only explicit headers; integration and black-box tests validate the shipped binary.

**Tech Stack:** C++17, Linux/POSIX, OpenSSL 3, libzstd, libcurl, Python standard library for integration/benchmark fixtures.

**Spec:** ../specs/2026-11-30-srp-design.md

## Global constraints
- Linux; no privileged installation or system tuning required.
- No silent integrity downgrade; TLS default; --plain explicitly selected.
- Bounded buffers and frame sizes; safe paths and no implicit overwrite.
- Durable commit is separate from shard acceptance.
- Any benchmark claims must match recorded results and their environment.

## Review focus
- Short reads, short writes, truncated or oversized records and invalid offsets.
- Resume after crashes, corrupted saved ranges and source changes.
- Same destination targeted twice, symlinks and path traversal.
- HTTP ignores ranges, changes ETag, truncates or lies about byte offsets.
- Slow or disconnected lane, rate limits and bounded retries.

## Tasks

### Task 1: Transport and CLI (root)
Files: src/transport.hpp, src/transport.cpp, src/main.cpp, Makefile.
Interfaces: transport.hpp; app.hpp exports peer_main/download_main/keygen_main.
- [x] Add framing/codec/crypto tests and observe missing implementation failure.
- [x] Implement safe positional I/O, TLS1.3/pinning, nonce authentication, framing and keygen.
- [x] Compile and run primitive tests; verify authentication and malformed frames.

### Task 2: Peer engine (transport agent)
Files: src/peer.cpp, docs/PROTOCOL.md, tests/peer_unit.cpp if useful.
Interfaces: app.hpp and transport.hpp, implementing peer_main.
- [x] Implement serve/send/receive with bounded slots and source/sink state.
- [x] Use dynamic contiguous work batches, pipeline window, adaptive lanes, per-shard digest trailers and compression sampling.
- [x] Implement revalidated resume and durable no-overwrite completion.
- [x] Document exact messages and execute peer-focused tests.

### Task 3: HTTP engine (download agent)
Files: src/download.cpp, tests/test_http.py, docs/HTTP.md.
Interface: download_main(const Args&).
- [x] Add local HTTP fixtures for ranges, ignored ranges, mutation and truncation.
- [x] Implement native libcurl requests, bounded adaptive range scheduling, validators, resume and conventional expected SHA-256.
- [x] Verify fixtures and document behavior and limits.

### Task 4: Integration, benchmark and release (root + independent test agent)
Files: tests/test_peer.py, benchmarks/run.py, README.md, docs/RESEARCH.md, docs/BENCHMARKS.md.
- [x] Exercise plain and TLS push/pull, compression, zero and partial chunks, auth failures, interrupts, resume and corruption.
- [x] Benchmark identical verified/durable configurations with multiple repetitions; report medians and ranges.
- [x] Independent protocol/storage review; address concrete failures.
- [x] Build native release; package source/binary/docs/tests and save complete deliverable.

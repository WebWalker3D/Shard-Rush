# Research and performance decisions

Research date: 2026-11-30. This document records engineering decisions, not
claims of superiority over every existing transfer product.

## What is new

SRP/1 is a new application wire protocol implemented by this repository.
It defines its own frames, transfer negotiation, data-lane binding, work
batches, SHA-256 trailers, resume negotiation, final manifest and durable
commit. Linux TCP supplies the underlying congestion-controlled byte streams.
TLS 1.3 and HMAC use OpenSSL; SRP/1 does not invent cryptographic primitives.
The HTTP adapter is a separate implementation for servers that only speak
HTTP(S).

## Keep enough useful work in flight

The bandwidth-delay product is bandwidth multiplied by round-trip time.
A 10 Gbit/s path with 80 ms RTT needs about 100 MB in flight to fill the
path. Application credits, socket windows, disk supply and verification
capacity must all support that pipeline. Adding connections cannot fix a
saturated destination disk. [ESnet's TCP background](https://fasterdata.es.net/host-tuning/background/)
explains the relationship and the interaction with socket-buffer limits.

SRP/1 uses persistent lanes and multiple shards per work batch. A shared
work queue lets fast lanes take more work; assigning a permanent quarter
of a file to each of four sockets would leave a long tail when one socket
is slow. Fixed stream counts permit reproducible experiments; automatic
mode evaluates verified progress and adjusts the active count.

## Why an application protocol over TCP

TCP provides an ordered, reliable byte stream; application messages and
verified completion are still our responsibility. [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html)
defines that separation. A new UDP transport would also need congestion
control, pacing, packetization, RTT/loss handling and path-MTU behavior.
[RFC 8085](https://www.rfc-editor.org/rfc/rfc8085.html) explicitly requires
congestion control for aggregate UDP traffic. A flood of packets without
those mechanisms would not establish faster reliable file delivery.

QUIC is a possible future backend through a mature library. Its independent
streams help isolate losses, but streams share a congestion context for a
path; they are not independent bandwidth allocations.
[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) and
[RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html) describe those rules.
Parallel TCP can take a larger share of a congested link, so the default
ceiling is intentionally bounded; no claim is made that more connections
always improve efficiency or fairness.

## Hash during transfer

A conventional whole-file prehash delays the first transmitted byte and
requires an extra full read of a large model or archive. SRP/1 hashes shards
as it sends them and supplies a SHA-256 trailer for each. The receiver hashes
the original bytes and validates the trailer before recording acceptance.
An ordered manifest hash then binds all shard hashes and geometry. It is
labeled `manifest_sha256`, never `SHA256(file)`.

OpenSSL's EVP implementation provides CPU-specific acceleration without
compiling the whole binary for the build machine's instruction set.
[OpenSSL digest API](https://docs.openssl.org/3.5/man3/EVP_DigestInit/).
For externally supplied conventional SHA-256 values, the HTTP adapter
performs a final full-file check and includes that cost in elapsed time.

## Why zero-copy is not an automatic win

`sendfile` avoids a user-space data copy, but those bytes are unavailable
to the same inline user-space hashing pass. A verified sendfile path would
need cached trusted hashes or an additional hashing read, and the source
must stay unchanged. Those costs have to be included in a fair comparison.
[Linux sendfile documentation](https://man7.org/linux/man-pages/man2/sendfile.2.html).

`MSG_ZEROCOPY` adds page-pinning and completion-lifetime bookkeeping. The
kernel documentation also warns that locally delivered TCP/UDP data takes
a deferred-copy path, so loopback cannot demonstrate its physical-NIC gain.
[Kernel zero-copy send documentation](https://docs.kernel.org/networking/msg_zerocopy.html).
This release uses the simpler verified buffered path; it does not claim to
have benchmarked special-NIC or io_uring zero-copy receive.

## Disk and crash behavior

Positional reads and writes allow lanes to operate without a shared file
cursor. Bounded shards avoid holding a whole file in memory. Allocation
precedes writing where supported, and completed pieces are written directly
to their destination offsets rather than reassembled from thousands of
separate shard files. [pread/pwrite semantics](https://man7.org/linux/man-pages/man2/pread.2.html).

Resume metadata is a hint until retained file ranges are rehashed. A bitmap
that reaches storage before its data is not proof of completion. Final
success requires synchronizing the destination and publishing it without
clobbering another file, followed by synchronizing its parent directory.
File `fsync` alone does not persist the directory entry.
[Linux fsync/fdatasync documentation](https://man7.org/linux/man-pages/man2/fsync.2.html).

Source files must remain unchanged during transfer. Stat checks detect
ordinary changes but cannot provide a coherent snapshot against a writer
deliberately changing content and restoring timestamps. Use a filesystem
snapshot or an immutable copy for live data.

## Compression is conditional

Zstandard can reduce wire traffic for text, logs and uncompressed data.
Quantized models, media and compressed archives may gain little. Automatic
mode samples a shard before selecting compression, and each DATA record
declares its encoding. Hashes always describe uncompressed original bytes.
The decoder bounds output by the negotiated shard geometry.
[Zstandard upstream](https://github.com/facebook/zstd).

## HTTP ranges are representation-sensitive

Parallel public downloads need actual range responses and stable content
identity. Servers may ignore Range and return a full 200 response. That body
must never be written at a requested nonzero offset. Exact Content-Range,
length, status and encoding checks prevent corrupt assembly. Strong ETags
and conditional requests protect object identity; a supplied cryptographic
digest supplies a final content check. Unsupported servers fall back to a
single stream. [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html).

libcurl's multi interface handles multiple live requests and connection
reuse. A request being complete does not mean it succeeded; completion
messages must be inspected individually.
[libcurl multi interface](https://curl.se/libcurl/c/libcurl-multi.html).
HTTP/2 multiplexing can put several requests on one connection. Request
count is not equivalent to TCP-connection count.
[libcurl multiplexing](https://everything.curl.dev/libcurl-http/multiplexing.html).

## What benchmarks can establish

The bundled harness compares equal integrity and durability contracts.
Fixture generation is outside transfer timing, and results report complete
elapsed time through COMMIT. Data is cached locally; loopback shares CPU,
memory and storage between both endpoints. Such results establish measured
implementation behavior here, not WAN speed or physical-NIC performance.

Real qualification needs two hosts, representative source/destination
storage, the intended RTT/loss conditions, and fair comparisons against
other tools with equivalent verification and flush semantics. The best
stream/chunk/window settings must be selected on that path.

## C++ and Rust

Both support native implementations of this design. Rust's safety model
can reduce classes of memory/concurrency bugs without a garbage collector;
neither language guarantees a faster implementation of this protocol.
This release uses C++17 with native Linux and library calls. The protocol
can be implemented independently in Rust.
[Rust project](https://rust-lang.org/) and
[Rust compiler code generation](https://rustc-dev-guide.rust-lang.org/backend/codegen.html).

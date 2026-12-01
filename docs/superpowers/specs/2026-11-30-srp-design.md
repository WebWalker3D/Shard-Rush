# ShardRush and SRP/1 design

## Intent
Build Linux software that sends and receives large files rapidly using a new, documented file-transfer wire protocol, with an HTTP/HTTPS range adapter for public downloads. The user's explicit priorities are research, speed, and an actual protocol implementation. Native C++17 is an implementation choice, not a requirement of the protocol. Rust is not assumed faster or slower.

## Approaches and decisions
Considered custom reliable UDP, QUIC through an existing engine, and custom application framing over TCP/TLS. Choose the latter for this release: mature kernel congestion control and native OpenSSL allow effort on scheduling, copies, hashing, resumability and durable completion. This is an original application protocol, not a new transport/congestion-control algorithm or a wrapper around an existing file-transfer program. The implementation is experimental until independently audited and tested on real two-host networks.

## Performance contract
No whole-file prehash on a fresh peer transfer. Positional I/O, bounded native buffers, concurrent lanes, dynamic shared work queue, batched/pipelined shards, SHA-256 trailers, adaptive Zstandard compression, and explicit durable completion. Expose fixed lanes as well as an automatic controller so performance is reproducible and tunable. Defaults are measured starting values, not universal optima. Keep Linux TCP autotuning unless user explicitly selects congestion control. Do not disable verification for faster benchmark numbers. Public HTTP uses libcurl for standards/TLS and application-owned range scheduling.

## Wire and trust
32-byte header: magic SRP1 (4), version 1 (u8), type (u8), flags (u16), request/shard id (u64), file offset (u64), payload length (u64), all multibyte integers big endian. Type 1 CHALLENGE, 2 AUTH, 3 AUTH_OK, 4 ERROR are transport-owned. Peer messages use types >=10 and are documented by the peer module. Maximum payload 64 MiB + 1024. Never serialize a native struct. Reject oversized, malformed or unsupported frames before allocating.

TLS 1.3 is default. Authenticate server with a supplied SHA-256 certificate fingerprint or a trusted CA and hostname. Authenticate possession of a shared random token through fresh nonces and HMAC-SHA256 on every connection. Explicit --plain is for trusted networks only; its challenge authenticates token possession but does not encrypt or protect payloads from active tampering. Tokens come from --token-file or SHARDRUSH_TOKEN. Keygen generates private certificate/key/token locally.

## Peer behavior
serve accepts uploads to a dedicated directory and serves leaf filenames for pulls; send pushes a file; receive pulls one file. Directory traversal, symlink output targets, conflicting uploads and accidental overwrite must be rejected. Connections and negotiated sizes are bounded. Partial files are hidden from final names. Stream failures are retryable from saved verified shards. Resume must rehash local retained extents and compare current source digests before skipping them. Files must remain unchanged while transferred; before/after stat checks detect ordinary mutation but are not snapshots.

Fresh shards are hashed during their transfer and checked before ACK. ACK means verified received bytes, not durable bytes. A separate ordered, domain-separated manifest SHA-256 binds the geometry and ordered shard digests; it must not be called a conventional whole-file SHA-256. Final COMMIT requires every shard verified, file data synchronized, no-overwrite atomic publication and parent-directory sync.

## HTTP behavior
Probe range support with an actual GET. Parallel ranges require a stable validator or an expected cryptographic digest. Enforce exact Content-Range, size, response status and body length. Disable transparent content decoding. Never place a full 200 response at a nonzero offset. Use a single stream when a server cannot safely support sharding. Persist resume identity and per-piece hashes; revalidate locally before reuse. Do not mix mirrors without trusted content identity. TLS verification stays enabled.

## Scope and evidence
CLI, native executable, source, protocol specification, build/install instructions, adversarial integration tests and reproducible benchmarks are deliverables. GUI, directory synchronization, NAT rendezvous, UDP congestion control and special-NIC io_uring zero-copy receive are not part of this release. Local loopback benchmarks measure this environment and cannot establish universal WAN superiority. Report full elapsed time through durable completion, logical/wire bytes, actual lanes, checksums and cache conditions.

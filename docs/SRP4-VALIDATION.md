# SRP/4 0.5.0 qualification

This is a qualification candidate. Native transfer, KAIRO interoperability and
the local consumer checks below have executed. The complete Unix-socket suite,
real-carrier model inference, final review fixes and exact-head hosted checks
remain merge gates. Their results will replace this candidate status before merge.

## Executed local evidence

| Gate | Observed result | Scope |
| --- | --- | --- |
| Original main baseline | 71 Python tests and transport suite passed | Existing SRP/1–3, HTTP and QUIC behavior. |
| Native implementation | 96 Python tests and 24 transport/hash/auth checks passed, 57.942 s | Original 71 tests plus 25 native SRP/4 cases. |
| Native review fixes | 27 native tests and 24 transport checks passed, 6.714 s | Pre-allocation raw error bound and absolute close deadline, alongside all native cases. |
| KAIRO implementation | 101 Python tests and C++ transport/parser checks passed, 70.773 s | Original 71 plus 30 KAIRO cases; real pinned Go executable supplied, zero skips. |
| Combined candidate | Warning-free clean-worktree build; 140 Python tests passed, 75.582 s | All locally permitted tests, real Go enabled; 15 named-Unix tests reserved for normal Linux CI. |
| SDK, GGUF and NumPy | 14 in-process tests passed | Exact types/ranges, malformed framing/layouts, all eight experts reachable, eager MoE parity. |
| Pretrained local adapter | 16 tokens and all 32,768 raw-logit bytes match the local baseline | Exact pinned CPU runtime/model; actual bridge path is still a hosted gate. |
| Package candidate | SHA-256, safe extraction, executable version, required source/SDK/examples/scripts/tests/notices passed | Final archive is rebuilt after review fixes and final evidence. |

The local environment denies named AF_UNIX socket creation. Automatic approval
review rejected sandbox escalation, so the tests were not bypassed or changed to
skip on that environment. The normal `make test` still contains all mandatory
Unix/consumer cases. GitHub's Ubuntu Linux workflow runs that suite and the pinned
CPU consumer qualification.

## Integrity and liveness cases

Native tests independently implement wire authentication and Merkle calculations.
The startup barrier test denies every prefix read yet returns the requested final
17 bytes with one demand; subsequent completion hits the barrier and fails. This
establishes demand-driven delivery before a complete manifest scan.

Other cases include full 64 MiB DATA, empty/odd/tail catalogs, altered OPEN fields,
descriptor tampering, session replay, authenticated corrupt/short data, wrong final
seals, descriptor rewriting after cache eviction, source mutation, corrupt saved
data, incompatible generations, atomic no-overwrite races, durability failures,
partial-reader closure and protocol-version restrictions. A raw fatal error above
4 KiB is rejected from its header before allocation.

KAIRO tests include exact-byte pinning, UTF-8/integer/schema limits, repeated pack
identities, cross-file and cross-pack blocks, selection dependencies, safe link
resolution, expired tickets, mirror retries, TLS checks, redirects, wrong ranges,
truncation, excess response bytes, corrupted cache repair, retained-file rehash,
source poisoning, no-overwrite and post-publication durability diagnostics.

## External dependency pins

- KAIRO source reference: `28a03b90908962489c8b529b482865faecabd604`.
- Unchanged KAIRO v0.1.0 Linux amd64 executable SHA-256:
  `cf61262134f92d7f8b0012374a11908a6b584bf35a38e548aa98752339378975`.
- llama.cpp: `758aae5ae0839f5fffb3aafc3bfa3c1da98269b0`.
- stories260K model revision: `96f460f9c1e2ca43d0adc1c682b832525a2c0ea3`.
- Model SHA-256: `270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d`.
- Local pretrained raw-logit baseline SHA-256:
  `d0543a35743e5b53c4d32aa03bd893c4e2982f2b5fdb874a56f54eea9abe54e3`.

The upstream Go program generates its own temporary fixtures and serves them over
HTTP/TLS. It also verifies the C++ receiver's published tree. Signed-query fixture
tests are separate from actual Go interoperability and are not S3 service tests.

## Reproduce

```bash
make -j2
KAIRO_TRANSFER_BIN=/path/to/hash-verified/kairo-transfer make test
bash scripts/prepare_llama_qualification.sh ./llama-qualification
python3 scripts/qualify_consumers.py --binary ./build/shardrush \
  --llama-bin ./llama-qualification/llama-srp4 \
  --model ./llama-qualification/stories260K.gguf \
  --output ./consumer-qualification.json --work-dir ./consumer-qualification-work
python3 scripts/package.py
```

The hosted workflow installs NumPy and prepares the pinned actual KAIRO executable
explicitly. Its model-consumer job compares local, native and KAIRO-backed CPU
tokens and raw logits, and captures actual block requests for early MoE inference.
The machine-readable summary is in
[`benchmarks/srp4-qualification.json`](../benchmarks/srp4-qualification.json).

No local-loopback result is a WAN throughput result. The native initial profile
is one TCP connection and one demand, and the KAIRO adapter uses strict HTTP/1.1
connections. The pretrained consumer uses eager weight loading; production remote
expert paging, expXa integration and live Kairo state changes are outside this
qualification.

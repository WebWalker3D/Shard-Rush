# SRP/4 0.5.0 qualification

SRP/4 native transfers, unchanged KAIRO/1 interoperability, the private reader
bridge, early MoE inference, and pretrained llama.cpp loading have executed
successfully. The qualified implementation is commit
[`d50b24d2`](https://github.com/WebWalker3D/Shard-Rush/commit/d50b24d2bc9786ca46c1effe34feb2fc7aa1c3a1).
Both jobs passed in its
[push run](https://github.com/WebWalker3D/Shard-Rush/actions/runs/48571486981)
and [PR run](https://github.com/WebWalker3D/Shard-Rush/actions/runs/48571504254).
Every subsequent PR revision, including this evidence update, runs the same
workflow before merge. See [PR #2 checks](https://github.com/WebWalker3D/Shard-Rush/pull/2/checks)
for the final merged revision's checks.

## Executed gates

| Gate | Observed result | Scope |
| --- | --- | --- |
| Complete hosted Linux suite | 163 Python tests: 162 passed, one capability skip; 84.377 s | Ubuntu 24.04, OpenSSL 3.0.13, Python 3.12.3, NumPy and actual pinned KAIRO Go executable. All Unix bridge and carrier tests ran. |
| C++ checks | 24 transport/hash/auth checks and strict JSON tests passed | Same hosted build; no compiler or resource warnings. |
| Hosted QUIC gap | Current local binary passed the skipped QUIC push/pull/revision test in 0.845 s | OpenSSL 3.5.10. Ubuntu's OpenSSL 3.0 build lacks QUIC, so the existing capability skip is expected. |
| Native review regressions | 27 native tests and 24 transport checks passed locally; native cases also passed in hosted suite | Includes error allocation limits, immutable descriptors, source changes, full seals and absolute close deadlines. |
| KAIRO review regressions | 33 focused tests passed in 20.011 s with actual Go, zero skips; also passed in hosted suite | Includes selected-link scope, bounded root expansion and exact symlink timestamps. |
| Early inference | Both actual carriers returned eager-identical MoE logits after fetching 15.35% of the model | Network request traces establish that real unselected expert tensors remained unfetched. |
| Pretrained inference | Local, native and KAIRO loading produced identical 16 token IDs and 32,768 raw-logit bytes | Pinned CPU llama.cpp and the actual pretrained stories260K model. This adapter loads weights eagerly. |
| Packaging | Versioned 0.5.0 archive and SHA256SUMS produced by hosted CI; final 99-file package safely extracted locally | Required files compared byte-for-byte, extracted executable version checked, and embedded evidence digest verified. Binary, sources, tests, SDKs, examples, scripts, evidence and notices included. |

The local execution environment denies named AF_UNIX creation. Its escalation
request was rejected, so ordinary hosted Linux executed the complete unchanged
suite. No Unix test was changed to skip because of that local restriction. The
only hosted skip was the existing OpenSSL capability check described above.

## Early inference measured over actual carriers

The deterministic eight-expert MoE contains 2,135,392 bytes. All eight experts can
be reached by valid inputs, and each contains real projection weights. With
input token 2, both carriers fetched five 64 KiB blocks, totaling **327,680 bytes
(15.35%)**, before producing the same answer and logits as eager execution.
Thirteen expert tensors were entirely untouched, including both tensors of
expert 7, which another valid input selects. The fixture is an inference harness,
not a pretrained language model.

| Carrier | First verified range | First result from session start | Full verification from session start | Bytes at first result |
| --- | ---: | ---: | ---: | ---: |
| Native SRP/4 | 0.280 s | 0.780 s | 4.460 s | 327,680 / 2,135,392 |
| KAIRO/1 | 0.017 s | 0.026 s | 0.039 s | 327,680 / 2,135,392 |

These are one CPU loopback qualification run, not a WAN comparison or a universal
startup ratio. The session clock includes fixture origin/bridge startup after
the eager reference is computed. Full verification is explicitly requested after
the first inference result. Native and HTTP fixtures have different protocol
overheads, so these timings do not establish a transport ranking.

Corrupting the selected expert's backing block prevented any answer over either
carrier. Complete verification then fetched and verified every byte in the valid
cases. The full report includes actual native DATA and HTTP range observations,
tensor offsets, source identities, coverage, numerical results and timestamps:
[`benchmarks/srp4-consumer-ci.json`](../benchmarks/srp4-consumer-ci.json).

## Pretrained llama.cpp result

The verified-read adapter loads the real 1,185,376-byte `stories260K.gguf` through
`llama_model_load_from_file_ptr`. It generated 16 tokens from `Once upon a time`.
The local file, native SRP/4 and KAIRO/1 runs produced identical token IDs and
bit-identical 32,768-byte raw logits:

```text
d0543a35743e5b53c4d32aa03bd893c4e2982f2b5fdb874a56f54eea9abe54e3
```

All model bytes had been fetched before the pretrained first result. This is
evidence of real model loading and inference through the verified reader; it
does not establish token-time remote expert paging. Early incomplete-model
inference is established separately by the MoE harness above.

The uploaded artifact contains the raw local, native and KAIRO logits and their
logs. Both carrier raw-logit files were independently read and their lengths and
SHA-256 digests checked after download. The artifact ZIP's digest is
`ddbcfde536eabb7e3a3014a6efa31538cd6433e13f85aec4e9319b3297a38d26`;
[download its evidence](https://github.com/WebWalker3D/Shard-Rush/actions/runs/48571486981/artifacts/16417697299).
The committed summary also records the report digest and executable hashes.

## Integrity and liveness cases

Native tests independently implement wire authentication and Merkle calculations.
The startup barrier test denies every prefix read yet returns the requested final
13 bytes, fetching and verifying the final 17-byte chunk with one demand;
subsequent completion hits the barrier and fails. This establishes delivery before
a complete manifest scan.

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
Intermediate directory links cannot expand unrelated siblings; tests also prove
an unrelated exclusive pack remains unfetched. Root-target selection is bounded,
and successful-but-ignored or rounded symlink timestamp updates prevent publication.

Bridge tests cover private socket ownership, queue bounds, demand priority,
prefetch coalescing, exact verified reads, source corruption, disconnection and
shutdown. A slow client that keeps making output progress cannot extend terminal
shutdown beyond its absolute deadline. Truncated replies fail closed in the SDK.
The Python file wrapper explicitly rejects writes with `io.UnsupportedOperation`.

## External dependency pins

- KAIRO source reference: `28a03b90908962489c8b529b482865faecabd604`.
- Unchanged KAIRO v0.1.0 Linux amd64 executable SHA-256:
  `cf61262134f92d7f8b0012374a11908a6b584bf35a38e548aa98752339378975`.
- llama.cpp: `758aae5ae0839f5fffb3aafc3bfa3c1da98269b0`.
- stories260K model revision: `96f460f9c1e2ca43d0adc1c682b832525a2c0ea3`.
- Model SHA-256: `270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d`.

The actual Go program generates temporary fixtures and serves them over HTTP/TLS.
It also verifies the C++ receiver's published tree. Signed-query fixture tests are
separate from actual Go interoperability and are not S3 service tests. KAIRO/1
continues to require its complete pinned manifest; native SRP/4 supplies the
progressive manifest path without changing the KAIRO format.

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
explicitly. The machine-readable summary is
[`benchmarks/srp4-qualification.json`](../benchmarks/srp4-qualification.json).

The initial native profile uses one TCP connection and one outstanding demand;
the KAIRO adapter uses strict HTTP/1.1 connections. Historical SRP/2 WAN results
are not SRP/4 results. Production remote expert paging, expXa integration, GPU
performance and live Kairo state changes are outside this qualification.

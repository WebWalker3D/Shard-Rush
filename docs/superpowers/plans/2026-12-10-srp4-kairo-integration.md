# SRP/4 with KAIRO/1 Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship an opt-in SRP/4 transfer and verified content reader with unchanged KAIRO/1 repository support and executable model-streaming consumers.

**Architecture:** Preserve the legacy transfer engine; add a distinct progressive native protocol and a carrier-independent verified positional reader. KAIRO/1 maps trusted snapshot ranges into that reader. A private local bridge schedules consumer demand ahead of background reads and supports a Python GGUF consumer and a tested small MoE inference harness.

**Tech Stack:** C++17, existing OpenSSL/libcurl/libzstd, Python standard library; NumPy for the isolated inference demonstration. Linux filesystem and Unix sockets.

**Spec:** `docs/SRP4.md`

## Global Constraints

- SRP/1, SRP/2, SRP/3 wire formats, journals, auto-client selection and completion meanings remain unchanged. SRP/4 is explicitly selected. No error-driven downgrade.
- KAIRO/1 manifests, packs, tickets and exact-byte SHA-256 pins remain unchanged.
- No production Kairo model, runtime, database, memory, weights or infrastructure is changed. No paid compute is needed for qualification.
- `read_verified` returns exactly the requested bytes or throws. No missing region can appear as zero-filled content.
- A request is at most 8 MiB; the SDK splits larger reads. Backing verification units may be up to 64 MiB.
- Source implementations bound resident block payload to 128 MiB (plus one incoming block and one returned request), with separate documented metadata limits.
- Complete publication requires final integrity verification, durable data and no-replace atomic publication. Partial readiness is a distinct state.
- Source identity and trust are explicit: native origin-authorized generations and independently pinned KAIRO manifests are different contracts.
- Never print bearer tokens or presigned query strings.
- Unsupported options and formats fail explicitly; reported concurrency and performance must match actual behavior.

## Review Focus

- An authenticated but contradictory later descriptor must never replace a range already exposed to a consumer (Task 1 wire tests).
- A selected file can share a verification block with unselected files and must recover safely after corruption/restart (Task 2 boundary-block test).
- Repeated pack hashes are distinct logical extents and safe symlink chains must resolve before later parent traversals (Task 2 parser/interop tests).
- A stalled remote read must not let a consumer receive sparse-file zeros, leak a secret in errors, or make shutdown unbounded (Task 3 bridge tests).
- A claimed early inference result must leave real expert weights unfetched and match the eager model computation (Task 3 inference evidence).

---

### Task 1: Native progressive SRP/4 and common verified reader

**Files:**
- Create: `src/verified_source.hpp`, `src/srp4.hpp`, `src/srp4.cpp`, `tests/test_srp4.py`.
- Modify: `src/peer.cpp`, `src/transport.hpp`, `src/main.cpp`, `Makefile`, `tests/test_transport.cpp`, `docs/SRP4.md` (wire details).
- Additional focused private SRP/4 source files are allowed if the implementation exceeds a single understandable module; list them in the report and Makefile.

**Interfaces:**
- Produces the exact `SourceInfo`, `SourceStats`, `VerifiedSource`, and `open_peer_source(const Options&)` interface in the spec.
- Native routing functions in `src/srp4.hpp`: `int client(const std::string&,const Options&,double)` and `void serve(Channel&,int,const Options&,const Frame&,double)` in `sr::v4`.
- `constexpr uint8_t Open = 50`; record the exact remaining frame assignments and authentication layout in the wire section before testing.
- `Channel::use_v4()` selects numeric version 4. OPEN4 remains version 1, all subsequent application frames version 4.
- Existing auto server receives Open4 through its one-shot ownership branch and dispatches to `v4::serve`; original raw server options must be preserved for this handler. Explicit `--protocol 4` client routes before legacy lane preconnections.

- [ ] **Step 1: Add independent native tests before implementation.** Cover TLS push/pull, empty/odd/tail files; explicit old-server rejection; native partial read through the source API; descriptor/seal authentication vectors; demanded last chunk arriving before an unrelated source prefix is hashed; descriptor tamper/rewrite; resumed corrupted chunk; matching retained chunks reused only after source validation; source change; no-overwrite and one-shot success/failure. Start with the smallest black-box push/pull test failing because version 4 is unavailable, then expand each failure class with its implementation.
- [ ] **Step 2: Run the focused initial test and record its expected unsupported-protocol failure.** Command: `python3 -m unittest discover -s tests -p 'test_srp4.py' -v`.
- [ ] **Step 3: Implement the common reader and distinct native protocol.** Use bounded receiver demands and immediate immutable descriptors, fresh-session-bound authentication, stable source generation with source-change checks, ordered final SRP/4 Merkle seal, distinct recovery state and guarded full publication. Reuse existing encoding/hash/TLS helpers and recipes where useful without mutating legacy formats. Single-stream initial SRP/4 is acceptable only with explicit documented limits and truthful option validation/metrics. Support source reads without whole-object completion. Cache hints are verified, never trusted blindly.
- [ ] **Step 4: Run focused tests, then `make -j4 test` once the implementation is stable.** Existing 71 Python tests plus transport checks must remain passing. Report exact counts and any environment-specific skip.
- [ ] **Step 5: Commit the native engine and tests.** Summary plus bullets, with no claims of KAIRO or runtime completion yet. Write a full implementation/test/self-review report in the assigned report file.

### Task 2: Strict KAIRO/1 source, retrieval and artifact publication

**Files:**
- Create: `src/kairo.hpp`, `src/kairo.cpp`, `src/strict_json.hpp`, `src/strict_json.cpp`, `tests/test_kairo.py`, `tests/kairo_support.py`.
- Modify: `src/main.cpp`, `Makefile`, `docs/SRP4.md` (KAIRO CLI and acceptance details).
- Additional focused KAIRO implementation files are allowed with corresponding build/report updates.

**Interfaces:**
- Consumes `sr::v4::VerifiedSource`, `SourceInfo`, `SourceStats`, and bounds from Task 1.
- Produces `std::unique_ptr<VerifiedSource> sr::v4::open_kairo_source(const Options&)` and `int sr::kairo_main(const Args&)`.
- Commands: `shardrush kairo inspect`, `kairo read --entry PATH --offset N --length N --output FILE`, `kairo pull --dest DIR [--select PATH]` with source/pin/ticket/cache options specified in the spec.
- `strict_json.hpp` exposes a bounded strict JSON value/parser sufficient for both KAIRO and Task 3 typed local messages; require exact integer handling and reject duplicate decoded keys/invalid UTF-8.

- [ ] **Step 1: Add independent fixtures/tests before implementation.** Build valid exact-byte KAIRO manifests with cross-file/cross-pack boundaries, repeated packs, empty files/directories and symlink chains. Initial `kairo inspect` must fail as an unknown command.
- [ ] **Step 2: Implement strict manifest/ticket validation and source acquisition.** Follow unmodified KAIRO source at pinned commit `28a03b90908962489c8b529b482865faecabd604`; preserve geometry and whole-block verification before slices. Enforce authenticated pins, no redirects, exact ranged-response framing, safe TLS/HTTP policy, expiry, bounded mirror retries and secret-free errors. Parse metadata under bounded limits; document any deliberately stricter treatment of missing hand-authored fields.
- [ ] **Step 3: Implement bounded reusable block cache and inspect/read/pull commands.** Freshly verify disk cache data, retain or refetch whole boundary blocks, and implement selected dependency closure and complete-tree publication distinctly. File readiness requires its own full SHA-256. Protect local paths, lock destination, synchronize and refuse overwrite; do not expose sparse partial outputs as complete models.
- [ ] **Step 4: Add adversarial tests and upstream interoperability.** Reject wrong pin, duplicate/aliased/unknown keys, malformed UTF-8, overflows, gaps/overlaps, escaping links, stale ticket, redirect, wrong range/length/encoding, truncation and corrupt blocks. Test correct retained block reuse and corruption repair. Use the actual unchanged upstream `kairo-transfer` pack/serve binary when available via `KAIRO_TRANSFER_BIN`; report a skip explicitly if unavailable. Do not call Python fixtures actual Go interoperability.
- [ ] **Step 5: Run focused KAIRO tests and `make -j4 test`; commit and report.** Evidence must distinguish local HTTP/TLS testing from live S3 behavior.

### Task 3: Persistent stream bridge, GGUF SDK and inference consumers

**Files:**
- Create: `src/stream.hpp`, `src/stream.cpp`, `sdk/python/shardrush_stream.py`, `examples/stream_moe.py`, `examples/llama_srp4.cpp`, `tests/test_stream.py`, `tests/test_gguf.py`.
- Modify: `src/main.cpp`, `Makefile`, `docs/SRP4.md` (bridge wire/API specification), `scripts/package.py` (include SDK/examples).

**Interfaces:**
- Consumes both `VerifiedSource` factories and strict JSON parser. Produces `int sr::stream_main(const Args&)`.
- Command: `shardrush stream --source peer|kairo --socket PATH` plus the corresponding source options; `--entry` chooses a KAIRO regular file or resolved file symlink.
- Python `StreamClient(socket_path)` offers `info()`, `read_at(offset,length)`, `prefetch(offset,length)`, `stats()`, `complete()`, `close()` and context management. Read-only file wrapper supports read/seek/tell. No shell execution.
- `GGUFIndex(reader)` validates and exposes tensor metadata and exact byte ranges. Required minimum is single-file little-endian GGUF v3 F32/F16; unsupported layouts fail explicitly.
- Pin the local bridge version and bounded wire frame layout in docs before writing client tests. Use info/read/prefetch/stats/complete/close operations only. Single active local client, owner-only Unix socket and parent directory, bounded command lengths and 8 MiB data requests.

- [ ] **Step 1: Write failing bridge/read/priority tests.** Exercise partial reads returning exact verified bytes, bounds, client disconnect, cancellation/shutdown during slow source reads, duplicate prefetch, demand before background work and explicit source errors. Never write unverified bytes to the client.
- [ ] **Step 2: Implement the bridge and SDK.** Serialize source operations with a bounded priority queue; interrupt background work at verification-unit boundaries. Bound cached payload and pending work, keep buffers valid through transmission, and reject attempts to overwrite unsafe socket paths. Preserve source identity across requests.
- [ ] **Step 3: Implement GGUF indexing and a deterministic small MoE consumer.** Independently construct a valid F32 fixture with real router/expert tensors. Compare eager and streamed logits, prove a real unselected expert remains unavailable at inference completion, and require selected-expert corruption to prevent an answer. Record first result timing and fetched coverage. Make NumPy-dependent demonstration tests explicit optional tests when NumPy is unavailable; execute them in this environment.
- [ ] **Step 4: Add a real llama.cpp consumer and qualify it when dependencies are obtainable.** Prefer a glibc `fopencookie` read/seek bridge into the normal `llama_model_load_from_file_ptr` with mmap/direct I/O disabled, retaining the verified source until model teardown. Pin the upstream API revision and build instructions. Run a tiny pretrained GGUF through local and stream-backed CPU loading and compare deterministic tokens/logits. This demonstrates real model loading and inference but must not be presented as token-time remote-expert support. If an external dependency truly blocks execution, record exact evidence and keep unsupported claims out of the release.
- [ ] **Step 5: Run focused bridge/SDK/GGUF/inference tests, then the whole suite; commit and report.** Report small-MoE early inference, real llama loading parity and unqualified expXa integration separately.

### Task 4: Release qualification, upgrade documentation and packaging

**Files:**
- Modify: `README.md`, `src/main.cpp`, `scripts/package.py`, `.github/workflows/ci.yml`, `THIRD_PARTY.md`, `docs/SRP4.md`.
- Create: `docs/SRP4-VALIDATION.md`, `docs/KAIRO1-INTEGRATION.md`, `docs/MODEL-STREAMING.md`, `benchmarks/srp4-qualification.json`.

**Interfaces:**
- Consumes all implemented CLI/API contracts and test reports; produces version `0.5.0` package and precise upgrade/runtime documentation.

- [ ] **Step 1: Review native, KAIRO and runtime contracts against the spec.** Add a focused regression for any material uncovered failure mode; do not repeat completed tests without a code change or concrete gate.
- [ ] **Step 2: Run full clean build/test and package qualification.** Include existing protocols, OpenSSL 3.0 hosted build, KAIRO upstream interop, local TLS range tests, early verified reads, stream/inference parity and interruption. Record actual counts and timings in the validation report; verify extracted package includes the binary, source, SDK, examples and notices.
- [ ] **Step 3: Update version, README, package filenames and CI artifacts consistently.** Preserve old release workflow's exact v0.4.0 guard; do not accidentally republish/retag SRP/3. Document commands, options, resource bounds, trust modes, supported model layouts, compatibility fallback and known runtime/throughput limits.
- [ ] **Step 4: Commit documentation/evidence and request whole-branch review.** Resolve material findings, push a feature branch and create a PR. Run hosted checks on the final head. Earlier session authorization to merge built Shard Rush work remains applicable; merge only the tested final head after all gates pass. No production deployment.

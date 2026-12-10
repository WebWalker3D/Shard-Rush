# SRP/4: progressive verified content and KAIRO/1 integration

This document is the implementation contract for Shard Rush 0.5.0. It describes
new work; qualification results belong in the validation report, not this spec.

## Outcome

SRP/4 starts native transfers without a complete content manifest, makes verified
byte ranges available through an explicit reader, and consumes unchanged KAIRO/1
repositories. A consumer can prioritize the bytes it needs before background
completion. Complete file or directory publication remains a separate event.

The release must include usable native send/receive, KAIRO inspect/pull/read,
a persistent consumer bridge, a Python SDK, a GGUF tensor index, and an executable
small MoE inference demonstration. A real llama.cpp consumer is qualified when
the required source and tiny test model are available. The release must not
claim production expXa support or a measured WAN speedup without that evidence.

## Compatibility and boundaries

- SRP/1, SRP/2, SRP/3 wire formats, journals, auto-client selection and completion
  meanings remain unchanged. SRP/4 is explicitly selected. No error-driven downgrade.
- Existing auto servers accept OPEN4. Restricted protocol servers reject it.
- OPEN4 uses the existing authenticated SRP1 bootstrap envelope; subsequent frames
  use SRP4/version 4. The existing TLS ALPN token is authentication negotiation,
  not evidence of application protocol support.
- Initial native SRP/4 uses TCP and receiver-directed bounded requests. Actual
  concurrency is reported; unsupported options are rejected rather than ignored.
- KAIRO/1 manifests, packs, tickets and exact-byte SHA-256 pins remain unchanged.
- QL integration uses the carrier-independent reader contract. This release does
  not silently change QSH6, QLF5, QLC5, tools/1 or any Quantum Leap repository.
- No production Kairo model, runtime, database, memory, weights or infrastructure
  is changed. No paid compute is needed for qualification.

## Progressive native source

Assign an immutable source generation and fixed geometry on open. Read/hash chunks
on demand, including out of order. Emit the first bounded descriptor immediately;
never require the whole source scan or a full descriptor page first. Hash the same
buffer that is encoded and sent. A repeated chunk descriptor must remain identical.
Use SHA-256 with explicit domains and canonical binary geometry. Native descriptors,
offers and final seals must be authenticated, including in the explicit trusted
network plain transport if that option is supported. Bind the authenticated
exchange to fresh session nonces to prevent response replay into another operation.

A generation identifies the source, not an independently approved content hash.
Source stat stamps detect ordinary changes; the operator still supplies a quiescent
file or snapshot. Check the opened file's identity/size/mtime/ctime during reads and
at seal. A contradictory descriptor or changed source aborts the generation.

The final seal commits the complete canonical chunk catalog and geometry, using a
distinct SRP/4 domain. Partial reads do not assert a whole-object seal. Full native
publication requires all chunks, matching final seal, durable file data, atomic
no-replace publication and directory synchronization. Report post-publication
durability failures distinctly. Preserve SRP/3 behavior on old commands.

Native recovery uses a new sidecar format/namespace bound to generation and
geometry. Saved local bytes and bits are hints. Rehash retained bytes and compare
against current authenticated descriptors before reuse; prioritize requested
ranges rather than forcing an upfront resume scan. Do not deserialize transport
keys or counters as resume state. Integrity, authentication, protocol and disk
errors are fatal; retries are bounded and only for recoverable transport failures.

### Initial native wire profile

The initial profile has one TCP connection, one outstanding receiver demand,
literal blocks, and no automatic reconnect. Rerunning a failed bulk command
revalidates its retained chunks. Explicit clients accept `--streams 1`,
`--max-streams 1`, `--window 1`, `--compression off`, and `--transport tcp`;
these are the SRP/4 defaults. Other values, basis reconstruction, and irrelevant
source options are rejected. An auto server's stream/window caps are ceilings
for its legacy protocols; SRP/4 still reports one connection and one demand.
Blocks are 4 KiB through 64 MiB; catalogs contain at most 1,048,576 chunks.
Catalog and cache metadata are bounded by 40 MiB per source or reader, separately
from the 128 MiB reader payload cache. No whole-source hash is needed on open.
An explicitly configured server `--chunk-size` is its maximum accepted SRP/4
block size; an unspecified native server cap is 64 MiB. Client geometry is
accepted exactly or rejected. The reader's optional disk cache retains whole
blocks as demand arrives; this profile does not evict disk cache files.

All integers below are unsigned big-endian; `str` is u32 byte length followed by
bytes. Strings naming a remote file are visible safe leaf names of 1..180 bytes.
`H` is SHA-256 and `MAC` is HMAC-SHA-256. Domain strings include their final NUL.
Existing bootstrap authentication and TLS ALPN are unchanged. Application types:

| Type | Name | Body (excluding authenticated envelope) |
| --- | --- | --- |
| 50 | OPEN4 | u8 mode (1 push, 2 pull), str name, u64 block size, 32-byte client nonce; push additionally u64 size and 32-byte generation; then OPEN tag |
| 51 | OFFER4 | 32-byte server nonce, 32-byte generation, u64 size, u64 block size, u64 count |
| 52 | DEMAND4 | empty; header id is chunk index and offset is chunk offset |
| 53 | DESCRIPTOR4 | generation, u64 size, u64 block size, u64 count, u64 index, u64 offset, u64 length, 32-byte chunk digest |
| 54 | DECISION4 | u8 fetch (0 means authenticated descriptor and local bytes matched, 1 requests data) |
| 55 | DATA4 | exact chunk bytes, with the same header id/offset as its demand |
| 56 | SEAL_REQUEST4 | empty; all catalog entries must have been demanded |
| 57 | SEAL4 | generation, u64 size, u64 block size, u64 count, 32-byte Merkle seal |
| 58 | RECEIPT4 | 32-byte seal, u64 fetched bytes, u64 verified bytes, u64 reused bytes, u64 requests; full publication acknowledgment |
| 59 | RECEIPT_ACK4 | empty; acknowledges receipt and closes a bulk operation |
| 60 | CLOSE4 | empty; ends a reader session without asserting publication |
| 61 | CLOSE_ACK4 | empty; acknowledges reader closure |

OPEN4 alone has the SRP1/version 1 envelope. Its tag is
`MAC(token, "SRP/4 open\0" || exact_open_body_without_tag)`.
It covers every requested operation field, including filename and geometry.
The 32-byte session key is
`MAC(token, "SRP/4 session\0" || client_nonce || server_nonce || H(open_body))`.
Each subsequent application frame uses SRP4/version 4 and payload
`u64 sequence || body || 32-byte tag`. Sequences start at zero independently
in each direction, include OFFER4, and may not repeat or skip. The tag covers
`"SRP/4 frame\0" || u8 direction || u64 sequence || u8 type || u32 flags ||
u64 id || u64 offset || u64 body_length || body`, where direction is 1 for
client-to-server and 2 for server-to-client. Flags must be zero. OFFER4 is
verified using its server nonce and the client's *original* OPEN body before
any offer field is trusted. Header id/offset are zero except for types 52..55.
An error type 4 may terminate a connection without a MAC; it can never authorize
data, continuation, retry, or publication. There is no fallback on rejection.

Chunk digest is `H("SRP/4 chunk\0" || u64 length || exact_chunk_bytes)`.
The first descriptor follows one demanded chunk read/hash immediately; the
origin retains that exact buffer until DECISION4 and sends it without rereading.
An immutable descriptor is generation plus fixed geometry, index, offset, length
and chunk digest. Repeating a descriptor with different contents is fatal.
Leaf i is `H("SRP/4 leaf\0" || u64 i || u64 offset || u64 length || digest)`.
Parents are `H("SRP/4 node\0" || left || right)`; duplicate the last child at
each odd level. An empty catalog root is `H("SRP/4 empty\0")`. The seal is
`H("SRP/4 merkle seal\0" || u64 size || u64 block_size || u64 count || root)`.
SEAL4's authenticated body also binds the generation. Partial reads never claim
this seal, and a reader's `complete()` verifies it without publishing a file.

Generation is `MAC(token, "SRP/4 generation\0" || u64 device || u64 inode ||
u64 size || u64 mtime_seconds || u64 mtime_nanoseconds || u64 ctime_seconds ||
u64 ctime_nanoseconds || u64 block_size)`. It is stable for an unchanged opened
file and origin credential. It is an origin-authorized stat generation, not an
independently pinned whole-content identity. Check all these stat fields before
and after demanded reads, after the receiver's decision, and when sealing.

Bulk recovery uses `.NAME.srp4.part`, `.NAME.srp4.state`, and `.NAME.srp4.lock`.
State has a 64-byte header (`SRP4ST01`, generation, size, block size, count), then
one fixed 33-byte hint record per chunk (valid byte and digest). It contains no
session key, nonce, or counter. Recovery reads only demanded hint records and
rehashes local bytes against freshly authenticated descriptors. An incompatible
generation/geometry is rejected with its partial preserved. Reader disk caches
store whole chunks under a private generation namespace and also rehash on use.

Metrics report actual one-connection concurrency, fetched literal payload,
unique verified source coverage, accepted local reuse, and demand count.
`wire_bytes` counts OPEN4 and subsequent application frame headers/payloads in
both directions, excluding TLS/bootstrap/TCP overhead. There are zero live
retries in this profile. A durability error after the no-replace link identifies
that the destination was published but its durability or cleanup failed.

Independent fixed vectors (hex SHA-256/HMAC-SHA-256 results):

| Input | Result |
| --- | --- |
| Chunk bytes `abc` | `e9174d6e752b30201e6794b99a35f640aae3adf4f90e5375c34b06f5af4cb5c6` |
| Seal: size 8195, block 4096; chunks `a` repeated 4096, `b` repeated 4096, `ccc` | `1d786d16b798f6a21866d26e88a11b6efcb3fb0d896a8329eaf92c17ef8ea737` |
| OPEN tag: ASCII token `0123456789abcdef0123456789abcdef`, body bytes 0..63 | `b678c67584a95d08605d67cae63340671e201b304e54a8bca7713d26adaaf103` |
| Frame tag: key bytes 0..31, direction 2, sequence 0, type 53, flags 0, id 7, offset 28672, body bytes 0..111 | `58158f815672272154bdc9721cd87f455bd63141661736788fe6a0939e81a7c5` |

## Common reader API

The public C++ interface lives in `src/verified_source.hpp`, namespace `sr::v4`:

```cpp
struct SourceInfo {
    uint64_t size = 0;
    uint64_t block_size = 0;
    std::string identity;
    std::string trust;
};
struct SourceStats {
    uint64_t fetched_bytes = 0;
    uint64_t verified_bytes = 0;
    uint64_t reused_bytes = 0;
    uint64_t requests = 0;
};
class VerifiedSource {
public:
    virtual ~VerifiedSource() = default;
    virtual SourceInfo info() const = 0;
    virtual Bytes read_verified(uint64_t offset, size_t length) = 0;
    virtual void complete() = 0;
    virtual SourceStats stats() const = 0;
};
std::unique_ptr<VerifiedSource> open_peer_source(const Options& options);
std::unique_ptr<VerifiedSource> open_kairo_source(const Options& options);
```

`read_verified` returns exactly the requested bytes or throws. No missing region
can appear as zero-filled content. Check bounds without overflow. A request is at
most 8 MiB; the SDK splits larger reads. Backing verification units may be up to
64 MiB. Returned buffers are independent immutable snapshots from the consumer's
perspective. The caller serializes source operations; the bridge owns scheduling.
Source implementations bound resident block payload to 128 MiB (plus one incoming
block and one returned request), with separate documented metadata limits.

`complete()` acquires/verifies the remaining source and its final integrity
contract; it does not publish a destination path. It may perform additional reads
when bounded caching cannot retain everything. Stats count unique verified source
coverage separately from actual fetched bytes and requests. Source identity and
trust are explicit: native origin-authorized generations and independently pinned
KAIRO manifests are different contracts.

Peer options use `host`, `name`, `port`, `token-file`, `pin`/`ca`, `plain`, `timeout`,
`chunk-size`, and optional `cache`. KAIRO options use `manifest-sha256`, exactly one
of `base-url`/`ticket`, optional local `manifest`, optional `token-file` in direct
mode, `ca`, `timeout`, `allow-http`, `cache`, and `entry` for a single logical file.
Factories reject irrelevant/unsupported options at their command boundary.

## KAIRO/1 source

The independently supplied lowercase manifest pin authenticates exact received
JSON bytes before parsing. Match official generated manifests and ticket schema;
reject duplicate decoded keys, unknown/noncanonical keys, invalid UTF-8, unsafe
paths and links, unsupported geometry, gaps/overlaps, arithmetic overflow and
resource limit violations. Record any intentional stricter handling of malformed
or hand-authored manifests. Repeated pack digests at different tape offsets are
valid. Resolve symlinks component by component before later `..` components.

Map file-relative ranges to the logical tape and whole backing KAIRO verification
blocks. Verify each complete block against the pinned manifest before exposing
any slice. A block may cross file boundaries; partial selected-file data alone
cannot establish a complete block's validity on restart. Cache whole blocks or
refetch them. Rehash disk cache content before use; credentials and URL rotation
do not alter content identity.

HTTPS uses certificate/hostname verification, no redirects, identity encoding,
strict lengths and exact 206/Content-Range/Content-Length. Ticket GET URLs do not
imply HEAD permission. Allow plain HTTP only for literal loopback/localhost or an
explicit option. Never print bearer tokens or presigned query strings. Ticket
digest must match the independently supplied pin; ticket expiry and source lists
are validated; retries/mirror rotation are bounded.

`shardrush kairo inspect` reports trusted snapshot inventory. `kairo read --entry
PATH --offset N --length N --output FILE` emits only verified requested bytes.
`kairo pull --dest DIR [--select PATH]` materializes a complete snapshot or explicit
selected artifact closure with necessary parent directories and safe link targets.
Selection is reported distinctly from complete-snapshot publication. Hash every
selected regular file against its pinned file digest before atomic no-replace
directory publication. Preserve required modes/mtimes, exclude unsafe filesystem
objects, and retain incomplete private staging for recovery. The final path is
never an ordinary sparse partial model. Full snapshot compatibility includes
empty files/directories, internal symlinks and files crossing packs/blocks.

### KAIRO command and reader details

The following commands are implemented in native C++, using libcurl and OpenSSL.
The KAIRO command results are JSON; `--json` is accepted explicitly as well.

```sh
shardrush kairo inspect --base-url https://repository.example \
  --manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --token-file bearer.txt

shardrush kairo read --base-url https://repository.example \
  --manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --token-file bearer.txt \
  --entry models/model.gguf --offset 0 --length 65536 --output verified-header.bin

shardrush kairo pull --ticket access-ticket.json \
  --manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --cache private-block-cache \
  --dest ready-model --select models/model.gguf

shardrush kairo pull --base-url https://repository.example \
  --manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --token-file bearer.txt \
  --cache private-block-cache --dest complete-snapshot
```

`--manifest FILE` supplies local exact manifest bytes while keeping the same
independent pin and source URL/ticket requirements. Direct URLs append
`/manifests/<pin>.json` and `/packs/<hash>.pack`; a direct base cannot contain a
query. A ticket supplies its exact GET URLs, including query capabilities, and
cannot be combined with `--base-url` or `--token-file`. `--ca FILE` adds the
explicit CA, `--timeout` is an integer from 1 through 3600 seconds (default 60),
and `--allow-http` permits a deliberately chosen plain HTTP origin outside
literal loopback/localhost. Source options that do not apply to a command are
rejected. Source URLs, tokens and response body text are excluded from errors.

The `--entry` reader option can name a regular file or a safely resolving file
symlink, including a symlink directory component. Missing targets, directory
targets, and traversal through a regular file are rejected. Read offsets are
relative to the resolved file, and the CLI reports both the requested and
resolved names. A source without `entry` represents the entire logical tape.
The bounded source identity contains the manifest pin and, for file sources, a
domain-separated SHA-256 over length-prefixed requested/resolved names. It does
not embed potentially long paths in the common reader's identity field.

A read request is at most 8 MiB, including requests that span many small backing
blocks. Each complete backing block is verified first. A one-byte request can
therefore fetch up to 64 MiB. `verified_bytes` counts the unique intersection of
verified blocks with this logical source, `fetched_bytes` counts HTTP response
body bytes actually received (including metadata and unsuccessful attempts),
`requests` counts HTTP attempts, and `reused_bytes` counts complete block bytes
served from the in-memory or rehashed disk cache, including repeat accesses.
These are different quantities and need not equal the number of returned bytes.
`complete()` validates every required file digest, and additionally every pack
digest for a tape source. A fatal read or completion error makes that source
unusable; reopening requires a new explicit source operation.

The cache directory is created with mode 0700 or must already be owner-only.
It stores mode-0600 whole blocks named by digest and length. Disk hits must be
regular, singly linked, owned by the caller, and rehashed before reuse; corrupt
content is discarded and refetched. Content eligibility does not depend on URLs
or credentials. Resident block payload is capped at 128 MiB, plus one incoming
block and one returned request. Metadata has independent bounds: 64 MiB input,
depth 16, 4096-byte decoded strings, 128-byte keys, one million array/object
items, conservative 512 MiB JSON allocation accounting, 256 MiB typed-manifest
accounting, and 64 MiB symlink-memo accounting. Resolution also has a global
16-million-component work limit and a 256-link active-chain limit.

The parser requires all fields emitted by the unchanged upstream Go encoder.
Compared with some hand-written documents accepted by Go struct zero values,
missing fields and null arrays are rejected. Integers cannot use decimal-point
or exponent syntax; unpaired Unicode surrogate escapes are rejected. The
explicit metadata allocation budgets may reject extreme synthetic documents
before the format's count ceilings. Generated upstream empty snapshots use
empty arrays and are supported.

HTTP uses a single HTTP/1.1 request per connection with `Connection: close`.
The receiver checks the declared length itself while reading through EOF, which
also detects bytes appended after `Content-Length`. This favors strict framing
over connection reuse; it is not a throughput claim. Ranges require exact 206,
Content-Range and Content-Length; metadata GETs require known length. Redirects,
transfer encodings, content encodings other than identity, and contradictory
framing are fatal. Only recoverable transport failures retry, at most three
attempts total, rotating ticket sources. A ticket never requires HEAD access.

Publication uses a destination lock and an owner-only staging tree anchored by
directory descriptors. It refuses existing destinations, symlink path components,
hard-linked staging files and unexpected objects. A selected nested file adds
its parents without selecting its siblings; selected directories include their
subtrees; selected links include their safe target closure. Selected dangling
links cannot be declared ready, while full snapshots may preserve safe dangling
links. Linux symlink permissions retain their platform-defined mode; symlink
mtime and every regular-file/directory mode and mtime are preserved.

Every selected regular file must pass its own full SHA-256 and disk readback
before readiness. Full pulls also verify pack hashes incrementally across file
boundaries. Failed work stays in private staging, and retained complete files
are rehashed on recovery. The `.kairo-receipt.json` records `selected-artifact`
or `complete-snapshot` scope. Files, metadata and directories are synchronized
before Linux `renameat2(RENAME_NOREPLACE)` publishes the tree; both rename parents
are then synchronized. A synchronization failure after rename reports that the
tree was published and its durability is uncertain. A range output has the same
no-replace and durability behavior and is labeled `verified-range`, without
claiming full-file or full-snapshot readiness.

## Consumer bridge and GGUF

`shardrush stream --source peer|kairo --socket PATH ...` serves a private Unix
socket and a single active local client. The socket and parent path are owner-only;
do not replace arbitrary existing objects. The protocol has bounded typed requests
for info/read/prefetch/stats/complete/close, a versioned handshake, and explicit
errors. The SDK must not invoke a shell or expose source credentials in errors.

Demand reads run ahead of background prefetch between bounded verification units.
The bridge serializes source access, coalesces duplicate work, and gives cancellation
and shutdown bounded behavior. Cached bytes remain pinned while copied to a client.
No HTTP endpoint, arbitrary pathname open, execution command or writable model API.

### Local bridge wire version 1

The bridge lifetime is one consumer session: a clean `close`, client EOF, SIGINT
or SIGTERM cancels pending work and exits. The socket is removed only when it is
still the inode created by this process. A second simultaneous connection is
closed without a handshake. The selected source is opened once and keeps the
same identity throughout the session. Source credentials never enter local wire
responses. Errors use fixed public messages, not upstream exception strings.

Both sides first send eight bytes `53 52 42 31 00 01 00 00` (ASCII `SRB1`, big-endian
version 1, two zero reserved bytes); the client sends first. Invalid handshakes
close the session. Every later frame starts with this 40-byte big-endian header:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | `SRB1` magic |
| 4 | 2 | version, exactly 1 |
| 6 | 1 | operation: info=1, read=2, prefetch=3, stats=4, complete=5, close=6 |
| 7 | 1 | status; requests use 0; responses use the status table below |
| 8 | 8 | request ID, nonzero and strictly increasing within a session |
| 16 | 8 | offset; nonzero permitted only for read/prefetch |
| 24 | 8 | length; nonzero permitted only for read/prefetch |
| 32 | 4 | payload byte count; every request has zero payload |
| 36 | 4 | reserved, exactly zero |

Responses echo the operation, ID, offset and length. Success is status 0. Errors
are status 1 (malformed request), 2 (out of range), 3 (source verification or I/O
failure), 4 (queue capacity), 5 (cancelled), or 6 (internal failure), with at most
256 bytes of fixed UTF-8 text. Source failure is fatal to the session. A read
response contains exactly `length` verified bytes (zero-length reads are valid).
Read lengths are at most 8 MiB. Check `offset <= size` and `length <= size-offset`
before any arithmetic or source work. Other successful responses are:

| Operation | Payload |
|---|---|
| info | `size:u64`, `block_size:u64`, `identity_bytes:u32`, `trust_bytes:u32`, then the two UTF-8 strings, at most 4096 bytes each |
| prefetch | `newly_queued_probes:u64`; acknowledgement does not assert completion |
| stats | eight u64 fields: fetched_bytes, verified_bytes, reused_bytes, requests, prefetch_pending, prefetch_completed, demand_reads, complete (0 or 1) |
| complete | empty; source `complete()` has succeeded |
| close | empty; queued operations are cancelled and the bridge exits |

The parent directory must be a real directory owned by the effective user with
no group/other permissions. A missing immediate parent may be created with mode
0700; ancestors are not created. The socket is mode 0600. Existing filesystem
objects at the socket path are never removed or replaced. The directory is held
open, binding and removal are relative to that pinned directory, and peer UID is
checked with `SO_PEERCRED` on Linux.

At most 32 commands and 256 deduplicated prefetch probes are queued. The bridge
rejects an entire prefetch request if its new probes exceed remaining capacity.
Probes occur at the requested start, every `block_size` bytes thereafter, and the
last requested byte. This also covers a KAIRO file beginning inside a tape block.
Each probe reads one byte, so background work acquires at most one verification
unit before checking the demand queue again. An already active probe may finish;
every queued demand operation runs before the next probe. Repeated pending probes
and the active probe are coalesced. The source owns its bounded block cache; the
bridge does not maintain an unbounded second data cache.

Only one source operation is active. It runs in a dedicated child process; the
socket owner remains responsive to EOF, close and signals and terminates that
worker on cancellation. `complete` can perform the source's whole-object checks;
it is an explicit foreground operation, not background prefetch. Cancellation
does not assert completion. An idle normal `close` gives the worker 1.5 seconds
to destroy its source and send the carrier's clean close, then terminates it if
necessary. A close during active I/O, EOF or signal aborts the worker promptly.
A close request also starts an absolute two-second termination deadline covering
source destruction and the flushing of both an earlier response and the close
acknowledgement. Fatal terminal errors use the same two-second flush bound. Neither
successful write progress nor completion of the source close extends this deadline.
At expiry the connection closes and the owned socket is removed, even if this leaves
an earlier response or the close acknowledgement incomplete. The read API therefore
reports a disconnected/incomplete response rather than exposing a partial read.
A background source error is returned on the next command (with at most five
seconds of grace for that command); no unsolicited data frame is sent.
The owner polls at most every 50 ms, bounds partial
handshakes/headers and nonterminal idle response writes to five seconds, and reaps its
worker. No process or thread is detached. Resident bridge response payload is
bounded to one 8 MiB frame in addition to source API/cache limits. Queued requests
contain headers only. A verified response stays owned until transmission ends.

The Python module `sdk/python/shardrush_stream.py` implements this protocol without
subprocess or shell calls. `StreamClient(path)` provides `info`, positional
`read_at`, `prefetch`, `stats`, `complete`, `close`, and context management.
`read_at` splits larger reads into 8 MiB requests. `client.open()` returns a
read-only seek/read/tell wrapper; closing a wrapper does not close its client.
Clients serialize requests with a lock, validate every response before allocating
its payload, and raise `SourceError` for failed source verification/I/O.

The Python SDK provides file-like positional reads and an explicit GGUF v3 tensor
directory. Bound all counts/metadata and calculate tensor sizes using audited type
layouts; reject unknown encodings rather than infer size from the next offset.
Single-file little-endian F32/F16 is the required minimum. Quantized support must
be explicit and tested. A tiny MoE fixture contains genuine unused expert tensors;
inference must match a fully loaded reference while some expert payload remains
unfetched. Do not manufacture the result by padding a dense model with irrelevant
bytes. Label this as an inference harness, not a production LLM speed benchmark.

### SDK and model consumer usage

The Python SDK has no mandatory third-party dependencies. Start a bridge with a
new private session directory, using the same source options as the public reader:

```sh
mkdir -m 700 stream-session
shardrush stream --source peer --socket "$PWD/stream-session/model.sock" \
  --host 127.0.0.1 --port 8737 --name model.gguf --plain \
  --token-file token.txt --chunk-size 64KiB
```

The `--plain` example is an explicit trusted loopback deployment. Remote peer
connections use `--pin` or `--ca`. A KAIRO consumer selects `--source kairo`, an
independently obtained `--manifest-sha256`, `--base-url` or `--ticket`, and
`--entry model.gguf`. Credentials stay in the source process, not in the SDK.
In another process, with `sdk/python` on `PYTHONPATH`:

```python
from shardrush_stream import StreamClient, GGUFIndex

with StreamClient("stream-session/model.sock") as client:
    print(client.info())  # immutable size, geometry, identity and trust
    index = GGUFIndex(client)
    tensor = index.tensors["router.weight"]
    weights = index.read_tensor(tensor.name)  # exact verified tensor bytes
    print(client.stats())
    # client.complete() is optional and explicitly acquires the whole source.
```

`GGUFIndex` accepts either a positional reader (`info` and `read_at`) or an ordinary
binary seek/read/tell file. It preserves an ordinary file's position. Tensor
`shape` follows GGUF dimension order (innermost first); NumPy reshapes using
`tensor.shape[::-1]` and the explicit little-endian `tensor.dtype`. Directory
construction reads metadata; tensor payload is acquired by `read_tensor`.

| GGUF limit or rule | Version 1 SDK behavior |
|---|---|
| Format | `GGUF`, little endian, version exactly 3, single file |
| Tensor encodings | F32 (type 0, 4 bytes/element), F16 (type 1, 2 bytes/element); others rejected |
| Counts | At most 65,536 tensors and 65,536 metadata entries |
| Directory bytes | At most 32 MiB consumed while parsing |
| Strings | At most 1 MiB per value; at most 1024 bytes per key/tensor name; strict UTF-8 |
| Arrays | At most 1,048,576 total items; scalar/string arrays supported, nested arrays rejected |
| Shape | 1–4 dimensions, each positive; multiplication checked against uint64 overflow |
| Alignment | Power of two up to 1 MiB, default 32; `general.alignment` must have UINT32 type |
| Tensor ranges | Exact byte sizes checked against the file, with alignment and overlap checks |
| Duplicate names | Duplicate decoded keys or tensor names rejected |
| Split metadata | Nontrivial split count/index or inconsistent split tensor count rejected |

The deterministic `examples/stream_moe.py` fixture has 19 F32 tensors: embeddings,
a router, output projection, and eight actual up/down projection experts. Its
128-dimensional input and 256-dimensional expert hidden layers use real NumPy
matrix products and ReLU. Input token 2 selects expert 0; input token 3 selects
expert 7. The fixture records eight distinct valid input tokens and tests that
each of the eight experts wins for its designated token. Only normal 32-byte GGUF
alignment padding is added. Run `python3 examples/stream_moe.py fixture tiny.gguf`
to create a new file, then `python3 examples/stream_moe.py infer SOCKET --reference
tiny.gguf` against a bridge. The reference loads every tensor; the streamed path
loads shared tensors and the selected expert. NumPy is optional in the package,
but the NumPy tests must execute in the release qualification environment.

`examples/llama_srp4.cpp` is pinned to upstream llama.cpp commit
`758aae5ae0839f5fffb3aafc3bfa3c1da98269b0`. Build it against that revision's CPU
libraries without modifying the runtime:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Isdk/cpp \
  -I "$LLAMA_SOURCE/include" -I "$LLAMA_SOURCE/ggml/include" \
  examples/llama_srp4.cpp -L "$LLAMA_BUILD/bin" \
  -Wl,-rpath,"$LLAMA_BUILD/bin" -lllama -lggml -lggml-base -pthread \
  -o build/llama_srp4
build/llama_srp4 local stories260K.gguf local-logits.bin
build/llama_srp4 stream stream-session/model.sock stream-logits.bin
```

The adapter calls the normal `llama_model_load_from_file_ptr` through glibc
`fopencookie` (`fileno == -1`). Read callbacks obtain exact verified bridge bytes;
exceptions stay inside the callbacks, set `errno`, and save a loader error.
The bridge and `FILE` remain alive until after model destruction. Settings are
CPU only, `LLAMA_LOAD_MODE_NONE`, `LLAMA_LAZY_MODE_OFF`, tensor checking enabled,
extra buffer types disabled, context/batch 128, one thread and greedy sampling.
This pinned API uses `llama_batch_ext` and `llama_process`. Logits output uses
exclusive creation and is never silently overwritten.

The qualification model is the actual pretrained `stories260K.gguf`, 1,185,376
bytes, SHA-256 `270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d`.
`scripts/qualify_consumers.py --binary build/shardrush --llama-bin build/llama_srp4
--model stories260K.gguf --output consumer-evidence.json` starts actual native TCP
and KAIRO HTTP origins, bridges and consumers on loopback. It compares local,
peer and KAIRO token IDs and every raw logit byte. It also records source hashes,
coverage, observed network ranges, first result/full completion timings and
selected-expert corruption rejection for both MoE carriers. Native DATA ranges
are observed by a transparent relay; KAIRO block ranges are observed by its HTTP
fixture. Those observations must show that genuine expert 7 tensors were wholly
unfetched when the MoE answer was produced.

The llama loader eagerly acquires weights before generation. Its successful
qualification establishes real pretrained model loading and inference through
the verified reader. It does not establish token-time expert paging, production
expXa support, GPU behavior, or WAN performance. The separate tiny-MoE test
establishes early inference with real unselected expert tensors unavailable.

## Validation and release

Keep existing tests passing. Add independent wire/hash vectors, manifest liveness,
out-of-order demand, source change, corruption, malformed data, no-overwrite,
partial-read nonpublication, resume/revalidation, and one-shot server tests.
KAIRO tests must include the actual unmodified upstream pack/server when its
verified binary is available, alongside adversarial HTTP/JSON fixtures.

Measure first verified range, first inference result, bytes fetched at that point,
full completion, request count and retries. Record precisely which runtime,
model, carrier, cache and hardware were used. Do not describe loopback as WAN.
Version/package documentation is updated only after implementation and verification.

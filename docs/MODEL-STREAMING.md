# Model streaming with SRP/4

SRP/4 provides verified, positional access to a model while its remaining bytes
are still remote. A runtime can request the tensors it needs, prefetch upcoming
ranges, and begin work once those dependencies are available. A missing range
blocks or fails; it never reads as zero-filled model data.

There are two separate consumer examples in this release:

| Consumer | What it exercises | Meaning of its result |
| --- | --- | --- |
| Deterministic eight-expert NumPy MoE | Real embedding, router, expert projection and output tensors, with all eight experts reachable | An inference result can match eager execution while a usable unselected expert remains entirely unfetched. |
| Pinned llama.cpp and pretrained stories260K GGUF | Normal model loading through verified file callbacks, followed by CPU generation | A real inference engine can load through the bridge and reproduce the local model's token IDs and raw logits. This adapter loads the required weights eagerly. |

The machine-readable qualification report and exact executed results are linked
from [SRP4-VALIDATION.md](SRP4-VALIDATION.md). The tiny MoE is an inference harness,
not a trained production language model or a throughput benchmark. The llama.cpp
adapter does not implement token-time remote expert paging.

## Data flow

```mermaid
flowchart TD
    A["Native SRP/4 source"] --> C["Verify requested blocks"]
    B["Pinned KAIRO/1 snapshot"] --> C
    C --> D["Private reader bridge"]
    D --> E["Runtime tensor requests"]
    E --> F["Execute available dependencies"]
    C --> G["Full verification and publication"]
```

The bridge is a read-only interface. Its `complete()` operation verifies the
whole selected source; it does not create a destination file. Ordinary native
`receive` and KAIRO `pull` commands handle complete file/snapshot publication.
Partial model availability and published-file completion remain distinct states.

## Start a native peer bridge

Start an authenticated Shard Rush server on the source machine as described in
[README.md](../README.md). On the consuming machine:

```bash
mkdir -m 700 ./model-session
shardrush stream --source peer --socket ./model-session/model.sock \
  --host SERVER_IP --name model.gguf --port 8737 \
  --token-file ./shared-token.txt --pin SERVER_FINGERPRINT \
  --chunk-size 64KiB --cache ./verified-model-cache
```

The bridge remains running for one local client. The socket and its parent must
be private to the current user; an existing socket path is not overwritten.
Client disconnect or close ends this bridge process. Start a new bridge for a new
session. An optional disk cache retains whole verified blocks for revalidation.

Small chunks reduce unnecessary fetching for sparse tensor requests, at the cost
of more descriptors and network round trips. Larger chunks amortize those costs
but can fetch weights that the runtime does not yet need. The initial native
profile has one TCP connection and one outstanding source demand. Choose chunk
size using the intended model's tensor layout and network path.

## Start a KAIRO model bridge

```bash
mkdir -m 700 ./kairo-model-session
shardrush stream --source kairo --socket ./kairo-model-session/model.sock \
  --base-url https://MODEL_ORIGIN \
  --manifest-sha256 TRUSTED_MANIFEST_SHA256 \
  --entry models/model.gguf --cache ./verified-model-cache
```

The model entry can be a regular file or a safe symlink resolving to one. Use
`--ticket FILE` in place of `--base-url` for a KAIRO ticket. Authentication, TLS,
whole-block verification and cache behavior follow
[KAIRO1-INTEGRATION.md](KAIRO1-INTEGRATION.md).

Native source identities are origin-authorized generations. KAIRO identities
are tied to an independently pinned manifest. The bridge returns both `identity`
and `trust`, so a consumer can distinguish these contracts.

## Python SDK

Set `PYTHONPATH` to the package's `sdk/python` directory. The SDK uses only the
standard library and never invokes a shell or a command-line transfer per read.

```python
from shardrush_stream import StreamClient, GGUFIndex

with StreamClient("./model-session/model.sock") as model:
    print(model.info())
    header = model.read_at(0, 4)
    assert header == b"GGUF"

    index = GGUFIndex(model)
    first_name = next(iter(index.tensors))
    tensor = index.tensors[first_name]
    model.prefetch(tensor.offset, tensor.nbytes)
    weights = index.read_tensor(first_name)
    print(first_name, tensor.shape, len(weights))
    print(model.stats())

    # Optional: verify all remaining content before closing the session.
    model.complete()
```

`StreamClient` provides `info`, `read_at`, `prefetch`, `stats`, `complete` and
`close`, plus context management. `model.open()` returns a read-only file-like
view with `read`, `readinto`, `seek` and `tell`. Closing the view leaves its owning
client open. SDK reads larger than 8 MiB are split into bounded bridge requests;
the returned Python object still needs memory for the caller's requested bytes.

The bridge serializes source operations. Demand requests run ahead of background
prefetch between bounded source reads. Pending commands and prefetch probes are
bounded, repeated queued work is coalesced, and shutdown supervises the source
worker separately so an outstanding network read cannot indefinitely trap the
local interface. The exact local wire format and bounds are in
[SRP4.md](SRP4.md).

### GGUF support

The SDK's tensor index supports **single-file, little-endian GGUF version 3 with
F32 or F16 tensors**. It validates names, metadata types, alignment, dimensions,
exact tensor byte lengths, file bounds and tensor overlap. It rejects unknown
quantized encodings and split models explicitly. It does not estimate a tensor's
length from the next tensor's offset.

GGUF dimensions are stored with the innermost dimension first. `TensorInfo.shape`
preserves that order; a NumPy consumer uses `shape[::-1]` when reshaping.
`read_tensor` returns the exact tensor byte range. The source may fetch additional
bytes to verify complete backing blocks.

The separate llama.cpp adapter uses the runtime's normal GGUF loader instead of
the Python tensor index. Only the pinned runtime and model combination in the
qualification report is claimed as tested.

## Reproduce the early-inference harness

NumPy is required for this example. Create the deterministic GGUF without
overwriting any existing file:

```bash
python3 examples/stream_moe.py fixture ./tiny-moe.gguf
```

Serve that file through native SRP/4 or package it in a KAIRO repository. Start a
bridge with 64 KiB native chunks, or use a KAIRO fixture with 64 KiB blocks, then:

```bash
python3 examples/stream_moe.py infer ./model-session/model.sock \
  --reference ./tiny-moe.gguf --token 2
```

The example runs the router and selected expert, produces logits, and compares
them with an eager reference that loaded every expert. The designated token 2
selects expert 0; token 3 selects expert 7. Other designated inputs exercise the
remaining experts. All expert tensors perform real projection operations when
selected; unused payload is not inert padding.

The automated carrier qualification records actual native DATA requests and HTTP
range requests to prove that the unselected expert's payload was never fetched.
It also corrupts a selected backing block and requires inference to fail before
returning an answer. A separate complete operation fetches the remaining source
and validates its final integrity contract.

The harness's `first_result_seconds` starts inside the connected consumer before
GGUF indexing. Treat it as a local consumer measurement, not an end-to-end WAN
startup comparison. First-result coverage and completion coverage are reported
separately.

## Build and qualify the real llama.cpp consumer

The example is pinned to llama.cpp commit
[`758aae5ae0839f5fffb3aafc3bfa3c1da98269b0`](https://github.com/ggml-org/llama.cpp/tree/758aae5ae0839f5fffb3aafc3bfa3c1da98269b0).
The optional preparation script downloads that revision and the pretrained
[`stories260K.gguf`](https://huggingface.co/ggml-org/models-moved/resolve/96f460f9c1e2ca43d0adc1c682b832525a2c0ea3/tinyllamas/stories260K.gguf)
at its pinned model revision, verifies the model's SHA-256, builds CPU libraries,
and compiles the adapter. Normal `make` does none of these downloads.

```bash
# Additional build tools: cmake, ninja, git, curl; NumPy for qualification.
bash scripts/prepare_llama_qualification.sh ./llama-qualification

python3 scripts/qualify_consumers.py \
  --binary ./build/shardrush \
  --llama-bin ./llama-qualification/llama-srp4 \
  --model ./llama-qualification/stories260K.gguf \
  --output ./consumer-qualification.json \
  --work-dir ./consumer-qualification-work
```

The model is 1,185,376 bytes, with SHA-256
`270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d`.
Qualification compares local, native-peer and KAIRO-backed runs using the same
model, prompt, CPU settings and greedy generation. It compares token IDs and
every raw logit byte; it records dependency and executable hashes in its evidence.

The adapter uses glibc `fopencookie` with `llama_model_load_from_file_ptr`,
`LLAMA_LOAD_MODE_NONE`, `LLAMA_LAZY_MODE_OFF`, CPU execution and one inference
thread. The file callbacks route reads through the verified bridge and preserve
the reader until model teardown. Exceptions cannot escape the C callbacks.
There is no filesystem mmap of missing model data.

## Runtime boundaries

A dense model generally needs its required layers before it can finish the first
token. Overlapping transfer with loading can still be useful, but an eager loader
does not become a demand-paged inference engine merely because its file reads
are streamed. The included llama.cpp adapter demonstrates eager streamed loading.

An MoE runtime can potentially avoid fetching unused experts, as the harness
demonstrates. Production usefulness depends on routing locality, prompt length,
cache capacity, storage and network latency, and the runtime's prefetch behavior.
A missing expert can stall a token. Longer or more varied requests can touch much
more of the model than a single routing decision.

No production expXa integration, Kairo runtime change, live-state migration,
general quantized-GGUF tensor paging, GPU benchmark or WAN speedup is claimed by
this release's model-consumer qualification. The included interfaces and examples
provide a concrete starting point for such runtime-specific integration.

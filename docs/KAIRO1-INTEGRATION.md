# KAIRO/1 integration

Shard Rush 0.5.0 reads the existing KAIRO/1 format directly. It does not repackage
snapshots, change their manifest bytes, or require the Go program on a receiving
machine. The independently supplied manifest SHA-256 is the trust anchor.

The native adapter follows the upstream format at
[`28a03b90908962489c8b529b482865faecabd604`](https://github.com/WebWalker3D/KAIRO-1/tree/28a03b90908962489c8b529b482865faecabd604).
The qualification suite also runs the unchanged released Go executable: it packs
fixtures, serves objects over HTTP and TLS, and verifies a directory published by
the C++ receiver. See [the validation report](SRP4-VALIDATION.md) for exact evidence.

## Direct repositories

A repository exposes `manifests/<sha256>.json` and `packs/<sha256>.pack`.
Obtain the manifest digest through a trusted channel separately from the content
download. A server certificate, object filename, ETag, or ticket is not a
substitute for that independent pin.

```bash
shardrush kairo inspect \
  --base-url https://MODEL_ORIGIN \
  --manifest-sha256 TRUSTED_MANIFEST_SHA256 \
  --token-file ./repository-token.txt
```

`inspect` authenticates the exact manifest bytes and validates the format,
geometry, paths and symlinks. It reports the inventory without fetching all
payload objects. It does not certify that the entire snapshot has been copied.
Omit `--token-file` for a public repository. Use `--ca FILE` for an explicitly
trusted private certificate authority; normal certificate and hostname checks
remain enabled.

A locally obtained manifest can be supplied with `--manifest FILE`, together
with the same independent pin and source configuration. Its bytes must match the
pin exactly, including whitespace. This can avoid downloading metadata again.

## Read an exact verified range

```bash
shardrush kairo read \
  --base-url https://MODEL_ORIGIN \
  --manifest-sha256 TRUSTED_MANIFEST_SHA256 \
  --entry models/model.gguf --offset 0 --length 4096 \
  --output ./verified-header.bin --cache ./verified-block-cache
```

Offsets are relative to the selected file. A safe symlink that resolves to a
regular file is also eligible. A directory or dangling link cannot be used as a
model file. The requested output contains exactly the requested verified bytes;
missing data is never represented by zero-filled space.

A short file range can require a larger network read. KAIRO verification blocks
can cross file boundaries, and a file can span several packs. Shard Rush fetches
and hashes each whole backing block before returning any slice. The cache keeps
whole blocks so a restarted read can rehash them correctly. A retained slice of
one file is insufficient to verify a shared boundary block.

For repeated, nonsequential reads, use the persistent
[`shardrush stream` bridge](MODEL-STREAMING.md) and SDK instead of starting one CLI
process per range.

## Publish an artifact or a complete snapshot

```bash
# A model artifact and the paths needed to use it.
shardrush kairo pull \
  --base-url https://MODEL_ORIGIN \
  --manifest-sha256 TRUSTED_MANIFEST_SHA256 \
  --select models/model.gguf --dest ./ready-model \
  --cache ./verified-block-cache

# Every entry in the manifest.
shardrush kairo pull \
  --base-url https://MODEL_ORIGIN \
  --manifest-sha256 TRUSTED_MANIFEST_SHA256 \
  --dest ./complete-snapshot --cache ./verified-block-cache
```

A selected artifact includes the required parent directories and safe link
targets. Selecting a directory includes its descendants; adding a directory only
as a parent does not pull in unrelated siblings. A selected artifact and a
complete snapshot have distinct receipts. Whole regular-file hashes are checked
before publication, and the requested destination must not already exist.

The receiver writes into private staging, retains incomplete work for recovery,
preserves modes and modification times, synchronizes data and directories, and
publishes without replacing an existing destination. Rerun the same command after
an interruption. Saved data is checked again before reuse. If publication
succeeds but a later durability or cleanup operation fails, the error identifies
that the destination was already published.

## Tickets and rotated credentials

```bash
shardrush kairo pull --ticket ./download-ticket.json \
  --manifest-sha256 TRUSTED_MANIFEST_SHA256 \
  --select models/model.gguf --dest ./ready-model \
  --cache ./verified-block-cache
```

Tickets retain the existing five fields: `version`, `manifest_sha256`,
`manifest_url`, `pack_urls`, and `expires_at`. The ticket's digest must match the
separately supplied pin. Expired tickets fail. A ticket can offer bounded mirror
lists for pack objects; transport failures receive bounded retry/rotation.
Integrity and protocol failures are fatal.

Ticket mode uses the supplied GET URLs and does not require HEAD permission or a
bearer token. Replacing an expired ticket with a fresh ticket for the same content
does not invalidate verified cached blocks. Tokens and signed query strings are
not included in diagnostics. Direct-server and signed-query fixture tests are
documented separately from actual S3 service qualification.

## HTTP and integrity requirements

HTTPS verifies the certificate and hostname. Plain HTTP is accepted only for
`localhost` or a literal loopback address unless `--allow-http` is explicitly
provided. Object redirects and automatic content decoding are disabled. Ranged
objects must return exact status 206, Content-Range, Content-Length and identity
encoding. Truncated bodies, extra bytes and mismatched hashes fail.

The initial adapter uses bounded HTTP/1.1 requests with `Connection: close` so it
can reject data beyond the declared body. It has no parallel range downloader or
HTTP connection pool. The existing `shardrush download` command has its own HTTP
behavior and is unchanged.

Raw manifest bytes are pinned before parsing. The parser rejects duplicate
decoded keys, unknown fields, invalid UTF-8, noninteger numeric syntax, unsafe
paths, escaping/cyclic links, gaps, overlaps, arithmetic overflow and resource
limit violations. Repeated pack hashes at different logical tape offsets remain
valid. All fields emitted by the official Go encoder are required; incomplete
handwritten objects that the Go decoder might default are deliberately rejected.

The supported KAIRO format bounds include 64 MiB manifests, 64 KiB–64 MiB blocks,
packs up to 1 GiB, and a logical tape up to 1 TiB. Reader payload caching is bounded
to 128 MiB plus one incoming block and one returned request. A C++ read request is
at most 8 MiB; larger SDK reads are split. Additional parser, metadata and
selection bounds are specified in [SRP4.md](SRP4.md).

KAIRO file delivery is format agnostic: it can carry a GGUF, safetensors, a
checkpoint directory or any other regular file. Starting inference before all
weights arrive additionally requires a consumer that schedules and verifies the
required ranges. The runtime qualification boundaries are described in
[MODEL-STREAMING.md](MODEL-STREAMING.md).

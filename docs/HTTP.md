# HTTP and HTTPS downloads

The `download` command uses native libcurl and an application-owned range scheduler. It does not launch `curl`, `aria2`, or another download program. Public servers speak standard HTTP; SRP/1 is the separate protocol used between Shard Rush peers.

```sh
shardrush download https://example.org/large.iso --output large.iso
shardrush download https://example.org/large.iso --output large.iso \
  --streams 4 --chunk-size 4MiB --sha256 EXPECTED_64_HEX_DIGEST --json
```

## Options

| Option | Behavior |
| --- | --- |
| `--output FILE` | Required final filename. An existing file, directory or symlink is never overwritten. |
| `--streams auto` | Default. Begin with one active range and test increasing concurrency from observed aggregate rate. |
| `--streams N` | Fixed desired request concurrency. Use for reproducible comparisons. An origin reporting overload can temporarily reduce concurrency. |
| `--max-streams N` | Connection/request ceiling, default 8; allowed range 1–32. Fixed `--streams` cannot exceed it. |
| `--chunk-size SIZE` | Checkpoint and scheduling piece size, default 4 MiB; allowed range 16 KiB–64 MiB. The last piece can be smaller. |
| `--sha256 HEX` | Required expected conventional whole-file SHA-256 if supplied. A mismatch prevents publication. It also permits verified segmented assembly when an origin has no strong ETag. |
| `--timeout SEC` | Connection and low-speed stall timeout, default 60 seconds. This is not a total file-download deadline. |
| `--json` | Emit one final JSON object on success. Errors go to stderr and return nonzero. |
| `--quiet` | Suppress explanatory and human-readable success output. JSON remains enabled when requested. |

## Transfer and validation

1. A real ranged GET fetches up to the first 64 KiB. The engine inspects the actual final response instead of trusting `Accept-Ranges` or a HEAD response.
2. A valid `206` supplies the complete size and exact prefix range. A strong ETag becomes the object-generation validator. Every later request includes `If-Match` and must return that same ETag. An expected SHA-256 can provide final integrity when no strong ETag exists.
3. Ranges use `Accept-Encoding: identity`, with automatic content decoding disabled. Every response must have the requested status, exact `Content-Range`, compatible complete size, identity encoding and exact body length before its piece can be committed. Error bodies and a full `200` body are never placed at a nonzero offset.
4. A server that ignores the initial Range request is handled by stopping that response and starting a fresh ordinary GET. Without a strong validator or expected digest, the engine also chooses an ordinary single-stream GET. Unknown-length sequential bodies are supported.
5. A source that changes or stops honoring ranges after segmented work begins causes the current generation to fail. The effective resource URL is also frozen after the probe: a later redirect to a different resource is rejected even if its textual ETag happens to match. The engine retains completed pieces without combining generations.
6. Empty resources are accepted from a valid `416` probe with `Content-Range: bytes */0`, or from a zero-length ordinary response.

One libcurl multi handle owns all network transfers and its connection cache. TLS chain and hostname checks stay enabled. Initial and redirected URLs are limited to HTTP/HTTPS, HTTPS-to-HTTP downgrades are rejected, redirect depth is bounded, and embedded URL credentials are refused. The implementation does not add authentication headers or load a netrc file. Standard proxy environment behavior remains libcurl's responsibility. Proxy CONNECT headers are suppressed so they cannot be confused with the origin response, and each new response block resets the probe status.

## Scheduling and resource bounds

All ranges come from a shared queue, so a connection that finishes sooner receives the next available piece. The engine does not permanently assign a quarter of the file to each worker. Fixed-size queued pieces bound the straggler penalty and provide a stable resume geometry.

Automatic concurrency uses half-second aggregate-throughput samples. It tries additional requests while measured throughput improves, stops growing after a plateau, and can reduce the target after a decline. These are initial heuristics, not a proven global optimum. Very short transfers may complete with one request. `--streams N` is the reproducible setting for benchmarks.

Each active request coalesces incoming data into a buffer of at most 256 KiB before positional writes. The initial probe holds at most 64 KiB. Hashing is incremental per piece; file data is never buffered in full. Piece metadata is bounded to 1,048,576 pieces; choose a larger chunk size for very large objects. The output is sized with `ftruncate`, so physical disk space is not guaranteed to have been reserved.

Disk writes run on the network event-loop thread and can apply global backpressure when storage blocks. A dedicated asynchronous disk queue, adaptive request sizes, and active-request tail stealing are potential later improvements. HTTP/2 requests can share one connection; the reported request count is not a count of independent TCP congestion windows.

This release requests HTTP/2 over TLS with HTTP/1.1 fallback. It does not select HTTP/3 even when a particular libcurl build supports it. A future H3 experiment must be measured against equivalent H1/H2 connection and stream limits.

## Retries and resume

Transient transport errors, truncated responses and HTTP `408`, `429`, `500`, `502`, `503`, and `504` get at most three attempts for a given request. Retries use exponential delays with deterministic small jitter. Failures cool down new requests to the origin instead of immediately launching every missing piece. `Retry-After` is honored; delays above 60 seconds stop the operation for a later manual retry. Protocol-validation failures, failed TLS verification and permanent HTTP errors are not retried as transient failures.

The engine uses two sibling files:

```text
large.iso.sr-http.part
large.iso.sr-http.state
```

An advisory lock prevents two cooperating processes from writing the same partial file. The partial must be an owned regular file with one hard link; symlinks are rejected. The state file contains a version, complete size, chunk geometry, a hash binding the normalized source URLs and validators, and completed-piece SHA-256 values. It has its own checksum. URL text is not written to the journal.

Checkpoints first synchronize file data, then write and synchronize a new state file, atomically replace the journal, and synchronize its directory. Checkpoints are batched by time or completed bytes and forced on a caught transfer failure. An abrupt termination can lose recent progress, but uncommitted pieces are downloaded again.

Rerun the same command to resume. Every retained piece is rehashed locally before it is accepted. Corrupt or missing pieces are scheduled again. An incompatible source identity, expected digest, chunk size, or malformed journal is rejected rather than silently mixing data. To intentionally start a different object at the same output, choose a new output name or explicitly remove both partial files. Sequential fallback downloads restart from byte zero.

## Completion and measurements

All transfers compute a conventional whole-file SHA-256 after assembling and synchronizing the file, including when no expected digest was supplied. A supplied digest must match. The final name is published with a no-overwrite hard link in the same directory and the directory is synchronized. Partial names and the journal are removed after publication, followed by another directory synchronization.

Example result fields:

| Field | Meaning |
| --- | --- |
| `direction` | `download` |
| `bytes` | Complete logical file size. |
| `wire_bytes` | HTTP body bytes delivered by libcurl, including probes, retries and discarded response-body callbacks. Excludes HTTP headers, TLS records and transport overhead. It is not a packet-capture byte count. |
| `resumed_bytes` | Completed local pieces that passed restart rehash. The prefix probe may still duplicate some retained bytes. |
| `seconds` | Wall time through probe, resume validation, transfer, final whole-file hash and durable publication. |
| `mib_per_second` | Newly completed logical bytes (`bytes - resumed_bytes`) divided by elapsed time and 1,048,576. |
| `streams` | Peak simultaneous active HTTP range requests; at least 1. |
| `connections_created` | Sum of successful new libcurl connections reported for completed requests. Redirects and retries can increase it. |
| `sha256` | Conventional SHA-256 of the final file, in lowercase hexadecimal. |
| `ranged` | Whether validated segmented assembly was used. |

Connection concurrency can help when a server or network path limits an individual flow. It cannot bypass the aggregate capacity of the network, origin or disk. A controlled per-connection-cap benchmark demonstrates that specific case; it is not evidence of a universal Internet speedup. Compare against both single-stream curl and configured multi-stream aria2, with the same bytes, integrity checks and destination storage.

## Tests

```sh
make test
# HTTP fixture suite only:
SHARDRUSH_BINARY=./build/shardrush python3 tests/test_http.py
```

The local real-server suite covers range assembly, no-range fallback, absent validators, expected digests, ETag mutation, incorrect ranges, encoded bodies, persistent truncation, transient retry, empty files, initial redirects, later redirects to a different object with the same ETag, no-overwrite behavior, corrupt resumed data, bounded overload retries, and oversized concurrency arguments. A small native callback regression checks the documented CONNECT-plus-origin header sequence. The tests do not establish behavior across every public CDN, live TLS proxy, TLS backend or filesystem.

## Primary design references

- [RFC 9110: HTTP semantics, conditional requests and range responses](https://www.rfc-editor.org/rfc/rfc9110.html)
- [libcurl multi interface](https://curl.se/libcurl/c/libcurl-multi.html)
- [libcurl Range behavior](https://curl.se/libcurl/c/CURLOPT_RANGE.html)
- [libcurl content decoding](https://curl.se/libcurl/c/CURLOPT_HTTP_CONTENT_DECODING.html)
- [libcurl redirect policy](https://curl.se/libcurl/c/CURLOPT_FOLLOWLOCATION.html)
- [libcurl multiplexing](https://everything.curl.dev/libcurl-http/multiplexing.html)
- [aria2 official manual: segmented requests, server limits, selectors and resume](https://aria2.github.io/manual/en/html/aria2c.html)

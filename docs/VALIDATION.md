# Release validation

Validated 2026-11-30 (America/New_York), on Linux x86_64.

## Final local gate

`make -j3 test` passed with exit status zero:

- 17 native transport checks.
- 50 Python integration tests in 34.714 seconds: 28 peer tests, four resume
  protocol tests, and 18 HTTP tests.

The tested native executable's SHA-256 is
`cfaeda9b9426cbaec52f8b18f6d7f57ce7b7a16bb565900a885f5121e48dcaa2`.
This is also the frozen executable used for all 42 formal peer benchmark runs.
The benchmark outputs passed independent conventional whole-file SHA-256 and
length checks. See [measured results](BENCHMARKS.md) for timing, environment,
HTTP comparison, compression and the limits of the evidence.

The tests exercise actual client/server processes, authenticated TLS and plain
connections, push and pull, zero-length and boundary-sized files, compression,
parallel work, automatic lane growth/retirement, interrupted transfers,
revalidated resume, corrupt DATA, lost COMMIT, wrong credentials, path and
symlink rejection, no-overwrite publication, malformed frame limits, slow
authentication, and payload progress across timeout intervals.

HTTP coverage includes exact ranges, ignored ranges, fallback, truncation,
retries, validators, redirects, proxy header parsing, changed resources,
local resume corruption, expected digest mismatch, and safe publication.
A separate real public HTTPS smoke test completed with normal certificate
verification and a matching independent SHA-256.

## Review corrections included

Independent reviews identified issues that were reproduced and corrected:
boolean flag value handling, absolute authentication deadlines, progress
timeouts for slow shards, one-shot server failure status, bounded resume
rehashing with control keepalives, HTTP effective-URL binding, proxy CONNECT
header handling, and libcurl completion-message lifetime. Regression coverage
is included in the test suite.

The synthetic automatic-lane fixture initially closed an idle control
connection after five seconds while data lanes were still working. The relay
timeout was corrected to 30 seconds; the full suite above ran after that fix.

## Reproduce

```bash
make -j"$(nproc)"
make test
python3 scripts/package.py
```

The GitHub Actions workflow also builds, runs the suite and packages the
executable on Ubuntu 24.04. Its result is recorded by the workflow run, not
inferred from the local result above.

This is a development release. These checks are not an independent security
audit, a power-loss test, or evidence of fastest performance on arbitrary WAN
paths. The source must remain stable throughout a transfer; use an immutable
file or filesystem snapshot when another process might write to it.

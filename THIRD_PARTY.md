# Third-party dependencies

Shard Rush's original code is CPAL-1.0. Dependencies are dynamically linked
and are not relicensed by this project. Obtain the corresponding notices
from your Linux distribution or each upstream project when redistributing
those dependencies.

| Component | Purpose | Upstream license/source |
|---|---|---|
| OpenSSL 3 | TLS 1.3, certificates, HMAC, SHA-256, secure random bytes | [Apache-2.0](https://github.com/openssl/openssl/blob/master/LICENSE.txt) |
| libcurl | HTTP/HTTPS, TLS validation, connection reuse and multi interface; KAIRO reads reject redirects | [curl license](https://curl.se/docs/copyright.html) |
| Zstandard | Optional per-shard compression | [BSD-3-Clause / GPL-2.0 dual license](https://github.com/facebook/zstd/blob/dev/LICENSE); use under BSD-3-Clause |
| libstdc++ | C++ runtime | [GCC Runtime Library Exception](https://www.gnu.org/licenses/gcc-exception-3.1.html) with upstream GPL terms |
| glibc | C/POSIX runtime | [GNU C Library licensing](https://sourceware.org/glibc/) |

## Packages and optional interoperability dependencies

The 0.4.0/0.5.0 `scripts/package.py` archives contain the locally built binary
and project files. They do not bundle OpenSSL, libcurl, Zstandard or a C/C++
runtime. Linkage follows the installed libraries selected by `pkg-config`;
use `ldd build/shardrush` to inspect a particular build.

The KAIRO/1 adapter is an independent native implementation of the existing
format. The optional interoperability test executes the unchanged upstream
[KAIRO-1 v0.1.0](https://github.com/WebWalker3D/KAIRO-1), distributed under
CPAL-1.0, after checking its pinned executable digest. That executable is not
included in the Shard Rush package.

The Python SDK and ordinary test harness use Python's standard library. The
small MoE inference example optionally uses [NumPy](https://numpy.org/)
([BSD-3-Clause](https://github.com/numpy/numpy/blob/main/LICENSE.txt)). The
separate real-model example links an externally built
[llama.cpp](https://github.com/ggml-org/llama.cpp)
([MIT](https://github.com/ggml-org/llama.cpp/blob/master/LICENSE)). Neither
NumPy, llama.cpp, pretrained weights, nor their binaries are bundled.
See `docs/MODEL-STREAMING.md` for the exact qualified revisions and model pin.

## Historical 0.3.0 binary

The `shardrush-0.3.0-linux-x86_64` release archive links OpenSSL 3.5.10,
libcurl 8.23.0 and Zstandard 1.5.5 statically; libstdc++ and glibc stay
dynamic. The archive's `licenses/` directory holds the OpenSSL license, the curl
copyright notice and the Zstandard copyright file. Source builds with `make`
link the distribution's shared libraries instead.

No existing transfer application's code is embedded in SRP/1.

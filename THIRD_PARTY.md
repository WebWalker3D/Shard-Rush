# Third-party dependencies

Shard Rush's original code is CPAL-1.0. Dependencies are dynamically linked
and are not relicensed by this project. Obtain the corresponding notices
from your Linux distribution or each upstream project when redistributing
those dependencies.

| Component | Purpose | Upstream license/source |
|---|---|---|
| OpenSSL 3 | TLS 1.3, certificates, HMAC, SHA-256, secure random bytes | [Apache-2.0](https://github.com/openssl/openssl/blob/master/LICENSE.txt) |
| libcurl | HTTP/HTTPS, redirects, TLS validation, connection reuse and multi interface | [curl license](https://curl.se/docs/copyright.html) |
| Zstandard | Optional per-shard compression | [BSD-3-Clause / GPL-2.0 dual license](https://github.com/facebook/zstd/blob/dev/LICENSE); use under BSD-3-Clause |
| libstdc++ | C++ runtime | [GCC Runtime Library Exception](https://www.gnu.org/licenses/gcc-exception-3.1.html) with upstream GPL terms |
| glibc | C/POSIX runtime | [GNU C Library licensing](https://sourceware.org/glibc/) |

## Release binaries

The `shardrush-0.3.0-linux-x86_64` release archive links OpenSSL 3.5.10,
libcurl 8.23.0 and Zstandard 1.5.5 statically; libstdc++ and glibc stay
dynamic. The archive's `licenses/` directory holds the OpenSSL license, the curl
copyright notice and the Zstandard copyright file. Source builds with `make`
link the distribution's shared libraries instead.

The test and benchmark harnesses use Python's standard library. No Python
packages need to be installed for them. No existing transfer application's
code is embedded in SRP/1.

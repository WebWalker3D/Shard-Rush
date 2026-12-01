#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Black-box HTTP integration tests against a real, local HTTP server.

Run: SHARDRUSH_BINARY=./build/shardrush python3 tests/test_http.py
The fixture deliberately violates range/identity contracts in several tests.
"""
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import tempfile
import threading
import time
import unittest


BINARY = os.environ.get("SHARDRUSH_BINARY", str(Path(__file__).resolve().parents[1] / "build" / "shardrush"))
DATA = bytes(range(256)) * 12289 + b"last-http-piece"
CHUNK = 65536


class Fixture(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.requests = []
        self.guard = threading.Lock()
        self.interrupt = True
        self.truncated = False
        self.active = 0
        self.peak = 0

    def handle_error(self, request, client_address):
        pass  # Client aborts are intentional in negative tests.


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        blob = b"" if path == "/zero" else DATA
        if path == "/redirected-object":
            blob = b"A" * len(DATA)
        elif path == "/different-object":
            blob = b"B" * len(DATA)
        requested = self.headers.get("Range")
        with self.server.guard:
            self.server.requests.append((path, requested, self.headers.get("If-Match")))
        if path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/range")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/redirected-object" and self.headers.get("If-Match"):
            self.send_response(302)
            self.send_header("Location", "/different-object")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/mutation" and self.headers.get("If-Match"):
            self.send_response(412)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/resume" and self.server.interrupt and requested:
            match = re.fullmatch(r"bytes=(\d+)-(\d+)", requested)
            if match and int(match[1]) >= 4 * CHUNK:
                self.send_response(503)
                self.send_header("Retry-After", "0")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        if not blob:
            self.send_response(416 if requested else 200)
            if requested:
                self.send_header("Content-Range", "bytes */0")
            self.send_header("Content-Length", "0")
            self.send_header("ETag", '"fixture-v1"')
            self.end_headers()
            return
        use_range = requested is not None and path != "/no-range"
        start, end = 0, len(blob) - 1
        if use_range:
            match = re.fullmatch(r"bytes=(\d+)-(\d+)", requested)
            if not match:
                self.send_error(400)
                return
            start, end = int(match[1]), min(int(match[2]), len(blob) - 1)
            if start > end:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{len(blob)}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        payload = blob[start:end + 1]
        self.send_response(206 if use_range else 200)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Type", "application/octet-stream")
        if path != "/no-validator":
            self.send_header("ETag", '"fixture-v1"')
        if use_range:
            reported_start = start + 1 if path == "/wrong-range" else start
            self.send_header("Content-Range", f"bytes {reported_start}-{end}/{len(blob)}")
        if path == "/encoded":
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        if path == "/truncated":
            self.wfile.write(payload[:max(1, len(payload) // 2)])
            self.wfile.flush()
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        if path == "/retry-once":
            with self.server.guard:
                should_truncate = not self.server.truncated
                self.server.truncated = True
            if should_truncate:
                self.wfile.write(payload[:len(payload) // 2])
                self.wfile.flush()
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                return
        if path == "/slow":
            with self.server.guard:
                self.server.active += 1
                self.server.peak = max(self.server.peak, self.server.active)
            try:
                for pos in range(0, len(payload), 8192):
                    self.wfile.write(payload[pos:pos + 8192])
                    self.wfile.flush()
                    time.sleep(0.005)
            finally:
                with self.server.guard:
                    self.server.active -= 1
        else:
            self.wfile.write(payload)


class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = Fixture()
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        self.assertTrue(Path(BINARY).is_file(), "build the shardrush executable before HTTP integration tests")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / "download.bin"
        with self.server.guard:
            self.server.requests.clear()
            self.server.interrupt = True
            self.server.truncated = False
            self.server.peak = 0

    def run_download(self, path, *extra, ok=True):
        result = subprocess.run([BINARY, "download", self.base + path, "--output", str(self.output),
                                 "--chunk-size", "64KiB", "--streams", "3", "--timeout", "3",
                                 "--json", "--quiet", *extra], capture_output=True, text=True, timeout=25)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
            stats = json.loads(result.stdout)
            self.assertEqual(stats["direction"], "download")
            self.assertEqual(stats["bytes"], self.output.stat().st_size)
            self.assertEqual(stats["sha256"], hashlib.sha256(self.output.read_bytes()).hexdigest())
            return stats
        self.assertNotEqual(result.returncode, 0, "invalid transfer must not publish success")
        self.assertFalse(self.output.exists(), "failed download published a final file")
        return result

    def test_ranges_reassemble_exact_bytes(self):
        stats = self.run_download("/range")
        self.assertEqual(self.output.read_bytes(), DATA)
        self.assertTrue(stats["ranged"])
        self.assertGreater(stats["streams"], 1)
        self.assertTrue(any(etag == '"fixture-v1"' for _, _, etag in self.server.requests))

    def test_no_ranges_falls_back_without_duplicating_prefix(self):
        stats = self.run_download("/no-range")
        self.assertEqual(self.output.read_bytes(), DATA)
        self.assertFalse(stats["ranged"])

    def test_missing_validator_uses_safe_single_stream(self):
        stats = self.run_download("/no-validator")
        self.assertEqual(self.output.read_bytes(), DATA)
        self.assertFalse(stats["ranged"])
        self.assertEqual(stats["streams"], 1)

    def test_expected_digest_allows_ranges_without_etag(self):
        stats = self.run_download("/no-validator", "--sha256", hashlib.sha256(DATA).hexdigest())
        self.assertEqual(self.output.read_bytes(), DATA)
        self.assertTrue(stats["ranged"])

    def test_etag_mutation_aborts_generation(self):
        self.run_download("/mutation", ok=False)

    def test_wrong_content_range_is_rejected(self):
        self.run_download("/wrong-range", ok=False)

    def test_nonidentity_encoding_is_rejected(self):
        self.run_download("/encoded", ok=False)

    def test_permanently_truncated_body_never_publishes(self):
        self.run_download("/truncated", ok=False)

    def test_transient_truncation_is_retried(self):
        self.run_download("/retry-once")
        self.assertEqual(self.output.read_bytes(), DATA)

    def test_zero_byte_object(self):
        self.run_download("/zero")
        self.assertEqual(self.output.read_bytes(), b"")

    def test_redirect_is_resolved(self):
        self.run_download("/redirect")
        self.assertEqual(self.output.read_bytes(), DATA)

    def test_late_redirect_cannot_mix_resources_with_identical_etags(self):
        self.run_download("/redirected-object", ok=False)

    def test_bad_expected_digest_does_not_publish(self):
        self.run_download("/range", "--sha256", "00" * 32, ok=False)

    def test_existing_output_is_not_overwritten(self):
        self.output.write_bytes(b"keep-existing")
        result = subprocess.run([BINARY, "download", self.base + "/range", "--output", str(self.output)],
                                capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"keep-existing")

    def test_resume_rehashes_and_refetches_corrupt_local_piece(self):
        self.run_download("/resume", ok=False)
        part = Path(str(self.output) + ".sr-http.part")
        state = Path(str(self.output) + ".sr-http.state")
        self.assertTrue(part.is_file())
        self.assertTrue(state.is_file())
        with part.open("r+b") as stream:
            stream.seek(CHUNK + 10)
            stream.write(b"corrupt-this-piece")
        self.server.interrupt = False
        stats = self.run_download("/resume")
        self.assertEqual(self.output.read_bytes(), DATA)
        self.assertGreater(stats["resumed_bytes"], 0)
        self.assertLess(stats["resumed_bytes"], 4 * CHUNK)

    def test_unavailable_origin_does_not_fan_out_across_all_pieces(self):
        self.run_download("/resume", ok=False)
        self.assertLessEqual(len(self.server.requests), 12,
                             "503 responses must cool down the origin, not launch every missing range")

    def test_stream_ceiling_does_not_wrap_large_integer(self):
        self.run_download("/range", "--max-streams", "4294967304", ok=False)


class HTTPHeaderTests(unittest.TestCase):
    def test_proxy_preamble_cannot_poison_origin_probe_state(self):
        """Exercise the real callback with libcurl's documented CONNECT/header sequence."""
        root = Path(__file__).resolve().parents[1]
        source = r'''
#include "download.cpp"
#include <iostream>
int main() {
  curl_global_init(CURL_GLOBAL_DEFAULT);
  sr::Config config;
  config.url = "http://localhost/object";
  config.scheme = "http";
  sr::Stats stats;
  sr::Transfer transfer(config, stats, sr::Mode::Probe, -1, 0, 3);
  const char* lines[] = {
    "HTTP/1.1 200 Connection established\r\n", "\r\n",
    "HTTP/1.1 206 Partial Content\r\n", "Content-Length: 4\r\n",
    "Content-Range: bytes 0-3/4\r\n", "ETag: \"v1\"\r\n", "\r\n"
  };
  for (const char* line : lines) {
    const auto length = std::strlen(line);
    if (sr::Transfer::on_header(const_cast<char*>(line), 1, length, &transfer) != length) return 2;
  }
  char body[] = "data";
  const auto accepted = sr::Transfer::on_body(body, 1, 4, &transfer);
  if (accepted != 4 || transfer.probe_full || !transfer.failure.empty()) {
    std::cerr << "proxy CONNECT response contaminated the final origin probe\n";
    return 1;
  }
  return 0;
}
'''
        with tempfile.TemporaryDirectory() as temp:
            cpp = Path(temp) / "headers.cpp"
            executable = Path(temp) / "headers"
            cpp.write_text(source)
            flags = shlex.split(subprocess.check_output(
                ["pkg-config", "--cflags", "--libs", "openssl", "libcurl", "libzstd"], text=True))
            built = subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-O0", "-pthread",
                                    "-I" + str(root / "src"), str(cpp), str(root / "src" / "transport.cpp"),
                                    "-o", str(executable), *flags], capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stderr)
            result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)

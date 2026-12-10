# SPDX-License-Identifier: CPAL-1.0
"""Independent KAIRO/1 fixtures; no production parser or packer code is reused."""
import contextlib
import hashlib
import http.server
import json
from pathlib import Path
import re
import select
import socket
import subprocess
import threading

BLOCK = 65536
PACK = 2 * BLOCK


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture(root):
    root = Path(root)
    block = bytes(range(256)) * 256
    tape = block * 6 + b"tail-of-tape"
    files = {"a.bin": tape[:BLOCK + 37], "d/cross.bin": tape[BLOCK + 37:], "empty": b""}
    entries = []
    offset = 0
    specs = [("a.bin", "file", ""), ("d", "dir", ""),
             ("d/cross.bin", "file", ""), ("empty", "file", ""),
             ("empty-dir", "dir", ""), ("link", "symlink", "d/cross.bin"),
             ("link-chain", "symlink", "link")]
    for name, kind, target in specs:
        data = files.get(name, b"")
        entries.append(dict(path=name, kind=kind, mode=0o755 if kind == "dir" else 0o644,
                            mod_time_ns=1700000000123456789, size=len(data),
                            offset=offset if kind == "file" else 0,
                            sha256=digest(data) if kind == "file" else "", target=target))
        offset += len(data)
    packs, objects = [], {}
    for start in range(0, len(tape), PACK):
        data = tape[start:start + PACK]
        blocks = [dict(offset=p, size=len(data[p:p + BLOCK]), sha256=digest(data[p:p + BLOCK]))
                  for p in range(0, len(data), BLOCK)]
        sha = digest(data)
        packs.append(dict(sha256=sha, offset=start, size=len(data), blocks=blocks))
        objects[f"/packs/{sha}.pack"] = data
    manifest = dict(version="kairo/1", block_size=BLOCK, pack_size=PACK,
                    total_size=len(tape), entries=entries, packs=packs)
    raw = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
    pin = digest(raw)
    objects[f"/manifests/{pin}.json"] = raw
    path = root / "manifest.json"
    path.write_bytes(raw)
    return dict(manifest=manifest, raw=raw, pin=pin, path=path, objects=objects,
                files=files, tape=tape)


def repack(fx):
    """Independently recalculate descriptors after tests change logical files."""
    tape = b""
    for entry in fx["manifest"]["entries"]:
        if entry["kind"] == "file":
            data = fx["files"][entry["path"]]
            entry.update(offset=len(tape), size=len(data), sha256=digest(data))
            tape += data
    fx["tape"] = tape
    manifest = fx["manifest"]
    manifest["total_size"] = len(tape)
    manifest["packs"] = []
    fx["objects"] = {}
    for start in range(0, len(tape), manifest["pack_size"]):
        data = tape[start:start + manifest["pack_size"]]
        sha = digest(data)
        blocks = [dict(offset=p, size=len(data[p:p + manifest["block_size"]]),
                       sha256=digest(data[p:p + manifest["block_size"]]))
                  for p in range(0, len(data), manifest["block_size"])]
        manifest["packs"].append(dict(sha256=sha, offset=start, size=len(data), blocks=blocks))
        fx["objects"][f"/packs/{sha}.pack"] = data
    commit_manifest(fx)


def commit_manifest(fx, raw=None):
    if raw is None:
        raw = json.dumps(fx["manifest"], ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
    fx.update(raw=raw, pin=digest(raw))
    fx["path"].write_bytes(raw)
    fx["objects"][f"/manifests/{fx['pin']}.json"] = raw


class FixtureServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, objects, fault="", token=""):
        super().__init__(("127.0.0.1", 0), Handler)
        self.objects, self.fault, self.token = objects, fault, token
        self.requests = []

    def handle_error(self, *_):
        pass


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self.send_error(405)  # Ticket GET permissions do not imply HEAD permission.

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        requested = self.headers.get("Range")
        self.server.requests.append((self.path, requested, self.headers.get("Authorization"),
                                     self.headers.get("Accept-Encoding")))
        if self.server.token and self.headers.get("Authorization") != "Bearer " + self.server.token:
            self.send_error(401)
            return
        if path not in self.server.objects:
            self.send_error(404)
            return
        data = self.server.objects[path]
        fault = self.server.fault if requested else ""
        if fault == "disconnect":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        if fault == "redirect":
            self.send_response(302)
            self.send_header("Location", "/secret?token=must-not-leak")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        first, last = 0, len(data) - 1
        if requested:
            match = re.fullmatch(r"bytes=(\d+)-(\d+)", requested)
            if not match:
                self.send_error(400)
                return
            first, last = map(int, match.groups())
        payload = data[first:last + 1]
        self.send_response(200 if fault == "status" else (206 if requested else 200))
        if fault != "missing-length":
            self.send_header("Content-Length", str(len(payload) + (1 if fault == "length" else 0)))
        if requested:
            self.send_header("Content-Range", f"bytes {first + (1 if fault == 'range' else 0)}-{last}/{len(data)}")
        if fault == "encoded":
            self.send_header("Content-Encoding", "gzip")
        if fault == "transfer-encoding":
            self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        if fault == "corrupt":
            payload = bytes([payload[0] ^ 1]) + payload[1:]
        if fault == "truncated":
            payload = payload[:len(payload) // 2]
        if fault == "extra":
            payload += b"EXTRA"
        self.wfile.write(payload)
        self.wfile.flush()
        self.close_connection = True


@contextlib.contextmanager
def serving(objects, fault="", token=""):
    server = FixtureServer(objects, fault, token)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@contextlib.contextmanager
def upstream_server(binary, repo, token=None, cert=None, key=None):
    """Launch the unchanged Go server; no Python code serves these requests."""
    args = [str(binary), "serve", "--repo", str(repo), "--listen", "127.0.0.1:0"]
    if token:
        args += ["--token-file", str(token)]
    if cert:
        args += ["--tls-cert", str(cert), "--tls-key", str(key)]
    process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        ready, _, _ = select.select([process.stderr], [], [], 10)
        if not ready:
            raise RuntimeError("upstream Go server did not start")
        line = process.stderr.readline().strip()
        match = re.fullmatch(r"Serving immutable repository on (127\.0\.0\.1:\d+)", line)
        if not match:
            raise RuntimeError("upstream Go server did not report its listening port")
        yield ("https" if cert else "http") + "://" + match[1]
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        process.stderr.close()

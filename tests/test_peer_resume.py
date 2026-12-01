#!/usr/bin/env python3
"""Resume protocol bounds and liveness against real peer processes."""
import hashlib
import hmac
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from peer_support import DEFAULT_BINARY, HOST, Server, digest_file, run_cli

MIB = 1024 * 1024
CHUNK = 4 * MIB


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        block = sock.recv(count - len(data))
        if not block:
            raise EOFError("peer closed before complete frame")
        data.extend(block)
    return bytes(data)


def send(sock, kind, payload=b""):
    sock.sendall(struct.pack(">4sBBHQQQ", b"SRP1", 1, kind, 0, 0, 0, len(payload)) + payload)


def receive(sock):
    magic, version, kind, flags, identity, offset, size = struct.unpack(">4sBBHQQQ", read_exact(sock, 32))
    if magic != b"SRP1" or version != 1 or flags or identity or offset or size > MIB:
        raise AssertionError("unexpected bounded control frame")
    return kind, read_exact(sock, size)


def authenticated(server, token):
    sock = socket.create_connection((HOST, server.port), timeout=1)
    kind, nonce = receive(sock)
    if kind != 1 or len(nonce) != 32:
        raise AssertionError("missing authentication challenge")
    client = os.urandom(32)
    proof = hmac.digest(token, b"SRP1 client authentication v1" + nonce + client, "sha256")
    send(sock, 2, client + proof)
    kind, proof = receive(sock)
    if kind != 3 or proof != hmac.digest(token, b"SRP1 server authentication v1" + nonce + client, "sha256"):
        raise AssertionError("server authentication failed")
    return sock


def open_pull(sock, name):
    encoded = name.encode()
    send(sock, 10, b"\x02" + struct.pack(">I", len(encoded)) + encoded + struct.pack(">QIIIB", CHUNK, 1, 1, 1, 0))
    kind, payload = receive(sock)
    if kind != 11:
        raise AssertionError(f"expected OFFER, got {kind}: {payload!r}")


def resume_payload(indices, digest):
    return struct.pack(">I", len(indices)) + b"".join(struct.pack(">Q", i) + digest for i in indices)


class ResumeProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = DEFAULT_BINARY.resolve()
        cls.temporary = tempfile.TemporaryDirectory(prefix="shardrush-resume-protocol-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        cls.token = cls.root / "token"
        cls.token.write_text("b" * 64 + "\n")
        cls.secret = cls.token.read_bytes().strip()
        cls.zero_digest = hashlib.sha256(bytes(CHUNK)).digest()
        # Simulate a slow disk at the real POSIX read boundary, without any
        # test-only hooks in the transfer implementation. One 4MiB hash takes
        # ~0.6s, less than timeout1, but two unreported hashes exceed it.
        helper = cls.root / "slow_reads.c"
        helper.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
static void delay(int fd, long long offset) {
    const char* suffix = getenv("SR_TEST_SLOW_SUFFIX");
    if (!suffix || offset % (4*1024*1024)) return;
    char name[64], path[4096];
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    ssize_t size = readlink(name, path, sizeof(path)-1);
    if (size < 0) return;
    path[size] = 0;
    size_t length = strlen(suffix);
    if ((size_t)size >= length && !strcmp(path + size - length, suffix)) usleep(600000);
}
ssize_t pread(int fd, void* data, size_t size, off_t offset) {
    typedef ssize_t (*Fn)(int, void*, size_t, off_t);
    Fn next = (Fn)dlsym(RTLD_NEXT, "pread");
    delay(fd, offset); return next(fd, data, size, offset);
}
ssize_t pread64(int fd, void* data, size_t size, off64_t offset) {
    typedef ssize_t (*Fn)(int, void*, size_t, off64_t);
    Fn next = (Fn)dlsym(RTLD_NEXT, "pread64");
    delay(fd, offset); return next(fd, data, size, offset);
}
''')
        cls.preload = cls.root / "slow_reads.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", str(helper), "-ldl", "-o", str(cls.preload)], check=True, capture_output=True)

    def directory(self):
        directory = self.root / self._testMethodName
        directory.mkdir()
        return directory

    def source(self, directory, name="source", chunks=3):
        source = directory / name
        with source.open("wb") as stream:
            stream.truncate(chunks * CHUNK)
        return source

    def test_resume_source_work_above_eight_mib_is_rejected(self):
        directory = self.directory()
        self.source(directory)
        with Server(self.binary, directory, self.token, timeout=2) as server:
            with authenticated(server, self.secret) as sock:
                open_pull(sock, "source")
                send(sock, 12, resume_payload([0, 1, 2], self.zero_digest))
                kind, _ = receive(sock)
                self.assertEqual(kind, 4, "more than 8MiB source hashing must be rejected before work")

    def test_resume_progress_has_an_empty_echo(self):
        directory = self.directory()
        self.source(directory, chunks=1)
        with Server(self.binary, directory, self.token, timeout=1) as server:
            with authenticated(server, self.secret) as sock:
                open_pull(sock, "source")
                send(sock, 25)
                self.assertEqual(receive(sock), (25, b""))

    def test_source_hashing_reports_progress_between_slow_shards(self):
        directory = self.directory()
        self.source(directory, "slow-source", chunks=2)
        with patch.dict(os.environ, {"LD_PRELOAD": str(self.preload), "SR_TEST_SLOW_SUFFIX": "/slow-source"}):
            server = Server(self.binary, directory, self.token, timeout=1)
        with server:
            with authenticated(server, self.secret) as sock:
                open_pull(sock, "slow-source")
                send(sock, 12, resume_payload([0, 1], self.zero_digest))
                progress = 0
                while True:
                    kind, payload = receive(sock)
                    if kind != 25:
                        break
                    self.assertEqual(payload, b"")
                    progress += 1
                    send(sock, 25)
                self.assertGreater(progress, 0)
                self.assertEqual(kind, 13)
                self.assertEqual(payload, struct.pack(">IQBQB", 2, 0, 1, 1, 1))

    def test_rejected_local_resume_shards_keep_control_alive(self):
        directory = self.directory()
        remote = directory / "remote"
        remote.mkdir()
        source = self.source(directory)
        partial = remote / ".target.srp.part"
        with partial.open("wb") as stream:
            stream.truncate(3 * CHUNK)
        wrong_digest = hashlib.sha256(b"invalid prior bytes").digest()
        state = b"SRPST001" + struct.pack(">QQ", 3 * CHUNK, CHUNK)
        state += b"".join(struct.pack(">Q", i) + wrong_digest for i in range(3))
        (remote / ".target.srp.state").write_bytes(state)
        with patch.dict(os.environ, {"LD_PRELOAD": str(self.preload), "SR_TEST_SLOW_SUFFIX": ".srp.part"}):
            server = Server(self.binary, remote, self.token, timeout=1)
        with server:
            result = run_cli(self.binary, ["send", str(source), HOST, "--protocol", "1", "--name", "target", "--port", str(server.port),
                "--plain", "--token-file", str(self.token), "--timeout", "1", "--streams", "1", "--window", "1",
                "--chunk-size", "4MiB", "--compression", "off", "--json", "--quiet"], timeout=10)
            self.assertEqual(result.returncode, 0, result.diagnostic())
            self.assertGreater(result.elapsed_seconds, 1.5)
            self.assertEqual(result.metrics["resumed_bytes"], 0)
            self.assertEqual(digest_file(source), digest_file(remote / "target"))


if __name__ == "__main__":
    unittest.main()

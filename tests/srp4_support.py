# SPDX-License-Identifier: CPAL-1.0
"""Independent Python SRP/4 wire implementation for adversarial fixtures."""
import hashlib
import hmac
import socket
import struct
import threading

from peer_support import HOST, FaultRelay, ThrottledRelay

OPEN, OFFER, DEMAND, DESCRIPTOR, DECISION, DATA = range(50, 56)
SEAL_REQUEST, SEAL, RECEIPT, RECEIPT_ACK, CLOSE, CLOSE_ACK = range(56, 62)


def sha(data):
    return hashlib.sha256(data).digest()


def mac(key, data):
    return hmac.digest(key, data, "sha256")


def chunk_digest(data):
    return sha(b"SRP/4 chunk\0" + struct.pack(">Q", len(data)) + data)


def seal(size, block, digests):
    nodes = [sha(b"SRP/4 leaf\0" + struct.pack(">QQQ", i, i * block, min(block, size-i*block)) + digest)
             for i, digest in enumerate(digests)]
    if not nodes:
        nodes = [sha(b"SRP/4 empty\0")]
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [sha(b"SRP/4 node\0" + nodes[i] + nodes[i+1]) for i in range(0, len(nodes), 2)]
    return sha(b"SRP/4 merkle seal\0" + struct.pack(">QQQ", size, block, len(digests)) + nodes[0])


def manifest_file(path, block):
    with path.open("rb") as stream:
        digests = [chunk_digest(data) for data in iter(lambda: stream.read(block), b"")]
    return seal(path.stat().st_size, block, digests).hex()


def frame_tag(key, direction, sequence, kind, identity, offset, body, flags=0):
    prefix = b"SRP/4 frame\0" + struct.pack(">BQB I QQQ", direction, sequence, kind, flags,
                                           identity, offset, len(body))
    return mac(key, prefix + body)


def raw_frame(kind, body=b"", *, version=4, identity=0, offset=0, flags=0):
    return struct.pack(">4sBBHQQQ", f"SRP{version}".encode(), version, kind, flags,
                       identity, offset, len(body)) + body


def read_frame(sock):
    header = FaultRelay._read_exact(sock, 32)
    magic, version, kind, flags, identity, offset, length = struct.unpack(">4sBBHQQQ", header)
    if magic != f"SRP{version}".encode() or length > 64*1024*1024+1024:
        raise ValueError("bad fixture frame")
    payload = FaultRelay._read_exact(sock, length)
    if kind == 4:
        raise RuntimeError(payload.decode(errors="replace"))
    return (kind, identity, offset, payload, version, flags)


class Wire:
    def __init__(self, sock, key, *, client, sent=0, received=0):
        self.sock, self.key, self.client = sock, key, client
        self.sent, self.received = sent, received

    def encode(self, kind, body=b"", identity=0, offset=0):
        signature = frame_tag(self.key, 1 if self.client else 2, self.sent, kind, identity, offset, body)
        result = raw_frame(kind, struct.pack(">Q", self.sent) + body + signature,
                           identity=identity, offset=offset)
        self.sent += 1
        return result

    def send(self, kind, body=b"", identity=0, offset=0):
        self.sock.sendall(self.encode(kind, body, identity, offset))

    def receive(self):
        kind, identity, offset, payload, version, flags = read_frame(self.sock)
        if version != 4 or flags or len(payload) < 40:
            raise ValueError("invalid fixture envelope")
        sequence, = struct.unpack(">Q", payload[:8])
        body, tag = payload[8:-32], payload[-32:]
        expected = frame_tag(self.key, 2 if self.client else 1, sequence, kind, identity, offset, body)
        if sequence != self.received or not hmac.compare_digest(expected, tag):
            raise ValueError("fixture authentication failed")
        self.received += 1
        return kind, identity, offset, body


def authenticate_client(sock, token):
    kind, identity, offset, nonce, version, flags = read_frame(sock)
    assert (kind, identity, offset, version, flags, len(nonce)) == (1, 0, 0, 1, 0, 32)
    client = bytes(range(32))
    proof = mac(token, b"SRP1 client authentication v1" + nonce + client)
    sock.sendall(raw_frame(2, client + proof, version=1))
    kind, _, _, proof, version, _ = read_frame(sock)
    assert kind == 3 and version == 1
    assert hmac.compare_digest(proof, mac(token, b"SRP1 server authentication v1" + nonce + client))


def authenticate_server(sock, token):
    nonce = b"SRP2\0CAPTILES\0\0\1" + b"\xa7" * 16
    sock.sendall(raw_frame(1, nonce, version=1))
    kind, identity, offset, body, version, flags = read_frame(sock)
    assert (kind, identity, offset, version, flags, len(body)) == (2, 0, 0, 1, 0, 64)
    client, proof = body[:32], body[32:]
    assert hmac.compare_digest(proof, mac(token, b"SRP1 client authentication v1" + nonce + client))
    sock.sendall(raw_frame(3, mac(token, b"SRP1 server authentication v1" + nonce + client), version=1))


class NativePeer:
    """Independent authenticated pull client against the real C++ server."""
    def __init__(self, port, token, name, block):
        self.sock = socket.create_connection((HOST, port), timeout=10)
        authenticate_client(self.sock, token)
        nonce = bytes(range(32, 64))
        body = b"\2" + struct.pack(">I", len(name)) + name.encode() + struct.pack(">Q", block) + nonce
        self.sock.sendall(raw_frame(OPEN, body + mac(token, b"SRP/4 open\0" + body), version=1))
        kind, identity, offset, payload, version, flags = read_frame(self.sock)
        assert (kind, identity, offset, version, flags, len(payload)) == (OFFER, 0, 0, 4, 0, 128)
        server_nonce = payload[8:40]
        key = mac(token, b"SRP/4 session\0" + nonce + server_nonce + sha(body))
        self.wire = Wire(self.sock, key, client=True)
        signature = frame_tag(key, 2, 0, OFFER, 0, 0, payload[8:-32])
        assert hmac.compare_digest(signature, payload[-32:])
        assert payload[:8] == b"\0"*8
        self.wire.received = 1
        self.generation = payload[40:72]
        self.size, self.block, self.count = struct.unpack(">QQQ", payload[72:96])

    def descriptor(self, index):
        offset = index * self.block
        self.wire.send(DEMAND, identity=index, offset=offset)
        kind, ident, off, body = self.wire.receive()
        assert (kind, ident, off) == (DESCRIPTOR, index, offset)
        generation = body[:32]
        size, block, count, ident, off, length = struct.unpack(">QQQQQQ", body[32:80])
        assert (generation, size, block, count, ident, off, length) == (
            self.generation, self.size, self.block, self.count, index, offset, min(self.block, self.size-offset))
        return body[-32:]

    def chunk(self, index):
        digest = self.descriptor(index)
        offset = index * self.block
        self.wire.send(DECISION, b"\1", index, offset)
        kind, ident, off, data = self.wire.receive()
        assert (kind, ident, off) == (DATA, index, offset)
        assert chunk_digest(data) == digest
        return data, digest

    def close(self):
        self.sock.close()


class FixtureServer:
    """One independently authenticated malicious or instrumented origin."""
    def __init__(self, token, handler):
        self.token, self.handler = token, handler
        self.listener = socket.socket()
        self.listener.bind((HOST, 0))
        self.listener.listen()
        self.listener.settimeout(10)
        self.port = self.listener.getsockname()[1]
        self.error = None
        self.socket = None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        try:
            self.socket, _ = self.listener.accept()
            self.socket.settimeout(20)
            authenticate_server(self.socket, self.token)
            kind, identity, offset, payload, version, flags = read_frame(self.socket)
            assert (kind, identity, offset, version, flags) == (OPEN, 0, 0, 1, 0)
            body, signature = payload[:-32], payload[-32:]
            assert hmac.compare_digest(signature, mac(self.token, b"SRP/4 open\0" + body))
            self.handler(self.socket, body, self.token)
        except (EOFError, BrokenPipeError, ConnectionResetError):
            pass
        except BaseException as error:
            self.error = error
        finally:
            if self.socket:
                self.socket.close()

    def close(self):
        if self.socket:
            try:
                self.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.listener.close()
        self.thread.join(timeout=2)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
        if self.error is not None and args[0] is None:
            raise self.error


def fixture_offer(sock, opening, token, size, block, *, generation=b"G"*32, server_nonce=b"S"*32):
    name_length, = struct.unpack(">I", opening[1:5])
    original_block, = struct.unpack(">Q", opening[5+name_length:13+name_length])
    nonce = opening[13+name_length:45+name_length]
    assert original_block == block
    key = mac(token, b"SRP/4 session\0" + nonce + server_nonce + sha(opening))
    wire = Wire(sock, key, client=False)
    count = (size+block-1)//block
    packet = wire.encode(OFFER, server_nonce + generation + struct.pack(">QQQ", size, block, count))
    sock.sendall(packet)
    return wire, packet


class FrameRelay(ThrottledRelay):
    """Unauthenticated intermediary: observe, mutate, or interrupt exact frames."""
    def __init__(self, port, hook):
        self.hook = hook
        self.observed = []
        self.injected = threading.Event()
        super().__init__(port)

    def _pipe(self, source, destination):
        try:
            while not self.stopped.is_set():
                header = FaultRelay._read_exact(source, 32)
                magic, version, kind, flags, identity, offset, length = struct.unpack(">4sBBHQQQ", header)
                if magic != f"SRP{version}".encode() or length > 64*1024*1024+1024:
                    raise ValueError("invalid relay frame")
                payload = FaultRelay._read_exact(source, length)
                with self.lock:
                    self.observed.append((version, kind, identity, offset))
                    payload = self.hook(self, version, kind, identity, payload)
                if payload is None:
                    for sock in (source, destination):
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                    return
                destination.sendall(header + payload)
        except (OSError, EOFError, ValueError):
            pass
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass

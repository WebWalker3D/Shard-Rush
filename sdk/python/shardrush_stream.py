# SPDX-License-Identifier: CPAL-1.0
"""Verified SRP/4 local reads and a bounded single-file GGUF v3 directory.

This module uses only the Python standard library. It never invokes a shell.
NumPy is needed only by examples/stream_moe.py, not by the bridge SDK.
"""
from dataclasses import dataclass
import io
import os
from pathlib import Path
import socket
import stat
import struct
import threading
from types import MappingProxyType

MAX_READ = 8 * 1024 * 1024
MAX_U64 = (1 << 64) - 1
_HELLO = b"SRB1\x00\x01\x00\x00"
_HEADER = struct.Struct("!4sHBBQQQII")
_STATS = ("fetched_bytes", "verified_bytes", "reused_bytes", "requests",
          "prefetch_pending", "prefetch_completed", "demand_reads", "complete")


class StreamError(OSError):
    """A rejected operation or closed bridge."""


class ProtocolError(StreamError):
    """The local bridge did not speak the bounded version 1 protocol."""


class SourceError(StreamError):
    """The selected source failed verification or I/O. No bytes were returned."""


def _uint(value, name):
    if type(value) is not int or not 0 <= value <= MAX_U64:
        raise ValueError(name + " must be an unsigned 64-bit integer")
    return value


class StreamClient:
    """One persistent, serialized connection to an owner-only bridge socket.

    close() ends the bridge session. A disconnected client cannot reconnect to
    that bridge process. timeout bounds local I/O; it does not alter source
    authenticity or cause a fallback to unverified content.
    """
    def __init__(self, socket_path, *, timeout=120):
        path = Path(socket_path)
        parent = path.parent.lstat()
        endpoint = path.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or parent.st_mode & 0o077 or not stat.S_ISSOCK(endpoint.st_mode)
                or endpoint.st_uid != os.geteuid() or endpoint.st_mode & 0o077):
            raise StreamError("bridge socket and parent must be private and owned by this user")
        self._lock = threading.RLock()
        self._next_id = 1
        self._closed = False
        self._info = None
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._socket.settimeout(timeout)
        try:
            self._socket.connect(os.fspath(path))
            self._socket.sendall(_HELLO)
            if self._receive_exact(8) != _HELLO:
                raise ProtocolError("unsupported bridge handshake")
        except BaseException:
            self._closed = True
            self._socket.close()
            raise

    def _receive_exact(self, size):
        result = bytearray(size)
        view = memoryview(result)
        received = 0
        while received < size:
            count = self._socket.recv_into(view[received:])
            if not count:
                self._closed = True
                self._socket.close()
                raise StreamError("bridge disconnected before a complete response")
            received += count
        return bytes(result)

    def _request(self, operation, offset=0, length=0):
        with self._lock:
            if self._closed:
                raise StreamError("bridge client is closed")
            ident = self._next_id
            if ident > MAX_U64:
                raise ProtocolError("request ID space exhausted")
            self._next_id += 1
            try:
                self._socket.sendall(_HEADER.pack(b"SRB1", 1, operation, 0,
                                                  ident, offset, length, 0, 0))
                magic, version, op, status, rid, roff, rlen, size, reserved = _HEADER.unpack(
                    self._receive_exact(_HEADER.size))
                if (magic != b"SRB1" or version != 1 or op != operation or rid != ident
                        or roff != offset or rlen != length or reserved != 0 or status > 6):
                    raise ProtocolError("invalid bridge response header")
                expected = {1: 24 + 8192, 2: length, 3: 8, 4: 64, 5: 0, 6: 0}[operation]
                if size > (256 if status else expected):
                    raise ProtocolError("bridge response exceeds payload bound")
                if not status and operation != 1 and size != expected:
                    raise ProtocolError("bridge response has incorrect payload length")
                payload = self._receive_exact(size)
                if status:
                    try:
                        message = payload.decode("utf-8", "strict")
                    except UnicodeError as exc:
                        raise ProtocolError("bridge error text is invalid") from exc
                    if status == 3:
                        raise SourceError(message)
                    raise StreamError(message)
                return payload
            except (ProtocolError, SourceError, ConnectionError, TimeoutError):
                self._closed = True
                self._socket.close()
                raise

    def _invalid(self, message):
        self._closed = True
        self._socket.close()
        raise ProtocolError(message)

    def info(self):
        payload = self._request(1)
        if len(payload) < 24:
            self._invalid("short source information")
        size, block, ni, nt = struct.unpack("!QQII", payload[:24])
        if ni > 4096 or nt > 4096 or len(payload) != 24 + ni + nt or not 0 < block <= 64 * 1024 * 1024:
            self._invalid("invalid source information")
        try:
            info = dict(size=size, block_size=block,
                        identity=payload[24:24+ni].decode("utf-8", "strict"),
                        trust=payload[24+ni:].decode("utf-8", "strict"))
        except UnicodeError as exc:
            self._invalid("invalid source identity encoding")
        if not info["identity"] or not info["trust"]:
            self._invalid("missing source identity or trust")
        if self._info is not None and self._info != info:
            self._invalid("source identity or geometry changed")
        self._info = info
        return dict(info)

    def _range(self, offset, length):
        _uint(offset, "offset")
        _uint(length, "length")
        size = (self._info or self.info())["size"]
        if offset > size or length > size - offset:
            raise ValueError("requested range exceeds source size")

    def read_at(self, offset, length):
        self._range(offset, length)
        if length == 0:
            return self._request(2, offset, 0)
        chunks = []
        while length:
            count = min(length, MAX_READ)
            chunks.append(self._request(2, offset, count))
            offset += count
            length -= count
        return b"".join(chunks)

    def prefetch(self, offset, length):
        self._range(offset, length)
        return struct.unpack("!Q", self._request(3, offset, length))[0]

    def stats(self):
        result = dict(zip(_STATS, struct.unpack("!8Q", self._request(4))))
        if result["complete"] not in (0, 1):
            self._invalid("invalid completion flag")
        result["complete"] = bool(result["complete"])
        return result

    def complete(self):
        self._request(5)

    def open(self):
        return StreamReader(self)

    def close(self):
        with self._lock:
            if self._closed:
                return
            try:
                self._request(6)
            except OSError:
                pass
            finally:
                self._closed = True
                self._socket.close()

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()


class StreamReader(io.RawIOBase):
    """Read-only file view; closing it leaves the owning StreamClient open."""
    def __init__(self, client):
        super().__init__()
        self.client = client
        self.size = client.info()["size"]
        self._position = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def writable(self):
        return False

    def write(self, buffer):
        self._checkClosed()
        raise io.UnsupportedOperation("verified stream is read-only")

    def tell(self):
        self._checkClosed()
        return self._position

    def seek(self, offset, whence=io.SEEK_SET):
        self._checkClosed()
        if type(offset) is not int or whence not in (io.SEEK_SET, io.SEEK_CUR, io.SEEK_END):
            raise ValueError("invalid seek")
        base = 0 if whence == io.SEEK_SET else self._position if whence == io.SEEK_CUR else self.size
        if base + offset < 0 or base + offset > MAX_U64:
            raise ValueError("seek out of range")
        self._position = base + offset
        return self._position

    def read(self, size=-1):
        self._checkClosed()
        if size is None:
            size = -1
        if type(size) is not int:
            raise TypeError("read size must be an integer")
        remaining = max(0, self.size - self._position)
        count = remaining if size < 0 else min(size, remaining)
        if count == 0:
            return b""
        data = self.client.read_at(self._position, count)
        self._position += len(data)
        return data

    def readinto(self, buffer):
        view = memoryview(buffer).cast("B")
        data = self.read(len(view))
        view[:len(data)] = data
        return len(data)


class GGUFError(ValueError):
    """Malformed, unsupported, or resource-excessive GGUF input."""


@dataclass(frozen=True)
class TensorInfo:
    name: str
    shape: tuple
    ggml_type: int
    offset: int
    nbytes: int
    relative_offset: int

    @property
    def dtype(self):
        return {0: "<f4", 1: "<f2"}[self.ggml_type]


class GGUFIndex:
    """Strict single-file little-endian GGUF v3 index for F32 and F16 tensors.

    Shape is GGUF dimension order (innermost first). A NumPy consumer reshapes
    using shape[::-1]. The index reads metadata only; read_tensor fetches the
    exact audited byte range. Unknown quantized encodings fail explicitly.
    """
    MAX_TENSORS = 65536
    MAX_METADATA = 65536
    MAX_DIRECTORY_BYTES = 32 * 1024 * 1024
    MAX_STRING_BYTES = 1024 * 1024
    MAX_ARRAY_ITEMS = 1024 * 1024
    _SCALARS = {0: ("B", 1), 1: ("b", 1), 2: ("H", 2), 3: ("h", 2),
                4: ("I", 4), 5: ("i", 4), 6: ("f", 4), 7: ("B", 1),
                10: ("Q", 8), 11: ("q", 8), 12: ("d", 8)}

    def __init__(self, reader):
        self.reader = reader
        if hasattr(reader, "read_at"):
            self.size = _uint(reader.info()["size"], "source size")
            self._read_at = reader.read_at
        else:
            position = reader.tell()
            self.size = reader.seek(0, io.SEEK_END)
            reader.seek(position)
            def read_at(offset, length):
                old = reader.tell()
                try:
                    reader.seek(offset)
                    return reader.read(length)
                finally:
                    reader.seek(old)
            self._read_at = read_at
        self._position = 0
        self._array_items = 0
        if self._take(4) != b"GGUF" or self._number("I") != 3:
            raise GGUFError("only little-endian GGUF version 3 is supported")
        tensor_count = self._number("Q")
        metadata_count = self._number("Q")
        if tensor_count > self.MAX_TENSORS or metadata_count > self.MAX_METADATA:
            raise GGUFError("GGUF directory count exceeds limit")
        metadata, kinds = {}, {}
        for _ in range(metadata_count):
            key = self._string(1024, name=True)
            if key in metadata:
                raise GGUFError("duplicate GGUF metadata key")
            kind = self._number("I")
            kinds[key] = kind
            metadata[key] = self._value(kind)
        alignment = metadata.get("general.alignment", 32)
        if ("general.alignment" in metadata and kinds["general.alignment"] != 4
                or type(alignment) is not int or alignment <= 0 or alignment > 1024 * 1024
                or alignment & (alignment - 1)):
            raise GGUFError("invalid GGUF alignment")
        for key, expected in (("split.count", 1), ("split.no", 0),
                              ("split.tensors.count", tensor_count)):
            if key in metadata and (type(metadata[key]) is not int or metadata[key] != expected):
                raise GGUFError("multi-file GGUF is unsupported")
        pending, names = [], set()
        for _ in range(tensor_count):
            name = self._string(1024, name=True)
            if name in names:
                raise GGUFError("duplicate GGUF tensor name")
            names.add(name)
            dimensions = self._number("I")
            if not 1 <= dimensions <= 4:
                raise GGUFError("GGUF tensor dimension count is unsupported")
            shape = tuple(self._number("Q") for _ in range(dimensions))
            kind, relative = self._number("I"), self._number("Q")
            if kind not in (0, 1):
                raise GGUFError("unsupported GGUF tensor encoding " + str(kind))
            size = 4 if kind == 0 else 2
            for dimension in shape:
                if dimension == 0 or dimension > MAX_U64 // size:
                    raise GGUFError("GGUF tensor dimensions overflow")
                size *= dimension
            if relative % alignment:
                raise GGUFError("unaligned GGUF tensor offset")
            pending.append((name, shape, kind, relative, size))
        self.data_offset = (self._position + alignment - 1) & ~(alignment - 1)
        if self.data_offset > self.size:
            raise GGUFError("truncated GGUF tensor data alignment")
        tensors = {}
        intervals = []
        for name, shape, kind, relative, size in pending:
            available = self.size - self.data_offset
            if relative > available or size > available - relative:
                raise GGUFError("GGUF tensor range exceeds file")
            absolute = self.data_offset + relative
            tensors[name] = TensorInfo(name, shape, kind, absolute, size, relative)
            intervals.append((absolute, absolute + size))
        previous_end = self.data_offset
        for start, end in sorted(intervals):
            if start < previous_end:
                raise GGUFError("overlapping GGUF tensors")
            previous_end = end
        self.metadata = MappingProxyType(metadata)
        self.tensors = MappingProxyType(tensors)
        self.alignment = alignment

    def _take(self, count):
        if (count < 0 or count > self.MAX_DIRECTORY_BYTES - self._position
                or self._position > self.size or count > self.size - self._position):
            raise GGUFError("GGUF directory is truncated or exceeds byte limit")
        result = self._read_at(self._position, count)
        if len(result) != count:
            raise GGUFError("short GGUF directory read")
        self._position += count
        return result

    def _number(self, code):
        return struct.unpack("<" + code, self._take(struct.calcsize("<" + code)))[0]

    def _string(self, limit=None, name=False):
        length = self._number("Q")
        if length > (self.MAX_STRING_BYTES if limit is None else limit):
            raise GGUFError("GGUF string exceeds limit")
        try:
            value = self._take(length).decode("utf-8", "strict")
        except UnicodeError as exc:
            raise GGUFError("invalid GGUF UTF-8") from exc
        if name and (not value or "\0" in value):
            raise GGUFError("invalid GGUF name")
        return value

    def _value(self, kind, in_array=False):
        if kind == 8:
            return self._string()
        if kind == 9:
            if in_array:
                raise GGUFError("nested GGUF arrays are unsupported")
            item_kind, count = self._number("I"), self._number("Q")
            if item_kind not in self._SCALARS and item_kind != 8:
                raise GGUFError("unsupported GGUF array element type")
            if count > self.MAX_ARRAY_ITEMS - self._array_items:
                raise GGUFError("GGUF array count exceeds limit")
            self._array_items += count
            return tuple(self._value(item_kind, True) for _ in range(count))
        if kind not in self._SCALARS:
            raise GGUFError("unknown GGUF metadata type")
        value = self._number(self._SCALARS[kind][0])
        if kind == 7:
            if value not in (0, 1):
                raise GGUFError("invalid GGUF boolean")
            return bool(value)
        return value

    def read_tensor(self, name):
        tensor = self.tensors[name]
        result = self._read_at(tensor.offset, tensor.nbytes)
        if len(result) != tensor.nbytes:
            raise GGUFError("short GGUF tensor read")
        return result

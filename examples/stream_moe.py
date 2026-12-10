#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Deterministic NumPy MoE inference harness, not a production LLM benchmark.

Each expert contains actual up/down projection weights. Routing selects one
expert from eight; changing the input can select the other experts. GGUF padding
is only ordinary 32-byte alignment. No dense-model padding stands in for experts.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python"))
from shardrush_stream import GGUFIndex, StreamClient


def _numpy():
    try:
        import numpy as np
        return np
    except ImportError as exc:
        raise RuntimeError("this optional inference harness requires NumPy") from exc


def _string(text):
    encoded = text.encode("utf-8")
    return struct.pack("<Q", len(encoded)) + encoded


def make_fixture():
    """Build a valid, independent F32 GGUF with 19 real model tensors."""
    np = _numpy()
    rng = np.random.default_rng(314159)
    dimension, hidden, experts, vocabulary = 128, 256, 8, 32
    embedding = rng.normal(0, .05, (vocabulary, dimension)).astype("<f4")
    router = np.zeros((experts, dimension), dtype="<f4")
    router[:, :experts] = np.eye(experts, dtype="<f4") * np.float32(4)
    route_tokens = [2, 4, 5, 6, 7, 8, 9, 3]
    for expert, token in enumerate(route_tokens):
        embedding[token, :experts] = 0
        embedding[token, expert] = 1
    tensors = [("token_embd.weight", embedding), ("router.weight", router),
               ("output.weight", rng.normal(0, .08, (vocabulary, dimension)).astype("<f4"))]
    for expert in range(experts):
        tensors.append((f"expert.{expert}.up.weight",
                        rng.normal(0, .08, (hidden, dimension)).astype("<f4")))
        tensors.append((f"expert.{expert}.down.weight",
                        rng.normal(0, .06, (dimension, hidden)).astype("<f4")))
    metadata = [("general.architecture", 8, _string("shardrush.tiny_moe")),
                ("general.alignment", 4, struct.pack("<I", 32)),
                ("moe.expert_count", 4, struct.pack("<I", experts)),
                ("moe.input_token", 4, struct.pack("<I", 2)),
                ("moe.route_tokens", 9, struct.pack("<IQ8I", 4, experts, *route_tokens))]
    header = b"GGUF" + struct.pack("<IQQ", 3, len(tensors), len(metadata))
    for name, kind, value in metadata:
        header += _string(name) + struct.pack("<I", kind) + value
    payload = bytearray()
    for name, values in tensors:
        payload += bytes((-len(payload)) % 32)
        header += _string(name) + struct.pack("<I", values.ndim)
        header += b"".join(struct.pack("<Q", n) for n in values.shape[::-1])
        header += struct.pack("<IQ", 0, len(payload))
        payload += values.tobytes(order="C")
    return header + bytes((-len(header)) % 32) + payload


def _tensor(index, name):
    np = _numpy()
    tensor = index.tensors[name]
    return np.frombuffer(index.read_tensor(name), dtype=tensor.dtype).reshape(tensor.shape[::-1])


def _compute(get_tensor, input_token):
    np = _numpy()
    embedding = get_tensor("token_embd.weight")
    if type(input_token) is not int or not 0 <= input_token < embedding.shape[0]:
        raise ValueError("input token out of range")
    x = embedding[input_token]
    scores = get_tensor("router.weight") @ x
    selected = int(np.argmax(scores))
    up = get_tensor(f"expert.{selected}.up.weight")
    down = get_tensor(f"expert.{selected}.down.weight")
    hidden = np.maximum(up @ x, np.float32(0))
    transformed = down @ hidden
    logits = get_tensor("output.weight") @ (x + transformed)
    return dict(selected_expert=selected, router_scores=scores, logits=logits,
                answer_token=int(np.argmax(logits)), input_token=input_token)


def infer(reader, input_token=None):
    """Return an answer only after every selected tensor read has verified."""
    started = time.monotonic()
    index = GGUFIndex(reader)
    indexed = time.monotonic()
    if index.metadata.get("general.architecture") != "shardrush.tiny_moe":
        raise ValueError("this harness requires a shardrush.tiny_moe fixture")
    if input_token is None:
        input_token = index.metadata["moe.input_token"]
    result = _compute(lambda name: _tensor(index, name), input_token)
    result["first_result_seconds"] = time.monotonic() - started
    result["directory_seconds"] = indexed - started
    result["source_size"] = index.size
    result["coverage"] = reader.stats() if hasattr(reader, "stats") else None
    selected = f"expert.{result['selected_expert']}."
    result["unselected_expert_tensors"] = {
        name: dict(offset=tensor.offset, nbytes=tensor.nbytes)
        for name, tensor in index.tensors.items()
        if name.startswith("expert.") and not name.startswith(selected)
    }
    return result


def eager_reference(reader, input_token=2):
    index = GGUFIndex(reader)
    # This reference deliberately loads every expert before choosing a route.
    loaded = {name: _tensor(index, name) for name in index.tensors}
    return _compute(loaded.__getitem__, input_token)


def json_result(result):
    result = dict(result)
    result["logits_sha256"] = hashlib.sha256(result["logits"].astype("<f4").tobytes()).hexdigest()
    result["logits"] = result["logits"].tolist()
    result["router_scores"] = result["router_scores"].tolist()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("fixture", help="write the deterministic GGUF; never overwrite")
    create.add_argument("output", type=Path)
    consume = commands.add_parser("infer", help="run one routed inference over a live verified bridge")
    consume.add_argument("socket", type=Path)
    consume.add_argument("--reference", type=Path)
    consume.add_argument("--token", type=int, default=2)
    args = parser.parse_args()
    if args.command == "fixture":
        data = make_fixture()
        with args.output.open("xb") as output:
            output.write(data)
        print(json.dumps(dict(path=str(args.output), bytes=len(data),
                              sha256=hashlib.sha256(data).hexdigest())))
        return
    with StreamClient(args.socket) as client:
        result = infer(client, args.token)
        if args.reference:
            with args.reference.open("rb") as reference:
                expected = eager_reference(reference, args.token)
            _numpy().testing.assert_array_equal(result["logits"], expected["logits"])
            result["eager_logits_identical"] = True
        result["source"] = client.info()
        # Output is emitted only after verification and optional parity checks.
        print(json.dumps(json_result(result), sort_keys=True))


if __name__ == "__main__":
    main()

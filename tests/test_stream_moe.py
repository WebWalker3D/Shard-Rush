# SPDX-License-Identifier: CPAL-1.0
import hashlib
import io
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "sdk/python"), str(ROOT / "examples")]
try:
    import numpy as np
except ImportError:
    np = None
from shardrush_stream import GGUFIndex, SourceError
from stream_moe import make_fixture, infer, eager_reference


class IndependentVerifiedReader:
    """TEST ONLY pinned block verifier; production carrier tests are separate."""
    block = 65536

    def __init__(self, data, corrupt_at=None):
        self.data = data
        self.pins = {i: hashlib.sha256(data[i:i+self.block]).digest()
                     for i in range(0, len(data), self.block)}
        self.fetched = set()
        self.corrupt_at = corrupt_at

    def info(self):
        return {"size": len(self.data), "block_size": self.block,
                "identity": "test-only-pinned-reader", "trust": "test fixture"}

    def read_at(self, offset, length):
        if offset < 0 or length < 0 or offset + length > len(self.data):
            raise ValueError("test bounds")
        if length:
            for start in range(offset//self.block*self.block,
                               (offset+length-1)//self.block*self.block+1, self.block):
                data = bytearray(self.data[start:start+self.block])
                if self.corrupt_at is not None and start <= self.corrupt_at < start+len(data):
                    data[self.corrupt_at-start] ^= 1
                if hashlib.sha256(data).digest() != self.pins[start]:
                    raise SourceError("selected expert block failed verification")
                self.fetched.add(start)
        return self.data[offset:offset+length]

    def stats(self):
        coverage = sum(min(self.block, len(self.data)-start) for start in self.fetched)
        return {"fetched_bytes": coverage, "verified_bytes": coverage,
                "requests": len(self.fetched), "reused_bytes": 0, "complete": False}


@unittest.skipUnless(np is not None, "optional NumPy small-MoE demonstration dependency is unavailable")
class MoETests(unittest.TestCase):
    def test_real_router_expert_math_matches_eager_before_complete(self):
        data = make_fixture()
        eager = eager_reference(io.BytesIO(data))
        reader = IndependentVerifiedReader(data)
        result = infer(reader)
        np.testing.assert_array_equal(result["logits"], eager["logits"])
        self.assertEqual(result["selected_expert"], 0)
        self.assertEqual(result["answer_token"], eager["answer_token"])
        self.assertLess(result["coverage"]["verified_bytes"], len(data))
        index = GGUFIndex(io.BytesIO(data))
        expert = index.tensors["expert.7.up.weight"]
        self.assertFalse(any(start < expert.offset+expert.nbytes and start+reader.block > expert.offset
                             for start in reader.fetched))
        self.assertGreater(expert.nbytes, reader.block)
        self.assertEqual(len(index.tensors), 19)

    def test_selected_expert_corruption_prevents_any_answer(self):
        data = make_fixture()
        index = GGUFIndex(io.BytesIO(data))
        selected = index.tensors["expert.0.up.weight"]
        reader = IndependentVerifiedReader(data, selected.offset + 65536)
        with self.assertRaises(SourceError):
            infer(reader)

    def test_other_input_routes_to_genuine_last_expert(self):
        data = make_fixture()
        result = infer(IndependentVerifiedReader(data), 3)
        reference = eager_reference(io.BytesIO(data), 3)
        self.assertEqual(result["selected_expert"], 7)
        np.testing.assert_array_equal(result["logits"], reference["logits"])

    def test_every_expert_is_reachable_by_a_valid_input(self):
        data = make_fixture()
        index = GGUFIndex(io.BytesIO(data))
        selected = set()
        for expert, token in enumerate(index.metadata["moe.route_tokens"]):
            result = infer(IndependentVerifiedReader(data), token)
            reference = eager_reference(io.BytesIO(data), token)
            self.assertEqual(result["selected_expert"], expert)
            np.testing.assert_array_equal(result["logits"], reference["logits"])
            selected.add(expert)
        self.assertEqual(selected, set(range(8)))

    def test_unselected_expert_corruption_does_not_enter_computation(self):
        data = make_fixture()
        index = GGUFIndex(io.BytesIO(data))
        unused = index.tensors["expert.7.up.weight"]
        result = infer(IndependentVerifiedReader(data, unused.offset + 65536))
        reference = eager_reference(io.BytesIO(data))
        np.testing.assert_array_equal(result["logits"], reference["logits"])


if __name__ == "__main__":
    unittest.main()

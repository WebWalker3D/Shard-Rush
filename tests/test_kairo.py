# SPDX-License-Identifier: CPAL-1.0
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import unittest

from kairo_support import BLOCK, PACK, commit_manifest, digest, fixture, repack, serving, upstream_server

BINARY = os.environ.get("SHARDRUSH_BIN", str(Path(__file__).resolve().parents[1] / "build/shardrush"))


class KairoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fx = fixture(self.root)

    def command(self, verb, *extra, base="http://127.0.0.1:1", ok=True, ticket=None, local=True, env=None):
        args = [BINARY, "kairo", verb, "--manifest-sha256", self.fx["pin"],
                "--timeout", "2", "--json"]
        if ticket:
            args += ["--ticket", str(ticket)]
        else:
            args += ["--base-url", base]
        if local:
            args += ["--manifest", str(self.fx["path"])]
        args += list(map(str, extra))
        result = subprocess.run(args, capture_output=True, text=True, timeout=20, env=env)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        return result

    def test_inspect_trusted_independent_snapshot(self):
        result = self.command("inspect")
        self.assertEqual(result["manifest_sha256"], self.fx["pin"])
        self.assertEqual(result["total_size"], len(self.fx["tape"]))
        self.assertEqual([e["path"] for e in result["entries"]],
                         [e["path"] for e in self.fx["manifest"]["entries"]])

    def read(self, output="range.bin", *, offset=0, length=1, entry="d/cross.bin", **kwargs):
        return self.command("read", "--entry", entry, "--offset", offset,
                            "--length", length, "--output", self.root / output, **kwargs)

    def test_cross_file_and_pack_boundaries_are_verified_before_slicing(self):
        with serving(self.fx["objects"]) as (server, base):
            result = self.read(offset=BLOCK - 50, length=2 * BLOCK + 100, base=base)
        self.assertEqual((self.root / "range.bin").read_bytes(),
                         self.fx["files"]["d/cross.bin"][BLOCK - 50:3 * BLOCK + 50])
        # Content repetition is valid and allows immutable memory block reuse.
        self.assertLessEqual(result["fetched_bytes"], 2 * BLOCK)
        self.assertGreater(result["verified_bytes"], 2 * BLOCK)
        self.assertTrue(all(req[3] == "identity" for req in server.requests))
        self.assertTrue(all(re.fullmatch(r"bytes=\d+-\d+", req[1]) for req in server.requests))

    def test_read_bounds_and_empty_file(self):
        self.read(entry="empty", length=0)
        self.assertEqual((self.root / "range.bin").read_bytes(), b"")
        for i, (offset, length) in enumerate([(0, 8 * 1024 * 1024 + 1), (2**64 - 1, 1), (0, -1), (0, "1e3"), (0, "1.0")]):
            with self.subTest(offset=offset, length=length):
                self.read(f"bad-{i}", offset=offset, length=length, ok=False)
                self.assertFalse((self.root / f"bad-{i}").exists())

    def test_reader_resolves_safe_file_symlinks(self):
        with serving(self.fx["objects"]) as (_, base):
            self.read(entry="link-chain", length=129, base=base)
        self.assertEqual((self.root / "range.bin").read_bytes(), self.fx["files"]["d/cross.bin"][:129])
        self.fx["manifest"]["entries"][-1]["target"] = "a.bin/../d/cross.bin"
        commit_manifest(self.fx)
        self.read(output="not-ready", entry="link-chain", ok=False)

    def probe(self, entry="d/cross.bin", mode="valid"):
        executable = Path(BINARY).parent / "kairo_source_probe"
        self.assertTrue(executable.is_file(), "build/kairo_source_probe must be built for common-reader tests")
        with serving(self.fx["objects"]) as (_, base):
            result = subprocess.run([str(executable), base, self.fx["pin"], str(self.fx["path"]), entry, mode],
                                    capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_common_reader_immutable_snapshots_unique_coverage_and_complete(self):
        result = self.probe(entry="link-chain")
        self.assertEqual(result["verified_bytes"], len(self.fx["files"]["d/cross.bin"]))
        result = self.probe(entry="-")
        self.assertEqual(result["verified_bytes"], len(self.fx["tape"]))

    def test_common_reader_fatal_integrity_state(self):
        self.fx["manifest"]["entries"][2]["sha256"] = "0" * 64
        commit_manifest(self.fx)
        self.assertTrue(self.probe(mode="poison")["poisoned"])

    def test_long_symlink_entry_has_bounded_identity(self):
        pieces = ["d" * 240] * 16
        entries = []
        for count in range(1, len(pieces) + 1):
            entries.append(dict(path="/".join(pieces[:count]), kind="dir", mode=0o755,
                                mod_time_ns=0, size=0, offset=0, sha256="", target=""))
        name = "/".join(pieces + ["f" * 100])
        entries += [dict(path=name, kind="file", mode=0o644, mod_time_ns=0,
                         size=0, offset=0, sha256="", target=""),
                    dict(path="z", kind="symlink", mode=0o777, mod_time_ns=0,
                         size=0, offset=0, sha256="", target=name)]
        self.fx["manifest"]["entries"] = entries
        self.fx["files"] = {name: b"long-name-fixture" * 10}
        repack(self.fx)
        self.probe(entry="z")

    def test_backing_block_can_exceed_read_request_limit(self):
        entry = copy.deepcopy(self.fx["manifest"]["entries"][0])
        self.fx["manifest"]["entries"] = [entry]
        self.fx["manifest"].update(block_size=16 * 1024 * 1024, pack_size=16 * 1024 * 1024)
        self.fx["files"] = {"a.bin": bytes(range(256)) * 65536}
        repack(self.fx)
        with serving(self.fx["objects"]) as (_, base):
            result = self.read(entry="a.bin", offset=100, length=1, base=base)
        self.assertEqual(result["fetched_bytes"], 16 * 1024 * 1024)
        self.assertEqual((self.root / "range.bin").read_bytes(), b"d")

    def test_full_snapshot_and_metadata(self):
        with serving(self.fx["objects"]) as (_, base):
            result = self.command("pull", "--dest", self.root / "snapshot", base=base)
        self.assertEqual(result["status"], "complete-snapshot")
        for entry in self.fx["manifest"]["entries"]:
            path = self.root / "snapshot" / entry["path"]
            if entry["kind"] == "file":
                self.assertEqual(path.read_bytes(), self.fx["files"][entry["path"]])
            elif entry["kind"] == "dir":
                self.assertTrue(path.is_dir())
            else:
                self.assertEqual(os.readlink(path), entry["target"])
            if entry["kind"] != "symlink":
                self.assertEqual(path.stat().st_mode & 0o777, entry["mode"])
            self.assertEqual(path.lstat().st_mtime_ns, entry["mod_time_ns"])
        receipt = json.loads((self.root / "snapshot/.kairo-receipt.json").read_text())
        self.assertEqual(receipt["scope"], "complete-snapshot")

    def test_selected_link_includes_chain_target_and_only_needed_parents(self):
        with serving(self.fx["objects"]) as (_, base):
            result = self.command("pull", "--dest", self.root / "selected", "--select", "link-chain", base=base)
        self.assertEqual(result["status"], "selected-artifact")
        self.assertEqual((self.root / "selected/link-chain").read_bytes(), self.fx["files"]["d/cross.bin"])
        self.assertFalse((self.root / "selected/a.bin").exists())
        self.assertFalse((self.root / "selected/empty-dir").exists())

    def test_selected_nested_file_excludes_sibling_payload(self):
        sibling = copy.deepcopy(self.fx["manifest"]["entries"][2])
        sibling["path"] = "d/unrelated.bin"
        self.fx["manifest"]["entries"].insert(3, sibling)
        self.fx["files"][sibling["path"]] = b"UNRELATED" * (BLOCK // 3)
        repack(self.fx)
        with serving(self.fx["objects"]) as (server, base):
            self.command("pull", "--dest", self.root / "selected", "--select", "d/cross.bin", base=base)
        self.assertFalse((self.root / "selected/d/unrelated.bin").exists())
        sibling_start = sibling["offset"]
        requested = {path.split("?")[0] for path, *_ in server.requests}
        exclusive = [p for p in self.fx["manifest"]["packs"] if p["offset"] >= sibling_start]
        self.assertTrue(exclusive)
        self.assertTrue(all(f"/packs/{p['sha256']}.pack" not in requested for p in exclusive))

    def test_intermediate_directory_link_does_not_select_sibling_pack(self):
        directory = copy.deepcopy(self.fx["manifest"]["entries"][1])
        file = copy.deepcopy(self.fx["manifest"]["entries"][2])
        sibling = dict(file, path="d/unrelated.bin")
        alias = dict(self.fx["manifest"]["entries"][-1], path="alias", target="d")
        pick = dict(alias, path="pick", target="alias/cross.bin")
        self.fx["manifest"]["entries"] = [alias, directory, file, sibling, pick]
        self.fx["files"] = {"d/cross.bin": b"A" * PACK, "d/unrelated.bin": b"B" * PACK}
        repack(self.fx)
        unrelated_pack = self.fx["manifest"]["packs"][1]["sha256"]
        for label, alias_target, pick_target in [("directory", "d", "alias/cross.bin"),
                                                ("root", ".", "alias/d/cross.bin")]:
            alias["target"], pick["target"] = alias_target, pick_target
            commit_manifest(self.fx)
            with self.subTest(intermediate=label), serving(self.fx["objects"]) as (server, base):
                destination = self.root / ("selected-through-" + label)
                self.command("pull", "--dest", destination, "--select", "pick", base=base)
                self.assertEqual((destination / "pick").read_bytes(), self.fx["files"]["d/cross.bin"])
                self.assertEqual({str(p.relative_to(destination)) for p in destination.rglob("*")},
                                 {"alias", "d", "d/cross.bin", "pick", ".kairo-receipt.json"})
                self.assertNotIn(f"/packs/{unrelated_pack}.pack", {path for path, *_ in server.requests})
                # Explicit directory selections retain their complete contents.
                explicit = self.root / ("explicit-" + label)
                self.command("pull", "--dest", explicit, "--select", "alias", base=base)
                self.assertEqual((explicit / "d/unrelated.bin").read_bytes(), self.fx["files"]["d/unrelated.bin"])
        # A directory reached at the end of a link chain also expands fully.
        alias["target"], pick["target"] = "d", "alias"
        commit_manifest(self.fx)
        with serving(self.fx["objects"]) as (_, base):
            final_directory = self.root / "final-directory-target"
            self.command("pull", "--dest", final_directory, "--select", "pick", base=base)
            self.assertEqual((final_directory / "pick/unrelated.bin").read_bytes(), self.fx["files"]["d/unrelated.bin"])

    def test_root_target_links_expand_manifest_once(self):
        template = self.fx["manifest"]["entries"][-1]
        count = 40000
        self.fx["manifest"]["entries"] = [dict(template, path=f"root-{index:05d}", target=".") for index in range(count)]
        self.fx["files"] = {}
        repack(self.fx)
        executable = Path(BINARY).parent / "kairo_source_probe"
        # This exercises closure only, without 40,000 filesystem publications.
        # A single expansion is small; the original N squared traversal cannot
        # complete its 1.6 billion set lookups within this generous time bound.
        result = subprocess.run([str(executable), "http://127.0.0.1:1", self.fx["pin"], str(self.fx["path"]),
                                 "root-00000", "closure"], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["entries"], count)

    def test_ignored_or_rounded_symlink_mtime_cannot_publish(self):
        empty = copy.deepcopy(self.fx["manifest"]["entries"][3])
        link = dict(self.fx["manifest"]["entries"][-1], target="empty")
        self.fx["manifest"]["entries"] = [empty, link]
        self.fx["files"] = {"empty": b""}
        repack(self.fx)
        source = self.root / "link_mtime_fault.c"
        library = self.root / "link_mtime_fault.so"
        source.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
int utimensat(int fd, const char *name, const struct timespec times[2], int flags) {
    static int (*real_utimensat)(int, const char *, const struct timespec *, int);
    if (!real_utimensat) real_utimensat = dlsym(RTLD_NEXT, "utimensat");
    const char *mode = getenv("KAIRO_TEST_LINK_MTIME");
    if (mode && (flags & AT_SYMLINK_NOFOLLOW)) {
        if (strcmp(mode, "ignore") == 0) return 0;
        struct timespec rounded[2] = {times[0], times[1]};
        rounded[0].tv_nsec = rounded[1].tv_nsec = 0;
        return real_utimensat(fd, name, rounded, flags);
    }
    return real_utimensat(fd, name, times, flags);
}
''')
        compiled = subprocess.run([os.environ.get("CC", "cc"), "-shared", "-fPIC", str(source), "-ldl", "-o", str(library)],
                                  capture_output=True, text=True, timeout=15)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        for mode in ["ignore", "round"]:
            with self.subTest(mode=mode):
                environment = dict(os.environ, LD_PRELOAD=str(library), KAIRO_TEST_LINK_MTIME=mode)
                destination = self.root / ("bad-link-mtime-" + mode)
                result = self.command("pull", "--dest", destination, "--select", "link-chain", ok=False, env=environment)
                self.assertIn("symlink", result.stderr)
                self.assertFalse(destination.exists())

    def test_exact_pin_checked_before_json(self):
        self.fx["path"].write_bytes(b"\xffnot-json secret-token")
        result = self.command("inspect", ok=False)
        self.assertIn("SHA-256", result.stderr)
        self.assertNotIn("UTF-8", result.stderr)
        self.assertNotIn("secret-token", result.stderr)

    def test_manifest_strict_json_rejections(self):
        raw = self.fx["raw"]
        variants = {
            "duplicate": raw.replace(b'"version":"kairo/1"', b'"version":"kairo/1","version":"kairo/1"'),
            "decoded-duplicate": raw.replace(b'"version":"kairo/1"', b'"version":"kairo/1","\\u0076ersion":"kairo/1"'),
            "alias": raw.replace(b'"version"', b'"Version"', 1),
            "unknown": raw.replace(b'"version"', b'"unknown"', 1),
            "float": raw.replace(b'"block_size":65536', b'"block_size":65536.0'),
            "exponent": raw.replace(b'"block_size":65536', b'"block_size":65536e0'),
            "overflow": re.sub(rb'"total_size":\d+', b'"total_size":18446744073709551616', raw),
            "invalid-utf8": raw.replace(b'a.bin', b'a\xffbin', 1),
            "surrogate": raw.replace(b'a.bin', b'a\\ud800bin', 1),
            "trailing": raw + b'{}',
            "missing-field": raw.replace(b'"target":"",', b'', 1),
            "depth": b'[' * 18 + b'0' + b']' * 18,
            "long-string": raw.replace(b'a.bin', b'a' * 4097, 1),
        }
        # Remove a nonterminal field reliably (target is last in independent entries).
        variants["missing-field"] = raw.replace(b',"target":""', b'', 1)
        for name, malformed in variants.items():
            with self.subTest(name=name):
                self.assertNotEqual(malformed, raw, "malformed fixture must change exact bytes")
                commit_manifest(self.fx, malformed)
                self.command("inspect", ok=False)

    def test_manifest_geometry_and_paths(self):
        original = copy.deepcopy(self.fx["manifest"])
        mutations = {
            "file-gap": lambda m: m["entries"][2].update(offset=m["entries"][2]["offset"] + 1),
            "file-overlap": lambda m: m["entries"][2].update(offset=0),
            "pack-gap": lambda m: m["packs"][1].update(offset=m["packs"][1]["offset"] + 1),
            "block-gap": lambda m: m["packs"][0]["blocks"][1].update(offset=BLOCK + 1),
            "size-limit": lambda m: m.update(total_size=2**40 + 1),
            "negative": lambda m: m.update(total_size=-1),
            "uppercase-hash": lambda m: m["packs"][0].update(sha256=m["packs"][0]["sha256"].upper()),
            "mode": lambda m: m["entries"][0].update(mode=0o4755),
            "empty-hash": lambda m: m["entries"][3].update(sha256="0" * 64),
            "traversal": lambda m: m["entries"][0].update(path="../out"),
            "reserved": lambda m: m["entries"][0].update(path=".kairo-receipt.json"),
            "missing-parent": lambda m: m["entries"][2].update(path="dd/cross.bin"),
            "escaping-link": lambda m: m["entries"][-1].update(target="../outside"),
            "cycle": lambda m: m["entries"][-2].update(target="link-chain"),
        }
        for name, mutation in mutations.items():
            with self.subTest(name=name):
                self.fx["manifest"] = copy.deepcopy(original)
                mutation(self.fx["manifest"])
                commit_manifest(self.fx)
                self.command("inspect", ok=False)

    def test_symlinks_resolve_before_later_parent_components(self):
        up = copy.deepcopy(self.fx["manifest"]["entries"][-1])
        up.update(path="d/up", target="..")
        self.fx["manifest"]["entries"].insert(3, up)
        self.fx["manifest"]["entries"][-1]["target"] = "d/up/../outside"
        commit_manifest(self.fx)
        self.command("inspect", ok=False)

    def test_dangling_link_allowed_full_tree_but_not_selected_readiness(self):
        self.fx["manifest"]["entries"][-1]["target"] = "missing"
        commit_manifest(self.fx)
        with serving(self.fx["objects"]) as (_, base):
            self.command("pull", "--dest", self.root / "full", base=base)
            self.command("pull", "--dest", self.root / "bad", "--select", "link-chain", base=base, ok=False)
        self.assertFalse((self.root / "bad").exists())

    def test_http_integrity_failures_never_publish(self):
        for fault in ["redirect", "status", "range", "length", "missing-length", "encoded",
                      "transfer-encoding", "corrupt", "truncated", "extra"]:
            with self.subTest(fault=fault), serving(self.fx["objects"], fault=fault) as (server, base):
                result = self.read(output=fault, base=base, ok=False)
                self.assertFalse((self.root / fault).exists())
                self.assertNotIn("must-not-leak", result.stderr)
                self.assertLessEqual(len(server.requests), 3)

    def test_cache_rehash_repair_and_credential_rotation(self):
        cache = self.root / "cache"
        token = self.root / "token"
        token.write_text("first-token\n")
        with serving(self.fx["objects"], token="first-token") as (_, base):
            first = self.command("read", "--entry", "d/cross.bin", "--offset", 0, "--length", 17,
                                 "--output", self.root / "first", "--cache", cache, "--token-file", token, base=base)
        self.assertEqual(first["fetched_bytes"], BLOCK)
        cached = list(cache.glob("*.block"))
        self.assertEqual(len(cached), 1)
        self.assertEqual(cached[0].stat().st_size, BLOCK)  # Boundary file slice cannot replace a block.
        token.write_text("rotated-token\n")
        with serving(self.fx["objects"], token="rotated-token") as (server, base):
            second = self.command("read", "--entry", "d/cross.bin", "--offset", 0, "--length", 17,
                                  "--output", self.root / "second", "--cache", cache, "--token-file", token, base=base)
            self.assertEqual(server.requests, [])
        self.assertEqual(second["fetched_bytes"], 0)
        self.assertEqual(second["reused_bytes"], BLOCK)
        cached[0].write_bytes(b"bad" + cached[0].read_bytes()[3:])
        with serving(self.fx["objects"], token="rotated-token") as (_, base):
            third = self.command("read", "--entry", "d/cross.bin", "--offset", 0, "--length", 17,
                                 "--output", self.root / "third", "--cache", cache, "--token-file", token, base=base)
        self.assertEqual(third["fetched_bytes"], BLOCK)

    def ticket(self, base, **overrides):
        data = dict(version="kairo/1", manifest_sha256=self.fx["pin"],
                    manifest_url=base + f"/manifests/{self.fx['pin']}.json?capability=secret-value",
                    pack_urls={p["sha256"]: [base + f"/packs/{p['sha256']}.pack?capability=secret-value"]
                               for p in self.fx["manifest"]["packs"]}, expires_at="2099-01-01T00:00:00Z")
        data.update(overrides)
        path = self.root / "ticket.json"
        path.write_text(json.dumps(data))
        return path

    def test_ticket_get_only_signed_query_fixture(self):
        with serving(self.fx["objects"]) as (server, base):
            ticket = self.ticket(base)
            self.read(ticket=ticket, local=False)
        self.assertTrue(all("capability=secret-value" in req[0] for req in server.requests))
        self.assertTrue(all(req[2] is None for req in server.requests))

    def test_ticket_mirror_retry_is_transport_only_and_bounded(self):
        with serving(self.fx["objects"], fault="disconnect") as (bad, bad_base), serving(self.fx["objects"]) as (good, good_base):
            ticket = self.ticket(good_base)
            data = json.loads(ticket.read_text())
            data["pack_urls"] = {p["sha256"]: [bad_base + f"/packs/{p['sha256']}.pack",
                                                  good_base + f"/packs/{p['sha256']}.pack"]
                                 for p in self.fx["manifest"]["packs"]}
            ticket.write_text(json.dumps(data))
            result = self.read(ticket=ticket)
            self.assertEqual(result["requests"], 2)
            self.assertEqual(len(bad.requests), 1)
            self.assertEqual(len(good.requests), 1)
        with serving(self.fx["objects"], fault="disconnect") as (bad, base):
            self.read(output="failed", base=base, ok=False)
            self.assertEqual(len(bad.requests), 3)

    def test_recovery_rehashes_retained_files_and_refuses_extra_objects(self):
        # A valid file is retained privately when a later selected file fails.
        self.fx["files"]["d/cross.bin"] = b"different" * (BLOCK // 2)
        repack(self.fx)
        later = self.fx["manifest"]["packs"][-1]
        good = self.fx["objects"][f"/packs/{later['sha256']}.pack"]
        self.fx["objects"][f"/packs/{later['sha256']}.pack"] = b"x" * len(good)
        with serving(self.fx["objects"]) as (_, base):
            self.command("pull", "--dest", self.root / "recovered", base=base, ok=False)
        self.assertFalse((self.root / "recovered").exists())
        stages = list(self.root.glob(".sr-kairo-*.part/tree"))
        self.assertEqual(len(stages), 1)
        stage = stages[0]
        self.assertEqual(stage.stat().st_mode & 0o777, 0o700)
        extra = stage / "unexpected"
        extra.write_bytes(b"do-not-publish")
        self.fx["objects"][f"/packs/{later['sha256']}.pack"] = good
        with serving(self.fx["objects"]) as (_, base):
            self.command("pull", "--dest", self.root / "recovered", base=base, ok=False)
        extra.unlink()
        (stage / "a.bin").write_bytes(b"corrupt-retained")
        with serving(self.fx["objects"]) as (_, base):
            self.command("pull", "--dest", self.root / "recovered", base=base)
        for path, expected in self.fx["files"].items():
            self.assertEqual((self.root / "recovered" / path).read_bytes(), expected)

    def test_ticket_validation_and_secret_free_errors(self):
        for key, value in [("manifest_sha256", "0" * 64), ("expires_at", "2000-01-01T00:00:00Z"),
                           ("expires_at", "1970-01-01T00:00:00Z"), ("expires_at", "1969-12-31T23:59:59Z"),
                           ("expires_at", "2099-02-30T00:00:00Z"), ("expires_at", "2099-01-01T00:00:00+99:00"),
                           ("pack_urls", None), ("pack_urls", {"0" * 64: []}),
                           ("manifest_url", "https://user:secret-value@example.invalid/x")]:
            with self.subTest(key=key, value=value):
                ticket = self.ticket("http://127.0.0.1:1", **{key: value})
                result = self.command("inspect", ticket=ticket, ok=False)
                self.assertNotIn("secret-value", result.stderr)
        ticket = self.ticket("http://127.0.0.1:1")
        data = ticket.read_bytes().replace(b'"version":', b'"Version":', 1)
        ticket.write_bytes(data)
        self.command("inspect", ticket=ticket, ok=False)
        ticket = self.ticket("http://127.0.0.1:1")
        self.command("inspect", "--token-file", self.root / "missing-token", ticket=ticket, ok=False)

    def test_ticket_duplicate_missing_and_mirror_limit(self):
        path = self.ticket("http://127.0.0.1:1")
        raw = path.read_bytes()
        for malformed in [raw.replace(b'"version":', b'"version":"kairo/1","\\u0076ersion":', 1),
                          raw.replace(b'"version": "kairo/1", ', b'', 1),
                          raw.replace(b'kairo/1', b'kairo\xff1', 1)]:
            with self.subTest(raw=malformed[:30]):
                path.write_bytes(malformed)
                self.command("inspect", ticket=path, ok=False)
        path = self.ticket("http://127.0.0.1:1", pack_urls={"0" * 64: ["http://127.0.0.1/a"] * 33})
        self.command("inspect", ticket=path, ok=False)

    def test_http_policy_requires_literal_loopback_or_opt_in(self):
        for base in ["http://example.invalid", "http://127.1", "http://2130706433", "http://0x7f000001",
                     "https://user:secret@example.invalid", "https://example.invalid/#fragment"]:
            with self.subTest(base=base):
                result = self.command("inspect", base=base, ok=False)
                self.assertNotIn("secret", result.stderr)
        self.command("inspect", "--allow-http", base="http://example.invalid")

    def test_post_publication_sync_failure_reports_published_state(self):
        # The injected fault occurs only for a directory containing the newly
        # published destination, after rename. No real storage fault is assumed.
        source = self.root / "sync_fault.c"
        library = self.root / "sync_fault.so"
        source.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
int fsync(int fd) {
    static int (*real_fsync)(int);
    if (!real_fsync) real_fsync = dlsym(RTLD_NEXT, "fsync");
    const char *name = getenv("KAIRO_TEST_PUBLISHED_LEAF");
    struct stat st, child;
    if (name && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && fstatat(fd, name, &child, 0) == 0) {
        errno = EIO;
        return -1;
    }
    return real_fsync(fd);
}
''')
        compiled = subprocess.run([os.environ.get("CC", "cc"), "-shared", "-fPIC", str(source), "-ldl", "-o", str(library)],
                                  capture_output=True, text=True, timeout=15)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        for verb in ["read", "pull"]:
            leaf = "published-" + verb
            environment = dict(os.environ, LD_PRELOAD=str(library), KAIRO_TEST_PUBLISHED_LEAF=leaf)
            args = [BINARY, "kairo", verb, "--base-url", "http://127.0.0.1:1", "--manifest", str(self.fx["path"]),
                    "--manifest-sha256", self.fx["pin"]]
            if verb == "read":
                args += ["--entry", "empty", "--offset", "0", "--length", "0", "--output", str(self.root / leaf)]
            else:
                args += ["--dest", str(self.root / leaf), "--select", "empty"]
            result = subprocess.run(args, env=environment, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("published;", result.stderr)
            self.assertTrue((self.root / leaf).exists())

    def test_no_overwrite_and_unsafe_local_paths(self):
        out = self.root / "existing"
        out.write_bytes(b"keep")
        self.read(output="existing", entry="empty", length=0, ok=False)
        self.assertEqual(out.read_bytes(), b"keep")
        self.command("pull", "--dest", out, "--select", "empty", ok=False)
        outside = self.root / "outside"
        outside.mkdir()
        (self.root / "via-link").symlink_to(outside, target_is_directory=True)
        self.read(output="via-link/new", entry="empty", length=0, ok=False)
        self.assertFalse((outside / "new").exists())
        public_cache = self.root / "public-cache"
        public_cache.mkdir(mode=0o755)
        self.command("inspect", "--cache", public_cache, ok=False)

    def test_file_and_pack_sha_are_required_for_publication(self):
        original = copy.deepcopy(self.fx["manifest"])
        self.fx["manifest"]["entries"][0]["sha256"] = "0" * 64
        commit_manifest(self.fx)
        with serving(self.fx["objects"]) as (_, base):
            self.command("pull", "--dest", self.root / "bad-file", "--select", "a.bin", base=base, ok=False)
        self.assertFalse((self.root / "bad-file").exists())
        self.fx["manifest"] = original
        first = self.fx["manifest"]["packs"][0]
        self.fx["objects"]["/packs/" + "0" * 64 + ".pack"] = self.fx["objects"][f"/packs/{first['sha256']}.pack"]
        first["sha256"] = "0" * 64
        commit_manifest(self.fx)
        with serving(self.fx["objects"]) as (_, base):
            self.command("pull", "--dest", self.root / "bad-pack", base=base, ok=False)
        self.assertFalse((self.root / "bad-pack").exists())


@unittest.skipUnless(os.environ.get("KAIRO_TRANSFER_BIN"), "actual Go KAIRO/1 interoperability requires KAIRO_TRANSFER_BIN")
class KairoUpstreamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.go = Path(os.environ["KAIRO_TRANSFER_BIN"])
        if not cls.go.is_file():
            raise AssertionError("KAIRO_TRANSFER_BIN was provided but is not an executable file")
        expected = "cf61262134f92d7f8b0012374a11908a6b584bf35a38e548aa98752339378975"
        if digest(cls.go.read_bytes()) != expected:
            raise AssertionError("KAIRO_TRANSFER_BIN does not match pinned upstream v0.1.0 Linux amd64 release")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "d").mkdir()
        (self.source / "empty-dir").mkdir()
        tape = bytes(range(256)) * (6 * 1024 * 1024 // 256) + b"actual-upstream-tail"
        self.files = {"a.bin": tape[:1048699], "d/cross.bin": tape[1048699:], "empty": b""}
        for name, data in self.files.items():
            (self.source / name).write_bytes(data)
            os.chmod(self.source / name, 0o640)
            os.utime(self.source / name, ns=(1700000000123456789,) * 2)
        (self.source / "link").symlink_to("d/cross.bin")
        (self.source / "link-chain").symlink_to("link")
        self.repo = self.root / "repo"
        pin_file = self.root / "pin"
        packed = subprocess.run([str(self.go), "pack", "--source", str(self.source), "--repo", str(self.repo),
                                 "--block-mib", "1", "--pack-mib", "2", "--id-file", str(pin_file)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(packed.returncode, 0, packed.stderr)
        self.pin = pin_file.read_text().strip()
        self.manifest_path = self.repo / "manifests" / (self.pin + ".json")
        self.manifest = json.loads(self.manifest_path.read_bytes())
        self.assertEqual(digest(self.manifest_path.read_bytes()), self.pin)
        self.assertLess(len({p["sha256"] for p in self.manifest["packs"]}), len(self.manifest["packs"]))
        self.token = self.root / "token"
        self.token.write_text("test-only-upstream-bearer-token-64-characters-for-local-testing-only\n")
        self.cert, self.key = self.root / "cert.pem", self.root / "key.pem"
        certificate = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                      "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                                      "-keyout", str(self.key), "-out", str(self.cert)],
                                     capture_output=True, text=True, timeout=20)
        self.assertEqual(certificate.returncode, 0, "could not prepare ephemeral TLS test certificate")

    def run_client(self, command, *args, base=None, ticket=None, tls=False, ok=True):
        options = [BINARY, "kairo", command, "--manifest-sha256", self.pin, "--timeout", "3", "--json"]
        if ticket:
            options += ["--ticket", str(ticket)]
        else:
            options += ["--base-url", base, "--token-file", str(self.token)]
        if tls:
            options += ["--ca", str(self.cert)]
        result = subprocess.run(options + list(map(str, args)), capture_output=True, text=True, timeout=35)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0)
        return result

    def test_actual_go_pack_http_tls_read_pull_and_verify(self):
        for tls in [False, True]:
            with self.subTest(tls=tls), upstream_server(self.go, self.repo, self.token,
                                                       self.cert if tls else None, self.key if tls else None) as base:
                if tls:
                    self.run_client("inspect", base=base, tls=False, ok=False)
                info = self.run_client("inspect", base=base, tls=tls)
                self.assertEqual(info["total_size"], sum(map(len, self.files.values())))
                output = self.root / ("tls-range" if tls else "http-range")
                read = self.run_client("read", "--entry", "d/cross.bin", "--offset", 1048450,
                                       "--length", 3 * 1024 * 1024, "--output", output, base=base, tls=tls)
                self.assertEqual(output.read_bytes(), self.files["d/cross.bin"][1048450:1048450 + 3 * 1024 * 1024])
                self.assertEqual(read["status"], "verified-range")
                dest = self.root / ("tls-full" if tls else "http-full")
                result = self.run_client("pull", "--dest", dest, base=base, tls=tls)
                self.assertEqual(result["status"], "complete-snapshot")
                verify = subprocess.run([str(self.go), "verify", "--manifest", str(self.manifest_path),
                                         "--manifest-sha256", self.pin, "--dest", str(dest)],
                                        capture_output=True, text=True, timeout=20)
                self.assertEqual(verify.returncode, 0, verify.stderr)
                selected = self.root / ("tls-selected" if tls else "http-selected")
                self.run_client("pull", "--dest", selected, "--select", "link-chain", base=base, tls=tls)
                self.assertEqual((selected / "link-chain").read_bytes(), self.files["d/cross.bin"])
                self.assertFalse((selected / "a.bin").exists())

    def test_actual_go_ticket_envelope_direct_urls(self):
        # The unchanged direct server forbids queries; signed-query behavior is
        # qualified separately by FixtureServer, not mislabeled as real S3.
        with upstream_server(self.go, self.repo) as base:
            ticket = self.root / "ticket.json"
            ticket.write_text(json.dumps(dict(version="kairo/1", manifest_sha256=self.pin,
                manifest_url=base + f"/manifests/{self.pin}.json", expires_at="2099-01-01T00:00:00Z",
                pack_urls={p["sha256"]: [base + f"/packs/{p['sha256']}.pack"] for p in self.manifest["packs"]})))
            result = self.run_client("pull", "--dest", self.root / "ticket-selected", "--select", "d/cross.bin", ticket=ticket)
            self.assertEqual(result["status"], "selected-artifact")
            self.assertEqual((self.root / "ticket-selected/d/cross.bin").read_bytes(), self.files["d/cross.bin"])

    def test_actual_go_empty_snapshot(self):
        empty = self.root / "empty-source"
        empty.mkdir()
        repo = self.root / "empty-repo"
        pin_file = self.root / "empty-pin"
        packed = subprocess.run([str(self.go), "pack", "--source", str(empty), "--repo", str(repo), "--id-file", str(pin_file)],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(packed.returncode, 0, packed.stderr)
        self.pin = pin_file.read_text().strip()
        with upstream_server(self.go, repo, self.token) as base:
            result = self.run_client("pull", "--dest", self.root / "empty-published", base=base)
            self.assertEqual(result["verified_bytes"], 0)
            self.assertEqual(result["status"], "complete-snapshot")


if __name__ == "__main__":
    unittest.main()

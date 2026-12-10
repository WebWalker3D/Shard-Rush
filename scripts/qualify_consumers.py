#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Execute real SRP/4/KAIRO model consumers and write reproducible JSON evidence.

Requires the optional pinned llama.cpp adapter and pretrained model. No runtime
patching, production KAIRO service, GPU, paid compute, or external network is used
by this script. Dependency acquisition/build is a separate explicit step.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from consumer_support import peer_bridge, kairo_bridge, qualify_moe, qualify_selected_corruption

LLAMA_REVISION = "758aae5ae0839f5fffb3aafc3bfa3c1da98269b0"
MODEL_SHA256 = "270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_llama(binary, mode, source, directory, name):
    logits = directory / (name+"-logits.bin")
    with (directory / (name+".log")).open("xb") as log:
        result = subprocess.run([str(binary), mode, str(source), str(logits)],
                                stdout=subprocess.PIPE, stderr=log, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError("llama adapter failed in " + name + "; inspect its log")
    evidence = json.loads(result.stdout)
    evidence["logits_bytes"] = logits.stat().st_size
    evidence["logits_sha256"] = digest(logits)
    with (directory / (name+".json")).open("x") as output:
        json.dump(evidence, output, indent=2)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path(os.environ.get("SHARDRUSH_BIN", ROOT/"build/shardrush")))
    parser.add_argument("--llama-bin", type=Path, default=os.environ.get("LLAMA_SRP4_BIN"))
    parser.add_argument("--model", type=Path, default=os.environ.get("SRP4_LLAMA_MODEL"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path)
    args = parser.parse_args()
    if args.llama_bin is None or args.model is None:
        parser.error("--llama-bin and --model (or LLAMA_SRP4_BIN/SRP4_LLAMA_MODEL) are required")
    if args.output.exists():
        parser.error("output already exists")
    if digest(args.model) != MODEL_SHA256:
        parser.error("model does not match the independently pinned pretrained GGUF")
    args.binary, args.llama_bin, args.model = args.binary.resolve(), args.llama_bin.resolve(), args.model.resolve()
    work = args.work_dir or Path(tempfile.mkdtemp(prefix="srp4-consumer-evidence-"))
    if args.work_dir is not None:
        work.mkdir(mode=0o700)  # no overwrite/reuse of an existing evidence directory
    import numpy as np
    report = dict(schema="srp4-consumer-qualification/1",
                  measured_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  host=dict(system=platform.platform(), machine=platform.machine(), python=platform.python_version(),
                            numpy=np.__version__, cpu_only=True),
                  llama_revision=LLAMA_REVISION, model_sha256=MODEL_SHA256,
                  model_bytes=args.model.stat().st_size, binary_sha256=digest(args.binary),
                  adapter_sha256=digest(args.llama_bin), work_directory=str(work.resolve()),
                  scope="Loopback CPU qualification; eager llama loading; tiny MoE harness is separate. No WAN, expXa or token-time production expert paging claim.")
    report["moe"] = [qualify_moe(args.binary, work/("moe-"+carrier), carrier) for carrier in ("peer", "kairo")]
    report["selected_corruption"] = [qualify_selected_corruption(args.binary, work/("corrupt-"+carrier), carrier)
                                     for carrier in ("peer", "kairo")]
    reference = run_llama(args.llama_bin, "local", args.model, work, "llama-local")
    results = {"local": reference}
    data = args.model.read_bytes()
    for carrier, manager in (("peer", peer_bridge), ("kairo", kairo_bridge)):
        directory = work/("llama-"+carrier)
        directory.mkdir(mode=0o700)
        with manager(args.binary, directory, data) as session:
            remote = run_llama(args.llama_bin, "stream", session["bridge"].path, directory, "result")
            session["bridge"].wait_success()
            for key in ("prompt_tokens", "generated_tokens", "logits_bytes", "logits_sha256"):
                if remote[key] != reference[key]:
                    raise AssertionError(carrier + " llama parity failed for " + key)
            if remote["cookie_read_calls"] <= 0 or remote["first_result_stats"]["verified_bytes"] <= 0:
                raise AssertionError("adapter did not read a verified stream")
            remote["raw_logits_bit_identical"] = True
            remote["token_ids_identical"] = True
            remote["fetched_ranges"] = session["ranges"]()
            results[carrier] = remote
    report["llama"] = results
    report["qualified"] = True
    with args.output.open("x") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")
    print(json.dumps(dict(qualified=True, report=str(args.output), model_sha256=MODEL_SHA256,
                          logits_sha256=reference["logits_sha256"], work_directory=str(work.resolve()))))


if __name__ == "__main__":
    main()

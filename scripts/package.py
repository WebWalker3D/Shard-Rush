#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Package the native executable, source, tests, evidence and license notices."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import tarfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("dist"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    binary = root / "build/shardrush"
    if not binary.is_file():
        parser.error("Run make first")
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    name = f"shardrush-0.5.0-linux-{platform.machine()}"
    archive = output / f"{name}.tar.gz"
    top = "shardrush-0.5.0"
    files = [root / p for p in ("LICENSE", "NOTICE", "THIRD_PARTY.md", "README.md", "Makefile", ".gitignore")]
    for directory in ("src", "tests", "docs", "scripts", "benchmarks", "sdk", "examples"):
        for path in sorted((root / directory).rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(root)
            if "__pycache__" in relative.parts or (directory == "benchmarks" and "work" in relative.parts):
                continue
            if path.suffix not in {".c", ".cpp", ".hpp", ".py", ".sh", ".md", ".json", ".csv", ".txt"}:
                continue
            files.append(path)
    files.append(binary)
    with tarfile.open(archive, "w:gz") as tar:
        for path in files:
            info = tar.gettarinfo(str(path), arcname=f"{top}/{path.relative_to(root)}")
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            with path.open("rb") as content:
                tar.addfile(info, content)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (output / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")
    print(json.dumps({"archive": str(archive), "bytes": archive.stat().st_size,
                      "sha256": digest, "files": len(files)}, indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Extract and verify the pinned upstream KAIRO/1 executable for optional tests.

This script never executes the downloaded program. The ordinary build and test
commands do not download dependencies. CI supplies the release archive explicitly.
"""
import argparse
import hashlib
import os
from pathlib import Path
import tarfile


RELEASE_URL = (
    "https://github.com/WebWalker3D/KAIRO-1/releases/download/v0.1.0/"
    "kairo-transfer-0.1.0-linux-bundle.tar.gz"
)
# Verified against SHA256SUMS at upstream commit
# 28a03b90908962489c8b529b482865faecabd604, before the first execution.
BINARY_SHA256 = "cf61262134f92d7f8b0012374a11908a6b584bf35a38e548aa98752339378975"
MEMBER = "kairo-transfer/bin/kairo-transfer-linux-amd64"
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_MEMBER = 32 * 1024 * 1024


def prepare(archive: Path, output: Path) -> str:
    if archive.stat().st_size > MAX_ARCHIVE:
        raise ValueError("upstream archive exceeds 64 MiB")
    executable = None
    total = 0
    with tarfile.open(archive, "r|gz") as bundle:
        for count, member in enumerate(bundle, 1):
            total += member.size
            if count > 256 or member.size < 0 or member.size > MAX_MEMBER or total > MAX_ARCHIVE:
                raise ValueError("upstream archive exceeds extraction bounds")
            if member.name != MEMBER:
                continue
            if executable is not None or not member.isfile():
                raise ValueError("upstream executable is not one unique regular member")
            content = bundle.extractfile(member)
            if content is None:
                raise ValueError("upstream executable is missing")
            with content:
                executable = content.read(MAX_MEMBER + 1)
            if len(executable) != member.size:
                raise ValueError("upstream executable is truncated")
    if executable is None or hashlib.sha256(executable).hexdigest() != BINARY_SHA256:
        raise ValueError("upstream executable SHA-256 does not match the pinned release")
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(executable)
            destination.flush()
            os.fsync(destination.fileno())
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return BINARY_SHA256


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        digest = prepare(args.archive, args.output)
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"KAIRO/1 test dependency preparation failed: {error}\n")
    print(f"Verified KAIRO/1 v0.1.0 executable: SHA-256 {digest}")


if __name__ == "__main__":
    main()

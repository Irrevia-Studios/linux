#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0

"""Compile a tab-separated Irrevia executable manifest."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import struct


MAGIC = b"IRREVIA-EXEC-1\n"
MAX_SIZE = 1024 * 1024
PURPOSES = {"app": 1, "system": 2, "helper": 3, "init": 4, "broker": 5,
            "code": 6, "module": 7}


def record(spec, line):
    purpose, principal, installed, image = line.split("\t")
    if purpose not in PURPOSES:
        raise ValueError(f"unknown executable purpose {purpose!r}")
    if len(principal) != 64 or any(char not in "0123456789abcdef" for char in principal):
        raise ValueError("principal must be 64 lowercase hexadecimal digits")
    principal = bytes.fromhex(principal)
    if not any(principal):
        raise ValueError("the all-zero principal is reserved")

    path = PurePosixPath(installed)
    name = installed.encode("utf-8")
    if (path.root != "/" or path == PurePosixPath("/") or str(path) != installed
            or ".." in path.parts or b"\0" in name or len(name) >= 4096):
        raise ValueError(f"invalid canonical installed path {installed!r}")

    with (spec.parent / image).open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha384").digest()
    key = hashlib.sha384(name).digest() + digest
    return key, principal + bytes((PURPOSES[purpose],)), name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path, help="purpose, principal, installed path and image TSV")
    parser.add_argument("manifest", type=Path, help="output manifest to sign")
    options = parser.parse_args()

    entries = {}
    size = len(MAGIC) + 4
    with options.spec.open(encoding="utf-8") as spec:
        for number, line in enumerate(spec, 1):
            line = line.removesuffix("\n")
            if not line or line.startswith("#"):
                continue
            try:
                key, value, name = record(options.spec, line)
                if key in entries:
                    raise ValueError("duplicate path and image")
                size += len(key) + len(value) + 6 + len(name) + 1
                if size > MAX_SIZE:
                    raise ValueError("manifest exceeds the kernel size bound")
                entries[key] = value, name
            except (OSError, ValueError) as exc:
                parser.error(f"{options.spec}:{number}: {exc}")

    if not entries:
        parser.error("manifest has no executable entries")
    with options.manifest.open("wb") as manifest:
        manifest.write(MAGIC)
        manifest.write(struct.pack("<I", len(entries)))
        names = bytearray()
        for key in sorted(entries):
            value, name = entries[key]
            manifest.write(key + value + struct.pack("<IH", len(names), len(name)))
            names.extend(name + b"\0")
        manifest.write(names)


if __name__ == "__main__":
    main()

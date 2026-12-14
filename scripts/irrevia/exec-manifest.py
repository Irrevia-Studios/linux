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
HOST_ROLES = {"system", "helper", "init", "broker"}
HOST_DATA_READER = 0x40
BPF_LOADER = 0x80


def canonical_name(installed):
    path = PurePosixPath(installed)
    name = installed.encode("utf-8")
    if (path.root != "/" or path == PurePosixPath("/") or str(path) != installed
            or ".." in path.parts or b"\0" in name or len(name) >= 4096):
        raise ValueError(f"invalid canonical installed path {installed!r}")
    return name


def load_roles(path, flag, roles):
    if path is None:
        return
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        try:
            name = canonical_name(line)
        except ValueError as exc:
            raise ValueError(f"{path}:{number}: {exc}") from exc
        roles[name] = roles.get(name, 0) | flag


def record(spec, line, roles):
    purpose, principal, installed, image = line.split("\t")
    if purpose not in PURPOSES:
        raise ValueError(f"unknown executable purpose {purpose!r}")
    if len(principal) != 64 or any(char not in "0123456789abcdef" for char in principal):
        raise ValueError("principal must be 64 lowercase hexadecimal digits")
    principal = bytes.fromhex(principal)
    if not any(principal):
        raise ValueError("the all-zero principal is reserved")

    name = canonical_name(installed)
    flags = roles.get(name, 0)
    if flags and purpose not in HOST_ROLES:
        raise ValueError(f"{installed!r} must have a host role to use an exception")
    with (spec.parent / image).open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha384").digest()
    key = hashlib.sha384(name).digest() + digest
    return key, principal + bytes((PURPOSES[purpose] | flags,)), name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path, help="purpose, principal, installed path and image TSV")
    parser.add_argument("manifest", type=Path, help="output manifest to sign")
    parser.add_argument("--host-data-readers", type=Path,
                        help="file listing host executables that may read untrusted data")
    parser.add_argument("--bpf-loaders", type=Path,
                        help="file listing host executables that may load runtime BPF")
    options = parser.parse_args()

    roles = {}
    try:
        load_roles(options.host_data_readers, HOST_DATA_READER, roles)
        load_roles(options.bpf_loaders, BPF_LOADER, roles)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    entries = {}
    listed = set()
    size = len(MAGIC) + 4
    with options.spec.open(encoding="utf-8") as spec:
        for number, line in enumerate(spec, 1):
            line = line.removesuffix("\n")
            if not line or line.startswith("#"):
                continue
            try:
                key, value, name = record(options.spec, line, roles)
                if key in entries:
                    raise ValueError("duplicate path and image")
                size += len(key) + len(value) + 6 + len(name) + 1
                if size > MAX_SIZE:
                    raise ValueError("manifest exceeds the kernel size bound")
                entries[key] = value, name
                listed.add(name)
            except (OSError, ValueError) as exc:
                parser.error(f"{options.spec}:{number}: {exc}")

    missing = roles.keys() - listed
    if missing:
        names = ", ".join(name.decode() for name in sorted(missing))
        parser.error(f"host role paths missing from manifest: {names}")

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

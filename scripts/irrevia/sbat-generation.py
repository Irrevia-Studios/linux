#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0

"""Validate the Irrevia generation in an assembled EFI SBAT section."""

import argparse
from pathlib import Path


def validate(section: str, expected: int) -> None:
    if not section.endswith("\n") or any(char in section for char in '\0\r"'):
        raise ValueError("expected newline-terminated SBAT records")

    header, *records = section.split("\n")
    if not header.startswith("sbat,1,"):
        raise ValueError("missing SBAT version 1 header")
    rows = []
    for record in records:
        fields = record.split(",")
        if fields[0].strip() == "irrevia":
            rows.append(fields)
    if len(rows) != 1:
        raise ValueError("expected exactly one irrevia SBAT record")
    row = rows[0]
    if row[0] != "irrevia" or len(row) != 6 or any(not field.strip() for field in row):
        raise ValueError("expected six nonempty fields in the irrevia SBAT record")
    if row[1] != str(expected):
        raise ValueError(f"irrevia generation {row[1]!r} does not match {expected}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("section", type=Path)
    parser.add_argument("generation", type=int)
    args = parser.parse_args()
    try:
        section = args.section.read_bytes().decode("ascii")
        validate(section, args.generation)
    except (OSError, ValueError) as error:
        parser.exit(1, f"SBAT validation failed: {error}\n")


if __name__ == "__main__":
    main()

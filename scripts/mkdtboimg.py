#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Minimal Android DTBO image builder (dt_table_header v0 format)."""

import argparse
import os
import struct
import sys

DT_TABLE_MAGIC = 0xD7B7AB1E
DT_TABLE_HEADER_SIZE = 32
DT_TABLE_ENTRY_SIZE = 32


def create_dtbo_image(output_path, dtbo_files, page_size=4096):
    if not dtbo_files:
        sys.stderr.write("error: no input .dtbo files specified\n")
        return 1

    payloads = []
    for path in dtbo_files:
        with open(path, "rb") as f:
            payloads.append(f.read())

    entry_count = len(payloads)
    header_and_entries_size = DT_TABLE_HEADER_SIZE + entry_count * DT_TABLE_ENTRY_SIZE

    entries = []
    padded_payloads = []
    offset = header_and_entries_size
    for data in payloads:
        dt_size = len(data)
        entries.append((dt_size, offset, 0, 0, 0, 0, 0, 0))
        pad = (-dt_size) % 4
        if pad:
            data = data + (b"\x00" * pad)
        padded_payloads.append(data)
        offset += len(data)

    total_size = offset
    header = struct.pack(
        ">8I",
        DT_TABLE_MAGIC,
        total_size,
        DT_TABLE_HEADER_SIZE,
        DT_TABLE_ENTRY_SIZE,
        entry_count,
        DT_TABLE_HEADER_SIZE,
        page_size,
        0,
    )

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "wb") as out:
        out.write(header)
        for entry in entries:
            out.write(struct.pack(">8I", *entry))
        for data in padded_payloads:
            out.write(data)

    return 0


def main(argv):
    parser = argparse.ArgumentParser(description="Create Android DTBO image")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_p = subparsers.add_parser("create", help="Create a dtbo.img")
    create_p.add_argument("output", help="Output dtbo.img path")
    create_p.add_argument(
        "--page_size", type=int, default=4096, help="Page size (default: 4096)"
    )
    create_p.add_argument("inputs", nargs="+", help="Input .dtbo files")

    args = parser.parse_args(argv)
    if args.command == "create":
        return create_dtbo_image(args.output, args.inputs, page_size=args.page_size)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

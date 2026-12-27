#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement scatter and gather I/O for anonymous pipes."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_pipe_pair as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_pipe_vectors.inc.hepta"
PINS = ("00c7967ae79a611263635267e157bb9c87f0e640b30b152ea74c59ff59f25bfc",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "dc1975cc0cf9447a04186ee03d59eb4f0702e1bd1adf766c9f6b66fdb562dc18",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "e84f90f2c62fe3a5844186a18e19f5bc0fdc0bda2b7c9c19609157dd1f0834ed")
PARENT = ("df5307b02fa2804aea12f7c03b676486989946cd0702872a0cfc0a399b7b938d",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "cc1df03eca76273107c5bb9cfbdb5ef7bc736db864a29ae6345027d4bfdba808",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "e5696452077ae7e627551d6ed3c906d46ba2a27d8a4379a0a6950def9201606a")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 5 and all(parts), "pipe vectors")
    selection, span, layout, result, implementation = parts
    start = events.index(b"fn pipe_transfer(")
    end = events.index(b"fn pipe_copy(", start)
    transfer = events[start:end]

    def replace(first, following, code):
        nonlocal transfer
        lo = transfer.index(first)
        hi = transfer.index(following, lo)
        transfer = change(transfer, transfer[lo:hi], code + b"\n")

    replace(b"  scatter:bool", b"  object:u64", selection)
    replace(b"  branch proceed span(", b"  rsi:usize", span)
    replace(b"  branch mapped transfer(", b"  shift:u64", layout)
    replace(b"  copied:u64", b"block done(status:", result)
    events = events[:start] + transfer + events[end:] + implementation
    return frame, files, metadata, processes, attrs, events


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed pipe_pair parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "pipe_vectors", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))

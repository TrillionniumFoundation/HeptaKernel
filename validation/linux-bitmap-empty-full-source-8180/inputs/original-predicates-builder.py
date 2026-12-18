#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build finite predicate bytes and bytewise expected booleans; never call HIA."""
from pathlib import Path
import hashlib
import json
import struct
import sys

LENGTHS = list(range(131)) + [255, 256, 257, 4095, 4096, 4097, 65535, 65536, 65537]
PATTERNS = ["zero-zero", "full-full", "full-zero", "zero-full",
            "alternating-complement", "same-sparse", "padding-both",
            "padding-left", "last-left", "last-both",
            "exact-alias", "overlap-one"]

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def fnv(raw):
    result = 14695981039346656037
    for byte in raw:
        result = ((result ^ byte) * 1099511628211) & 0xffffffffffffffff
    return format(result, "016x")

def set_bit(data, bit):
    data[bit // 8] |= 1 << (bit % 8)

def recipe(nbits, pattern):
    extent = 8 * ((nbits + 63) // 64)
    left = bytearray(extent)
    right = bytearray(extent)
    mode = 0
    if pattern == "zero-zero":
        pass
    elif pattern == "full-full":
        left[:] = b"\xff" * extent
        right[:] = b"\xff" * extent
    elif pattern == "full-zero":
        left[:] = b"\xff" * extent
    elif pattern == "zero-full":
        right[:] = b"\xff" * extent
    elif pattern == "alternating-complement":
        for byte in range(extent):
            left[byte] = 0xaa if byte % 2 else 0x55
            right[byte] = left[byte] ^ 0xff
    elif pattern == "same-sparse":
        for bit in range(nbits):
            if bit % 61 == 0 or bit % 97 == 3:
                set_bit(left, bit)
                set_bit(right, bit)
    elif pattern == "padding-both":
        for bit in range(nbits, extent * 8):
            set_bit(left, bit)
            set_bit(right, bit)
    elif pattern == "padding-left":
        for bit in range(nbits, extent * 8):
            set_bit(left, bit)
    elif pattern == "last-left":
        if nbits:
            set_bit(left, nbits - 1)
    elif pattern == "last-both":
        if nbits:
            set_bit(left, nbits - 1)
            set_bit(right, nbits - 1)
    elif pattern == "exact-alias":
        mode = 1
        for byte in range(extent):
            left[byte] = (byte * 73 + 19) & 0xff
        right[:] = left
    elif pattern == "overlap-one":
        mode = 2
        shared = bytes((byte * 29 + 0x53) & 0xff for byte in range(extent + 1))
        left[:] = shared[:extent]
        right[:] = shared[1:]
    else:
        raise ValueError("unknown byte recipe")
    answers = [1, 0, 1]
    for byte in range(extent):
        remaining = min(8, max(0, nbits - 8 * byte))
        mask = (1 << remaining) - 1
        answers[0] &= int(((left[byte] ^ right[byte]) & mask) == 0)
        answers[1] |= int(((left[byte] & right[byte]) & mask) != 0)
        answers[2] &= int(((left[byte] & (right[byte] ^ 0xff)) & mask) == 0)
    return bytes(left), bytes(right), mode, answers

def build():
    raw = bytearray(b"BPREDS01" + struct.pack("<II", 1680, 8200))
    rows = []
    for nbits in LENGTHS:
        for pattern in PATTERNS:
            row = len(rows)
            left, right, mode, answers = recipe(nbits, pattern)
            extra_left = (0, 1, 7)[row % 3]
            extra_right = (0, 3, 0, 11)[row % 4]
            raw += struct.pack("<9I", row, nbits, len(left), mode,
                               extra_left, extra_right, *answers)
            raw += left
            raw += right
            rows.append({"row": row, "nbits": nbits, "pattern": pattern,
                         "extent": len(left), "alias_mode": mode,
                         "extra_left": extra_left, "extra_right": extra_right,
                         "equal": answers[0], "intersects": answers[1], "subset": answers[2],
                         "left": identity(left), "right": identity(right),
                         "fnv_left": fnv(left), "fnv_right": fnv(right)})
    assert len(rows) == 1680
    fixture = bytes(raw)
    plan = {"schema": "heptakernel.linux-bitmap-predicates-fixed-fixture.v1",
            "fixture": identity(fixture), "records": len(rows),
            "lengths": LENGTHS, "patterns": PATTERNS, "maximum_extent": 8200,
            "rows": rows, "positive_placements": 3,
            "direct_positive_export_entries": 30240,
            "zero_size_export_entries": 24,
            "short_circuit_export_entries": 18,
            "short_circuit_nbits": [65, 129, 4294967295],
            "short_view_trap_entries": 48,
            "total_export_entry_attempts": 30330,
            "successful_return_entries": 30282,
            "scope": "Authored finite byte recipes and boolean expectations; no compiled HIA or C reference has executed."}
    return fixture, plan

def main():
    if len(sys.argv) != 2:
        raise SystemExit("one fresh output directory")
    output = Path(sys.argv[1])
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    fixture, plan = build()
    (output / "fixture.bin").write_bytes(fixture)
    (output / "fixture-plan.json").write_text(json.dumps(plan, sort_keys=True, separators=(",", ":")) + "\n",
                                            encoding="utf-8")
    print(json.dumps({"schema": "heptakernel.linux-bitmap-predicates-fixture-generation.v1",
                      "fixture": identity(fixture), "records": plan["records"],
                      "candidate_calls": 0, "compiler_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()


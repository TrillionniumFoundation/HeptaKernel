#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent per-bit review of the fixed pair fixture; no HIA or C execution."""
from pathlib import Path
import hashlib
import json
import struct
import sys

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def fnv1a64(raw):
    value = 14695981039346656037
    for byte in raw:
        value = ((value ^ byte) * 1099511628211) & ((1 << 64) - 1)
    return format(value, "016x")

def recipe_bit(pattern, side, bit, nbits):
    byte, lane = divmod(bit, 8)
    valid = bit < nbits
    if pattern == "zero-zero":
        return 0
    if pattern == "full-full":
        return 1
    if pattern == "full-zero":
        return int(side == 0)
    if pattern == "zero-full":
        return int(side == 1)
    if pattern == "alternating-complement":
        value = (0x55, 0xaa)[byte % 2]
        if side == 1:
            value = 255 - value
        return (value >> lane) & 1
    if pattern == "same-sparse":
        return int(valid and (bit % 61 == 0 or bit % 97 == 3))
    if pattern == "tail-and":
        return int(not valid)
    if pattern == "tail-andnot":
        return int(side == 0 and not valid)
    if pattern == "different-sparse":
        if side == 0:
            return int(valid and (bit % 61 == 0 or bit % 97 == 3))
        return int(valid and (bit % 7 == 0 or bit % 31 == 17))
    if pattern == "edge-bits":
        points = (0, 31, 32, 63, 64, nbits - 1) if side == 0 else (0, 32, 64, nbits - 2)
        return int(valid and bit in points)
    if pattern == "exact-alias":
        return (((73 * byte + 19) % 256) >> lane) & 1
    if pattern == "overlap-one":
        return (((29 * (byte + side) + 83) % 256) >> lane) & 1
    raise ValueError("unknown independent recipe")

def review_fixture(raw, plan):
    lengths = list(range(131)) + [255, 256, 257, 4095, 4096, 4097, 65535, 65536, 65537]
    patterns = ["zero-zero", "full-full", "full-zero", "zero-full",
                "alternating-complement", "same-sparse", "tail-and", "tail-andnot",
                "different-sparse", "edge-bits", "exact-alias", "overlap-one"]
    need(len(raw) >= 16 and raw[:8] == b"BWPAIR01", "whole fixed header")
    count, maximum = struct.unpack_from("<II", raw, 8)
    need(count == 1680 == plan["records"] == len(plan["rows"]) and maximum == 8200,
         "fixed row and size counts")
    need(plan["lengths"] == lengths and plan["patterns"] == patterns, "exact independent domain")
    need(identity(raw) == plan["fixture"], "complete fixture identity")
    cursor = 16
    output = ["BITMAP_WEIGHT_PAIR_GUARDED_V1"]
    total_valid_bits = 0
    total_payload_bits = 0
    cases = {}
    for index, row in enumerate(plan["rows"]):
        need(cursor + 32 <= len(raw), "whole row header")
        fields = struct.unpack_from("<8I", raw, cursor)
        cursor += 32
        nbits = lengths[index // 12]
        pattern = patterns[index % 12]
        extent = ((nbits + 63) // 64) * 8
        mode = 1 if pattern == "exact-alias" else 2 if pattern == "overlap-one" else 0
        left_extra = (0, 1, 7)[index % 3]
        right_extra = (0, 3, 0, 11)[index % 4]
        need(fields[:6] == (index, nbits, extent, mode, left_extra, right_extra),
             "exact row order, unsigned width and independent logical extents")
        need(row["row"] == index and row["nbits"] == nbits and row["pattern"] == pattern and
             row["extent"] == extent and row["alias_mode"] == mode and
             row["extra_left"] == left_extra and row["extra_right"] == right_extra,
             "plan literal agreement")
        need(cursor + 2 * extent <= len(raw), "both complete payloads")
        left = raw[cursor:cursor + extent]
        right = raw[cursor + extent:cursor + 2 * extent]
        cursor += 2 * extent
        need(identity(left) == row["left"] and identity(right) == row["right"],
             "independent complete payload identities")
        left_hash, right_hash = fnv1a64(left), fnv1a64(right)
        need(left_hash == row["fnv_left"] and right_hash == row["fnv_right"],
             "complete payload fingerprints")
        counts = [0, 0]
        for bit in range(extent * 8):
            a = (left[bit // 8] >> (bit % 8)) & 1
            b = (right[bit // 8] >> (bit % 8)) & 1
            need(a == recipe_bit(pattern, 0, bit, nbits) and
                 b == recipe_bit(pattern, 1, bit, nbits), "independent per-bit recipe including tail")
            if bit < nbits:
                counts[0] += int(a == 1 and b == 1)
                counts[1] += int(a == 1 and b == 0)
        need(tuple(counts) == fields[6:] == (row["and"], row["andnot"]) and
             0 <= counts[0] <= nbits and 0 <= counts[1] <= nbits, "independent bit counts")
        if mode == 1:
            need(left == right, "exact alias payload")
        if mode == 2:
            need(left[1:] == right[:-1], "one-byte overlapping payload")
        cases[(nbits, pattern)] = counts
        total_valid_bits += 2 * nbits
        total_payload_bits += 16 * extent
        for placement in range(3):
            output.append(",".join(map(str, ("ROW", index, placement, mode, nbits,
                          extent + left_extra, extent + right_extra, counts[0], counts[1],
                          counts[0], counts[1], counts[0], counts[1], left_hash, right_hash))))
    need(cursor == len(raw), "entire fixture EOF")
    for pointers in range(4):
        output.append("ZERO," + str(pointers) + ",0,0,0,0")
    short = 0
    for nbits in (1, 64, 65):
        for side in range(2):
            for function in range(4):
                output.append(",".join(map(str, ("SHORT", short, nbits, side, function, 0, "SIGILL"))))
                short += 1
    for side in range(2):
        for function in range(4):
            output.append(",".join(map(str, ("SHORT", short, 1, side, function, 1, "SIGILL"))))
            short += 1
    need(short == 32, "short-view control count")
    output.append("DONE,1680,3,4,16,32,20176,20208")
    controls = []
    for name, nbits, pattern, operation, wrong in (
            ("unmasked_and_tail", 1, "full-full", 0, 64),
            ("unmasked_andnot_tail", 1, "full-zero", 1, 64),
            ("complement_after_and", 65, "zero-zero", 1, 65),
            ("complement_left_operand", 1, "full-zero", 1, 0),
            ("omit_full_prefix", 65, "full-full", 0, 1),
            ("truncate_and_u16", 65536, "full-full", 0, 0),
            ("truncate_andnot_u16", 65536, "full-zero", 1, 0)):
        correct = cases[(nbits, pattern)][operation]
        need(correct != wrong, "fixed incorrect numerical control rejected")
        controls.append({"name": name, "nbits": nbits, "pattern": pattern,
                         "operation": operation, "expected": correct, "wrong": wrong, "rejected": True})
    result = ("\n".join(output) + "\n").encode("ascii")
    need(len(result) < 1024 * 1024, "original complete stdout allowance")
    return {"schema": "heptakernel.linux-bitmap-weight-pair-fixed-data-review.v1",
            "status": "FIXED_DATA_ORACLE_PASS", "fixture": identity(raw),
            "records": 1680, "valid_bits_checked": total_valid_bits,
            "payload_bits_checked": total_payload_bits,
            "expected_stdout": identity(result), "expected_stdout_lines": len(output),
            "successful_return_entries": 20176, "expected_trap_entries": 32,
            "total_export_entry_attempts": 20208, "negative_numerical_controls": controls,
            "candidate_calls": 0, "C_reference_calls": 0, "compiler_calls": 0,
            "native_calls": 0, "guest_calls": 0}, result

def main():
    need(len(sys.argv) == 4, "fixture, plan, fresh expected-output path")
    report, output = review_fixture(Path(sys.argv[1]).read_bytes(),
                                   json.loads(Path(sys.argv[2]).read_text(encoding="utf-8")))
    with Path(sys.argv[3]).open("xb") as stream:
        stream.write(output)
    print(json.dumps(report, sort_keys=True, indent=2))

if __name__ == "__main__":
    main()


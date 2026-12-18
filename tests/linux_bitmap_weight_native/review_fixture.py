#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the fixed bitmap-weight fixture as data and count individual valid bits."""
from pathlib import Path
import argparse
import hashlib
import json
import struct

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

def intended_bit(pattern, bit, nbits, extent):
    if pattern == "full":
        return 1
    if pattern == "zero":
        return 0
    if pattern == "first":
        return int(nbits != 0 and bit == 0)
    if pattern == "last":
        return int(nbits != 0 and bit == nbits - 1)
    if pattern == "alternating":
        byte = 0xaa if (bit // 8) % 2 else 0x55
        return (byte >> (bit % 8)) & 1
    if pattern == "sparse":
        return int(bit < nbits and (bit % 61 == 0 or bit % 97 == 0))
    if pattern == "padding":
        return int(nbits <= bit < extent * 8)
    raise ValueError("unknown fixed pattern")

def review_fixture(raw, plan):
    need(raw[:8] == b"BWGT01\0\0", "fixture magic")
    count, maximum = struct.unpack_from("<II", raw, 8)
    need(count == 1414 == plan["records"] == len(plan["rows"]) and maximum == 8200,
         "fixed finite shape")
    need(identity(raw) == {k: plan["fixture"][k] for k in identity(raw)}, "complete fixture identity")
    offset = 16
    expected = ["BITMAP_WEIGHT_GUARDED_V1"]
    witnesses = []
    for index, wanted in enumerate(plan["rows"]):
        need(offset + 16 <= len(raw), "whole row header")
        row, nbits, extent, answer = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        need((row, nbits, extent, answer) == (index, wanted["nbits"], wanted["extent"], wanted["expected"]),
             "literal row identity")
        need(0 <= nbits <= 65537 and extent == 8 * ((nbits + 63) // 64) and extent <= maximum,
             "word-backed unsigned row")
        need(offset + extent <= len(raw), "whole payload")
        data = raw[offset:offset + extent]
        offset += extent
        need(identity(data) == wanted["payload"] and fnv1a64(data) == wanted["fnv1a64"],
             "complete literal payload")
        total = 0
        for bit in range(extent * 8):
            value = (data[bit // 8] >> (bit % 8)) & 1
            need(value == intended_bit(wanted["pattern"], bit, nbits, extent), "independent recipe bit")
            if bit < nbits:
                total += value
        need(total == answer and 0 <= total <= nbits, "independent per-bit oracle")
        witnesses.append({"row": index, "nbits": nbits, "expected": total})
        for placement in range(3):
            for function in range(2):
                expected.append(",".join(map(str, ("ROW", index, placement, function,
                    nbits, extent, total, total, wanted["fnv1a64"]))))
    need(offset == len(raw), "complete fixture EOF")
    for pointer in range(2):
        for function in range(2):
            expected.append("ZERO," + str(pointer) + "," + str(function) + ",0")
    expected.append("DONE,1414,3,2,4,8488")
    controls = []
    def control(name, nbits, pattern, mutated):
        selected = next(r for r in plan["rows"] if r["nbits"] == nbits and r["pattern"] == pattern)
        need(mutated != selected["expected"], "fixed incorrect numerical control differs")
        controls.append({"name": name, "row": selected["row"], "correct": selected["expected"],
                         "mutated": mutated, "rejected": True})
    control("unmasked_last_word", 1, "full", 64)
    control("omit_full_prefix", 65, "full", 1)
    control("ignore_high_half", 33, "last", 0)
    control("truncate_counter_to_u16", 65536, "full", 0)
    output = ("\n".join(expected) + "\n").encode("ascii")
    return {"status": "FIXED_DATA_ORACLE_PASS", "records": count, "native_entries_expected": 8488,
            "fixture": identity(raw), "expected_stdout": identity(output),
            "negative_numerical_controls": controls,
            "candidate_or_HIA_functions_called": 0, "native_called": False,
            "compiler_called": False, "guest_or_kernel_called": False}, output

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture")
    parser.add_argument("plan")
    args = parser.parse_args()
    report, output = review_fixture(Path(args.fixture).read_bytes(),
                                    json.loads(Path(args.plan).read_text(encoding="utf-8")))
    print(json.dumps(report, sort_keys=True, indent=2))

if __name__ == "__main__":
    main()

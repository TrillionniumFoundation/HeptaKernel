#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bit-membership-set oracle for predicate fixtures; no HIA/C execution."""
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
    if pattern == "padding-both":
        return int(not valid)
    if pattern == "padding-left":
        return int(side == 0 and not valid)
    if pattern == "last-left":
        return int(valid and side == 0 and bit == nbits - 1)
    if pattern == "last-both":
        return int(valid and bit == nbits - 1)
    if pattern == "exact-alias":
        return (((73 * byte + 19) % 256) >> lane) & 1
    if pattern == "overlap-one":
        return (((29 * (byte + side) + 83) % 256) >> lane) & 1
    raise ValueError("unknown independent recipe")

def review_fixture(raw, plan):
    lengths = list(range(131)) + [255, 256, 257, 4095, 4096, 4097, 65535, 65536, 65537]
    patterns = ["zero-zero", "full-full", "full-zero", "zero-full",
                "alternating-complement", "same-sparse", "padding-both", "padding-left",
                "last-left", "last-both", "exact-alias", "overlap-one"]
    need(len(raw) >= 16 and raw[:8] == b"BPREDS01", "whole fixed header")
    count, maximum = struct.unpack_from("<II", raw, 8)
    need(count == 1680 == plan["records"] == len(plan["rows"]) and maximum == 8200,
         "fixed row and size counts")
    need(plan["lengths"] == lengths and plan["patterns"] == patterns, "exact independent domain")
    need(identity(raw) == plan["fixture"], "complete fixture identity")
    cursor = 16
    output = ["BITMAP_PREDICATES_GUARDED_V1"]
    total_valid_bits = 0
    total_payload_bits = 0
    cases = {}
    for index, row in enumerate(plan["rows"]):
        need(cursor + 36 <= len(raw), "whole row header")
        fields = struct.unpack_from("<9I", raw, cursor)
        cursor += 36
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
        left_set, right_set = set(), set()
        for bit in range(extent * 8):
            a = (left[bit // 8] >> (bit % 8)) & 1
            b = (right[bit // 8] >> (bit % 8)) & 1
            need(a == recipe_bit(pattern, 0, bit, nbits) and
                 b == recipe_bit(pattern, 1, bit, nbits), "independent per-bit recipe including tail")
            if bit < nbits:
                if a:
                    left_set.add(bit)
                if b:
                    right_set.add(bit)
        answers = [int(left_set == right_set), int(bool(left_set & right_set)),
                   int(left_set <= right_set)]
        need(tuple(answers) == fields[6:] == (row["equal"], row["intersects"], row["subset"]) and
             all(value in (0, 1) for value in answers), "independent bit-membership predicates")
        if mode == 1:
            need(left == right, "exact alias payload")
        if mode == 2:
            need(left[1:] == right[:-1], "one-byte overlapping payload")
        cases[(nbits, pattern)] = answers
        total_valid_bits += 2 * nbits
        total_payload_bits += 16 * extent
        for placement in range(3):
            output.append(",".join(map(str, ("ROW", index, placement, mode, nbits,
                          extent + left_extra, extent + right_extra,
                          *answers, *answers, *answers, left_hash, right_hash))))
    need(cursor == len(raw), "entire fixture EOF")
    for pointers in range(4):
        output.append("ZERO," + str(pointers) + ",1,0,1,1,0,1")
    early = 0
    for nbits in (65, 129, 4294967295):
        for function in range(6):
            output.append(",".join(map(str, ("EARLY", early, nbits, function,
                                            int(function % 3 == 1)))))
            early += 1
    need(early == 18, "all early decisive-word entries")
    short = 0
    for nbits in (1, 64, 65):
        for side in range(2):
            for function in range(6):
                output.append(",".join(map(str, ("SHORT", short, nbits, side, function, 0, "SIGILL"))))
                short += 1
    for side in range(2):
        for function in range(6):
            output.append(",".join(map(str, ("SHORT", short, 1, side, function, 1, "SIGILL"))))
            short += 1
    need(short == 48, "short-view control count")
    output.append("DONE,1680,3,6,24,18,48,30282,30330")
    controls = []
    for name, nbits, pattern, operation, wrong in (
            ("equal_unmasked_tail", 1, "padding-left", 0, 0),
            ("subset_unmasked_tail", 1, "padding-left", 2, 0),
            ("intersects_unmasked_tail", 1, "padding-both", 1, 1),
            ("equality_from_equal_weights", 64, "alternating-complement", 0, 1),
            ("reverse_subset_operands", 65, "zero-full", 2, 0),
            ("equal_omit_suffix", 65, "last-left", 0, 1),
            ("intersects_omit_suffix", 65, "last-both", 1, 0),
            ("subset_omit_suffix", 65, "last-left", 2, 1),
            ("truncate_nbits_u16", 65536, "full-zero", 0, 1),
            ("empty_intersects_true", 0, "full-full", 1, 1),
            ("noncanonical_boolean", 1, "full-full", 1, 2)):
        correct = cases[(nbits, pattern)][operation]
        need(correct != wrong, "fixed incorrect numerical control rejected")
        controls.append({"name": name, "nbits": nbits, "pattern": pattern,
                         "operation": operation, "expected": correct, "wrong": wrong, "rejected": True})
    result = ("\n".join(output) + "\n").encode("ascii")
    need(len(result) < 1024 * 1024, "original complete stdout allowance")
    return {"schema": "heptakernel.linux-bitmap-predicates-fixed-data-review.v1",
            "status": "FIXED_DATA_ORACLE_PASS", "fixture": identity(raw),
            "records": 1680, "valid_bits_checked": total_valid_bits,
            "payload_bits_checked": total_payload_bits,
            "expected_stdout": identity(result), "expected_stdout_lines": len(output),
            "successful_return_entries": 30282, "expected_trap_entries": 48,
            "short_circuit_entries": 18, "total_export_entry_attempts": 30330,
            "negative_numerical_controls": controls,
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


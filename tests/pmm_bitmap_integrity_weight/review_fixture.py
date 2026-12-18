#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure fixed-data composition of the original PMM and weight per-bit oracles."""
import hashlib
import struct

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def review(pmm_raw, pmm_plan, weight_raw, weight_plan, pmm_oracle, weight_oracle):
    need(pmm_raw[:8] == b"PMMFBT01" and struct.unpack_from("<II", pmm_raw, 8) == (608, 0),
         "exact PMM header")
    need(identity(pmm_raw) == {k: pmm_plan["fixture"][k] for k in identity(pmm_raw)}
         and pmm_plan["cases"] == 608 and len(pmm_plan["rows"]) == 608,
         "fixed complete PMM bytes and rows")
    at = 16
    lines = []
    pm = []
    distribution = {str(i): 0 for i in range(6)}
    for index, wanted in enumerate(pmm_plan["rows"]):
        need(at + 24 <= len(pmm_raw) and at == wanted["record_offset"], "PMM record offset")
        row, qn, sn, un, expected, zero = struct.unpack_from("<6I", pmm_raw, at)
        at += 24
        need(row == index == wanted["id"] and qn <= 25 and sn <= 8264 and un <= 1
             and expected == wanted["expected"] and expected <= 5 and zero == 0,
             "PMM literal row header")
        need(at + qn + sn + un <= len(pmm_raw), "PMM complete payload")
        request, state, unused = pmm_raw[at:at+qn], pmm_raw[at+qn:at+qn+sn], pmm_raw[at+qn+sn:at+qn+sn+un]
        need(wanted["data_offsets"] == {"request": at, "state": at+qn, "unused": at+qn+sn},
             "PMM complete declared payload offsets")
        need(identity(request) == wanted["request"] and identity(state) == wanted["state"]
             and identity(unused) == wanted["unused"], "PMM three original payload identities")
        at += qn + sn + un
        actual = pmm_oracle(request, state)
        need(actual == expected, "original independent PMM bit oracle")
        distribution[str(actual)] += 1
        pm.append({"row": index, "expected": actual})
        for placement in range(3):
            lines.append("PBFI," + ",".join(map(str, (index, placement, actual, actual, actual))))
    need(at == len(pmm_raw), "PMM complete EOF")
    lines.append("DONE,608,3,1824,1824,3648")
    pmm_stdout = ("\n".join(lines) + "\n").encode("ascii")
    original_weight_review, original_weight_stdout = weight_oracle(weight_raw, weight_plan)
    need(original_weight_review["status"] == "FIXED_DATA_ORACLE_PASS"
         and original_weight_review["records"] == 1414, "original complete weight-data oracle")
    at = 16
    prefix_witnesses = []
    lines.append("PACKED_WEIGHT_EXACT_CAPACITY_V1")
    for index, wanted in enumerate(weight_plan["rows"]):
        row, nbits, extent, expected = struct.unpack_from("<4I", weight_raw, at)
        at += 16
        data = weight_raw[at:at+extent]
        at += extent
        need(row == index and nbits == wanted["nbits"] and expected == wanted["expected"],
             "weight row follows full independent validation")
        packed_bytes = (nbits + 7) // 8
        prefix_bits = (nbits // 64) * 64
        need(packed_bytes <= extent and prefix_bits // 8 <= packed_bytes, "prefix within exact packed capacity")
        full = sum((data[bit // 8] >> (bit % 8)) & 1 for bit in range(nbits))
        prefix = sum((data[bit // 8] >> (bit % 8)) & 1 for bit in range(prefix_bits))
        tail = sum((data[bit // 8] >> (bit % 8)) & 1 for bit in range(prefix_bits, nbits))
        need(full == expected == prefix + tail, "independent packed full and prefix per-bit counts")
        prefix_witnesses.append({"row": index, "nbits": nbits, "packed_bytes": packed_bytes,
            "prefix_bits": prefix_bits, "full": full, "prefix": prefix, "tail": tail,
            "packed_payload": identity(data[:packed_bytes])})
        for placement in range(3):
            lines.append("PW," + ",".join(map(str, (index, placement, nbits, packed_bytes,
                         prefix_bits, full, prefix, full, prefix))))
    need(at == len(weight_raw), "weight complete EOF")
    for pointer in range(2):
        for function in range(2):
            lines.append("PZ," + str(pointer) + "," + str(function) + ",0")
    lines.append("PACKED_DONE,1414,3,4244,4244,8488")
    output = ("\n".join(lines) + "\n").encode("ascii")
    need(len(lines) == 6073 and len(output) < 1024 * 1024, "exact complete bounded transcript")
    return {"schema": "heptakernel.pmm-weight-six-object-fixed-data-review.v1",
        "status": "FIXED_DATA_ORACLES_PASS", "pmm_fixture": identity(pmm_raw),
        "weight_fixture": identity(weight_raw), "pmm_rows": 608,
        "packed_rows": 1414, "placements": 3, "pmm_native_entries": 3648,
        "packed_native_entries": 8488, "total_native_entries": 12136,
        "expected_stdout": identity(output), "original_pmm_stdout": identity(pmm_stdout),
        "original_weight_stdout": identity(original_weight_stdout),
        "pmm_status_distribution": distribution,
        "pmm_witnesses": pm, "packed_witnesses": prefix_witnesses,
        "original_weight_review": original_weight_review,
        "candidate_or_native_calls": 0, "HIA_compiler_calls": 0}, output

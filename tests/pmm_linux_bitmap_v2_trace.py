#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconstruct the complete fixed PMM catalog from actual binary guest returns."""
from __future__ import annotations
import struct
import sys
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_pmm_contiguous_qemu as original
import test_pmm_contiguous as model

VARIANTS = (
    "native", "invalid-state-refused", "inverted-bitmap-detected",
    "relative-pfn-alignment-detected", "skips-interval-validation-detected",
    "reserved-release-detected", "physical-corruption-detected",
    "stale-reply-detected", "reuse-skipped-fill-detected",
)
MACHINES = (("pc", "32M"), ("q35", "64M"))
GUARDS = struct.pack("<Q", 0x9192939495969798) * 6


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON key: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("Non-finite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def catalog(invalid=False):
    initial, packed, stats = original.make_cases(invalid)
    width = 64 + len(initial)
    require(len(packed) == stats["case_count"] * width, "Catalog extent differs")
    state = initial
    rows = []
    generations, live = [0] * original.PAGES, [0] * original.PAGES
    writes = verifications = reused = 0
    for index in range(stats["case_count"]):
        record = packed[index * width:(index + 1) * width]
        request, reply = record[:32], record[32:56]
        action, = struct.unpack_from("<Q", record, 56)
        result, expected_reply, after = model.oracle(request, b"\xa5" * 24, state)
        require(expected_reply == reply and after == record[64:], "Original oracle disagrees")
        require(action == (0 if result else 1 if struct.unpack_from("<Q", request)[0] == 0 else 2),
                "Physical action differs")
        if action:
            _, address, count = struct.unpack("<3Q", reply)
            start = (address - original.BASE) // model.PAGE
            require(original.PREFIX <= start < start + count <= original.PAGES,
                    "Physical extent is outside observer arena")
            for page in range(start, start + count):
                if action == 1:
                    require(live[page] == 0, "Overlapping live allocation")
                    live[page] = 1
                    generations[page] += 1
                    writes += 1
                    reused += generations[page] > 1
                else:
                    require(live[page] == 1, "Physical release has no live allocation")
                    live[page] = 0
                    verifications += 1
        rows.append(dict(index=index, result=result, request=request, reply=reply,
                         state=after, action=action, generations=tuple(generations),
                         live=tuple(live), writes=writes, verifications=verifications,
                         reused=reused))
        state = after
    require(not any(live) and writes == verifications and state == initial,
            "Catalog does not finish at its initial state")
    return initial, rows, dict(written_pages=writes, verified_pages=verifications,
                              reused_pages=reused, generations=generations, live=live)


def decode(raw):
    require(raw[:1] == b"E", "Guest did not complete original E820 admission")
    state_size = len(original.make_cases()[0])
    payload_size = 16 + 32 + 24 + state_size + len(GUARDS)
    offset, records = 1, []
    while raw[offset:offset + 1] == b"D":
        offset += 1
        require(len(raw) >= offset + payload_size, "Truncated actual-return record")
        payload = raw[offset:offset + payload_size]
        index, status = struct.unpack_from("<2Q", payload)
        records.append(dict(index=index, result=status, request=payload[16:48],
                            reply=payload[48:72], state=payload[72:72 + state_size],
                            guards=payload[72 + state_size:]))
        offset += payload_size
    if raw[offset:offset + 1] == b"F":
        require(len(raw) == offset + 17, "Failure trailer extent differs")
        stage, index = struct.unpack_from("<2Q", raw, offset + 1)
        return records, dict(kind="failure", stage=stage, index=index)
    require(raw[offset:offset + 1] == b"T", "Missing complete physical witness")
    expected = offset + 1 + 24 + 16 * original.PAGES + 1
    require(len(raw) == expected, "Physical witness extent differs")
    values = struct.unpack_from("<" + "Q" * (3 + 2 * original.PAGES), raw, offset + 1)
    return records, dict(kind="complete", marker=raw[-1:], written_pages=values[0],
                         verified_pages=values[1], reused_pages=values[2],
                         generations=list(values[3:3 + original.PAGES]),
                         live=list(values[3 + original.PAGES:]))


def mismatch_stage(actual, expected):
    for key, stage in (("result", 20), ("request", 30), ("reply", 40), ("state", 50)):
        if actual[key] != expected[key]:
            return stage
    if actual["guards"] != GUARDS:
        return 60
    return None


def physical_failure_index(rows, variant):
    """Independent per-page model of each deliberately broken physical action."""
    stored = [0] * original.PAGES
    corrupted = False
    for row in rows:
        if not row["action"]:
            continue
        _, address, count = struct.unpack("<3Q", row["reply"])
        start = (address - original.BASE) // model.PAGE
        if row["action"] == 1:
            for page in range(start, start + count):
                generation = row["generations"][page]
                if variant != "reuse-skipped-fill-detected" or generation == 1:
                    stored[page] = generation
            if variant == "physical-corruption-detected" and not corrupted:
                stored[start] = -1
                corrupted = True
        elif any(stored[page] != row["generations"][page] for page in range(start, start + count)):
            return row["index"]
    raise ValueError("Physical control is not observable in the original catalog")


def verify(raw, variant):
    require(variant in VARIANTS, "Unknown guest variant")
    invalid = variant == "invalid-state-refused"
    _, expected, witness = catalog(invalid)
    records, terminal = decode(raw)
    require(0 < len(records) <= len(expected), "Actual return count differs")
    mismatches = []
    for index, actual in enumerate(records):
        require(actual["index"] == index, "Actual-return catalog order differs")
        stage = mismatch_stage(actual, expected[index])
        if stage is not None:
            mismatches.append((index, stage))
    if variant in ("native", "invalid-state-refused"):
        require(len(records) == len(expected) and not mismatches, "Complete catalog mismatch")
        require(terminal == dict(kind="complete", marker=b"R" if invalid else b"C", **witness),
                "Physical generation/live witness differs")
        return dict(status="PASS", actual_allocator_calls=len(records),
                    written_pages=witness["written_pages"], verified_pages=witness["verified_pages"],
                    reused_pages=witness["reused_pages"], max_generation=max(witness["generations"]),
                    final_live_pages=sum(witness["live"]), full_catalog=True)
    require(terminal["kind"] == "failure" and terminal["index"] == len(records) - 1,
            "Incorrect provider did not fail at its last actual return")
    stage = terminal["stage"]
    require(stage != 250, "An exception is not accepted as a semantic control detection")
    if variant in ("physical-corruption-detected", "reuse-skipped-fill-detected"):
        require(not mismatches and stage == 91, "Physical control failed outside actual page-content comparison")
        last = expected[len(records) - 1]
        require(last["action"] == 2, "Physical control did not fail during release verification")
        require(terminal["index"] == physical_failure_index(expected, variant),
                "Physical control failed at an unrelated page lifetime")
        if variant == "reuse-skipped-fill-detected":
            require(last["reused"] > 0 and max(last["generations"]) > 1,
                    "Reuse control failed before a new page generation")
    else:
        require(mismatches == [(len(records) - 1, stage)], "Wrong mismatch or failure attribution")
        if variant == "stale-reply-detected":
            require(len(records) == 5 and stage == 40 and records[-1]["reply"] == b"\xa5" * 24,
                    "Stale-reply control did not reject the unpublished per-call reply")
        if variant == "reserved-release-detected":
            require(len(records) == 1 and stage == 20, "Reserved release control failed elsewhere")
        if variant == "skips-interval-validation-detected":
            require(len(records) == 167 and stage == 20 and records[-1]["result"] == 0,
                    "Interval control did not expose the false contiguous allocation")
        if variant in ("inverted-bitmap-detected", "relative-pfn-alignment-detected"):
            first_claim = next(row["index"] for row in expected if row["action"] == 1)
            require(terminal["index"] == first_claim and stage ==
                    (50 if variant == "inverted-bitmap-detected" else 40),
                    "Bitmap/alignment control failed outside the first physical claim")
    return dict(status="DETECTED", actual_allocator_calls=len(records) - (variant == "stale-reply-detected"),
                actual_return_records=len(records), failure_stage=stage, failure_index=terminal["index"],
                completed_prefix_records=len(records) - 1)

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete original complement corpus and independent native-buffer expectations."""
from __future__ import annotations

import gzip
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_bitmap_complement_v1_cases as original
import linux_bitmap_complement_v1_reference as reference

EXPORTS = tuple(reference.ENTRIES)
SCHEMA = "heptakernel.linux-bitmap-complement-native-record.v1"
ORIGINAL_CASES = 1174
ORDINARY_CALLS = ORIGINAL_CASES * 8 + 512 + 512


def cases():
    count = 0
    for item in original.selected_cases():
        source, initial, nbits = item["arguments"]
        count += 1
        for alignment in range(8):
            yield dict(group="original", label=item["label"], entry=item["entry"],
                       source=bytes(source), initial=bytes(initial), nbits=nbits,
                       source_alignment=alignment, destination_alignment=(3 * alignment + 1) % 8)
    assert count == ORIGINAL_CASES == original.PLANNED_CASES
    for entry, width in reference.ENTRIES.items():
        for source_alignment in range(8):
            for destination_alignment in range(8):
                for nbits in (1, width - 1, width, width + 1):
                    yield dict(group="independent-alignments", label=f"{entry}/{nbits}",
                               entry=entry, source=original.patterned(24, 19),
                               initial=original.patterned(24, 167), nbits=nbits,
                               source_alignment=source_alignment,
                               destination_alignment=destination_alignment)
        for value in range(256):
            yield dict(group="every-byte-value", label=f"{entry}/{value}", entry=entry,
                       source=bytes([value]) * 24, initial=bytes([value ^ 173]) * 24,
                       nbits=width + 1, source_alignment=value % 8,
                       destination_alignment=(value // 8) % 8)


def expected(index, case):
    source, initial = case["source"], case["initial"]
    result = reference.expected(case["entry"], source, initial, case["nbits"])
    before, after = [], []
    for position, (old, new, alignment) in enumerate((
        (source, source, case["source_alignment"]),
        (initial, result["output"], case["destination_alignment"]),
    )):
        prefix = bytes([0x91 + position]) * (32 + alignment)
        suffix = bytes([0xE1 + position]) * 32
        before.append((prefix + old + suffix).hex())
        after.append((prefix + new + suffix).hex())
    return dict(schema=SCHEMA, index=index, group=case["group"], label=case["label"],
                entry=case["entry"], raw_nbits=case["nbits"],
                alignments=[case["source_alignment"], case["destination_alignment"]],
                lengths=[len(source), len(initial)], before=before, after=after,
                result=result["return"])


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def read_json(line):
    def invalid_constant(value):
        raise ValueError("Non-finite JSON number: " + value)
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(line, parse_constant=invalid_constant, object_pairs_hook=unique_object)


def replay_stream(stream, expect_mismatch=False):
    """Bind every record to the full ordered catalog, including original input bytes."""
    count = 0
    for index, case in enumerate(cases()):
        line = next(stream, None)
        if line is None:
            raise ValueError("Incomplete complement native catalog")
        observed, wanted = read_json(line), expected(index, case)
        count += 1
        if canonical(observed) != canonical(wanted):
            if not expect_mismatch:
                raise ValueError("Complement native record differs at " + str(index))
            if next(stream, None) is not None:
                raise ValueError("Extra records after first detected incorrect result")
            # Incorrect providers still receive the same complete input allocation.
            immutable = set(wanted) - {"result", "after"}
            if canonical({k: observed.get(k) for k in immutable}) != canonical({k: wanted[k] for k in immutable}):
                raise ValueError("Incorrect-provider catalog input differs")
            if set(observed) != set(wanted):
                raise ValueError("Incorrect-provider fields differ")
            return dict(status="DETECTED", calls_before_detection=count,
                        mismatch_index=index, last_observation=observed)
    if count != ORDINARY_CALLS or next(stream, None) is not None:
        raise ValueError("Complement native catalog length differs")
    if expect_mismatch:
        raise ValueError("Incorrect provider was accepted")
    return dict(status="PASS", records=count, original_cases=ORIGINAL_CASES,
                original_alignment_calls=ORIGINAL_CASES * 8,
                independent_alignment_calls=512, every_byte_value_calls=512)


def replay_file(path, expect_mismatch=False):
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        return replay_stream(stream, expect_mismatch)

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer/data oracle for a supplied group collection; never executes HIA."""
from __future__ import annotations
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError("Group accounting oracle requires Python without -O or -OO")

MASK = (1 << 64) - 1
INVALID = (1 << 64) - 22
MAX_LEAVES = MASK // 160
PID_MAX = (1 << 31) - 1

def pack(words):
    assert all(type(word) is int and 0 <= word <= MASK for word in words)
    return struct.pack("<" + "Q" * len(words), *words)

def descriptor(count, *, tgid=42, group=9001, page=12, io=1, mode=0):
    return pack((1, tgid, group, page, io, mode, count, 0))

def leaf(tid=42, incarnation=7001, *, tgid=42, group=9001, page=12, io=1,
         mode=0, phase=1, sequence=1, counters=(0,) * 10):
    assert len(counters) == 10
    return pack((1, phase, tid, incarnation, tgid, group, sequence, page, io, mode) + tuple(counters))

def changed(raw, word, value):
    words = list(struct.unpack("<" + "Q" * (len(raw) // 8), raw))
    words[word] = value
    return pack(words)

def canonical_leaf(words):
    version, phase, tid, incarnation, tgid, group, sequence, page, io, mode = words[:10]
    values = words[10:]
    return (version == 1 and phase in (1, 2) and 1 <= tid <= PID_MAX
        and incarnation != 0 and 1 <= tgid <= PID_MAX and group != 0
        and 10 <= page <= 63 and io in (0, 1) and mode in (0, 1)
        and (sequence != 0 or (phase == 1 and not any(values)))
        and (io == 1 or words[16:18] == (0, 0)))

def predict(config, records, before):
    """Return full-u64 status and complete output bytes without changing any input."""
    assert type(config) is type(records) is type(before) is bytes
    if len(config) != 64 or len(before) != 128:
        return INVALID, before, "fixed-root-shape"
    version, tgid, group, page, io, mode, count, reserved = struct.unpack("<8Q", config)
    if not (version == 1 and 1 <= tgid <= PID_MAX and group != 0
            and 10 <= page <= 63 and io in (0, 1) and mode in (0, 1)
            and count <= MAX_LEAVES and reserved == 0):
        return INVALID, before, "descriptor"
    if len(records) != count * 160:
        return INVALID, before, "leaf-root-shape"
    decoded = []
    identities = set()
    for index in range(count):
        words = struct.unpack("<20Q", records[index * 160:(index + 1) * 160])
        if not canonical_leaf(words):
            return INVALID, before, "leaf-canonical"
        if (words[4], words[5], words[7], words[8], words[9]) != (tgid, group, page, io, mode):
            return INVALID, before, "group-metadata"
        identity = (words[2], words[3])
        if identity in identities:
            return INVALID, before, "duplicate-full-identity"
        identities.add(identity)
        decoded.append(words)
    # Big integers and a set deliberately differ from the HIA sequential SSA loops.
    user = sum(row[10] for row in decoded) & MASK
    system = sum(row[11] for row in decoded) & MASK
    runtime = sum(row[12] for row in decoded) & MASK
    rss = max((row[13] for row in decoded), default=0)
    minflt = sum(row[14] for row in decoded) & MASK
    majflt = sum(row[15] for row in decoded) & MASK
    inblock = sum(row[16] // 512 for row in decoded) & MASK
    oublock = sum(row[17] // 512 for row in decoded) & MASK
    nvcsw = sum(row[18] for row in decoded) & MASK
    nivcsw = sum(row[19] for row in decoded) & MASK
    current = (1, mode, user, system, runtime)
    raw = (1, page, user, system, rss, minflt, majflt, inblock, oublock, nvcsw, nivcsw)
    return 0, pack(current + raw), "success"

def poison(seed, size=128):
    return bytes((seed * 31 + index * 73 + 5) & 255 for index in range(size))

def cases():
    result = []
    def add(name, config, records, success, expected=None, before=None):
        if before is None:
            before = poison(len(result) + 1)
        result.append(dict(name=name, descriptor=config, leaves=records, before=before,
            expected_status=0 if success else INVALID, explicit_output=expected))
    add("empty_identity", descriptor(0), b"", True,
        pack((1, 0, 0, 0, 0, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0)))
    add("empty_mode1_page63", descriptor(0, mode=1, page=63), b"", True,
        pack((1, 1, 0, 0, 0, 1, 63, 0, 0, 0, 0, 0, 0, 0, 0, 0)))
    initial = leaf(sequence=0)
    add("initial_live_sequence0", descriptor(1), initial, True)
    values = (101, 203, 401, 17, 19, 23, 513, 1535, 29, 31)
    ordinary = leaf(counters=values)
    explicit = pack((1, 0, 101, 203, 401, 1, 12, 101, 203, 17, 19, 23, 1, 2, 29, 31))
    add("one_distinct_fields", descriptor(1), ordinary, True, explicit)
    add("sealed_is_readable", descriptor(1), leaf(phase=2, counters=values), True, explicit)
    add("max_sequence_live", descriptor(1), leaf(sequence=MASK, counters=values), True, explicit)
    add("max_sequence_sealed", descriptor(1), leaf(phase=2, sequence=MASK, counters=values), True, explicit)
    add("same_tid_different_incarnations", descriptor(2),
        leaf(42, 100, counters=values) + leaf(42, 101, counters=values), True)
    add("same_incarnation_different_tids", descriptor(2),
        leaf(42, 100, counters=values) + leaf(43, 100, counters=values), True)
    add("full_width_task_group_tags", descriptor(1, group=MASK),
        leaf(PID_MAX, MASK, group=MASK, counters=values), True)
    add("tid_need_not_equal_tgid", descriptor(1), leaf(43, 100, counters=values), True)
    add("two_tasks_256_each", descriptor(2),
        leaf(42, 1, counters=(0, 0, 0, 0, 0, 0, 256, 256, 0, 0))
        + leaf(43, 1, counters=(0, 0, 0, 0, 0, 0, 256, 256, 0, 0)), True,
        pack((1, 0, 0, 0, 0, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0)))
    add("one_task_two_256_events_already_totaled", descriptor(1),
        leaf(counters=(0, 0, 0, 0, 0, 0, 512, 512, 0, 0)), True,
        pack((1, 0, 0, 0, 0, 1, 12, 0, 0, 0, 0, 0, 1, 1, 0, 0)))
    add("rss_max_not_sum", descriptor(2),
        leaf(42, 1, counters=(0, 0, 0, 23, 0, 0, 0, 0, 0, 0))
        + leaf(43, 1, counters=(0, 0, 0, 31, 0, 0, 0, 0, 0, 0)), True,
        pack((1, 0, 0, 0, 0, 1, 12, 0, 0, 31, 0, 0, 0, 0, 0, 0)))
    add("submicrosecond_ns_preserved", descriptor(2),
        leaf(42, 1, counters=(3, 7, 11, 0, 0, 0, 0, 0, 0, 0))
        + leaf(43, 1, counters=(5, 13, 17, 0, 0, 0, 0, 0, 0, 0)), True,
        pack((1, 0, 8, 20, 28, 1, 12, 8, 20, 0, 0, 0, 0, 0, 0, 0)))
    for page in (10, 12, 63):
        for mode in (0, 1):
            for io in (0, 1):
                numbers = tuple(value if io or index not in (6, 7) else 0
                                for index, value in enumerate(values))
                add(f"metadata_page{page}_mode{mode}_io{io}", descriptor(1, page=page, mode=mode, io=io),
                    leaf(page=page, mode=mode, io=io, counters=numbers), True)
    for count in (1, 2, 3, 17, 64, 257):
        records = b"".join(leaf(index + 1, MASK - index, counters=tuple((index + 1) * (j + 3) for j in range(10)))
                           for index in range(count))
        add(f"count_{count}", descriptor(count), records, True)
    for field in range(10):
        first = [0] * 10; second = [0] * 10
        first[field] = MASK; second[field] = 1
        add(f"numeric_wrap_or_max_field_{field}", descriptor(2),
            leaf(42, 1, counters=first) + leaf(43, 1, counters=second), True)
    add("all_numeric_max_three_rows", descriptor(3),
        b"".join(leaf(42 + n, 1, counters=(MASK,) * 10) for n in range(3)), True)
    for value in (0, 1, 255, 256, 511, 512, 513, 1023, 1024, 1 << 32, 1 << 63, MASK):
        numbers = (value, value, value, value, value, value, value, value, value, value)
        add("io_and_cpu_boundary_" + str(value), descriptor(1), leaf(counters=numbers), True)
    for size in (0, 1, 63, 65, 72):
        add(f"descriptor_shape_{size}", bytes(size), ordinary, False)
    for size in (0, 1, 127, 129, 136):
        add(f"public_shape_{size}", descriptor(1), ordinary, False, before=poison(90, size))
    for size in (0, 1, 159, 161, 319, 321):
        add(f"leaf_exact_shape_{size}", descriptor(1), bytes(size), False)
    bad_descriptor = {
        0: (0, 2, (1 << 32) + 1, MASK),
        1: (0, PID_MAX + 1, (1 << 32) + 42, MASK),
        2: (0,),
        3: (0, 9, 64, (1 << 32) + 12, MASK),
        4: (2, (1 << 32) + 1, MASK),
        5: (2, (1 << 32) + 1, MASK),
        6: (0, 2, 1 << 32, MAX_LEAVES + 1, 1 << 63, MASK),
        7: (1, 1 << 32, MASK),
    }
    for field, alternatives in bad_descriptor.items():
        for value in alternatives:
            add(f"descriptor_field_{field}_{value}", changed(descriptor(1), field, value), ordinary, False)
    bad_leaf = {
        0: (0, 2, (1 << 32) + 1),
        1: (0, 3, (1 << 32) + 1),
        2: (0, PID_MAX + 1, (1 << 32) + 42),
        3: (0,),
        4: (0, 43, PID_MAX + 1, (1 << 32) + 42),
        5: (0, 9002, (1 << 32) + 9001),
        7: (9, 13, 64, (1 << 32) + 12),
        8: (0, 2, (1 << 32) + 1),
        9: (1, 2, (1 << 32) + 1),
    }
    for field, alternatives in bad_leaf.items():
        for value in alternatives:
            add(f"leaf_field_{field}_{value}", descriptor(1), changed(ordinary, field, value), False)
    add("sealed_sequence0_zero", descriptor(1), leaf(phase=2, sequence=0), False)
    for index in range(10):
        numbers = [0] * 10; numbers[index] = 1
        add(f"sequence0_nonzero_counter_{index}", descriptor(1), leaf(sequence=0, counters=numbers), False)
    for index in (6, 7):
        numbers = [0] * 10; numbers[index] = MASK
        add(f"disabled_io_noncanonical_{index}", descriptor(1, io=0), leaf(io=0, counters=numbers), False)
    add("duplicate_identical", descriptor(2), ordinary + ordinary, False)
    add("duplicate_different_counters", descriptor(2), ordinary + leaf(counters=(0,) * 10), False)
    add("duplicate_different_phase", descriptor(2), ordinary + leaf(phase=2, counters=values), False)
    add("duplicate_nonadjacent", descriptor(3), ordinary + leaf(43, 7002) + ordinary, False)
    add("late_invalid_leaf_keeps_all_output", descriptor(3), ordinary + leaf(43, 7002)
        + changed(leaf(44, 7003), 0, 0), False, before=explicit)
    add("empty_must_have_no_tail", descriptor(0), b"\0", False)
    rng = random.Random(198)
    for index in range(40):
        count = rng.randrange(0, 10)
        mode = rng.randrange(2); io = rng.randrange(2); page = rng.randrange(10, 64)
        rows = []
        for item in range(count):
            numbers = [rng.getrandbits(64) for _ in range(10)]
            if not io:
                numbers[6] = numbers[7] = 0
            rows.append(leaf(item + 1, rng.randrange(1, MASK + 1),
                page=page, mode=mode, io=io, phase=rng.choice((1, 2)),
                sequence=rng.randrange(1, MASK + 1), counters=numbers))
        add(f"deterministic_integer_case_{index}", descriptor(count, page=page, mode=mode, io=io),
            b"".join(rows), True)
    assert len({row["name"] for row in result}) == len(result)
    return result

def run_checks():
    records = []
    for case in cases():
        config, incoming, before = case["descriptor"], case["leaves"], case["before"]
        originals = (config, incoming, before)
        status, after, reason = predict(config, incoming, before)
        assert (config, incoming, before) == originals
        assert status == case["expected_status"], case["name"]
        if status:
            assert after == before
        else:
            assert len(after) == 128
            current = struct.unpack("<5Q", after[:40])
            raw = struct.unpack("<11Q", after[40:])
            header = struct.unpack("<8Q", config)
            assert current[0] == raw[0] == 1 and current[1] == header[5] and raw[1] == header[3]
            assert current[2:4] == raw[2:4]
        if case["explicit_output"] is not None:
            assert after == case["explicit_output"], case["name"]
        records.append(dict(name=case["name"],status=status,reason=reason,
            descriptor_hex=config.hex(),leaves_hex=incoming.hex(),before_hex=before.hex(),after_hex=after.hex()))
    permutation_rows = [
        leaf(10, 11, counters=(MASK, 1, 7, 100, 3, 5, 511, 513, 13, 17)),
        leaf(12, 13, phase=2, counters=(1, MASK, 11, 90, 5, 7, 512, 1023, 19, 23)),
        leaf(14, 15, counters=(19, 23, 29, 80, 31, 37, 256, 256, 41, 43)),
        leaf(16, 17, counters=(7, 11, 13, 70, 17, 19, 1024, 2047, 23, 29)),
    ]
    wanted = predict(descriptor(4), b"".join(permutation_rows), poison(88))[1]
    permutations = []
    for order in itertools.permutations(range(4)):
        status, after, _ = predict(descriptor(4), b"".join(permutation_rows[i] for i in order), poison(89))
        assert status == 0 and after == wanted
        permutations.append(list(order))
    history = []
    previous = poison(91)
    for step in range(24):
        if step % 4 == 0:
            data = leaf(counters=(step, step + 1, step + 2, step + 3, step + 4, step + 5, 512, 1024, step + 6, step + 7))
            config = descriptor(1); expected = 0
        elif step % 4 == 1:
            data = leaf(sequence=0, counters=(1,) + (0,) * 9)
            config = descriptor(1); expected = INVALID
        elif step % 4 == 2:
            data = b""; config = descriptor(0); expected = 0
        else:
            data = leaf() + leaf(); config = descriptor(2); expected = INVALID
        status, after, reason = predict(config, data, previous)
        assert status == expected
        if status:
            assert after == previous
        history.append(dict(step=step,descriptor_hex=config.hex(),leaves_hex=data.hex(),
            before_hex=previous.hex(),after_hex=after.hex(),status=status,reason=reason))
        previous = after
    named = {row["name"]: row for row in records}
    a = struct.unpack("<16Q", bytes.fromhex(named["two_tasks_256_each"]["after_hex"]))
    b = struct.unpack("<16Q", bytes.fromhex(named["one_task_two_256_events_already_totaled"]["after_hex"]))
    assert a[12:14] == (0, 0) and b[12:14] == (1, 1)
    assert ((256 + 256) // 512, (256 // 512) + (256 // 512)) == (1, 0)
    assert named["duplicate_nonadjacent"]["status"] == INVALID
    assert named["same_tid_different_incarnations"]["status"] == 0
    assert named["same_incarnation_different_tids"]["status"] == 0
    assert named["sealed_is_readable"]["status"] == 0
    assert named["sealed_sequence0_zero"]["status"] == INVALID
    assert named["submicrosecond_ns_preserved"]["status"] == 0
    controls = [
        "per_task_floor_before_group_sum",
        "one_task_event_bytes_accumulate_before_floor",
        "duplicate_check_uses_complete_pair_and_all_prior_rows",
        "same_tid_distinct_incarnation_remains_distinct",
        "same_incarnation_distinct_tid_remains_distinct",
        "sealed_nonzero_sequence_readable",
        "sealed_zero_sequence_rejected",
        "submicrosecond_nanoseconds_preserved",
        "late_refusal_preserves_prior_complete_output",
        "all_permutations_preserve_numeric_reduction",
    ]
    return dict(schema="heptakernel.group-accounting198-pure-data-oracle.v1",
        status="PURE_DATA_MODEL_PASS",case_count=len(records),
        successful_cases=sum(row["status"] == 0 for row in records),
        refusal_cases=sum(row["status"] != 0 for row in records),
        records=records,permutations_checked=len(permutations),permutations=permutations,
        mixed_history_calls=len(history),mixed_history_refusals=sum(row["status"] != 0 for row in history),
        history=history,distinct_semantic_controls=controls,
        predictions_are_not_native_observations=True,HIA_compiler_invocations=0,
        HIA_entries=0,native_entries=0,full_linux_acceptance="HOLD")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = run_checks()
    args.output.mkdir(parents=True, exist_ok=False)
    path = args.output / "report.json"
    raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
    assert path.read_bytes() == raw
    print(json.dumps(dict(status=report["status"],cases=report["case_count"],
        successes=report["successful_cases"],refusals=report["refusal_cases"],
        permutations=report["permutations_checked"],mixed_history_calls=report["mixed_history_calls"],
        report=str(path.resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        native_entries=0),sort_keys=True))

if __name__ == "__main__":
    main()

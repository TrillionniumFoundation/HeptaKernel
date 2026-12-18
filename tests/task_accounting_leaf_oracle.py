#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer/data oracle for an externally supplied accounting stream.

This file does not parse, interpret, compile or load HIA. Its inputs are plain
bytes. Record refusal is distinct from a Linux syscall errno contract.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise RuntimeError("Accounting oracle requires Python without -O or -OO")

MASK = (1 << 64) - 1
INVALID = (1 << 64) - 22
STALE = (1 << 64) - 11
CLOSED = (1 << 64) - 114
EXHAUSTED = (1 << 64) - 75
WORD = struct.Struct("<Q")
CONFIG = struct.Struct("<8Q")
EVENT = struct.Struct("<17Q")
STATE = struct.Struct("<20Q")
CURRENT = struct.Struct("<5Q")
SAMPLE = struct.Struct("<12Q")

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def config(tid=29, incarnation=3, tgid=29, group_incarnation=7,
           page_shift=12, io_enabled=1, mode=0, version=1):
    return CONFIG.pack(version, tid, incarnation, tgid, group_incarnation,
                       page_shift, io_enabled, mode)

def event(sequence, amounts=(0,) * 10, *, kind=0, tid=29, incarnation=3,
          tgid=29, group_incarnation=7, version=1):
    if len(amounts) != 10:
        raise ValueError("Ten supplied numeric fields are required")
    return EVENT.pack(version, kind, tid, incarnation, tgid,
                      group_incarnation, sequence, *amounts)

def replace_word(raw, index, value):
    result = bytearray(raw)
    WORD.pack_into(result, index * 8, value)
    return bytes(result)

def valid_config(values):
    version, tid, incarnation, tgid, group_incarnation, page, io, mode = values
    return (version == 1 and 1 <= tid <= 2147483647 and incarnation != 0
            and 1 <= tgid <= 2147483647 and group_incarnation != 0
            and 10 <= page <= 63 and io in (0, 1) and mode in (0, 1))

def valid_state(values):
    # TID and TGID incarnations are separate supplied identifiers, not credentials.
    selected = tuple(values[i] for i in (0, 2, 3, 4, 5, 7, 8, 9))
    if not valid_config(selected) or values[1] not in (1, 2):
        return False
    if values[6] == 0 and (values[1] != 1 or any(values[10:])):
        return False
    if values[8] == 0 and (values[16] != 0 or values[17] != 0):
        return False
    return True

def initialize(incoming, before):
    if len(incoming) != 64 or len(before) != 160:
        return INVALID, before
    cfg = CONFIG.unpack(incoming)
    if not valid_config(cfg):
        return INVALID, before
    if before != bytes(160):
        return CLOSED, before
    version, tid, incarnation, tgid, group_incarnation, page, io, mode = cfg
    result = (version, 1, tid, incarnation, tgid, group_incarnation,
              0, page, io, mode) + (0,) * 10
    return 0, STATE.pack(*result)

def apply(incoming, before):
    if len(incoming) != 136 or len(before) != 160:
        return INVALID, before
    ev = EVENT.unpack(incoming)
    old = STATE.unpack(before)
    if ev[0] != 1 or ev[1] not in (0, 1) or not valid_state(old):
        return INVALID, before
    if old[1] != 1:
        return CLOSED, before
    if ev[2:6] != old[2:6]:
        return STALE, before
    if old[6] == MASK:
        return EXHAUSTED, before
    if ev[6] != old[6] + 1:
        return STALE, before
    summed = [(a + b) % (1 << 64) for a, b in zip(old[10:], ev[7:], strict=True)]
    summed[3] = max(old[13], ev[10])
    if old[8] == 0:
        summed[6:8] = [0, 0]
    after = list(old[:10]) + summed
    after[1], after[6] = ev[1] + 1, ev[6]
    return 0, STATE.pack(*after)

def snapshot(incoming, before_current, before_sample):
    if len(incoming) != 160 or len(before_current) != 40 or len(before_sample) != 96:
        return INVALID, before_current, before_sample
    state = STATE.unpack(incoming)
    if not valid_state(state):
        return INVALID, before_current, before_sample
    current = CURRENT.pack(1, state[9], state[10], state[11], state[12])
    sample = SAMPLE.pack(1, state[7], state[8], state[10], state[11], state[13],
                         state[14], state[15], state[16], state[17], state[18], state[19])
    return 0, current, sample

def self_test():
    rows = []
    def record(name, operation, arguments, expected):
        result = operation(*arguments)
        require(result == expected, name)
        rows.append({"case": name, "operation": operation.__name__, "status": result[0],
                     "input_sha256": [hashlib.sha256(x).hexdigest() for x in arguments],
                     "output_sha256": [hashlib.sha256(x).hexdigest() for x in result[1:]]})
        return result
    def init_expected(cfg):
        v, tid, inc, gid, ginc, page, io, mode = CONFIG.unpack(cfg)
        return STATE.pack(v, 1, tid, inc, gid, ginc, 0, page, io, mode, *([0] * 10))

    empty = bytes(160)
    cfg = config()
    base = init_expected(cfg)
    record("initialize-zero", initialize, (cfg, empty), (0, base))
    for tid, tgid in ((1, 1), (2147483647, 2147483647), (2147483647, 1), (1, 2147483647)):
        for page, io, mode, inc in ((10, 0, 0, 1), (63, 1, 1, MASK)):
            c = config(tid=tid, tgid=tgid, incarnation=inc, group_incarnation=MASK,
                       page_shift=page, io_enabled=io, mode=mode)
            record("initialize-boundary-" + str(len(rows)), initialize,
                   (c, empty), (0, init_expected(c)))
    invalid_configuration = {
        0: (0, 2, 1 << 32, (1 << 32) + 1, MASK),
        1: (0, 1 << 31, 1 << 32, MASK), 2: (0,),
        3: (0, 1 << 31, (1 << 32) + 29, MASK), 4: (0,),
        5: (0, 9, 64, (1 << 32) + 12, MASK),
        6: (2, (1 << 32) + 1, MASK), 7: (2, 1 << 32, MASK),
    }
    for index, values in invalid_configuration.items():
        for value in values:
            c = replace_word(cfg, index, value)
            record("bad-config-" + str(index) + "-" + str(value),
                   initialize, (c, empty), (INVALID, empty))
    for offset in range(160):
        nonzero = bytearray(empty); nonzero[offset] = 1; nonzero = bytes(nonzero)
        record("constructor-nonzero-byte-" + str(offset),
               initialize, (cfg, nonzero), (CLOSED, nonzero))
    for size in (0, 1, 63, 65, 128):
        record("config-length-" + str(size), initialize,
               (bytes(size), empty), (INVALID, empty))
    for size in (0, 159, 161):
        state = bytes(size)
        record("state-init-length-" + str(size), initialize, (cfg, state), (INVALID, state))

    poison_current = bytes([0xA7]) * 40
    poison_sample = bytes([0x39]) * 96
    zero_current = CURRENT.pack(1, 0, 0, 0, 0)
    zero_sample = SAMPLE.pack(1, 12, 1, *([0] * 9))
    record("initial-snapshot", snapshot, (base, poison_current, poison_sample),
           (0, zero_current, zero_sample))
    for size in (0, 39, 41):
        old = bytes([13]) * size
        record("snapshot-current-length-" + str(size), snapshot,
               (base, old, poison_sample), (INVALID, old, poison_sample))
    for size in (0, 95, 97):
        old = bytes([31]) * size
        record("snapshot-sample-length-" + str(size), snapshot,
               (base, poison_current, old), (INVALID, poison_current, old))
    record("snapshot-empty-state", snapshot, (empty, poison_current, poison_sample),
           (INVALID, poison_current, poison_sample))
    # Invalid/corrupt state bytes are ordinary data, never invalid pointers.
    bad_states = [("version", replace_word(base, 0, (1 << 32) + 1)),
                  ("phase", replace_word(base, 1, 3)),
                  ("phase-high", replace_word(base, 1, (1 << 32) + 1)),
                  ("tid", replace_word(base, 2, 1 << 31)),
                  ("tid-inc", replace_word(base, 3, 0)),
                  ("tgid", replace_word(base, 4, 0)),
                  ("tgid-inc", replace_word(base, 5, 0)),
                  ("shift", replace_word(base, 7, 64)),
                  ("io", replace_word(base, 8, 2)),
                  ("mode", replace_word(base, 9, 2)),
                  ("sealed-zero-seq", replace_word(base, 1, 2))]
    for index in range(10, 20):
        bad_states.append(("unsequenced-counter-" + str(index), replace_word(base, index, 1)))
    disabled = init_expected(config(io_enabled=0))
    for index in (16, 17):
        state = replace_word(replace_word(disabled, 6, 1), index, 1)
        bad_states.append(("disabled-nonzero-io-" + str(index), state))
    for label, state in bad_states:
        record("bad-state-apply-" + label, apply, (event(1), state), (INVALID, state))
        record("bad-state-snapshot-" + label, snapshot, (state, poison_current, poison_sample),
               (INVALID, poison_current, poison_sample))
    for index in (0, 2, 1 << 32, (1 << 32) + 1, MASK):
        record("bad-event-version-" + str(index), apply,
               (replace_word(event(1), 0, index), base), (INVALID, base))
    for kind in (2, 1 << 32, (1 << 32) + 1, MASK):
        record("bad-event-kind-" + str(kind), apply, (event(1, kind=kind), base), (INVALID, base))
    for size in (0, 135, 137):
        record("event-length-" + str(size), apply, (bytes(size), base), (INVALID, base))
    for index in (2, 3, 4, 5):
        for value in (0, MASK, (1 << 32) + STATE.unpack(base)[index]):
            bad = replace_word(event(1), index, value)
            record("identity-refusal-" + str(index) + "-" + str(value),
                   apply, (bad, base), (STALE, base))
    for seq in (0, 2, 1 << 32, (1 << 32) + 1, MASK):
        record("sequence-refusal-" + str(seq), apply, (event(seq), base), (STALE, base))

    # An independent full-history fold sums all event amounts as unbounded integers,
    # then reduces once. It does not repeat the oracle's per-event update algorithm.
    rng = random.Random(188)
    fold_rows = []
    for stream in range(24):
        io, mode = stream % 2, (stream // 2) % 2
        c = config(io_enabled=io, mode=mode)
        state = init_expected(c)
        amounts = []
        for step in range(1, 7):
            row = tuple(rng.getrandbits(64) for _ in range(10))
            amounts.append(row)
            ev = event(step, row, kind=int(step == 6))
            expected_counters = [
                max(r[3] for r in amounts) if index == 3
                else sum(r[index] for r in amounts) % (1 << 64)
                for index in range(10)
            ]
            if io == 0: expected_counters[6:8] = [0, 0]
            expected_state = STATE.pack(1, 2 if step == 6 else 1, 29, 3, 29, 7,
                                       step, 12, io, mode, *expected_counters)
            _, after = record("fold-" + str(stream) + "-" + str(step),
                              apply, (ev, state), (0, expected_state))
            # Exact replay must not consume the event twice.
            failure = CLOSED if step == 6 else STALE
            record("replay-" + str(stream) + "-" + str(step),
                   apply, (ev, after), (failure, after))
            state = after
        values = STATE.unpack(state)
        current = CURRENT.pack(1, mode, *expected_counters[:3])
        sample = SAMPLE.pack(1, 12, io, expected_counters[0], expected_counters[1],
                             *expected_counters[3:])
        record("sealed-snapshot-" + str(stream), snapshot,
               (state, poison_current, poison_sample), (0, current, sample))
        record("closed-next-event-" + str(stream), apply,
               (event(7), state), (CLOSED, state))
        record("closed-reinitialize-" + str(stream), initialize, (c, state), (CLOSED, state))
        require(values[6] == 6 and values[1] == 2, "fold terminal metadata")
        fold_rows.append({"stream": stream, "events": 6, "mode": mode, "io_enabled": io,
                          "state_sha256": hashlib.sha256(state).hexdigest()})

    maximum_state = replace_word(base, 6, MASK - 1)
    for kind in (0, 1):
        expected = replace_word(replace_word(maximum_state, 6, MASK), 1, kind + 1)
        record("last-sequence-" + str(kind), apply,
               (event(MASK, kind=kind), maximum_state), (0, expected))
        failure = EXHAUSTED if kind == 0 else CLOSED
        record("no-wrap-after-last-" + str(kind), apply,
               (event(0), expected), (failure, expected))
    high_state = replace_word(base, 6, (1 << 32))
    expected = replace_word(high_state, 6, (1 << 32) + 1)
    record("full-width-next-sequence", apply,
           (event((1 << 32) + 1), high_state), (0, expected))
    record("low-word-next-is-stale", apply, (event(1), high_state), (STALE, high_state))

    # I/O is accumulated per task in bytes before any 512-byte projection.
    state = base
    io_states = []
    for seq in (1, 2):
        expected = replace_word(replace_word(state, 6, seq), 16, 256 * seq)
        _, state = record("io-byte-carry-" + str(seq), apply,
                          (event(seq, (0, 0, 0, 0, 0, 0, 256, 0, 0, 0)), state), (0, expected))
        io_states.append(state)
    require(STATE.unpack(io_states[0])[16] // 512 == 0, "first fraction")
    require(STATE.unpack(io_states[1])[16] // 512 == 1, "same-task byte carry")
    require((256 // 512) + (256 // 512) == 0 and (256 + 256) // 512 == 1,
            "two distinct task totals must project before aggregation")
    # Full-width modular carry for every summed field and max preservation.
    first = event(1, (MASK,) * 10)
    top = STATE.pack(1, 1, 29, 3, 29, 7, 1, 12, 1, 0, *((MASK,) * 10))
    record("all-counter-top", apply, (first, base), (0, top))
    expected = STATE.pack(1, 1, 29, 3, 29, 7, 2, 12, 1, 0,
                          1, 1, 1, MASK, 1, 1, 1, 1, 1, 1)
    record("wrap-nine-sums-max-is-not-sum", apply, (event(2, (2,) * 10), top), (0, expected))
    # Failed event leaves the same state usable by the correct successor.
    record("retry-wrong-identity", apply,
           (event(1, tid=30), base), (STALE, base))
    expected = STATE.pack(1, 1, 29, 3, 29, 7, 1, 12, 1, 0, *range(10))
    record("retry-correct-identity", apply,
           (event(1, tuple(range(10))), base), (0, expected))
    return {"schema": "heptakernel.task-accounting-leaf-data-oracle.v1",
            "status": "PURE_DATA_MODEL_PASS", "checks": len(rows), "cases": rows,
            "independent_whole_history_folds": fold_rows,
            "per_task_byte_accumulation_before_block_projection": True,
            "native_entries": 0, "HIA_interpretations": 0, "HIA_compiler_invocations": 0}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = self_test()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps({k: report[k] for k in ("status", "checks", "native_entries",
                                            "HIA_interpretations", "HIA_compiler_invocations")},
                     sort_keys=True))

if __name__ == "__main__":
    main()

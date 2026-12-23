"""Independent boundary corpus for the supplied-value Linux time64 contract."""
from __future__ import annotations
import random
from linux_time64_values_v1_reference import (
    ADD_SAFE, COMPARE, EINVAL, EXPORTS, KTIME_SEC_MAX, KTIME_SEC_MIN,
    NSEC_PER_SEC as N, NS_TO_TS, S64_MAX, S64_MIN, TIME_SETTOD_SEC_MAX,
    TS_TO_NS, U64_MAX, VALIDATE, evaluate, pair, word,
)
OUTPUT_INDEX = {NS_TO_TS: 1, TS_TO_NS: 1, VALIDATE: None, COMPARE: 2, ADD_SAFE: 2}

def clone_args(args):
    return tuple(bytearray(x) if isinstance(x, (bytes, bytearray)) else x for x in args)

def make_case(label, entry, *args):
    return {"id": label, "entry": entry, "args": clone_args(args),
            "output_index": OUTPUT_INDEX[entry]}

def expected(case):
    args = clone_args(case["args"])
    result = evaluate(case["entry"], *args)
    return result, args

def _output(length):
    return bytearray((0xA5 + 37 * i) & 255 for i in range(length))

def selected_cases():
    scalar = {S64_MIN, S64_MIN + 1, S64_MAX - 1, S64_MAX, -1, 0, 1}
    for boundary in (-KTIME_SEC_MAX*N, (-KTIME_SEC_MAX+1)*N,
                     -N, N, (KTIME_SEC_MAX-1)*N, KTIME_SEC_MAX*N):
        for delta in (-2, -1, 0, 1, 2):
            if S64_MIN <= boundary+delta <= S64_MAX:
                scalar.add(boundary+delta)
    for i, value in enumerate(sorted(scalar)):
        yield make_case(f"split-boundary-{i}", NS_TO_TS, word(value), _output(16))
    rng = random.Random(0x54494D453634)
    for i in range(256):
        yield make_case(f"split-spread-{i}", NS_TO_TS, rng.getrandbits(64), _output(16))

    seconds = (S64_MIN, S64_MIN+1, KTIME_SEC_MIN-1, KTIME_SEC_MIN,
               KTIME_SEC_MIN+1, -1, 0, 1, TIME_SETTOD_SEC_MAX-1,
               TIME_SETTOD_SEC_MAX, TIME_SETTOD_SEC_MAX+1,
               KTIME_SEC_MAX-1, KTIME_SEC_MAX, KTIME_SEC_MAX+1,
               S64_MAX-1, S64_MAX)
    nanoseconds = (S64_MIN, -1, 0, 1, N//2, N-1, N, N+1, S64_MAX)
    for i, sec in enumerate(seconds):
        for j, ns in enumerate(nanoseconds):
            value = pair(sec, ns)
            yield make_case(f"join-{i}-{j}", TS_TO_NS, value, _output(8))
            for mode in range(3):
                yield make_case(f"validate-{mode}-{i}-{j}", VALIDATE, value, mode)
    for mode in (3, 4, 1 << 32, (1 << 32)+1, (1 << 32)+2, 1 << 63, U64_MAX):
        yield make_case(f"validate-invalid-mode-{mode}", VALIDATE, pair(0, 0), mode)

    times = [pair(sec, ns) for sec in (S64_MIN, KTIME_SEC_MIN, -1, 0, 1,
                                      KTIME_SEC_MAX, S64_MAX)
             for ns in (0, 1, 22, N-1)]
    for i, left in enumerate(times):
        for j, right in enumerate(times):
            yield make_case(f"compare-{i}-{j}", COMPARE, left, right, _output(8))
    positive = [pair(sec, ns) for sec in (0, 1, TIME_SETTOD_SEC_MAX,
                   KTIME_SEC_MAX, S64_MAX-1, S64_MAX) for ns in (0, 1, N-1)]
    for i, left in enumerate(positive):
        for j, right in enumerate(positive):
            yield make_case(f"add-{i}-{j}", ADD_SAFE, left, right, _output(16))
    for i in range(128):
        left = pair(rng.randrange(S64_MAX+1), rng.randrange(N))
        right = pair(rng.randrange(S64_MAX+1), rng.randrange(N))
        yield make_case(f"add-spread-{i}", ADD_SAFE, left, right, _output(16))

    malformed = ((0, -1), (0, N), (0, N+1), (0, S64_MIN), (0, S64_MAX))
    for i, (sec, ns) in enumerate(malformed):
        for side in (0, 1):
            args = [pair(1, 0), pair(2, 1)]
            args[side] = pair(sec, ns)
            yield make_case(f"compare-invalid-nsec-{i}-{side}", COMPARE, *args, _output(8))
            yield make_case(f"add-invalid-nsec-{i}-{side}", ADD_SAFE, *args, _output(16))
    for i, sec in enumerate((S64_MIN, KTIME_SEC_MIN, -1)):
        for side in (0, 1):
            args = [pair(1, 0), pair(2, 1)]
            args[side] = pair(sec, N-1)
            yield make_case(f"add-negative-seconds-{i}-{side}", ADD_SAFE, *args, _output(16))
    prototypes = {
        NS_TO_TS: (word(-1), _output(16)),
        TS_TO_NS: (pair(1, 1), _output(8)),
        VALIDATE: (pair(1, 1), 0),
        COMPARE: (pair(-1, 1), pair(0, 0), _output(8)),
        ADD_SAFE: (pair(1, 1), pair(2, 2), _output(16)),
    }
    for entry, args in prototypes.items():
        for position, value in enumerate(args):
            if isinstance(value, int):
                continue
            for length in (0, 1, 7, 8, 15, 16, 17, 31, 32):
                if length == len(value):
                    continue
                modified = list(args)
                modified[position] = _output(length)
                yield make_case(f"shape-{entry}-{position}-{length}", entry, *modified)


def corpus_summary():
    rows = list(selected_cases())
    names = [row["id"] for row in rows]
    assert len(set(names)) == len(names)
    exports = {name: {"vectors": 0, "error_returns": 0, "boolean_false": 0} for name in EXPORTS}
    for row in rows:
        result, _ = expected(row)
        exports[row["entry"]]["vectors"] += 1
        exports[row["entry"]]["error_returns"] += int(result == EINVAL)
        exports[row["entry"]]["boolean_false"] += int(row["entry"] == VALIDATE and result == 0)
    return {"scope": "independent integer/byte oracle only", "vectors": len(rows), "exports": exports}

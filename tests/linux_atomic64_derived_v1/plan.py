#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure finite inputs for the six atomic64 derived interfaces; no native load."""
from __future__ import annotations
import hashlib
import json
import random
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic64 derived plan requires assertions')

U64 = (1 << 64) - 1
SIGN = 1 << 63
THREADS = 8
EXPORTS = ('inc_return', 'dec_return', 'fetch_inc', 'fetch_dec', 'andnot', 'fetch_andnot')
EDGES = (0, 1, 2, 7, 63, 64, 127, 255, 256, SIGN - 2, SIGN - 1,
         SIGN, SIGN + 1, U64 - 1, U64, 0xaaaaaaaaaaaaaaaa,
         0x5555555555555555, 0x0123456789abcdef)

def effect(operation, initial, mask):
    assert 0 <= operation < 6 and 0 <= initial <= U64 and 0 <= mask <= U64
    if operation in (0, 2):
        after = (initial + 1) & U64
    elif operation in (1, 3):
        after = (initial - 1) & U64
    else:
        after = initial & (mask ^ U64)
    returned = after if operation < 2 else (0 if operation == 4 else initial)
    return returned, after

def sequential_cases():
    cases = []
    def add(name, operation, initial, mask=0):
        result, after = effect(operation, initial, mask)
        cases.append(dict(name=name, operation=operation, initial=initial,
                          mask=mask, expected_return=result, expected_counter=after,
                          slot_word=(len(cases) * 37) % 512))
    # These two independent boundary cases expose the two planned bad sources early.
    add('priority-inc-new-result', 0, 0)
    add('priority-andnot-zero-mask', 5, 0x0123456789abcdef, 0)
    rng = random.Random(0xA7064D)
    for operation in range(4):
        for i, value in enumerate(EDGES):
            add('unary-edge-%d-%d' % (operation, i), operation, value)
        for i in range(32):
            add('unary-random-%d-%d' % (operation, i), operation, rng.getrandbits(64))
    for operation in (4, 5):
        for i, initial in enumerate(EDGES):
            for j, mask in enumerate(EDGES):
                add('andnot-edge-%d-%d-%d' % (operation, i, j), operation, initial, mask)
        for bit in range(64):
            mask = 1 << bit
            add('andnot-single-clear-%d-%d' % (operation, bit), operation, U64, mask)
            add('andnot-single-preserve-%d-%d' % (operation, bit), operation, mask, U64 ^ mask)
        for i in range(32):
            add('andnot-random-%d-%d' % (operation, i), operation,
                rng.getrandbits(64), rng.getrandbits(64))
    assert len({case['name'] for case in cases}) == len(cases)
    return cases

def parallel_cases():
    cases = []
    for operation in range(4):
        starts = (0, SIGN - 512, U64 - 511) if operation in (0, 2) else (0, SIGN + 512, 512)
        for i, initial in enumerate(starts):
            calls = THREADS * 128
            after = (initial + (calls if operation in (0, 2) else -calls)) & U64
            cases.append(dict(name='unary-parallel-%d-%d' % (operation, i),
                              operation=operation, mode='unary', initial=initial,
                              mask=0, threads=THREADS, iterations=128,
                              expected_counter=after,
                              returned_values='unique modular new range' if operation < 2
                                              else 'unique modular old range'))
    for operation in (4, 5):
        cases.append(dict(name='andnot-disjoint-%d' % operation, operation=operation,
                          mode='distinct-bits', initial=U64, mask=0,
                          threads=THREADS, iterations=8, expected_counter=0,
                          returned_values='zero' if operation == 4
                                          else 'actual serial old-value chain of 64 distinct cleared bits'))
        for bit in (0, 31, 63):
            mask = 1 << bit
            cases.append(dict(name='andnot-overlap-%d-%d' % (operation, bit),
                              operation=operation, mode='fixed-mask', initial=U64,
                              mask=mask, threads=THREADS, iterations=1,
                              expected_counter=U64 ^ mask,
                              returned_values='zero' if operation == 4
                                              else 'one old initial and seven already-cleared values'))
    assert len(cases) == 20
    assert len({case['name'] for case in cases}) == len(cases)
    return cases

def plan():
    sequential = sequential_cases()
    parallel = parallel_cases()
    return dict(schema='heptakernel.linux-atomic64-derived-plan.v1',
                input_generation_only=True, new_native_calls=0,
                sequential=sequential, parallel=parallel)

if __name__ == '__main__':
    raw = (json.dumps(plan(), sort_keys=True, separators=(',', ':')) + '\n').encode()
    print(json.dumps(dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                          sequential_cases=len(sequential_cases()),
                          parallel_cases=len(parallel_cases()),
                          planned_parallel_returns_per_side=sum(
                              row['threads'] * row['iterations'] for row in parallel_cases()),
                          native_calls_executed=0), sort_keys=True))

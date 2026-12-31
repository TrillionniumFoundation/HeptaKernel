#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded input/expected-data plan only: no compiler, library, or native calls."""
from __future__ import annotations
import json
import random
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 conditional plan requires assertions')
MASK = (1 << 32) - 1
SIGN = 1 << 31
WIRE = (1 << 64) - 1
EDGES = (0, 1, 2, 3, 15, 16, 31, 32, 63, 64,
         SIGN - 2, SIGN - 1, SIGN, SIGN + 1, MASK - 1, MASK)
HIGH_PAIRS = ((0, 0), (1 << 32, 0), (0, MASK << 32),
              (MASK << 32, 1 << 63))
NAMES = ('fetch_add_unless', 'add_unless', 'inc_not_zero',
         'dec_if_positive', 'inc_unless_negative', 'dec_unless_positive')

def expected(operation, initial, addend=0, unless_value=0):
    assert type(operation) is int and 0 <= operation < 6
    assert type(initial) is int and 0 <= initial <= MASK
    assert all(type(v) is int and 0 <= v <= WIRE for v in (addend, unless_value))
    operand, excluded = addend & MASK, unless_value & MASK
    if operation in (0, 1):
        allowed = initial != excluded
        after = (initial + operand) & MASK if allowed else initial
        result = initial if operation == 0 else int(allowed)
    elif operation == 2:
        allowed = initial != 0
        after = (initial + 1) & MASK if allowed else initial
        result = int(allowed)
    elif operation == 3:
        result = (initial - 1) & MASK
        allowed = result < SIGN
        after = result if allowed else initial
    elif operation == 4:
        allowed = initial < SIGN
        after = (initial + 1) & MASK if allowed else initial
        result = int(allowed)
    else:
        allowed = initial == 0 or initial >= SIGN
        after = (initial - 1) & MASK if allowed else initial
        result = int(allowed)
    return dict(return_value=result, counter=after, update_allowed=allowed)

def plan():
    sequential = []
    def add(name, operation, initial, addend=0, unless_value=0):
        index = len(sequential)
        result = expected(operation, initial, addend, unless_value)
        sequential.append(dict(name=name, operation=operation, linux='raw_atomic_' + NAMES[operation],
            initial=initial, addend=addend, unless_value=unless_value,
            slot_word=(index * 37) % 1024, slot_width_bytes=4, **result))
    add('priority-exclusion-high-bits', 0, 0x12345678, 1, (1 << 32) | 0x12345678)
    add('priority-boolean-zero-addend', 1, 1, 0, 0)
    add('priority-zero-does-not-increment', 2, 0)
    add('priority-decrement-wrap-at-int-min', 3, SIGN)
    add('priority-increment-wrap-at-int-max', 4, SIGN - 1)
    add('priority-decrement-negative-wrap', 5, SIGN)
    add('priority-minus-one-decrement-return', 3, 0)
    add('priority-positive-does-not-decrement', 5, 1)
    for operation in (0, 1):
        for initial in EDGES:
            for operand in EDGES:
                for excluded in (initial, initial ^ 1):
                    for high_a, high_u in HIGH_PAIRS:
                        add('unless-%d-%d' % (operation, len(sequential)),
                            operation, initial, high_a | operand, high_u | excluded)
    randoms = random.Random(0x32C01D17)
    for operation in (0, 1):
        for index in range(64):
            initial = randoms.getrandbits(32)
            add('random-unless-%d-%d' % (operation, index), operation,
                initial, randoms.getrandbits(64), randoms.getrandbits(64))
    for operation in (2, 3, 4, 5):
        for initial in EDGES:
            add('unary-edge-%d-%d' % (operation, len(sequential)), operation, initial)
        for index in range(32):
            add('unary-random-%d-%d' % (operation, index), operation, randoms.getrandbits(32))
    assert len(sequential) == 4424
    assert {row['slot_word'] for row in sequential} == set(range(1024))
    assert expected(1, 1, 0, 0) == dict(return_value=1, counter=1, update_allowed=True)
    assert expected(3, SIGN) == dict(return_value=SIGN - 1, counter=SIGN - 1, update_allowed=True)
    assert expected(3, 0) == dict(return_value=MASK, counter=0, update_allowed=False)
    assert expected(4, SIGN - 1) == dict(return_value=1, counter=SIGN, update_allowed=True)
    assert expected(5, SIGN) == dict(return_value=1, counter=SIGN - 1, update_allowed=True)
    parallel = []
    def concurrent(name, operation, initial, addend=0, unless_value=0):
        counter, returns, allowed = initial, [], 0
        for _ in range(8 * 32):
            row = expected(operation, counter, addend, unless_value)
            counter = row['counter']
            returns.append(row['return_value'])
            allowed += int(row['update_allowed'])
        parallel.append(dict(name=name, operation=operation, threads=8,
            iterations_per_thread=32, initial=initial, addend=addend, unless_value=unless_value,
            expected_final_counter=counter, expected_return_multiset=sorted(returns),
            expected_allowed_updates=allowed, planned_returned_calls_per_side=256,
            slot_width_bytes=4, order_within_each_thread_required=True,
            linearization='Fixed operation/operands on one counter; compare actual return multiset and per-thread legal order'))
    concurrent('fetch-unless-no-stop', 0, 0, 1, MASK)
    concurrent('fetch-unless-high-sentinel', 0, 0, (1 << 32) | 1, (MASK << 32) | 64)
    concurrent('add-unless-no-stop', 1, 0, 1, MASK)
    concurrent('add-unless-high-sentinel', 1, 0, (1 << 32) | 1, (MASK << 32) | 64)
    concurrent('inc-not-zero-running', 2, 1)
    concurrent('inc-not-zero-blocked', 2, 0)
    concurrent('inc-not-zero-wrap-stop', 2, MASK)
    concurrent('dec-if-positive-drain', 3, 256)
    concurrent('dec-if-positive-zero', 3, 0)
    concurrent('dec-if-positive-int-min', 3, SIGN)
    concurrent('inc-unless-negative-running', 4, 0)
    concurrent('inc-unless-negative-boundary', 4, SIGN - 1)
    concurrent('inc-unless-negative-blocked', 4, SIGN)
    concurrent('dec-unless-positive-running', 5, 0)
    concurrent('dec-unless-positive-boundary', 5, SIGN)
    concurrent('dec-unless-positive-blocked', 5, 1)
    assert len(parallel) == 16
    return dict(schema='heptakernel.linux-atomic32-conditional-plan.v1',
        status='INPUTS_ONLY_NATIVE_NOT_EXECUTED',
        input_generation_only=True, new_native_calls=0,
        hia_compiler_invocations=0, c_compiler_invocations=0,
        sequential=sequential, parallel=parallel,
        planned_parallel_returns_per_side=4096,
        planned_total_returns_per_side=len(sequential) + 4096,
        future_native_requirements=[
            'Use complete original Linux bodies and exact selected x86 branches with -fwrapv.',
            'Transport each int result as uint32_t then u64; bool must be exactly 0 or 1.',
            'Owned four-byte aligned RAM only, including addresses congruent to 4 modulo 8.',
            'Keep the complete containing page and every neighboring byte, plus guard pages.',
            'Count only actual returned calls; missing worker terminal records remain unknown.',
            'Record all per-thread returns and verify complete pages, function pointers and loaded images.',
            'Reject wrong low32 comparison, incorrect signed boundary and return-value controls.',
        ])

if __name__ == '__main__':
    print(json.dumps(plan(), sort_keys=True, indent=2))

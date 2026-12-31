#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure finite inputs for six atomic32 derived APIs; no native library is loaded."""
from __future__ import annotations
import hashlib
import json
import random
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 derived plan requires assertions')

WIRE = (1 << 64) - 1
WORD = (1 << 32) - 1
SIGN = 1 << 31
THREADS = 8
EXPORTS = ('inc_return', 'dec_return', 'fetch_inc', 'fetch_dec', 'andnot', 'fetch_andnot')
EDGES = (0, 1, 2, 7, 31, 32, 63, 127, 255, 256, SIGN - 2, SIGN - 1,
         SIGN, SIGN + 1, WORD - 1, WORD, 0xaaaaaaaa, 0x55555555, 0x01234567)
HIGH32 = (0, 1, 0x80000000, WORD)


def effect(operation, initial, mask_wire):
    assert type(operation) is int and 0 <= operation < 6
    assert type(initial) is int and 0 <= initial <= WORD
    assert type(mask_wire) is int and 0 <= mask_wire <= WIRE
    mask = mask_wire & WORD
    if operation in (0, 2):
        after = (initial + 1) & WORD
    elif operation in (1, 3):
        after = (initial - 1) & WORD
    else:
        after = initial & (mask ^ WORD)
    returned = after if operation < 2 else (0 if operation == 4 else initial)
    assert 0 <= returned <= WORD and 0 <= after <= WORD
    return returned, after


def sequential_cases():
    cases = []
    def add(name, operation, initial, mask_wire=0):
        returned, after = effect(operation, initial, mask_wire)
        slot_index = (len(cases) * 37) % 1024
        cases.append(dict(name=name, operation=operation, initial=initial,
                          mask_wire=mask_wire, mask_low32=mask_wire & WORD,
                          expected_return=returned, expected_counter=after,
                          slot_u32_index=slot_index, slot_offset_bytes=4 * slot_index))
    add('priority-inc-new-result', 0, 0)
    add('priority-inc-wrap-to-zero', 0, WORD)
    add('priority-dec-wrap-zero-extended', 1, 0)
    add('priority-fetch-inc-sign-boundary', 2, SIGN - 1)
    add('priority-andnot-zero-mask', 5, 0x01234567, 0)
    add('priority-andnot-high-only-mask', 5, WORD, 0xffffffff00000000)
    rng = random.Random(0xA7032D)
    for operation in range(4):
        for index, initial in enumerate(EDGES):
            add('unary-edge-%d-%d' % (operation, index), operation, initial)
        for index in range(32):
            add('unary-random-%d-%d' % (operation, index), operation, rng.getrandbits(32))
    for operation in (4, 5):
        for index, initial in enumerate(EDGES):
            for low_index, mask in enumerate(EDGES):
                for high_index, high in enumerate(HIGH32):
                    add('andnot-edge-%d-%d-%d-%d' % (operation, index, low_index, high_index),
                        operation, initial, (high << 32) | mask)
        for bit in range(32):
            mask = 1 << bit
            add('andnot-single-clear-%d-%d' % (operation, bit), operation,
                WORD, 0xdeadbeef00000000 | mask)
            add('andnot-single-preserve-%d-%d' % (operation, bit), operation,
                mask, 0x8000000000000000 | (WORD ^ mask))
        for index in range(32):
            add('andnot-random-%d-%d' % (operation, index), operation,
                rng.getrandbits(32), rng.getrandbits(64))
    assert len({case['name'] for case in cases}) == len(cases)
    assert all(case['slot_offset_bytes'] % 4 == 0 for case in cases)
    assert any(case['slot_offset_bytes'] % 8 == 4 for case in cases)
    assert {case['operation'] for case in cases} == set(range(6))
    return cases


def parallel_cases():
    cases = []
    for operation in range(4):
        starts = (0, SIGN - 512, WORD - 511) if operation in (0, 2) else (0, SIGN + 512, 512)
        for index, initial in enumerate(starts):
            calls = THREADS * 128
            after = (initial + (calls if operation in (0, 2) else -calls)) & WORD
            cases.append(dict(name='unary-parallel-%d-%d' % (operation, index),
                operation=operation, mode='unary', initial=initial, mask_wire=0,
                threads=THREADS, iterations=128, expected_counter=after,
                returned_values='unique modular 32-bit new range' if operation < 2
                                else 'unique modular 32-bit old range'))
    for operation in (4, 5):
        cases.append(dict(name='andnot-disjoint-%d' % operation, operation=operation,
            mode='distinct-bits', initial=WORD, mask_wire=0,
            mask_high32=0xdeadbeef, bit_assignment='thread_index * 4 + iteration',
            threads=THREADS, iterations=4, expected_counter=0,
            returned_values='zero' if operation == 4
                            else 'actual serial old-value chain of 32 distinct cleared bits'))
        for bit in (0, 15, 31):
            mask = 1 << bit
            cases.append(dict(name='andnot-overlap-%d-%d' % (operation, bit),
                operation=operation, mode='fixed-mask', initial=WORD,
                mask_wire=0x8000000000000000 | mask,
                threads=THREADS, iterations=1, expected_counter=WORD ^ mask,
                returned_values='zero' if operation == 4
                                else 'one old initial and seven already-cleared values'))
    assert len(cases) == 20 and len({case['name'] for case in cases}) == 20
    assert all(0 <= case['expected_counter'] <= WORD for case in cases)
    return cases


def memory_observation_plan():
    return dict(
        execution_status='NOT_EXECUTED',
        owned_counter_bytes=4, required_alignment_bytes=4, wire_bits=64, result_bits=32,
        full_payload_before_after=True, adjacent_four_byte_canaries_unchanged=True,
        aligned_but_not_eight_byte_aligned_slots_required=True,
        page_end=dict(counter_offset_from_end=4, next_page='PROT_NONE',
                      expected_access_extent_bytes=4, no_current_execution_credit=True),
        misalignment=dict(offsets=[1, 2, 3], expected_signal='SIGILL',
                          require_zero_counter_payload_mutation=True, qualification_pending=True),
        concurrent_lifetime='All counter allocations stay owned and live until every thread joins',
        neighboring_objects='Two independent 4-byte counters may be adjacent; modifying one must not read or write the other',
        raw_address_boundary='No pointer provenance, allocation lifetime, MMIO, or region-verifier proof')


def plan():
    return dict(schema='heptakernel.linux-atomic32-derived-plan.v1',
                input_generation_only=True, new_native_calls=0,
                sequential=sequential_cases(), parallel=parallel_cases(),
                required_memory_observations=memory_observation_plan())


if __name__ == '__main__':
    value = plan()
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
    print(json.dumps(dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                          sequential_cases=len(value['sequential']),
                          parallel_cases=len(value['parallel']),
                          planned_parallel_returns_per_side=sum(
                              row['threads'] * row['iterations'] for row in value['parallel']),
                          native_calls_executed=0), sort_keys=True))

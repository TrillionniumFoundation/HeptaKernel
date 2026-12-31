#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real HIA scalar predicate against an integer-interval oracle.

The synthetic addresses are numbers only. This test does not map or dereference
those addresses, execute the pathname graph, or enter a guest. Exactly the same
oracle and campaign run against the bounded incorrect HIA controls.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import itertools
import json
from pathlib import Path
import random
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Geometry oracle requires Python assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
FLOOR, LIMIT = 0x400000, 0x5DF000
RAW, CONTEXT, WORKSPACE, STACK, DEBT = 160, 122880, 522800, 262144, 224
MASK64 = (1 << 64) - 1
INVALID = (1 << 64) - 22
SEED = 0xE17C0A48
EXPORT = 'native_disk_init_exec_prepare_geometry_v1'


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def oracle(args):
    raw, context, workspace, top, rsp = args
    assert all(type(value) is int and 0 <= value <= MASK64 for value in args)
    # Unbounded integer endpoints avoid reproducing the implementation's u64
    # subtraction/addition strategy. Adjacency is valid for half-open owners.
    if raw + RAW != top or rsp + DEBT != top:
        return INVALID
    intervals = sorted(((top - STACK, top), (context, context + CONTEXT),
                        (workspace, workspace + WORKSPACE)))
    if any(not FLOOR <= start < end <= LIMIT or start % 16 or end % 16
           for start, end in intervals):
        return INVALID
    return 0 if all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:])) else INVALID


def layout(order, start, gaps=(0, 0)):
    sizes = {'stack': STACK, 'context': CONTEXT, 'workspace': WORKSPACE}
    bases = {}
    cursor = start
    for index, name in enumerate(order):
        bases[name] = cursor
        cursor += sizes[name]
        if index < 2:
            cursor += gaps[index]
    top = bases['stack'] + STACK
    return top - RAW, bases['context'], bases['workspace'], top, top - DEBT


def cases():
    orders = list(itertools.permutations(('stack', 'context', 'workspace')))
    total = STACK + CONTEXT + WORKSPACE
    baseline = layout(orders[0], FLOOR)
    yield 'valid-touching', baseline
    yield 'stale-frame', (baseline[0] + 16, *baseline[1:])
    yield 'context-workspace-alias', (baseline[0], baseline[2], *baseline[2:])
    rng = random.Random(SEED)
    layouts = [layout(order, start) for order in orders for start in (FLOOR, LIMIT - total)]
    for _ in range(128):
        free_units = (LIMIT - FLOOR - total) // 16
        cuts = sorted(rng.randrange(free_units + 1) for _ in range(3))
        start = FLOOR + cuts[0] * 16
        gaps = ((cuts[1] - cuts[0]) * 16, (cuts[2] - cuts[1]) * 16)
        layouts.append(layout(rng.choice(orders), start, gaps))
    for index, values in enumerate(layouts):
        assert oracle(values) == 0
        yield 'valid-layout-' + str(index), values
        for argument in range(5):
            for bit in range(64):
                mutation = list(values)
                mutation[argument] ^= 1 << bit
                yield 'single-bit-' + str(argument) + '-' + str(bit), tuple(mutation)

    boundary = {0, 1, 15, 16, MASK64, MASK64 - RAW, MASK64 - DEBT,
                (1 << 47) - 1, 1 << 47, 1 << 63}
    for anchor in (FLOOR, FLOOR + STACK, LIMIT, LIMIT - CONTEXT,
                   LIMIT - WORKSPACE, baseline[1], baseline[2], baseline[3],
                   baseline[3] - STACK, baseline[0], baseline[4]):
        boundary.update((anchor + delta) & MASK64 for delta in (-17, -16, -1, 0, 1, 16, 17))
    for argument in range(5):
        for value in sorted(boundary):
            mutation = list(baseline)
            mutation[argument] = value
            yield 'boundary-' + str(argument), tuple(mutation)

    # Exercise the remaining words of the u64 domain alongside plausible
    # placement mutations. A shared raw/context/workspace is never admitted.
    for _ in range(6000):
        if rng.randrange(2):
            values = tuple(rng.getrandbits(64) for _ in range(5))
        else:
            values = list(rng.choice(layouts))
            argument = rng.randrange(5)
            values[argument] = rng.randrange(FLOOR - WORKSPACE, LIMIT + WORKSPACE)
            if rng.randrange(2):
                values[argument] &= ~15
            values = tuple(values)
        yield 'seeded-mutation', values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-exec-prepare-geometry-native.v1',
                  status='FAIL', seed=SEED, native_subject_calls=0, accepted_cases=0,
                  refused_cases=0, guest_executions=0, physical_memory_reads=0,
                  ownership_authenticated=False, caller_connected=False,
                  live_image_changed=False, runtime_qualified=False,
                  full_linux_acceptance='HOLD', driver=identity(Path(__file__)))
    before = {}
    ledger = output / 'cases.jsonl'
    try:
        build_path = args.build.resolve(strict=True) / 'report.json'
        build = json.loads(build_path.read_bytes())
        assert build['status'] == 'BUILT' and build['hia_compiler_calls'] == 2
        assert build['native_subject_calls'] == build['guest_executions'] == 0
        assert build['abi']['export'] == EXPORT
        assert build['abi']['raw_is_inside_syscall_stack'] is True
        assert build['abi']['context_workspace_and_entire_syscall_stack_pairwise_disjoint'] is True
        library = Path(build['library']['path'])
        obj = Path(build['object']['path'])
        assert identity(library) == build['library'] and identity(obj) == build['object']
        assert identity(Path(__file__)) == build['source_inputs'][str(Path(__file__).resolve())]
        assert (args.build / 'object.text').read_bytes() == (args.build / 'library.text').read_bytes()
        assert hashlib.sha256((args.build / 'object.text').read_bytes()).hexdigest() \
            == build['object_library_text_sha256']
        report.update(build_report=identity(build_path), library=identity(library),
                      object=identity(obj), compiler=build['compiler'],
                      negative_control=build['negative_control'],
                      object_library_text_sha256=build['object_library_text_sha256'])
        before = {str(p): identity(p) for p in (build_path, library, obj, Path(__file__).resolve())}
        function = getattr(ctypes.CDLL(str(library.resolve())), EXPORT)
        function.argtypes = (ctypes.c_uint64,) * 5
        function.restype = ctypes.c_uint64
        with ledger.open('w') as stream:
            for family, values in cases():
                expected = oracle(values)
                actual = function(*values)
                report['native_subject_calls'] += 1
                row = dict(family=family, arguments=values, expected=expected, actual=actual)
                stream.write(json.dumps(row, separators=(',', ':'), sort_keys=True) + '\n')
                if actual != expected:
                    report['counterexample'] = row
                    raise AssertionError('Native geometry predicate differs from the interval oracle')
                report['accepted_cases' if expected == 0 else 'refused_cases'] += 1
        assert report['accepted_cases'] >= 140 and report['refused_cases'] >= 40000
        report['status'] = 'PASS'
    except Exception as error:
        report['error'] = repr(error)
    finally:
        if before and {path: identity(path) for path in before} != before:
            report.update(status='FAIL', error='A retained native input changed during the campaign')
        if ledger.exists():
            report['cases'] = identity(ledger)
        path = output / 'report.json'
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], native_subject_calls=report['native_subject_calls'],
                          accepted=report['accepted_cases'], refused=report['refused_cases'],
                          report=str(path)), sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())

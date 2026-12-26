#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Weighted eligibility and deadline order with an exact Fraction model."""
import argparse
from collections import Counter
import ctypes as C
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import test_task_fair_vruntime as fair
import compose_task_fair_eligible as build
from test_task_fair_vruntime import LIMIT, WEIGHTS, address, buffer, digest, require, run

PROGRAM = 'ba2447d4bace5f78092ab3a59a4d79d35932abd197fb1deb7ea4a4766d8be9b4'
OBJECT = '66a0f6ce2435e2b7c56cdc378f9adbb3bb055c8460c0ff10b0f26df4243e3605'
CAP = 100_000_000
SPAN = 1 << 40
OUTPUT = struct.Struct('<8Q')
WIDTH = 48
SEED = 8321227


def row(nice=0, v=0, carry=0, left=1, active=1, cpu=0):
    return fair.row(nice, cpu, v, carry, active)+struct.pack('<Q', left)


def decode(data):
    if len(data) != WIDTH:
        return None
    state = fair.unpack(data[:40])
    work, = struct.unpack_from('<Q', data, 40)
    if state is None or work > CAP:
        return None
    active, nice, cpu, v, tail, w = state
    score = v+Fraction(tail, w)
    deadline = score+Fraction(1024*work, w)
    if active and (not work or cpu+work > LIMIT or int(deadline) > LIMIT):
        return None
    return active, w, score, deadline


def queue_state(table):
    n, extra = divmod(len(table), WIDTH)
    if extra or not 1 <= n <= 64:
        return None
    items = [decode(table[i:i+WIDTH]) for i in range(0, len(table), WIDTH)]
    if None in items:
        return None
    live = [(i, w, v, d) for i, (active, w, v, d) in enumerate(items) if active]
    if not live:
        return n, [], 0, Fraction(0)
    whole = [int(v) for _, _, v, _ in live]
    if max(whole)-min(whole) >= SPAN:
        return None
    weight = sum(w for _, w, _, _ in live)
    centre = sum(w*v for _, w, v, _ in live)/weight
    return n, live, weight, centre


def model(table, cursor):
    queue = queue_state(table)
    if queue is None or cursor >= queue[0]:
        return None
    n, live, wsum, centre = queue
    if not live:
        return bytes(OUTPUT.size)
    eligible = [(d, (i-cursor) % n, i, w) for i, w, v, d in live if v <= centre]
    require(eligible, 'nonempty eligible set')
    deadline, _, slot, selected_w = min(eligible)
    mask = sum(1 << i for _, _, i, _ in eligible)
    mean_units = centre*wsum
    end_units = deadline*selected_w
    require(mean_units.denominator == end_units.denominator == 1, 'integer projections')
    return OUTPUT.pack(slot+1, mask, wsum, *divmod(int(mean_units), wsum),
                       *divmod(int(end_units), selected_w), selected_w)


def compile_hia(compiler, work, program, expected, identity, operation):
    require(digest(compiler.read_bytes()) == fair.COMPILER and digest(program) == expected, 'HIA input')
    raw = run(compiler, input=program, env={'PATH': ''})
    require(digest(raw) == identity and raw == run(compiler, input=program, env={'PATH': ''}),
            'compiler reproducibility')
    obj, library = work/(operation+'.o'), work/(operation+'.so')
    obj.write_bytes(raw)
    names = [line.split()[-1] for line in run('nm', '-g', '--defined-only', obj).decode().splitlines()]
    require(names == [operation] and not run('nm', '-u', obj), 'native function inventory')
    run('ld', '-shared', '-z', 'noexecstack', obj, '-o', library)
    return getattr(C.CDLL(str(library)), operation)


def native_choose(compiler, work):
    source = build.compose(build.FAIR.read_bytes(), build.QUEUE.read_bytes())
    fn = compile_hia(compiler, work, source, PROGRAM, OBJECT, 'native_fair_choose_v1')
    fn.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_void_p, C.c_uint64]
    fn.restype = C.c_uint64
    return fn


class Checker:
    def __init__(self, fn):
        self.fn = fn
        self.counts = Counter()
        self.trace = sha256()

    def choose(self, table, cursor=0, capacity=OUTPUT.size):
        expected = model(table, cursor) if capacity == OUTPUT.size else None
        rows, result = buffer(table), buffer(b'\xa5'*capacity)
        before = bytes(result)
        actual = self.fn(address(rows), len(table), cursor, address(result), capacity)
        message = ('choose', len(table), cursor, digest(table))
        require(actual == int(expected is not None), message)
        require(rows == buffer(table), message)
        require(result == (before if expected is None else buffer(expected)), message)
        self.trace.update(struct.pack('<Q', actual)+result)
        if expected is None:
            self.counts['refused'] += 1
            return None
        observed = OUTPUT.unpack(bytes(result[17:-19]))
        self.counts['decision' if observed[0] else 'idle'] += 1
        return observed


def boundaries(c):
    for data in (b'', row()[:-1], row()+b'!', row()*65):
        c.choose(data)
    for size in (0, 1, 63, 65):
        c.choose(row(), capacity=size)
    for cursor in (1, 2, LIMIT):
        c.choose(row(), cursor)
    for invalid in (row(-21), row(20), row(0, active=2), row(carry=1024),
                    row(left=0), row(left=CAP+1), row(cpu=LIMIT), row(v=LIMIT)):
        c.choose(row()+invalid)
    for n in range(1, 65):
        c.choose(row(0, active=0, left=0)*n, n-1)
        c.choose(row()*(n-1)+row(nice=20, active=0))
        c.choose(row(0, active=0, v=LIMIT)*max(0, n-1)+row(-20, v=LIMIT), n-1)
        c.choose(row()*n, n)
        for cursor in range(n):
            chosen = c.choose(row()*n, cursor)
            require(chosen[:2] == (cursor+1, (1 << n)-1), 'all-row tie or high bit')
    # Equal integer virtual time and opposite fractional sides of the mean.
    chosen = c.choose(row(0, carry=512, left=1)+row(1, carry=409, left=CAP))
    require(chosen[:2] == (2, 2), 'ineligible shorter deadline')
    # Both earlier tasks qualify, and the second has the earliest deadline.
    choice = c.choose(row(v=0, left=100)+row(v=5, left=1)+row(v=25, left=1))
    require(choice[:2] == (2, 3), 'order among eligible tasks')
    # Large absolute times, maximal weight sum, large relative spans.
    maximum = c.choose(row(-20, v=LIMIT)*64, 63)
    require(maximum[:4] == (64, LIMIT, 64*88761, LIMIT), 'large absolute offset')
    c.choose(row(-20)+row(-20, v=SPAN-1, carry=88760, left=CAP)*63)
    c.choose(row(-20)+row(-20, v=SPAN)*63)
    c.choose(row(v=LIMIT-1, left=1)+row(v=LIMIT-1, left=2))
    c.choose(row(-20, v=LIMIT, carry=88760, active=0)+row())
    equal = row(0, left=1024)+row(1, left=820)
    require(c.choose(equal, 1)[:2] == (2, 3), 'equal deadlines at distinct weights')
    for nice, weight in enumerate(WEIGHTS, -20):
        c.choose(row(nice, carry=weight-1, left=CAP))
        c.choose(row(nice, carry=weight, active=0))
        c.choose(row(nice, cpu=LIMIT-CAP, left=CAP))


def randomized(c, rng):
    for n in range(1, 65):
        for _ in range(40):
            items = []
            low = rng.choice([0, 5, LIMIT-SPAN-10_000_000_000, rng.randrange(1 << 62)])
            for _ in range(n):
                nice = rng.randrange(-20, 20)
                v = low+rng.choice([0, 1, 7, rng.randrange(SPAN)])
                items.append(row(nice, v, rng.randrange(WEIGHTS[nice+20]),
                                 rng.randrange(1, CAP+1), rng.randrange(2), rng.getrandbits(60)))
            c.choose(b''.join(items), rng.randrange(n))


def service(c, accounting, levels):
    expected = [WEIGHTS[nice+20] for nice in levels]
    elapsed = [0]*len(levels)
    tasks = [row(nice) for nice in levels]
    cursor = 0
    for _ in range(sum(expected)):
        selected = c.choose(b''.join(tasks), cursor)[0]-1
        require(0 <= selected < len(tasks), 'missing decision')
        charged = accounting.update('charge', tasks[selected][:40], 1)
        tasks[selected] = charged+struct.pack('<Q', 1)
        elapsed[selected] += 1
        cursor = (selected+1) % len(levels)
    require(elapsed == expected, 'integral service cycle')
    for item in tasks:
        require(decode(item)[2] == 1024, 'equalized virtual runtime')
    return dict(nice=levels, cpu_ns=elapsed, final_virtual_ns=1024)


def check(compiler):
    with TemporaryDirectory() as temp:
        work = Path(temp)
        c = Checker(native_choose(compiler, work))
        accounting = fair.Checker(fair.compile_unit(compiler, work))
        boundaries(c)
        randomized(c, Random(SEED))
        for nice in range(-20, 20):
            original = row(nice, v=3, carry=1, left=91)
            before = c.choose(original)[5:]
            partial = accounting.update('charge', original[:40], 57)
            require(c.choose(partial+struct.pack('<Q', 34))[5:] == before, 'deadline drift')
        shares = [service(c, accounting, levels) for levels in ([-5, 0, 5], [17, 18, 19], [10]*4)]
    return dict(schema='heptakernel.task-fair-eligible.v1', full_linux_acceptance='HOLD',
                linux_runtime_comparison=False, compiler_sha256=fair.COMPILER,
                program_sha256=PROGRAM, object_sha256=OBJECT, accounting_object=fair.OBJECT,
                maximum_span_exclusive=SPAN, maximum_request_ns=CAP, seed=SEED,
                oracle_digest=c.trace.hexdigest(), cases=dict(c.counts),
                partial_request_checks=40, charge_calls=accounting.counts['charge_ok'], service=shares)


def main(checker, description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--compiler', type=Path, required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--write-report', type=Path)
    group.add_argument('--check-report', type=Path)
    args = parser.parse_args()
    report = checker(args.compiler.resolve(strict=True))
    encoded = (json.dumps(report, sort_keys=True, indent=2)+'\n').encode()
    if args.write_report:
        with args.write_report.open('xb') as target:
            target.write(encoded)
    if args.check_report:
        require(args.check_report.read_bytes() == encoded, 'report drift')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main(check, __doc__)

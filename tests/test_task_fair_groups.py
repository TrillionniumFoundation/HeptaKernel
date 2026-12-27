#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two-level group scheduling with a rational service oracle."""
from collections import Counter
import ctypes as C
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from random import Random
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import test_task_fair_vruntime as fair
import test_task_fair_eligible as eligible
import compose_task_fair_groups as build
from test_task_fair_vruntime import LIMIT, WEIGHTS, address, buffer, digest, require
from test_task_fair_eligible import SPAN, CAP

PROGRAM = '1abb836de29103f6d1746dff5dabcdbca34fd9574548265446a6ec15d23d6c8c'
OBJECT = 'fc91417c6fb4880ec0465aa2a35f1f80ded616a2c075d730c40ef56644f5ef1e'
HEADER = struct.Struct('<3Q')
OUTPUT = struct.Struct('<6Q')
WIDTH = 56
SEED = 8311297


def row(link=0, **kwargs):
    return eligible.row(**kwargs)+struct.pack('<Q', link)


def state(groups, tasks, cursor=0):
    return HEADER.pack(len(groups), len(tasks), cursor)+b''.join(groups)+b''.join(tasks)


def read(record, offset):
    return struct.unpack_from('<Q', record, offset)[0]


def write(record, offset, value):
    return record[:offset]+struct.pack('<Q', value)+record[offset+8:]


def unpack(table):
    if len(table) < HEADER.size:
        return None
    g, t, cursor = HEADER.unpack_from(table)
    if (not 1 <= g <= 64 or not 1 <= t <= 64 or cursor >= g or
            len(table) != HEADER.size+(g+t)*WIDTH):
        return None
    records = [table[p:p+WIDTH] for p in range(HEADER.size, len(table), WIDTH)]
    for i, r in enumerate(records):
        if (read(r, 0) > 1 or read(r, 48) >= (t if i < g else g) or
                eligible.decode(write(r[:48], 0, 1)) is None):
            return None
    return records[:g], records[g:], cursor


def choose_masked(records, cursor, mask):
    projected = b''.join(write(r[:48], 0, (mask >> i) & 1) for i, r in enumerate(records))
    result = eligible.model(projected, cursor)
    return eligible.OUTPUT.unpack(result)[:2] if result is not None else None


def model(table):
    parsed = unpack(table)
    if parsed is None:
        return None
    groups, tasks, cursor = parsed
    nonempty = sum(1 << g for g in {read(t, 48) for t in tasks if read(t, 0)})
    active = nonempty & sum(1 << i for i, g in enumerate(groups) if read(g, 0))
    if not active:
        return OUTPUT.pack(nonempty, 0, 0, 0, 0, 0)
    result = choose_masked(groups, cursor, active)
    if result is None:
        return None
    chosen, available = result
    members = sum(1 << i for i, t in enumerate(tasks) if read(t, 0) and read(t, 48) == chosen-1)
    result = choose_masked(tasks, read(groups[chosen-1], 48), members)
    if result is None:
        return None
    task, leaves = result
    return OUTPUT.pack(nonempty, active, available, chosen, leaves, task)


def native(compiler, work):
    source = build.compose(build.single.FAIR.read_bytes(), build.GROUPS.read_bytes())
    fn = eligible.compile_hia(compiler, work, source, PROGRAM, OBJECT, 'native_fair_groups_v1')
    fn.argtypes = [C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64]
    fn.restype = C.c_uint64
    return fn


class Checker:
    def __init__(self, compiler, work):
        self.fn = native(compiler, work)
        self.cpu = fair.Checker(fair.compile_unit(compiler, work))
        self.counts = Counter()
        self.trace = sha256()

    def choose(self, table, capacity=OUTPUT.size):
        expected = model(table) if capacity == OUTPUT.size else None
        rows, result = buffer(table), buffer(b'\xa5'*capacity)
        original = bytes(result)
        actual = self.fn(address(rows), len(table), address(result), capacity)
        message = ('groups', len(table), digest(table), capacity)
        require(actual == int(expected is not None), message)
        require(rows == buffer(table), message)
        require(result == (original if expected is None else buffer(expected)), message)
        self.trace.update(struct.pack('<Q', actual)+result)
        if expected is None:
            self.counts['refused'] += 1
            return None
        observed = OUTPUT.unpack(bytes(result[17:-19]))
        self.counts['decision' if observed[3] else 'idle'] += 1
        return observed

    def grant(self, groups, tasks, cursor):
        selected = self.choose(state(groups, tasks, cursor))
        g, t = selected[3]-1, selected[5]-1
        require(g >= 0 and t >= 0 and read(tasks[t], 48) == g, 'no valid service path')
        for records, i in ((groups, g), (tasks, t)):
            r = records[i]
            require(read(r, 40) == 1, 'one ns service model')
            charged = self.cpu.update('charge', r[:40], 1)
            records[i] = charged+r[40:]
        groups[g] = write(groups[g], 48, (t+1) % len(tasks))
        return (g+1) % len(groups), g, t


def boundaries(c):
    valid = state([row()], [row()])
    for payload in (b'', valid[:23], valid[:-1], valid+b'\0',
                    state([], [row()]), state([row()], []),
                    state([row()]*65, [row()]), state([row()], [row()]*65),
                    state([row()], [row()], 1), write(valid, 0, LIMIT), write(valid, 8, LIMIT)):
        require(c.choose(payload) is None, 'shape')
    for capacity in (0, 47, 49):
        require(c.choose(valid, capacity) is None, 'output size')
    for invalid in (row(1), row(active=2), row(nice=-21), row(nice=20),
                    row(nice=19, carry=15), row(cpu=LIMIT), row(v=LIMIT),
                    row(left=0), row(left=CAP+1), row(active=0, left=0),
                    row(active=0, v=LIMIT)):
        for pair in (([invalid], [row()]), ([row()], [invalid])):
            require(c.choose(state(*pair)) is None, 'record')
    for spread in (SPAN-1, SPAN):
        for pair in (([row(), row(v=spread)], [row(), row(1)]),
                     ([row()], [row(), row(v=spread)])):
            require((c.choose(state(*pair)) is None) == (spread == SPAN), 'local span')
    for n in range(1, 65):
        limit = (1 << n)-1
        same = state([row(n-1)]*n, [row(i) for i in range(n)], n-1)
        require(c.choose(same) == (limit, limit, limit, n, 1 << (n-1), n), 'root cursor')
        same = state([row(n-1)], [row()]*n)
        require(c.choose(same) == (1, 1, 1, 1, limit, n), 'leaf cursor')
    # Maximal carry, nearly maximal spread and a descending origin.
    for base in (0, LIMIT-SPAN-10_000_000_000):
        edge = row(nice=-20, v=base+SPAN-1, carry=88760, left=CAP)
        first = row(nice=-20, v=base, carry=88760, left=CAP)
        for groups, tasks in (([edge]*63+[first], [row(i) for i in range(64)]),
                              ([row()], [edge]*63+[first])):
            require(c.choose(state(groups, tasks))[5] == 64, 'large origin')
    high = row(v=LIMIT, nice=-20)
    require(c.choose(state([high], [high]))[5] == 1, 'largest valid whole score')
    # Out-of-range leaf spread is examined on descent, never across separate groups.
    for cursor in (0, 1):
        table = state([row(), row()], [row(), row(1), row(1, v=SPAN)], cursor)
        require((c.choose(table) is None) == bool(cursor), 'selected subtree')
    # Occupied disabled groups stay visible in the occupancy mask.
    for group_flags in range(8):
        for task_flags in range(16):
            groups = [row(active=group_flags >> i & 1) for i in range(3)]
            tasks = [row(i//2, active=task_flags >> i & 1) for i in range(4)]
            c.choose(state(groups, tasks))


def varied(rng, link, base=0):
    nice = rng.randrange(-20, 20)
    w = WEIGHTS[nice+20]
    return row(link, nice=nice, v=base+rng.randrange(100), carry=rng.randrange(w),
               active=int(rng.randrange(4) != 0), cpu=rng.randrange(1 << 40),
               left=rng.choice([1, CAP, rng.randrange(1, CAP+1)]))


def randomized(c, rng):
    for n in range(1, 65):
        for g, t in ((n, n), (n, 65-n), (1, n), (n, 1), (n, 64), (64, n)):
            base = 1 << rng.randrange(63)
            groups = [varied(rng, rng.randrange(t), base) for _ in range(g)]
            parent_bases = [rng.randrange(1 << 63) for _ in range(g)]
            tasks = []
            for _ in range(t):
                parent = rng.randrange(g)
                tasks.append(varied(rng, parent, parent_bases[parent]))
            require(c.choose(state(groups, tasks, rng.randrange(g))) is not None, 'random')


def service(c, parents, children, steps):
    groups = [row(nice=n) for n in parents]
    tasks = [row(g, nice=n) for g, kids in enumerate(children) for n in kids]
    w = [WEIGHTS[n+20] if kids else 0 for n, kids in zip(parents, children)]
    active = sum(bool(x) for x in w)
    targets, limits = [], []
    for root, kids in zip(w, children):
        local = [WEIGHTS[n+20] for n in kids]
        for part in local:
            fraction = Fraction(part, sum(local))
            targets.append(fraction*Fraction(root, sum(w)))
            limits.append((len(kids)-1)+(active-1)*fraction)
    require(sum(targets) == 1, 'ideal shares')
    received = [0]*len(tasks)
    seen = [0]*len(tasks)
    minima, maxima = [0]*len(tasks), [0]*len(tasks)
    spent = [0]*len(groups)
    cursor = gap = 0
    for step in range(1, steps+1):
        cursor, g, t = c.grant(groups, tasks, cursor)
        spent[g] += 1
        received[t] += 1
        gap = max(gap, step-seen[t]-1)
        seen[t] = step
        for i, target in enumerate(targets):
            delta = received[i]*target.denominator-step*target.numerator
            minima[i] = min(minima[i], delta)
            maxima[i] = max(maxima[i], delta)
        for actual, desired in zip(spent, w):
            error = actual*sum(w)-step*desired
            require((1-active)*sum(w) <= error < sum(w), 'group service error')
    gap = max(gap, steps-min(seen))
    negative = [Fraction(m, t.denominator) for m, t in zip(minima, targets)]
    positive = [Fraction(m, t.denominator) for m, t in zip(maxima, targets)]
    for low, high, limit in zip(negative, positive, limits):
        require(-limit <= low <= high <= limit, 'nested service error')
    require(all(received) and sum(received) == sum(spent) == steps, 'missing task')
    require([read(r, 16) for r in groups+tasks] == spent+received, 'CPU accounting')
    return dict(parent_nice=parents, task_nice=children, steps=steps,
                ideal_fraction=list(map(str, targets)), received_ns=received,
                root_ns=spent, longest_unserved_ns=gap, peak_deficit_ns=str(-min(negative)),
                peak_excess_ns=str(max(positive)))


def check(compiler):
    with TemporaryDirectory() as temp:
        c = Checker(compiler, Path(temp))
        boundaries(c)
        randomized(c, Random(SEED))
        shares = [
            service(c, [0], [[0]], 10),
            service(c, [-20, 17, 18, 19], [[], [17, 18], [19, 19], [18]], 4096),
            service(c, [-20, 19], [[0], [-20, 19]], 13000),
            service(c, [0]*64, [[0]]*64, 256),
            service(c, [0], [[0]*64], 256),
        ]
    return dict(schema='heptakernel.task-fair-groups.v1', full_linux_acceptance='HOLD',
                linux_runtime_comparison=False, compiler_sha256=fair.COMPILER, seed=SEED,
                program_sha256=PROGRAM, object_sha256=OBJECT, accounting_object=fair.OBJECT,
                oracle_digest=c.trace.hexdigest(), cases=dict(c.counts),
                charges=c.cpu.counts['charge_ok'], service=shares)


if __name__ == '__main__':
    eligible.main(check, __doc__)

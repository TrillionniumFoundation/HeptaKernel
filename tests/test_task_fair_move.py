#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check task relocation and group switching against absolute rational coordinates."""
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
import test_task_fair_groups as tree
import compose_task_fair_move as build
from test_task_fair_groups import read, row, state, write
from test_task_fair_vruntime import LIMIT, WEIGHTS, address, buffer, digest, require, run
from test_task_fair_eligible import SPAN, CAP

PROGRAM = 'fe668deaec62627d02babdaba152d4da012187170fc7f6a82dd949e1ef9f8547'
OBJECT = '831b1d01fb2a64ef9dc3ee9189028a31878be4b2c54f2009805af370d677b02e'
SEED = 6121213


def decode(record):
    return eligible.decode(record[:48])


def units(record, ticks):
    w = decode(record)[1]
    whole, part = divmod(ticks, w)
    if not 0 <= whole <= LIMIT:
        return None
    after = write(write(record, 24, whole), 32, part)
    return after if decode(after) is not None else None


def mean(records):
    values = [decode(record) for record in records]
    return sum(w*v for _, w, v, _ in values)/sum(w for _, w, _, _ in values)


def legal(records):
    if not records:
        return True
    origin = [read(r, 24) for r in records]
    return max(origin)-min(origin) < SPAN


def children(tasks, group):
    return [r for r in tasks if read(r, 0) and read(r, 48) == group]


def active(groups, tasks):
    occupied = {read(t, 48) for t in tasks if read(t, 0)}
    return {i for i, g in enumerate(groups) if i in occupied and read(g, 0)}


def model(table, action, slot, value):
    decoded = tree.unpack(table)
    if decoded is None:
        return None
    groups, tasks, cursor = decoded
    before = active(groups, tasks)
    dest = value if action == 'move' else slot
    if dest >= len(groups) or not legal([groups[g] for g in before]):
        return None
    peers = children(tasks, dest)
    if not legal(peers):
        return None
    events = []
    if action == 'set_group':
        if value > 1 or read(groups[dest], 0) == value:
            return None
        groups[dest] = write(groups[dest], 0, value)
        events.append('enabled' if value else 'disabled')
    else:
        if slot >= len(tasks):
            return None
        item = tasks[slot]
        old = read(item, 48)
        source = children(tasks, old)
        if old == dest or not read(item, 0) or not legal(source):
            return None
        if peers:
            _, w, v, _ = decode(item)
            a, b = mean(source), mean(peers)
            offset = w*(v-a)
            ticks = int(w*v)-int(w*a)+int(w*b)
            item = units(item, ticks)
            if item is None or not legal(peers+[item]):
                return None
            after = decode(item)[2]
            require(abs(w*(after-b)-offset) < 1, 'coordinate error')
            total = sum(decode(r)[1] for r in peers)
            dilution = Fraction(total, total+w)
            require(after-mean(peers+[item]) == dilution*(after-b), 'post-join dilution')
            events.append('behind' if offset < 0 else 'ahead' if offset > 0 else 'equal')
        else:
            events.append('empty_target')
        tasks[slot] = write(item, 48, dest)
        if not children(tasks, old):
            events.append('emptied_source')
    after = active(groups, tasks)
    if dest in after-before:
        survivors = [groups[g] for g in after if g != dest]
        if survivors:
            group = groups[dest]
            weight = decode(group)[1]
            average = mean(survivors)
            groups[dest] = units(group, int(weight*average))
            if groups[dest] is None:
                return None
            error = weight*(average-decode(groups[dest])[2])
            require(0 <= error < 1, 'root placement error')
            events.append('joined_busy_root')
        else:
            events.append('joined_idle_root')
    if not after:
        events.append('idle')
    return state(groups, tasks, cursor), events


def compile_unit(compiler, work):
    source = build.compose(build.tree.single.FAIR.read_bytes(), build.tree.GROUPS.read_bytes(),
                           build.SOURCE.read_bytes())
    require(digest(compiler.read_bytes()) == fair.COMPILER and digest(source) == PROGRAM, 'inputs')
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}) and digest(raw) == OBJECT,
            'native migration implementation')
    obj, library = work/'move.o', work/'move.so'
    obj.write_bytes(raw)
    names = [line.split()[-1] for line in run('nm', '-g', '--defined-only', obj).decode().splitlines()]
    require(sorted(names) == ['native_fair_move_v1', 'native_fair_set_group_v1'] and
            not run('nm', '-u', obj), 'native dependencies')
    run('ld', '-shared', '-z', 'noexecstack', obj, '-o', library)
    module = C.CDLL(str(library))
    u, p = C.c_uint64, C.c_void_p
    methods = {}
    for op in ('move', 'set_group'):
        fn = getattr(module, 'native_fair_'+op+'_v1')
        fn.argtypes = [p, u, u, u, p, u]
        fn.restype = u
        methods[op] = fn
    return methods


class Checker:
    def __init__(self, compiler, work):
        self.fn = compile_unit(compiler, work)
        self.choices = tree.Checker(compiler, work)
        self.trace = sha256()
        self.counts = Counter()

    def apply(self, table, op, slot, value, capacity=None):
        size = len(table) if capacity is None else capacity
        expected = model(table, op, slot, value) if size == len(table) else None
        records, target = buffer(table), buffer(b'\xa5'*size)
        before = bytes(target)
        status = self.fn[op](address(records), len(table), slot, value, address(target), size)
        message = (op, slot, value, size, digest(table))
        require(status == int(expected is not None), message)
        require(records == buffer(table), message)
        require(target == (before if expected is None else buffer(expected[0])), message)
        self.trace.update(struct.pack('<Q', status)+target)
        self.counts[op+('_ok' if status else '_refused')] += 1
        if not status:
            return None
        self.counts.update(expected[1])
        result = bytes(target[17:-19])
        require(self.choices.choose(result) is not None, 'valid next selection')
        return result


def boundaries(c):
    plain = state([row(), row()], [row(), row(1)])
    for table in (b'', plain[:-1], plain+b'\x00', write(plain, 0, 65),
                  write(plain, 8, LIMIT), write(plain, 16, 2),
                  state([row(), row()], [row(), row(2)]),
                  state([row(), row(v=SPAN)], [row(), row(1)])):
        require(c.apply(table, 'move', 0, 1) is None, 'table shape or spread')
        require(c.apply(table, 'set_group', 0, 0) is None, 'root shape or spread')
    for op, value in (('move', 1), ('set_group', 0)):
        for slot in (2, 64, LIMIT):
            require(c.apply(plain, op, slot, value) is None, 'slot')
        for arg in (2, 64, 65, LIMIT):
            require(c.apply(plain, op, 0, arg) is None, 'argument')
        for size in (0, len(plain)-1, len(plain)+1):
            require(c.apply(plain, op, 0, value, size) is None, 'output')
    require(c.apply(plain, 'move', 0, 0) is None, 'same group')
    require(c.apply(plain, 'set_group', 0, 1) is None, 'no state change')
    for tasks in (
            [row(active=0), row(1)],
            [row(), row(v=SPAN), row(1)],
            [row(), row(1), row(1, v=SPAN)],
            [row(), row(v=100), row(1)],
            [row(v=100), row(), row(1, v=LIMIT-1)],
            [row(nice=19, left=CAP), row(1, v=LIMIT-1)],
            [row(v=SPAN-1, nice=19), row(nice=-20),
             row(1, v=SPAN-1, nice=-20), row(1, nice=19)]):
        require(c.apply(state([row(), row()], tasks), 'move', 0, 1) is None,
                'invalid placement or time')
    top = [row(v=LIMIT, nice=-20), row(nice=19, active=0)]
    require(c.apply(state(top, [row(), row(1)]), 'set_group', 1, 1) is None, 'group due')
    top[1] = row(nice=19)
    require(c.apply(state(top, [row(), row()]), 'move', 0, 1) is None, 'new group due')
    # Rebase individual tasks between origins separated by almost 2^64.
    for a, b in ((0, LIMIT-1000), (LIMIT-1000, 0)):
        for nice in range(-20, 20):
            w = WEIGHTS[nice+20]
            item = row(nice=nice, v=a+100, carry=w-1)
            peers = [row(1, nice=-20, v=b+50, carry=14),
                     row(1, nice=19, v=b+300, carry=9)]
            result = c.apply(state([row(), row()], [item]+peers), 'move', 0, 1)
            require(result is not None, 'large origin')
    # Exactly one unit of negative and positive normalized displacement.
    for carry in (0, 1, 2):
        payload = state([row(), row()], [row(v=10, carry=carry), row(v=10, carry=2-carry),
                                         row(1, v=100, carry=1)])
        result = c.apply(payload, 'move', 0, 1)
        _, tasks, _ = tree.unpack(result)
        require(tasks[0] == row(1, v=100, carry=carry), 'signed displacement')
    # When the source disappears, only the surviving third group sets the origin.
    table = state([row(v=9000), row(v=3), row(v=100, carry=1)], [row(), row(2)])
    after = c.apply(table, 'move', 0, 1)
    require(tree.unpack(after)[0][1] == row(v=100, carry=1), 'surviving peers')
    # A disabled group can hold runnable tasks without earning CPU service.
    table = state([row(), row(active=0)], [row()])
    hidden = c.apply(table, 'move', 0, 1)
    require(c.choices.choose(hidden)[1] == 0, 'idle while hidden')
    again = c.apply(hidden, 'set_group', 1, 1)
    require(c.choices.choose(again)[1] == 2, 'became runnable')
    # Both the highest group bit and highest task slot are addressed.
    end = state([row()]*64, [row(i) for i in range(64)], 63)
    removed = c.apply(end, 'move', 63, 62)
    restored = c.apply(removed, 'move', 63, 63)
    require(restored == end, 'reverse neutral placement')


def randomized(c, rng):
    for n in range(1, 65):
        for g, t in ((n, n), (65-n, n), (n, 64), (64, n)):
            groups = [tree.varied(rng, rng.randrange(t), 10000) for _ in range(g)]
            offsets = [rng.randrange(10**6, 1 << 63) for _ in range(g)]
            tasks = []
            for _ in range(t):
                owner = rng.randrange(g)
                tasks.append(tree.varied(rng, owner, offsets[owner]))
            current = state(groups, tasks, rng.randrange(g))
            for _ in range(3):
                i = rng.randrange(g)
                flag = read(tree.unpack(current)[0][i], 0)
                current = c.apply(current, 'set_group', i, 1-flag)
                require(current is not None, 'toggle')
                if g > 1:
                    slot = rng.randrange(t)
                    task = tree.unpack(current)[1][slot]
                    target = (read(task, 48)+rng.randrange(1, g)) % g
                    result = c.apply(current, 'move', slot, target)
                    require((result is not None) == bool(read(task, 0)), 'valid task')
                    if result is not None:
                        current = result


def limits(records, positions):
    average = mean([records[i] for i in positions])
    lead = {}
    for i in positions:
        _, w, v, _ = decode(records[i])
        lead[i] = max(0, 1+w*(average-v)/1024) if len(positions) > 1 else 0
    total = sum(lead.values())
    return {i: (lead[i]-total, lead[i]) for i in positions}


def shares(groups, tasks):
    parents = sorted(active(groups, tasks))
    root_limits = limits(groups, parents)
    total = sum(decode(groups[i])[1] for i in parents)
    expected = {}
    for i in parents:
        members = [j for j, r in enumerate(tasks) if read(r, 0) and read(r, 48) == i]
        bounds = limits(tasks, members)
        mass = sum(decode(tasks[j])[1] for j in members)
        for j in members:
            fraction = Fraction(decode(tasks[j])[1], mass)
            target = fraction*Fraction(decode(groups[i])[1], total)
            lower, upper = [a+fraction*b for a, b in zip(bounds[j], root_limits[i])]
            expected[j] = target, lower, upper
    require(sum(x[0] for x in expected.values()) == 1, 'share conservation')
    return expected


def service(c):
    levels = [17, 18, 19]
    links = [0, 0, 0, 1, 1, 2, 2]
    tasks = [row(g, nice=levels[i % 3], v=(g+1)*1_000_000) for i, g in enumerate(links)]
    current = state([row(nice=k, v=100000) for k in levels], tasks)
    phases = []
    for action in (None, ('move', 2, 1), ('set_group', 1, 0), ('move', 3, 2),
                   ('set_group', 1, 1), ('move', 1, 2), ('move', 0, 1), ('move', 4, 0)):
        if action:
            current = c.apply(current, *action)
            require(current is not None, 'phase transition')
        groups, tasks, cursor = tree.unpack(current)
        expected = shares(groups, tasks)
        consumed = [0]*len(tasks)
        steps = 521
        low = high = Fraction(0)
        waiting = dict.fromkeys(expected, 0)
        gap = 0
        for k in range(1, steps+1):
            cursor, g, t = c.choices.grant(groups, tasks, cursor)
            require(t in expected, 'disabled group ran')
            consumed[t] += 1
            gap = max(gap, k-1-waiting[t])
            waiting[t] = k
            for i, (target, lower, upper) in expected.items():
                error = consumed[i]-k*target
                require(lower <= error <= upper, 'phase service bound')
                low = min(low, error)
                high = max(high, error)
        gap = max(gap, steps-min(waiting.values()))
        require(all(consumed[i] for i in expected), 'missed active member')
        current = state(groups, tasks, cursor)
        phases.append(dict(change=action, service_ns=consumed, longest_unserved_ns=gap,
                           ideal_fraction=[str(expected[i][0]) if i in expected else '0'
                                           for i in range(len(tasks))],
                           peak_deficit_ns=str(-low), peak_excess_ns=str(high)))
    require(sum(read(r, 16) for r in groups) == sum(read(r, 16) for r in tasks) ==
            steps*len(phases), 'all charges survive transitions')
    return phases


def check(compiler):
    with TemporaryDirectory() as temp:
        c = Checker(compiler, Path(temp))
        boundaries(c)
        randomized(c, Random(SEED))
        phases = service(c)
    return dict(schema='heptakernel.task-fair-move.v1', full_linux_acceptance='HOLD',
                linux_runtime_comparison=False, compiler_sha256=fair.COMPILER, seed=SEED,
                program_sha256=PROGRAM, object_sha256=OBJECT, selector_object=tree.OBJECT,
                accounting_object=fair.OBJECT, oracle_digest=c.trace.hexdigest(),
                cases=dict(c.counts), choices=dict(c.choices.counts),
                charges=c.choices.cpu.counts['charge_ok'], service=phases)


if __name__ == '__main__':
    eligible.main(check, __doc__)

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check placement, convergence and CPU-local dispatch over a two-level queue."""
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
import compose_task_fair_cpu as build
from test_task_fair_groups import read, row, state, write
from test_task_fair_vruntime import LIMIT, WEIGHTS, address, buffer, digest, require, run
from test_task_fair_eligible import SPAN, CAP

PROGRAM = '7225bc0d555149b8ddb48cebc7dc97281663755f8fc551935e81b3f52b3447ea'
OBJECT = 'cba3f50ad29e3c4459b6eddc2efbc14bb115b2ad00c4af7992b4d28ad5f0516a'
SEED = 322165
OUTPUT = tree.OUTPUT
RECORD = struct.Struct('<3Q')


def layout(capacities, jobs, focus):
    return (struct.pack('<2Q', len(capacities), focus)+
            b''.join(struct.pack('<Q', c) for c in capacities)+
            b''.join(RECORD.pack(*r) for r in jobs))


def runnable(groups, tasks):
    return {i for i, t in enumerate(tasks) if read(t, 0) and read(groups[read(t, 48)], 0)}


def loads(cpus, jobs, active):
    used = [0]*cpus
    for i in active:
        cost, mask, owner = jobs[i]
        if owner:
            used[owner-1] += cost
    return used


def potential(usage, capacities):
    return sum(Fraction(u*u, c) for u, c in zip(usage, capacities))


def optimum(capacities, jobs, active, slot):
    demand, affinity, owner = jobs[slot]
    if slot not in active:
        return 0, 0, 0, 0
    before = loads(len(capacities), jobs, active)
    base = loads(len(capacities), jobs, active-{slot})
    candidates = []
    for i, capacity in enumerate(capacities):
        if affinity >> i & 1:
            new = base.copy()
            new[i] += demand
            candidates.append((potential(new, capacities), owner != i+1, i+1, new[i], capacity))
    score, _, selected, load, weight = min(candidates)
    if owner and owner != selected:
        require(score < potential(before, capacities), 'migration with no benefit')
    return selected, before[owner-1] if owner else 0, load, weight


def model(table, data, op):
    decoded = tree.unpack(table)
    if decoded is None or len(data) < 16:
        return None
    groups, tasks, cursor = decoded
    n, index = struct.unpack_from('<2Q', data)
    if (not 1 <= n <= 64 or len(data) != 16+8*n+24*len(tasks) or
            index >= (len(tasks) if op == 'place' else n)):
        return None
    capacities = struct.unpack_from('<'+'Q'*n, data, 16)
    jobs = list(RECORD.iter_unpack(data[16+8*n:]))
    if any(not 1 <= cap <= 1024 for cap in capacities):
        return None
    for cost, mask, owner in jobs:
        if (not 1 <= cost <= 1024 or not 0 < mask < 1 << n or owner > n or
                owner and not mask >> (owner-1) & 1):
            return None
    active = runnable(groups, tasks)
    if op == 'place':
        result = optimum(capacities, jobs, active, index)
        return OUTPUT.pack(sum(1 << t for t in active), jobs[index][2], *result)
    local = {i for i in active if jobs[i][2] == index+1}
    projected = [write(r, 0, int(i in local)) for i, r in enumerate(tasks)]
    decision = tree.model(state(groups, projected, cursor))
    if decision is None:
        return None
    return write(decision, 0, sum(1 << t for t in local))


def compile_unit(compiler, work):
    source = build.compose(build.tree.single.FAIR.read_bytes(), build.tree.GROUPS.read_bytes(),
                           build.SOURCE.read_bytes())
    require(digest(compiler.read_bytes()) == fair.COMPILER and digest(source) == PROGRAM, 'inputs')
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}) and digest(raw) == OBJECT,
            'native placement implementation')
    obj, library = work/'cpu.o', work/'cpu.so'
    obj.write_bytes(raw)
    names = [line.split()[-1] for line in run('nm', '-g', '--defined-only', obj).decode().splitlines()]
    require(sorted(names) == ['native_fair_cpu_v1', 'native_fair_place_v1'] and
            not run('nm', '-u', obj), 'native dependencies')
    run('ld', '-shared', '-z', 'noexecstack', obj, '-o', library)
    module = C.CDLL(str(library))
    u, p = C.c_uint64, C.c_void_p
    methods = {}
    for op in ('cpu', 'place'):
        fn = getattr(module, 'native_fair_'+op+'_v1')
        fn.argtypes = [p, u, p, u, p, u]
        fn.restype = u
        methods[op] = fn
    return methods


class Checker:
    def __init__(self, compiler, work):
        self.fn = compile_unit(compiler, work)
        self.charge = fair.Checker(fair.compile_unit(compiler, work))
        self.trace = sha256()
        self.counts = Counter()

    def check(self, op, table, plan, capacity=OUTPUT.size):
        expected = model(table, plan, op) if capacity == OUTPUT.size else None
        rows, data, out = buffer(table), buffer(plan), buffer(b'\xa5'*capacity)
        original = bytes(out)
        status = self.fn[op](address(rows), len(table), address(data), len(plan),
                             address(out), capacity)
        message = (op, capacity, digest(table), digest(plan))
        require(status == int(expected is not None), message)
        require(rows == buffer(table) and data == buffer(plan), message)
        require(out == (original if expected is None else buffer(expected)), message)
        self.trace.update(op.encode()+struct.pack('<Q', status)+out)
        if expected is None:
            self.counts[op+'_refused'] += 1
            return None
        values = OUTPUT.unpack(bytes(out[17:-19]))
        if op == 'cpu':
            kind = 'dispatch' if values[5] else 'idle'
        elif not values[2]:
            kind = 'detach' if values[1] else 'inactive'
        elif not values[1]:
            kind = 'assign'
        else:
            kind = 'stay' if values[1] == values[2] else 'migrate'
        self.counts[kind] += 1
        return values

    def balance(self, table, capacities, jobs):
        groups, tasks, _ = tree.unpack(table)
        active = runnable(groups, tasks)
        seen = set()
        moves = Counter()
        while True:
            previous = tuple(jobs)
            require(previous not in seen and len(seen) < 256, 'convergence')
            seen.add(previous)
            for i, (cost, mask, old) in enumerate(jobs):
                change = self.check('place', table, layout(capacities, jobs, i))
                new = change[2]
                require(bool(new) == (i in active), 'runnable ownership')
                if old != new:
                    moves['assign' if not old else 'migrate' if new else 'detach'] += 1
                    jobs[i] = (cost, mask, new)
            if previous == tuple(jobs):
                break
        used = loads(len(capacities), jobs, active)
        return dict(passes=len(seen), changes=dict(moves), loads=used,
                    cost=str(potential(used, capacities)))

    def dispatch(self, table, capacities, jobs):
        groups, tasks, cursor = tree.unpack(table)
        seen = 0
        slots = []
        for i in range(len(capacities)):
            result = self.check('cpu', table, layout(capacities, jobs, i))
            assigned, _, _, g, _, t = result
            require(not (seen & assigned), 'two owners')
            seen |= assigned
            if assigned:
                require(g and t and assigned >> (t-1) & 1, 'foreign task')
                require(read(tasks[t-1], 48) == g-1, 'wrong group')
                slots.append((g-1, t-1))
            else:
                require(not any(result), 'empty CPU')
        require(seen == sum(1 << i for i in runnable(groups, tasks)), 'incomplete mapping')
        return slots

    def grant(self, table, capacities, jobs):
        selected = self.dispatch(table, capacities, jobs)
        groups, tasks, cursor = tree.unpack(table)
        for g, t in selected:
            for records, k in ((groups, g), (tasks, t)):
                old = records[k]
                require(read(old, 40) == 1, 'unit grants')
                charged = self.charge.update('charge', old[:40], 1)
                records[k] = charged+old[40:]
            groups[g] = write(groups[g], 48, (t+1) % len(tasks))
            cursor = (g+1) % len(groups)
        return state(groups, tasks, cursor), selected


def boundaries(c):
    table = state([row()], [row()])
    plan = layout([1], [(1, 1, 1)], 0)
    for op in ('place', 'cpu'):
        for data in (b'', plan[:15], plan[:-1], plan+b'\0', write(plan, 0, LIMIT),
                     layout([], [(1, 1, 1)], 0), layout([1]*65, [(1, 1, 1)], 0),
                     write(plan, 8, 1), write(plan, 16, 0), write(plan, 16, 1025),
                     write(plan, 24, 0), write(plan, 24, 1025), write(plan, 32, 0),
                     write(plan, 32, 2), write(plan, 40, 2), write(plan, 40, LIMIT),
                     layout([1, 1], [(1, 1, 2)], 0)):
            require(c.check(op, table, data) is None, 'layout shape')
        for broken in (b'', table[:-1], table+b'\0', write(table, 0, 65),
                       write(table, 8, 0), write(table, 16, 1), write(table, 24, 2)):
            require(c.check(op, broken, plan) is None, 'table shape')
        for size in (0, 47, 49):
            require(c.check(op, table, plan, size) is None, 'output size')
    for owner in (0, 1, 2):
        result = c.check('place', table, layout([1, 1], [(1, 3, owner)], 0))
        require(result[2] == (owner or 1), 'tie preference')
    blocked = state([row(), row(active=0)], [row(), row(1), row(active=0)])
    hidden = [(1, 3, 1), (1024, 3, 1), (1024, 3, 1)]
    require(c.check('cpu', blocked, layout([1, 1], hidden, 0))[0] == 1, 'hidden')
    require(c.check('place', blocked, layout([1, 1], hidden, 0))[3] == 1, 'load')
    remote = state([row()], [row(), row(v=SPAN)])
    for last in (1, 2):
        plan = layout([2, 2], [(1, 3, 1), (1, 3, last)], 0)
        require((c.check('cpu', remote, plan) is None) == (last == 1), 'CPU spread')
    full = state([row()]*64, [row(63)]*64, 63)
    busy = [(1024, LIMIT, 64)]*64
    targets = [1]*63+[1024]
    end = layout(targets, busy, 63)
    require(c.check('cpu', full, end)[:4] == (LIMIT, 1 << 63, 1 << 63, 64), 'upper bits')
    require(c.check('place', full, end)[1:] == (64, 64, 65536, 65536, 1024), 'maximum load')
    only = layout([1]*64, [(1024, 1 << 63, 0)], 0)
    require(c.check('place', table, only)[2] == 64, 'last CPU')


def randomized(c, rng):
    for n in range(1, 65):
        for count in (n, 65-n, 64):
            g = rng.randrange(1, 65)
            groups = [tree.varied(rng, rng.randrange(count)) for _ in range(g)]
            tasks = [tree.varied(rng, rng.randrange(g)) for _ in range(count)]
            table = state(groups, tasks, rng.randrange(g))
            capacities = [rng.randint(1, 1024) for _ in range(n)]
            jobs = []
            for _ in range(count):
                i = rng.randrange(n)
                mask = rng.getrandbits(n) | (1 << i)
                jobs.append((rng.randint(1, 1024), mask, rng.choice([i+1, 0])))
            for op, focus in (('place', rng.randrange(count)), ('cpu', rng.randrange(n))):
                require(c.check(op, table, layout(capacities, jobs, focus)) is not None, 'random')


def exercise(c, capacities, initial, ticks):
    groups = [row(), row(nice=1)]
    tasks = [row(i % 2, nice=i % 3) for i in range(len(initial))]
    table = state(groups, tasks)
    jobs = initial.copy()
    report = c.balance(table, capacities, jobs)
    report.update(capacities=capacities, owners=[r[2] for r in jobs], ticks=ticks)
    spent = [0]*len(tasks)
    for _ in range(ticks):
        table, selected = c.grant(table, capacities, jobs)
        for _, slot in selected:
            spent[slot] += 1
    parents, leaves, _ = tree.unpack(table)
    require(spent == [read(r, 16) for r in leaves], 'per-task service')
    require(sum(spent) == sum(read(r, 16) for r in parents), 'group charge')
    require(sum(spent) == ticks*sum(x != 0 for x in report['loads']), 'lost grant')
    report['service_ns'] = spent
    return report


def check(compiler):
    with TemporaryDirectory() as temp:
        c = Checker(compiler, Path(temp))
        boundaries(c)
        randomized(c, Random(SEED))
        runs = [
            exercise(c, [1024]*4, [(32, 15, 1)]*16, 128),
            exercise(c, [1024, 512, 256], [(1, 7, 0)]*14, 128),
            exercise(c, [300, 600, 900], [(10, 1, 1), (8, 1, 1), (8, 3, 1),
                     (4, 6, 2), (9, 7, 1), (7, 7, 1), (5, 5, 1)], 128),
            exercise(c, [1]*64, [(1, 1 << i, 0) for i in range(64)], 1),
        ]
        require(runs[0]['loads'] == [128]*4, 'even redispatch')
        require(runs[1]['loads'] == [8, 4, 2], 'capacity proportion')
        require(runs[2]['owners'][:2] == [1, 1], 'pinning')
        require(runs[3]['service_ns'] == [1]*64, 'all CPUs')
    return dict(schema='heptakernel.task-fair-cpu.v1', full_linux_acceptance='HOLD',
                linux_runtime_comparison=False, compiler_sha256=fair.COMPILER, seed=SEED,
                program_sha256=PROGRAM, object_sha256=OBJECT, accounting_object=fair.OBJECT,
                oracle_digest=c.trace.hexdigest(), cases=dict(c.counts),
                charges=c.charge.counts['charge_ok'], experiments=runs)


if __name__ == '__main__':
    eligible.main(check, __doc__)

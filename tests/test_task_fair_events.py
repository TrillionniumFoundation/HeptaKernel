#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay group-local sleep and wake with task migration and per-CPU balancing."""
from collections import Counter
import ctypes as C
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
import test_task_fair_move as move
import test_task_fair_lag as lag
import test_task_fair_cpu as cpu
import compose_task_fair_events as build
from test_task_fair_groups import read, row, state, write
from test_task_fair_vruntime import LIMIT, address, buffer, digest, require, run
from test_task_fair_eligible import SPAN, CAP

PROGRAM = 'becd4f3bdbb331230fb911cf1a9fb89bad39bc6900c8cb9d0e5e7ae747ba89a9'
OBJECT = '07ef01320e09fc0f4e2369d264640b7615287c845a4f2e28b01c7f3f223a9fcb'
SEED = 764430


def projection(table, group):
    decoded = tree.unpack(table)
    if decoded is None or group >= len(decoded[0]):
        return None
    return b''.join(write(t[:48], 0, int(bool(read(t, 0)) and read(t, 48) == group))
                    for t in decoded[1])


def change(slot, group, old, new):
    return struct.pack('<QQ', slot, group)+old+new


def model(table, event):
    decoded = tree.unpack(table)
    if decoded is None or len(event) != 112:
        return None
    groups, tasks, cursor = decoded
    slot, group = struct.unpack_from('<QQ', event)
    old, new = event[16:64], event[64:]
    if (slot >= len(tasks) or old+struct.pack('<Q', group) != tasks[slot] or
            read(old, 0)+read(new, 0) != 1 or old[8:24] != new[8:24] or
            old[40:] != new[40:] or eligible.decode(new) is None):
        return None
    before = move.active(groups, tasks)
    peers = move.children(tasks, group)
    if not move.legal(peers) or not move.legal([groups[g] for g in before]):
        return None
    if (not read(new, 0) or not peers) and new[24:40] != old[24:40]:
        return None
    tasks[slot] = new+struct.pack('<Q', group)
    if not move.legal(move.children(tasks, group)):
        return None
    after = move.active(groups, tasks)
    if before and group in after-before:
        others = [groups[g] for g in before]
        target = groups[group]
        weight = move.decode(target)[1]
        groups[group] = move.units(target, int(weight*move.mean(others)))
        if groups[group] is None:
            return None
    return state(groups, tasks, cursor)


def compile_unit(compiler, work):
    source = build.program()
    require(digest(compiler.read_bytes()) == fair.COMPILER and digest(source) == PROGRAM, 'inputs')
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}) and digest(raw) == OBJECT,
            'native event implementation')
    obj, library = work/'events.o', work/'events.so'
    obj.write_bytes(raw)
    names = [line.split()[-1] for line in run('nm', '-g', '--defined-only', obj).decode().splitlines()]
    require(sorted(names) == ['native_fair_child_v1', 'native_fair_event_v1',
                              'native_fair_wait_pick_v1', 'native_fair_wait_step_v1'] and
            not run('nm', '-u', obj), 'native dependencies')
    run('ld', '-shared', '-z', 'noexecstack', obj, '-o', library)
    module = C.CDLL(str(library))
    u, p = C.c_uint64, C.c_void_p
    methods = {}
    for op in ('child', 'event'):
        fn = getattr(module, 'native_fair_'+op+'_v1')
        fn.argtypes = [p, u]+([u] if op == 'child' else [p, u])+[p, u]
        fn.restype = u
        methods[op] = fn
    for op, parameters in (('wait_pick', [p, u, u, u]), ('wait_step', [p, u, u, u, p, u])):
        fn = getattr(module, 'native_fair_'+op+'_v1')
        fn.argtypes = parameters
        fn.restype = u
        methods[op] = fn
    return methods


def ages(budget, counts):
    return struct.pack('<'+'Q'*(len(counts)+1), budget, *counts)


def decode_wait(data):
    if len(data) % 8 or not 16 <= len(data) <= 520:
        return None
    budget, *counts = struct.unpack('<'+'Q'*(len(data)//8), data)
    if not 1 <= budget <= 1024 or max(counts) >= budget+len(counts):
        return None
    return budget, counts


def wait_pick(data, mask, baseline):
    decoded = decode_wait(data)
    if decoded is None:
        return 0
    budget, counts = decoded
    if not mask and not baseline:
        return 65
    if (mask >= 1 << len(counts) or not 1 <= baseline <= len(counts)
            or not mask >> (baseline-1) & 1):
        return 0
    expired = [(-age, i+1) for i, age in enumerate(counts) if age >= budget and mask >> i & 1]
    return min(expired)[1] if expired else baseline


def wait_step(data, mask, served):
    decoded = decode_wait(data)
    if decoded is None:
        return None
    budget, counts = decoded
    if mask >= 1 << len(counts) or served & ~mask:
        return None
    after = [age+1 if (mask & ~served) >> i & 1 else 0 for i, age in enumerate(counts)]
    return ages(budget, after) if max(after) < budget+len(counts) else None


class Checker:
    def __init__(self, compiler, work):
        self.fn = compile_unit(compiler, work)
        for name in ('lag', 'move', 'cpu'):
            (work/name).mkdir()
        self.lag = lag.Checker(compiler, work/'lag')
        self.move = move.Checker(compiler, work/'move')
        self.cpu = cpu.Checker(compiler, work/'cpu')
        self.trace = sha256()
        self.counts = Counter()

    def call(self, table, op, request, capacity=None):
        rows = buffer(table)
        if op == 'child':
            expected = projection(table, request)
            args = (request,)
            length = len(expected) if expected is not None else 48
        else:
            expected = model(table, request)
            record = buffer(request)
            args = address(record), len(request)
            length = len(table)
        size = length if capacity is None else capacity
        if length != size:
            expected = None
        out = buffer(b'\xa5'*size)
        before = bytes(out)
        status = self.fn[op](address(rows), len(table), *args, address(out), size)
        message = (op, size, digest(table), request)
        require(status == int(expected is not None), message)
        require(rows == buffer(table), message)
        if op == 'event':
            require(record == buffer(request), message)
        require(out == (before if expected is None else buffer(expected)), message)
        self.trace.update(op.encode()+struct.pack('<Q', status)+out)
        self.counts[op+('_ok' if status else '_refused')] += 1
        return bytes(out[17:-19]) if status else None

    def sleep(self, table, slot):
        old = tree.unpack(table)[1][slot]
        group = read(old, 48)
        flat = self.call(table, 'child', group)
        saved = self.lag.sleep(flat, slot, read(old, 40))
        require(saved is not None, 'failed to suspend')
        result = self.call(table, 'event', change(slot, group, old[:48], saved[:48]))
        require(result is not None, 'sleep event')
        return result, (group, saved)

    def wake(self, table, token):
        group, saved = token
        slot = read(saved, 48)
        flat = self.call(table, 'child', group)
        ready = self.lag.wake(flat, saved)
        if ready is None:
            return None
        return self.call(table, 'event', change(slot, group, saved[:48], ready))


    def pick(self, data, mask, baseline):
        before = buffer(data)
        expected = wait_pick(data, mask, baseline)
        observed = self.fn['wait_pick'](address(before), len(data), mask, baseline)
        require(observed == expected and before == buffer(data), 'wait pick')
        self.trace.update(struct.pack('<Q', observed))
        self.counts['pick_ok' if observed else 'pick_refused'] += 1
        return observed

    def advance(self, data, mask, served, capacity=None):
        size = len(data) if capacity is None else capacity
        expected = wait_step(data, mask, served) if len(data) == size else None
        source, target = buffer(data), buffer(b'\xa5'*size)
        before = bytes(target)
        status = self.fn['wait_step'](address(source), len(data), mask, served, address(target), size)
        require(status == int(expected is not None) and source == buffer(data), 'wait step')
        require(target == (before if expected is None else buffer(expected)), 'age array')
        self.trace.update(target)
        self.counts['step_ok' if status else 'step_refused'] += 1
        return bytes(target[17:-19]) if status else None

    def grant(self, table, capacities, jobs, data):
        groups, tasks, cursor = tree.unpack(table)
        assigned = served = 0
        selected = []
        for i in range(len(capacities)):
            result = self.cpu.check('cpu', table, cpu.layout(capacities, jobs, i))
            mask, baseline = result[0], result[5]
            require(not assigned & mask, 'duplicate ownership')
            assigned |= mask
            choice = self.pick(data, mask, baseline)
            require(choice, 'wait choice')
            if choice == 65:
                continue
            self.counts['overrides' if baseline != choice else 'retained'] += 1
            served |= 1 << (choice-1)
            selected.append((read(tasks[choice-1], 48), choice-1))
        require(assigned == sum(1 << i for i in cpu.runnable(groups, tasks)), 'coverage')
        updated = self.advance(data, assigned, served)
        require(updated is not None, 'wait bound')
        for g, t in selected:
            for records, k in ((groups, g), (tasks, t)):
                old = records[k]
                require(read(old, 40) == 1, 'unit request')
                charged = self.cpu.charge.update('charge', old[:40], 1)
                records[k] = charged+old[40:]
            groups[g] = write(groups[g], 48, (t+1) % len(tasks))
            cursor = (g+1) % len(groups)
        return state(groups, tasks, cursor), selected, updated


def wait_boundaries(c):
    valid = ages(8, [0, 0])
    for malformed in (b'', valid[:-1], ages(8, []), ages(8, [0]*65),
                      ages(0, [0]), ages(1025, [0]), ages(8, [9]), ages(8, [LIMIT])):
        require(not c.pick(malformed, 1, 1), 'bad age selection')
        require(c.advance(malformed, 1, 1) is None, 'bad age update')
    for mask, baseline in ((1, 0), (0, 1), (2, 1), (7, 1), (1, LIMIT)):
        require(not c.pick(valid, mask, baseline), 'mask and baseline')
    require(c.pick(valid, 0, 0) == 65, 'idle CPU sentinel')
    require(c.advance(valid, 1, 2) is None, 'unassigned service')
    require(c.advance(valid, 7, 1) is None, 'unknown active tasks')
    require(c.advance(valid, 1, 1, 23) is None, 'short output')
    require(c.advance(ages(8, [9, 0]), 3, 2) is None, 'age limit')
    require(c.pick(ages(3, [4, 4, 0]), 7, 3) == 1, 'oldest tie')
    require(c.pick(ages(3, [4, 4, 0]), 6, 3) == 2, 'local oldest')
    require(c.pick(ages(1024, [1023, 1024]), 3, 1) == 2, 'maximum budget')
    # Even a permanent baseline winner must make way for every peer.
    for n in range(1, 65):
        data = ages(8, [0]*n)
        active = (1 << n)-1
        seen = 0
        for _ in range(8+n):
            selected = c.pick(data, active, 1)
            bit = 1 << (selected-1)
            seen |= bit
            data = c.advance(data, active, bit)
            require(data is not None, 'repeated preference')
        require(seen == active, 'unserved competitor')


def boundaries(c):
    table = state([row(), row()], [row(), row(1)])
    old = row()[:48]
    asleep = write(old, 0, 0)
    event = change(0, 0, old, asleep)
    for invalid in (b'', table[:-1], table+b'\0', write(table, 0, 65), write(table, 8, 0)):
        require(c.call(invalid, 'child', 0) is None, 'invalid tree')
        require(c.call(invalid, 'event', event) is None, 'invalid tree')
    for g in (2, 64, LIMIT):
        require(c.call(table, 'child', g) is None, 'unknown group')
    for size in (0, 95, 97):
        require(c.call(table, 'child', 0, size) is None, 'wrong queue size')
    for size in (0, len(table)-1, len(table)+1):
        require(c.call(table, 'event', event, size) is None, 'wrong snapshot size')
    for bad in (b'', event[:-1], event+b'\0', write(event, 0, LIMIT), write(event, 8, 1),
                write(event, 8, LIMIT), write(event, 64, 1), write(event, 64, 2)):
        require(c.call(table, 'event', bad) is None, 'invalid change')
    for offset in (*range(16, 64, 8), *range(72, 112, 8)):
        changed = write(event, offset, read(event, offset)+1)
        require(c.call(table, 'event', changed) is None, 'modified fields')
    sleeping = c.call(table, 'event', event)
    require(c.call(sleeping, 'event', event) is None, 'replayed suspend')
    wake = change(0, 0, asleep, old)
    require(c.call(sleeping, 'event', write(wake, 88, 1)) is None, 'empty queue score')
    require(c.call(sleeping, 'event', wake) == table, 'neutral wake')
    occupied = state([row()], [row(active=0), row()])
    for offset, value in ((88, SPAN), (88, LIMIT), (96, 1024), (96, LIMIT)):
        require(c.call(occupied, 'event', write(wake, offset, value)) is None,
                'new coordinate invalid')
    parents = [row(nice=19), row(nice=-20, v=LIMIT)]
    invalid = state(parents, [row(active=0), row(1)])
    require(c.call(invalid, 'event', wake) is None, 'parent deadline')
    stale = c.move.apply(table, 'move', 0, 1)
    require(c.call(stale, 'event', event) is None, 'moved before commit')
    asleep_table, token = c.sleep(table, 0)
    require(c.move.apply(asleep_table, 'move', 0, 1) is None, 'moved blocked task')
    require(c.wake(table, token) is None, 'already runnable')
    moved = state([row(), row()], [row(1, active=0), row(1)])
    require(c.wake(moved, token) is None, 'stale group saved record')


def randomized(c, rng):
    for n in range(1, 65):
        for g in (1, n, 65-n):
            groups = [tree.varied(rng, rng.randrange(n), 10000) for _ in range(g)]
            tasks = [tree.varied(rng, rng.randrange(g), 10**10) for _ in range(n)]
            slot = n-1
            tasks[slot] = write(tasks[slot], 0, 1)
            table = state(groups, tasks, rng.randrange(g))
            sleeping, token = c.sleep(table, slot)
            returned = c.wake(sleeping, token)
            require(returned is not None, 'round trip')
            require(read(tree.unpack(returned)[1][slot], 0) == 1, 'runnable')


def replay(c, guarded):
    capacities = [1024]*4
    jobs = [(1, 15, i % 4+1) for i in range(12)]
    links = [0, 0, 1, 1, 2, 2, 2, 1, 0, 1, 2, 3]
    groups = [row(nice=i-1, v=10000) for i in range(4)]
    tasks = [row(g, nice=i % 3-1, v=(g+1)*10**6) for i, g in enumerate(links)]
    table = state(groups, tasks)
    tokens = {}
    history = []
    old_cpu = {}
    different = []
    total = [0]*len(tasks)
    actions = [
        ('start',), ('sleep', 0), ('sleep', 4), ('wake', 4), ('wake', 0),
        ('sleep', 11), ('move', 7, 0), ('wake', 11),
        ('set_group', 2, 0), ('move', 1, 2), ('move', 6, 3),
        ('sleep', 5), ('wake', 5), ('set_group', 2, 1),
        ('set_group', 3, 0), ('set_group', 2, 0), ('set_group', 1, 0),
        ('set_group', 0, 0), ('set_group', 0, 1), ('set_group', 3, 1),
        ('set_group', 1, 1), ('set_group', 2, 1),
    ]
    data = ages(8, [0]*len(tasks))
    peak = 0
    for action in (actions if guarded else actions[:4]):
        if action[0] == 'sleep':
            i = action[1]
            old_cpu[i] = jobs[i][2]
            table, tokens[i] = c.sleep(table, i)
        elif action[0] == 'wake':
            i = action[1]
            table = c.wake(table, tokens.pop(i))
        elif action[0] != 'start':
            table = c.move.apply(table, *action)
        require(table is not None, ('failed transition', action))
        balance = c.cpu.balance(table, capacities, jobs)
        if action[0] == 'wake':
            old, now = old_cpu.pop(i), jobs[i][2]
            if old and now and old != now:
                different.append([i, old, now])
        groups, tasks, _ = tree.unpack(table)
        active = cpu.runnable(groups, tasks)
        require(all(jobs[i][2] == 0 for i in tokens), 'sleeper retained CPU')
        require(max(balance['loads'])-min(balance['loads']) <= 1, 'unit imbalance')
        grants = [0]*len(tasks)
        for _ in range(32):
            if guarded:
                table, selected, data = c.grant(table, capacities, jobs, data)
                peak = max(peak, max(decode_wait(data)[1]))
            else:
                table, selected = c.cpu.grant(table, capacities, jobs)
            for _, slot in selected:
                require(slot in active and slot not in tokens, 'inactive dispatch')
                grants[slot] += 1
                total[slot] += 1
        groups, tasks, _ = tree.unpack(table)
        require([read(t, 16) for t in tasks] == total, 'task charge lost')
        require(sum(read(g, 16) for g in groups) == sum(total), 'group charge lost')
        require(sum(grants) == 32*min(len(active), len(capacities)), 'work conservation')
        if guarded:
            require(all(bool(value) == (j in active) for j, value in enumerate(grants)),
                    ('missed runnable task', action))
        history.append(dict(action=action, owners=[j[2] for j in jobs], grants=grants,
                            snapshot_sha256=digest(table), **balance))
    if not guarded:
        require(history[-1]['grants'][4] == 0 and 4 in active, 'baseline gap not reproduced')
        return history
    require(different and not tokens, 'missing cross-CPU resume')
    return dict(events=history, changed_cpu_on_wake=different, service_ns=total,
                peak_wait=peak, threshold=8)


def check(compiler):
    with TemporaryDirectory() as temp:
        c = Checker(compiler, Path(temp))
        boundaries(c)
        randomized(c, Random(SEED))
        wait_boundaries(c)
        baseline = replay(c, False)
        history = replay(c, True)
    return dict(schema='heptakernel.task-fair-events.v1', full_linux_acceptance='HOLD',
                linux_runtime_comparison=False, compiler_sha256=fair.COMPILER, seed=SEED,
                program_sha256=PROGRAM, object_sha256=OBJECT, accounting_object=fair.OBJECT,
                lag_object=lag.OBJECT, move_object=move.OBJECT, cpu_object=cpu.OBJECT,
                oracle_digest=c.trace.hexdigest(), cpu_digest=c.cpu.trace.hexdigest(),
                lag_digest=c.lag.trace.hexdigest(), migration_digest=c.move.trace.hexdigest(),
                events=dict(c.counts), sleep_wake=dict(c.lag.counts),
                placement=dict(c.cpu.counts), migration=dict(c.move.counts),
                charges=c.cpu.charge.counts['charge_ok'], baseline=baseline, replay=history)


if __name__ == '__main__':
    eligible.main(check, __doc__)

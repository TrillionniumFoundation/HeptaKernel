#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Differential tests of bounded weighted lag across queue membership changes."""
from collections import Counter
import ctypes as C
from fractions import Fraction
from hashlib import sha256
import math
from pathlib import Path
from random import Random
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_task_fair_lag as build
import test_task_fair_eligible as eligible
from test_task_fair_eligible import CAP, SPAN, WIDTH, decode, fair, queue_state, row
from test_task_fair_vruntime import LIMIT, WEIGHTS, address, buffer, digest, require, run

PROGRAM = '5436cd7ce6e88df14853d0159118f14855185ff17ea078f5b13b4ba7d58293b7'
OBJECT = '64124d46c20204b5bd3a1385b201fffa6f159b504098270712362ec000c7aae7'
SEED = 1274550
TICK = 1_000_000
SAVED = 88


def replace_row(table, slot, value):
    return table[:slot*WIDTH]+value+table[(slot+1)*WIDTH:]


def item(table, slot):
    return table[slot*WIDTH:(slot+1)*WIDTH]


def sleep_model(table, slot, request_slice):
    queue = queue_state(table)
    if queue is None or slot >= queue[0]:
        return None
    task = item(table, slot)
    work, = struct.unpack_from('<Q', task, 40)
    active, weight, score, _ = decode(task)
    if not active or not work <= request_slice <= CAP:
        return None
    signed = int(weight*(queue[3]-score))
    maximum = max(TICK, 2*request_slice)*1024
    units = min(abs(signed), maximum)
    return bytes(8)+task[8:]+struct.pack('<5Q', slot, request_slice,
                                         2 if signed < 0 else int(signed > 0),
                                         units, abs(signed) > maximum)


def wake_model(table, saved):
    queue = queue_state(table)
    if queue is None or len(saved) != SAVED:
        return None
    slot, size, sign, units, clipped = struct.unpack_from('<5Q', saved, WIDTH)
    before = item(table, slot)
    if before != saved[:WIDTH] or slot >= queue[0]:
        return None
    active, weight, score, _ = decode(before)
    work, = struct.unpack_from('<Q', before, 40)
    if active or not 1 <= work <= size <= CAP or sign > 2:
        return None
    maximum = max(TICK, 2*size)*1024
    if (sign == 0) != (units == 0) or units > maximum or clipped > 1 or clipped and units != maximum:
        return None
    lag = -units if sign == 2 else units
    _, _, load, mean = queue
    if load:
        exact = weight*mean-Fraction(lag*(load+weight), load)
        ticks = math.ceil(exact) if lag < 0 else math.floor(exact)
    else:
        ticks = int(weight*score)
    whole, part = divmod(ticks, weight)
    if not 0 <= whole <= LIMIT:
        return None
    after = struct.pack('<Q', 1)+before[8:24]+struct.pack('<QQ', whole, part)+before[40:]
    new_queue = queue_state(replace_row(table, slot, after))
    if new_queue is None:
        return None
    actual_lag = weight*(new_queue[3]-decode(after)[2])
    if load:
        require(int(actual_lag) == lag and abs(actual_lag-lag) < 1, 'weighted lag conservation')
    else:
        require(actual_lag == 0 and decode(after)[2] == score, 'first runnable placement')
    return after


def compile_unit(compiler, work):
    source = build.compose(build.queue.FAIR.read_bytes(), build.queue.QUEUE.read_bytes(),
                           build.SOURCE.read_bytes())
    require(digest(compiler.read_bytes()) == fair.COMPILER and digest(source) == PROGRAM, 'inputs')
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}) and digest(raw) == OBJECT,
            'native lag implementation')
    obj, library = work/'lag.o', work/'lag.so'
    obj.write_bytes(raw)
    names = [line.split()[-1] for line in run('nm', '-g', '--defined-only', obj).decode().splitlines()]
    require(sorted(names) == ['native_fair_sleep_v1', 'native_fair_wake_v1'] and
            not run('nm', '-u', obj), 'native dependencies')
    run('ld', '-shared', '-z', 'noexecstack', obj, '-o', library)
    module = C.CDLL(str(library))
    u, p = C.c_uint64, C.c_void_p
    sleep = module.native_fair_sleep_v1
    wake = module.native_fair_wake_v1
    sleep.argtypes = [p, u, u, u, p, u]
    wake.argtypes = [p, u, p, u, p, u]
    sleep.restype = wake.restype = u
    return sleep, wake


class Checker:
    def __init__(self, compiler, work):
        self.sleep_fn, self.wake_fn = compile_unit(compiler, work)
        self.choices = eligible.Checker(eligible.native_choose(compiler, work))
        self.cpu = fair.Checker(fair.compile_unit(compiler, work))
        self.trace = sha256()
        self.counts = Counter()

    def sleep(self, table, slot, size=1, capacity=SAVED):
        expected = sleep_model(table, slot, size) if capacity == SAVED else None
        data = buffer(table)
        dest = buffer(b'\x81'*capacity)
        original = bytes(dest)
        result = self.sleep_fn(address(data), len(table), slot, size, address(dest), capacity)
        case = ('sleep', slot, size, len(table), digest(table))
        require(data == buffer(table) and result == int(expected is not None), case)
        require(dest == (original if expected is None else buffer(expected)), case)
        self.trace.update(dest)
        if not result:
            self.counts['sleep_refused'] += 1
            return None
        saved = bytes(dest[17:-19])
        _, _, sign, _, clipped = struct.unpack_from('<5Q', saved, WIDTH)
        self.counts[('neutral', 'credit', 'debt')[sign]] += 1
        self.counts['clipped'] += clipped
        return saved

    def wake(self, table, saved, capacity=WIDTH):
        expected = wake_model(table, saved) if capacity == WIDTH else None
        data, proof = buffer(table), buffer(saved)
        dest = buffer(b'\x3c'*capacity)
        original = bytes(dest)
        result = self.wake_fn(address(data), len(table), address(proof), len(saved), address(dest), capacity)
        case = ('wake', len(table), digest(table), saved.hex())
        require(data == buffer(table) and proof == buffer(saved), case)
        require(result == int(expected is not None), case)
        require(dest == (original if expected is None else buffer(expected)), case)
        self.trace.update(dest)
        if not result:
            self.counts['wake_refused'] += 1
            return None
        self.counts['wake_nonempty' if queue_state(table)[2] else 'wake_empty'] += 1
        return bytes(dest[17:-19])


def boundaries(c):
    first = row(0, v=50, left=7)
    second = row(0, v=90, left=9)
    source = first+second
    saved = c.sleep(source, 0, 12)
    asleep = saved[:WIDTH]+second
    require(c.wake(asleep, saved) == first, 'unchanged equal-weight pair')
    for data in (b'', source[:-1], source+b'!', first*65, first+row(20), first+row(active=2)):
        c.sleep(data, 0, 12)
        c.wake(data, saved)
    for selected, size in ((2, 12), (LIMIT, 12), (0, 0), (0, 6), (0, CAP+1), (0, LIMIT)):
        c.sleep(source, selected, size)
    for length in (0, 1, SAVED-1, SAVED+1):
        c.sleep(source, 0, 12, length)
    for length in (0, 1, WIDTH-1, WIDTH+1):
        c.wake(asleep, saved, length)
    for invalid in (b'', saved[:-1], saved+b'!'):
        c.wake(asleep, invalid)
    c.wake(source, saved)
    c.sleep(asleep, 0, 12)
    for at, value in ((0, 1), (8, 1), (16, 1), (24, 1), (32, 1), (40, 1), (48, LIMIT),
                      (56, 6), (56, CAP+1), (64, 3), (64, 0), (72, 0), (72, LIMIT),
                      (80, 1), (80, 2)):
        changed = bytearray(saved)
        struct.pack_into('<Q', changed, at, value)
        require(c.wake(asleep, bytes(changed)) is None, 'invalid sleep input')
    # Credits which would place a task below zero, and debt past UINT64_MAX.
    require(c.wake(saved[:WIDTH]+row(v=0), saved) is None, 'credit underflow')
    lagging = c.sleep(source, 1, 10)
    require(c.wake(row(v=LIMIT-1)+lagging[:WIDTH], lagging) is None, 'debt overflow')
    for nice, weight in enumerate(WEIGHTS, -20):
        for fraction in (0, 1, weight-1):
            left = row(nice, v=1000, carry=fraction)
            for right in (row(0, v=999), row(1, v=1000, carry=619), row(-1, v=1001)):
                record = c.sleep(left+right, 0)
                require(c.wake(record[:WIDTH]+right, record) is not None, 'fractional placement')
    # At maximum weight and queue length, both the lag cap and span bound matter.
    low = row(-20, v=SPAN, left=CAP)
    high = row(-20, v=2*SPAN-1, carry=88760, left=CAP)
    for task, peer, direction in ((low, high, 1), (high, low, 2)):
        data = task+peer*63
        record = c.sleep(data, 0, CAP)
        require(struct.unpack_from('<3Q', record, 64) == (direction, 204800000000, 1), 'clamp')
        require(c.wake(record[:WIDTH]+peer*63, record) is not None, 'clamped placement')
    for n in range(1, 65):
        all_same = row(-20, v=LIMIT)*n
        record = c.sleep(all_same, n-1)
        restored = c.wake(replace_row(all_same, n-1, record[:WIDTH]), record)
        require(restored == row(-20, v=LIMIT), 'large common origin')
    # A wake can extend the spread even when all existing rows fit.
    debt = c.sleep(row(19, v=SPAN+10_000_000)+row(-20, v=SPAN), 0)
    too_wide = debt[:WIDTH]+row(19, v=SPAN)+row(-20, v=2*SPAN-1)*62
    require(c.wake(too_wide, debt) is None, 'post-wake spread bound')


def randomized(c, rng):
    for count in range(1, 65):
        for iteration in range(18):
            levels = [rng.randrange(-20, 20) for _ in range(count)]
            slot = rng.randrange(count)
            near = rng.choice([0, SPAN, LIMIT-2*SPAN])
            width = rng.choice([3, 40_000_000, SPAN])
            rows, slices = [], []
            for i, level in enumerate(levels):
                amount = rng.choice([1, 700000, CAP])
                slices.append(amount)
                rows.append(row(level, v=near+rng.randrange(width),
                                carry=rng.randrange(WEIGHTS[level+20]),
                                left=rng.randrange(1, amount+1),
                                active=1 if i == slot else rng.randrange(2),
                                cpu=rng.randrange(1 << 60)))
            table = b''.join(rows)
            proof = c.sleep(table, slot, slices[slot])
            require(proof is not None, 'generated sleep')
            rows[slot] = proof[:WIDTH]
            c.choices.choose(b''.join(rows), slot)
            # Independent peers may leave or become runnable during sleep.
            if count > 1 and iteration % 2:
                i = (slot+1) % count
                actual, = struct.unpack_from('<Q', rows[i])
                rows[i] = struct.pack('<Q', 1-actual)+rows[i][8:]
            asleep = b''.join(rows)
            restored = c.wake(asleep, proof)
            if restored is not None:
                active = replace_row(asleep, slot, restored)
                c.choices.choose(active, slot)
                c.wake(active, proof)


def service(c, levels, sleeper):
    tasks = [row(level) for level in levels]
    weights = [WEIGHTS[level+20] for level in levels]
    snapshot = c.sleep(b''.join(tasks), sleeper)
    tasks[sleeper] = snapshot[:WIDTH]
    parts = []
    cursor = 0
    for awake in (False, True):
        if awake:
            tasks[sleeper] = c.wake(b''.join(tasks), snapshot)
            require(decode(tasks[sleeper])[2] == 1024, 'joining a busy queue')
        expected = weights.copy()
        if not awake:
            expected[sleeper] = 0
        spent = [0]*len(tasks)
        for _ in range(sum(expected)):
            slot = c.choices.choose(b''.join(tasks), cursor)[0]-1
            require(0 <= slot < len(tasks), 'lost active queue')
            spent[slot] += 1
            value = c.cpu.update('charge', tasks[slot][:40], 1)
            tasks[slot] = value+struct.pack('<Q', 1)
            cursor = (slot+1) % len(tasks)
        require(spent == expected, 'weighted share across membership change')
        parts.append(spent)
    require(all(decode(t)[2] == 2048 for t in tasks), 'final fairness')
    return dict(nice=levels, sleeping_slot=sleeper, before_wake_ns=parts[0], after_wake_ns=parts[1])


def check(compiler):
    with TemporaryDirectory() as temp:
        c = Checker(compiler, Path(temp))
        boundaries(c)
        randomized(c, Random(SEED))
        shares = [service(c, levels, index) for levels, index in (
            ([-5, 0, 5], 0), ([17, 18, 19], 1), ([10]*4, 3))]
    return dict(schema='heptakernel.task-fair-lag.v1', full_linux_acceptance='HOLD',
                linux_runtime_comparison=False, compiler_sha256=fair.COMPILER, seed=SEED,
                program_sha256=PROGRAM, object_sha256=OBJECT, queue_object=eligible.OBJECT,
                accounting_object=fair.OBJECT, oracle_digest=c.trace.hexdigest(),
                cases=dict(c.counts), choices=dict(c.choices.counts),
                charges=c.cpu.counts['charge_ok'], service=shares)


if __name__ == '__main__':
    eligible.main(check, __doc__)

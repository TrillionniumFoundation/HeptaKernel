#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Differential validation of the cooperative task stack selector and native ready tickets."""
import argparse
from collections import Counter
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import random
import re
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_task_stack_selector_v1.hepta'
READY = ROOT / 'src/x86_ready_set_v1.hepta'
COMPILER = 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
SELECTOR_OBJECT = '9edc984534f07ad4c1af4e3bbb62cc61633f71d8c72cc802fe3d877e9b86805f'
READY_OBJECT = '1904357784f9b6b91e5a1b99c8890497beb74b53ab178e1714887e5947bc56e7'
MAX = (1 << 64) - 1
LIMIT = (1 << 39) - 1
UPPER = (1 << 64) - (1 << 47)
SIZE = 16384


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*argv, **options):
    return subprocess.run(argv, capture_output=True, timeout=120, check=True, **options).stdout


def compile_unit(compiler, source, expected, stem):
    data = source.read_bytes()
    raw = run(compiler, input=data, env={'PATH': ''})
    require(sha256(raw).hexdigest() == expected and raw == run(compiler, input=data, env={'PATH': ''}),
            'compiler output ' + source.name)
    unit, image = stem.with_suffix('.o'), stem.with_suffix('.so')
    unit.write_bytes(raw)
    run('ld', '-shared', '-z', 'noexecstack', '-z', 'defs', unit, '-o', image)
    return C.CDLL(str(image)), sha256(data).hexdigest()


def stack_bounds(obj):
    # Pinned object. Each function has one constant frame, pushed RBP and
    # return PC. Take a conservative maximum over all direct call edges.
    text = run('objdump', '-d', '-M', 'intel', obj).decode()
    require(text.count('lock cmpxchg') == text.count('cmpxchg') == 2, 'atomic lowering')
    frames, callees = {}, {}
    for line in text.splitlines():
        columns = line.split('\t')
        if len(columns) != 3 or not columns[2].strip():
            continue
        address = int(columns[0].strip().rstrip(':'), 16)
        body = columns[2].split()
        op = body[0]
        if op == 'push':
            require(body[1] == 'rbp', 'unexpected push')
            function = address
            callees[function] = []
        elif op == 'sub' and body[1].startswith('rsp,'):
            require(function not in frames and address == function + 4, 'frame setup')
            frames[function] = int(body[1].split(',')[1], 16) + 16
        elif op == 'call':
            callees[function].append(int(body[1], 16))
        elif op == 'pop' or 'rsp' in columns[2]:
            require(op == 'mov' and body[1] in ('rbp,rsp', 'rax,QWORD') and
                    (body[1] == 'rbp,rsp' or columns[2].endswith('[rsp]')), 'unknown stack effect')

    def peak(entry, seen):
        require(entry in frames and entry not in seen, 'unknown or recursive call')
        return frames[entry] + max((peak(c, seen | {entry}) for c in callees[entry]), default=0)

    entries = {name: int(addr, 16) for addr, name in re.findall(r'(?m)^([0-9a-f]+) <(f[01])>:', text)}
    require(len(frames) == len(callees) == 12 and set(entries) == {'f0', 'f1'}, 'function inventory')
    return {key: peak(entry, set()) for key, entry in entries.items()}


def token(task, cpu, generation):
    return (generation << 24) | ((cpu+1) << 16) | (task << 8)


def row(task, generation=2, used=64):
    base = 0x200000 + SIZE*(task-1)
    return (generation, base, base+SIZE, base+SIZE-used)


def oracle(ready, table, rbase, tbase, ticket, cpu):
    task, owner, gen = (ticket >> 8) & 255, (ticket >> 16) & 255, ticket >> 24
    if (not 1 <= task <= 64 or not 0 <= cpu < 64 or owner != cpu+1 or
            ticket & 255 or not 2 <= gen <= LIMIT or ready[task-1] != ticket):
        return 0
    slot = 4*(task-1)
    if table[slot] != gen or table[256+cpu] > SIZE-8 or table[256+cpu] % 8:
        return 0
    intervals = [(rbase, rbase+512), (tbase, tbase+2560)]
    for i in range(0, 256, 4):
        generation, base, top, sp = table[i:i+4]
        if not (generation or base or top or sp):
            continue
        if (not 1 <= generation <= LIMIT or base == 0 or base % 4096 or top != base+SIZE or
                not (top <= 1 << 47 or base >= UPPER) or sp % 8 or not base < sp < top):
            return 0
        intervals.append((base, top))
    intervals.sort()
    if any(a[1] > b[0] for a, b in zip(intervals, intervals[1:])):
        return 0
    return table[slot+3]


class Fixture:
    def __init__(self, selector, reverse=False):
        self.choose, self.inspect = selector.f0, selector.f1
        for fn in (self.choose, self.inspect):
            fn.argtypes = [C.c_uint64]*6
            fn.restype = C.c_uint64
        # Include both orders of immediately adjacent arrays and guard words.
        self.words = (C.c_uint64 * 386)()
        self.words[0], self.words[-1] = 0x3ac5, 0x7bad
        r, t = (321, 1) if reverse else (1, 65)
        self.rbase = C.addressof(self.words)+r*8
        self.tbase = C.addressof(self.words)+t*8
        self.ready = (C.c_uint64 * 64).from_buffer(self.words, r*8)
        self.table = (C.c_uint64 * 320).from_buffer(self.words, t*8)
        self.counts = Counter()

    def args(self, ticket, cpu):
        return (self.rbase, 512, self.tbase, 2560, ticket, cpu)

    def reset(self, task=1, cpu=0, gen=2, *, full=True):
        self.ready[:] = [0]*64
        self.table[:] = [0]*320
        if full:
            for i in range(64):
                self.table[4*i:4*i+4] = row(i+1)
        self.table[4*task-4:4*task] = row(task, gen)
        key = token(task, cpu, gen)
        self.ready[task-1] = key
        return key

    def compare(self, key, cpu, category, *, expect=None):
        before = bytes(self.words)
        expected = oracle(self.ready, self.table, self.rbase, self.tbase, key, cpu)
        if expect is not None:
            require(bool(expected) == expect, 'bad reference case ' + category)
        args = self.args(key, cpu)
        require(self.inspect(*args) == expected and bytes(self.words) == before,
                'inspection mismatch ' + category)
        if expected:
            top = self.table[4*((key >> 8) & 255)-2]
            self.table[256+cpu] = max(self.table[256+cpu], top-expected)
        after = bytes(self.words)
        C.memmove(C.addressof(self.words), before, len(before))
        require(self.choose(*args) == expected and bytes(self.words) == after, 'record mismatch ' + category)
        self.counts['accepted' if expected else 'refused'] += 1
        self.counts[category] += 1

    def invalid_views(self):
        key = self.reset()
        for i, bad in (
                (0, (0, self.rbase+1, self.tbase, MAX-511, (1 << 47)-504, 1 << 47)),
                (1, (0, 511, 513, MAX)),
                (2, (0, self.tbase+1, self.rbase, MAX-2559, (1 << 47)-2552, 1 << 47)),
                (3, (0, 2559, 2561, MAX))):
            for value in bad:
                args = list(self.args(key, 0))
                args[i] = value
                before = bytes(self.words)
                require(self.inspect(*args) == self.choose(*args) == 0 and bytes(self.words) == before,
                        'malformed view')
                self.counts['invalid_views'] += 1
                self.counts['refused'] += 1


def boundaries(fixture):
    f = fixture
    f.invalid_views()
    for task in (1, 64):
        for cpu in (0, 63):
            for gen in (2, LIMIT):
                key = f.reset(task, cpu, gen, full=False)
                f.compare(key, cpu, 'ticket', expect=True)
                for bit in range(64):
                    f.compare(key ^ (1 << bit), cpu, 'ticket', expect=False)
                    f.ready[task-1] = key ^ (1 << bit)
                    f.compare(key, cpu, 'ready', expect=False)
                    f.ready[task-1] = key
                    f.table[4*task-4] = gen ^ (1 << bit)
                    f.compare(key, cpu, 'generation', expect=False)
                    f.table[4*task-4] = gen
                for bad in (64, MAX, cpu ^ 1):
                    f.compare(key, bad, 'cpu', expect=False)
    key = f.reset(full=False)
    for bad in (token(0, 0, 2), token(65, 0, 2), token(255, 0, 2), 0, MAX):
        f.compare(bad, 0, 'identity', expect=False)
    for owner in (0, 2, 65, 255):
        bad = token(1, owner-1, 2)
        f.ready[0] = bad
        f.compare(bad, 0, 'identity', expect=False)
    for bad in (token(1, 0, 0), token(1, 0, 1), token(1, 0, LIMIT+1), key | 1, key | 2, key | 128):
        f.ready[0], f.table[0] = bad, bad >> 24
        f.compare(bad, 0, 'encoding', expect=False)
    key = f.reset(full=False)
    for base in (4096, (1 << 47)-SIZE, UPPER, (1 << 64)-SIZE-4096):
        for used in (8, SIZE-8):
            f.table[:4] = [2, base, base+SIZE, base+SIZE-used]
            f.compare(key, 0, 'bounds', expect=True)
    for base in (0, 4097, (1 << 47)-4096, 1 << 47, UPPER-4096, MAX-4095,
                 f.rbase & ~4095, f.tbase & ~4095):
        f.table[:4] = [2, base, (base+SIZE) & MAX, (base+SIZE-64) & MAX]
        f.compare(key, 0, 'bounds', expect=False)
    for used in (-8, 0, 1, 7, SIZE-7, SIZE, SIZE+8):
        f.table[:4] = row(1, used=used)
        f.compare(key, 0, 'bounds', expect=False)
    f.table[:4] = row(1)
    for peak in (1, 7, SIZE-1, SIZE, MAX):
        f.table[256] = peak
        f.compare(key, 0, 'peak', expect=False)
    f.table[256] = 0
    for field in range(4):
        f.table[252+field] = 1
        f.compare(key, 0, 'partial', expect=False)
        f.table[252+field] = 0
    key = f.reset()
    for first in range(63):
        for second in range(first+1, 64):
            f.table[4*second:4*second+4] = row(first+1)
            f.compare(key, 0, 'overlap', expect=False)
            f.table[4*second:4*second+4] = row(second+1)
    for delta in (-12288, -8192, -4096, 4096, 8192, 12288):
        f.table[252:256] = [2, *(value+delta for value in row(1)[1:])]
        f.compare(key, 0, 'overlap', expect=False)


def synthetic(f):
    rng = random.Random(0x734)
    for step in range(12000):
        task, cpu, gen = rng.randrange(1, 65), rng.randrange(64), rng.randrange(2, LIMIT+1)
        key = f.reset(task, cpu, gen, full=False)
        ids = rng.sample([i for i in range(1, 65) if i != task], rng.randrange(64)) + [task]
        rng.shuffle(ids)
        for index, number in enumerate(ids):
            base = (UPPER if index & 1 else 0x200000) + index*SIZE
            generation = gen if number == task else rng.randrange(1, LIMIT+1)
            used = 8*rng.randrange(1, SIZE//8)
            f.table[4*number-4:4*number] = [generation, base, base+SIZE, base+SIZE-used]
        f.table[256+cpu] = 8*rng.randrange(SIZE//8)
        f.table[256+(cpu ^ 1)] = MAX
        if step & 1:
            if step % 3 == 0:
                f.ready[task-1] ^= 1 << rng.randrange(64)
            else:
                n = rng.randrange(256)
                f.table[n] ^= 1 << rng.randrange(64)
        f.compare(key, cpu, 'synthetic')


def integrated(f, ready):
    create, wake, claim, finish = ready.f0, ready.f1, ready.f2, ready.f3
    for fn, n in ((create, 3), (wake, 4), (claim, 4), (finish, 4)):
        fn.argtypes, fn.restype = [C.c_uint64]*n, C.c_int64
    queue = f.rbase, 512
    f.ready[:] = [0]*64
    f.table[:] = [0]*320
    for task in range(1, 65):
        require(create(*queue, task) == 1, 'native creation')
        f.table[4*task-4:4*task] = row(task, 1)
    # All 64 tickets coexist. Calls are serial, with distinct CPU peak words.
    held = []
    for cpu in range(64):
        task = 64-cpu
        current = claim(*queue, cpu, task)
        require(current == token(task, cpu, 2), 'simultaneous native ownership')
        held.append(current)
        f.table[4*task-4:4*task] = row(task, 2, 8*(cpu+1))
    for cpu, key in enumerate(held):
        f.compare(key, cpu, 'coexisting', expect=True)
    require(f.table[256:] == [8*i for i in range(1, 65)], 'per-CPU peak isolation')
    for cpu, key in enumerate(held):
        require(finish(*queue, key, 3) == 1, 'release coexisting ticket')
    for cpu in range(64):
        for task in range(1, 65):
            pos = 4*task-4
            generation = f.table[pos]+1
            current = claim(*queue, cpu, task)
            require(current == token(task, cpu, generation), 'native ticket')
            f.compare(current, cpu, 'old_context', expect=False)
            f.table[pos:pos+4] = row(task, generation, 8*(1+(task*37+cpu*101) % 2047))
            f.compare(current, cpu, 'claimed', expect=True)
            if (task+cpu) % 4 == 0:
                require(finish(*queue, current, 1) == 1, 'native sleep')
                f.compare(current, cpu, 'sleep', expect=False)
                require(wake(*queue, task, 1) == 1, 'native early wake')
                f.compare(current, cpu, 'wake', expect=True)
            require(finish(*queue, current, 3 if cpu != 63 else 128) == 1, 'native completion')
            f.compare(current, cpu, 'released', expect=False)
    require(claim(*queue, 0, 1) == 0 and all(f.table[256:]), 'retirement or CPU accounting')


def campaign(compiler, ready_source):
    compiler = compiler.resolve(strict=True)
    ready_source = ready_source.resolve(strict=True)
    require(sha256(compiler.read_bytes()).hexdigest() == COMPILER, 'compiler identity')
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        selector, source_hash = compile_unit(compiler, SOURCE, SELECTOR_OBJECT, folder / 'selector')
        ready, ready_hash = compile_unit(compiler, ready_source, READY_OBJECT, folder / 'ready')
        charges = stack_bounds(folder / 'selector.o')
        require(charges == {'f0': 6352, 'f1': 6352}, 'selector stack layout')
        f = Fixture(selector)
        boundaries(f)
        synthetic(f)
        alternate = Fixture(selector, reverse=True)
        boundaries(alternate)
        integrated(alternate, ready)
        counts = f.counts + alternate.counts
    require(sha256(compiler.read_bytes()).hexdigest() == COMPILER and
            sha256(SOURCE.read_bytes()).hexdigest() == source_hash and
            sha256(ready_source.read_bytes()).hexdigest() == ready_hash, 'input drift')
    return {'scope': 'stable metadata with held ready ticket', 'compiler_sha256': COMPILER,
            'source_sha256': source_hash, 'object_sha256': SELECTOR_OBJECT,
            'ready_source_sha256': ready_hash, 'ready_object_sha256': READY_OBJECT,
            'native_stack_bytes_including_call': charges, 'cases': dict(counts),
            'native_selector_calls': 2*(counts['accepted']+counts['refused']),
            'guest_boots': 0, 'full_linux_acceptance': 'HOLD'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=READY)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler, args.ready_source), sort_keys=True, indent=2))

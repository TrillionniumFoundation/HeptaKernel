#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check table-only admission, suspension and re-selection through native HIA tickets."""
import argparse
from collections import Counter
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import random
import re
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_task_stack_selector as select
from test_x86_task_stack_selector import LIMIT, MAX, SIZE, UPPER, require, run, token

SOURCE = select.ROOT / 'src/x86_task_stack_update_v1.hepta'
OBJECT = '464c5e7595f46cfcafec4833c115221a2a19208dbd420ed7ff4a6da566efaab0'


class InactiveTaskFrame(C.Structure):
    # arch/x86/include/asm/switch_to.h, CONFIG_X86_64, Linux v7.3.4.
    _fields_ = [(name, C.c_uint64) for name in ('r15', 'r14', 'r13', 'r12', 'bx', 'bp', 'ret_addr')]


FRAME = C.sizeof(InactiveTaskFrame)
BIAS = (-FRAME) % 16


def stack_bounds(obj):
    text = run('objdump', '-d', '-M', 'intel', obj).decode()
    require(text.count('lock cmpxchg') == text.count('cmpxchg') == 6, 'atomic lowering')
    sizes, calls = {}, {}
    for line in text.splitlines():
        fields = line.split('\t')
        if len(fields) != 3:
            continue
        ip = int(fields[0].rstrip(':'), 16)
        instruction = fields[-1].split()
        if not instruction:
            continue
        op = instruction[0]
        if op == 'push':
            require(instruction[1] == 'rbp', 'extra push')
            fn = ip
            calls[fn] = []
        elif op == 'sub' and instruction[1].startswith('rsp,'):
            require(ip == fn+4 and fn not in sizes, 'stack setup')
            sizes[fn] = 16 + int(instruction[1][4:], 16)
        elif op == 'call':
            calls[fn].append(int(instruction[1], 16))
        elif 'rsp' in fields[-1] or op == 'pop':
            require(op == 'mov' and (instruction[1] == 'rbp,rsp' or fields[-1].endswith('[rsp]')),
                    'stack instruction')

    def maximum(entry, used=()):
        require(entry in sizes and entry not in used, 'call target')
        return sizes[entry] + max((maximum(c, used + (entry,)) for c in calls[entry]), default=0)

    result = {name: maximum(int(addr, 16)) for addr, name in re.findall(r'(?m)^([0-9a-f]+) <(f[01])>:', text)}
    require(result == {'f0': 4864, 'f1': 5040} and len(sizes) == 12, 'update call depths')
    return result


def legal_frame(base, top, sp):
    return (base != 0 and base % 4096 == 0 and top == base+SIZE <= MAX and
            (top <= 1 << 47 or base >= UPPER) and base < sp <= top-FRAME and sp % 8 == 0)


def consistent(image, address):
    spans = [(address, address+2560)]
    for i in range(0, 256, 4):
        generation, lo, hi, saved = image[i:i+4]
        if not (generation or lo or hi or saved):
            continue
        if not (1 <= generation <= LIMIT and legal_frame(lo, hi, saved)):
            return False
        spans.append((lo, hi))
    spans.sort()
    return all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))


def model(image, address, args):
    candidate = image.copy()
    if len(args) == 3:
        task, base, sp = args
        pos = 4*(task-1)
        if not 1 <= task <= 64 or any(image[pos:pos+4]):
            return 0, image
        gen = 2
        candidate[pos:pos+4] = [gen, base, base+SIZE, sp]
    else:
        key, cpu, old, sp = args
        task, gen = (key >> 8) & 255, key >> 24
        pos = 4*(task-1)
        if (not 1 <= task <= 64 or not 0 <= cpu < 64 or not 2 <= gen < LIMIT or
                key != token(task, cpu, gen) or gen != image[pos] or old != image[pos+3] or
                sp % 16 != BIAS):
            return 0, image
        gen += 1
        candidate[pos], candidate[pos+3] = gen, sp
    if not consistent(image, address) or not consistent(candidate, address):
        return 0, image
    return gen, candidate


class Fixture(select.Fixture):
    def __init__(self, updates, selector):
        super().__init__(selector)
        self.initialize, self.save = updates.f0, updates.f1
        for fn, count in ((self.initialize, 5), (self.save, 6)):
            fn.argtypes, fn.restype = [C.c_uint64]*count, C.c_uint64
        self.updates = Counter()

    def apply(self, category, *args, expect=None):
        fn = self.initialize if len(args) == 3 else self.save
        before = bytes(self.words)
        predicted, image = model(self.table[:], self.tbase, args)
        if expect is not None:
            require(predicted == expect, 'model case ' + category)
        self.table[:] = image
        expected = bytes(self.words)
        C.memmove(C.addressof(self.words), before, len(before))
        value = fn(self.tbase, 2560, *args)
        require(value == predicted and bytes(self.words) == expected, 'result or memory ' + category)
        self.updates['accepted' if value else 'refused'] += 1
        self.updates[category] += 1

    def malformed(self):
        before = bytes(self.words)
        for address, length in ((0, 2560), (self.tbase+1, 2560), (MAX-2559, 2560),
                                ((1 << 47)-2552, 2560), (1 << 47, 2560),
                                (self.tbase, 2559), (self.tbase, 2561), (self.tbase, MAX)):
            require(self.initialize(address, length, 1, 0x200000, 0x203fc0) == 0 and
                    self.save(address, length, token(1, 0, 2), 0, 0x203fc0, 0x203fc8) == 0 and
                    bytes(self.words) == before, 'invalid extent')
            self.updates['malformed'] += 2
            self.updates['refused'] += 2


def boundaries(f):
    f.malformed()
    f.table[256:] = [8*i for i in range(64)]
    base, high = 0x200000, 0x200000+SIZE
    for task in (0, 65, MAX):
        f.apply('task_id', task, base, high-64, expect=0)
    for lo in (0, base+8, (1 << 47)-4096, 1 << 47, UPPER-4096, MAX-4095, f.tbase & ~4095):
        f.apply('stack_base', 1, lo, (lo+SIZE-64) & MAX, expect=0)
    for offset in range(0, 80):
        f.table[:256] = [0]*256
        allowed = 2 if offset in (56, 64, 72) else 0
        f.apply('pristine_alignment', 1, base, high-offset, expect=allowed)
    for lo in (4096, (1 << 47)-SIZE, UPPER, (1 << 64)-SIZE-4096):
        f.table[:256] = [0]*256
        f.apply('canonical', 64, lo, lo+8, expect=2)
        f.apply('canonical', token(64, 63, 2), 63, lo+8, lo+SIZE-56, expect=3)
    key, old, saved = token(1, 0, 2), high-64, high-56
    for offset in range(0, SIZE+8, 8):
        f.table[:256] = [0]*256
        f.table[:4] = [2, base, high, old]
        accepted = offset >= FRAME and offset < SIZE and offset % 16 == BIAS
        f.apply('suspended_depth', key, 0, old, high-offset, expect=3 if accepted else 0)
    f.table[:4] = [2, base, high, old]
    for bad in (base-8, base+1, high-57, high+8, UPPER, MAX):
        f.apply('suspended_bounds', key, 0, old, bad, expect=0)
    for bit in range(64):
        mask = 1 << bit
        f.apply('ticket_bits', key ^ mask, 0, old, saved, expect=0)
        f.apply('old_sp_bits', key, 0, old ^ mask, saved, expect=0)
        f.apply('cpu_bits', key, mask, old, saved, expect=0)
    for delta in range(-3, 4):
        lo = base + delta*4096
        f.apply('partial_overlap', 2, lo, lo+SIZE-64, expect=0)
    f.apply('adjacent', 2, high, high+SIZE-64, expect=2)
    for extra in ([2, base, high, old], [0, 0, 0, old], [MAX, high, high+SIZE, high+64],
                  [2, high+SIZE, high+2*SIZE, high+2*SIZE-8]):
        f.table[252:256] = extra
        f.apply('damaged_peer', 3, high+2*SIZE, high+3*SIZE-64, expect=0)
        f.apply('damaged_peer', key, 0, old, saved, expect=0)
    f.table[252:256] = [0]*4
    f.table[0] = LIMIT-1
    f.apply('last_generation', token(1, 0, LIMIT-1), 0, old, saved, expect=LIMIT)
    f.apply('exhaustion', token(1, 0, LIMIT), 0, saved, saved, expect=0)
    f.table[0] = 1
    f.apply('unclaimed', token(1, 0, 1), 0, saved, saved, expect=0)


def synthetic(f):
    rng = random.Random(73456)
    for step in range(4096):
        f.table[:256] = [0]*256
        task = rng.randrange(1, 65)
        cpu = rng.randrange(64)
        for number in rng.sample(range(1, 65), rng.randrange(65)):
            i = 4*(number-1)
            f.table[i:i+4] = select.row(number, generation=rng.randrange(2, LIMIT),
                                         used=8*rng.randrange(7, SIZE//8))
        if step & 1:
            _, base, _, old = select.row(task)
            f.apply('synthetic_init', task, base, old-rng.randrange(3)*8)
        else:
            i = 4*(task-1)
            generation = rng.randrange(2, LIMIT)
            f.table[i:i+4] = select.row(task, generation)
            old = f.table[i+3]
            new = old-rng.randrange(0, 1600)*8
            if step % 8 == 0:
                f.table[rng.randrange(256)] ^= 1 << rng.randrange(64)
            f.apply('synthetic_save', token(task, cpu, generation), cpu, old, new)


def composed(f, ready):
    create, wake, take, finish = ready.f0, ready.f1, ready.f2, ready.f3
    for fn, count in ((create, 3), (wake, 4), (take, 4), (finish, 4)):
        fn.argtypes, fn.restype = [C.c_uint64]*count, C.c_int64
    f.ready[:] = [0]*64
    f.table[:] = [0]*320
    queue = f.rbase, 512
    # Opaque backing bytes. The host never creates an executable frame.
    pages = (C.c_ubyte * (64*SIZE+4096))()
    C.memset(C.addressof(pages), 0x5a, len(pages))
    before = sha256(pages).digest()
    arena = (C.addressof(pages) + 4095) & ~4095
    for task in range(1, 65):
        require(create(*queue, task) == 1, 'create')
        base = arena + SIZE*(task-1)
        f.apply('admit', task, base, base+SIZE-64, expect=2)
        f.apply('duplicate', task, base, base+SIZE-64, expect=0)
    for cycle in range(64):
        held = []
        for cpu in range(64):
            task = (cpu+cycle) % 64 + 1
            key = take(*queue, cpu, task)
            require(key == token(task, cpu, cycle+2), 'native claim')
            held.append((cpu, task, key))
        for cpu, task, key in held:
            f.compare(key, cpu, 'join', expect=True)
            old = f.table[4*task-1]
            top = arena + task*SIZE
            new = top - FRAME - 16*((31*cpu+53*cycle) % 1020)
            if (cpu+cycle) % 8 == 0:
                require(finish(*queue, key, 1) == 1, 'prepare sleep')
                f.compare(key, cpu, 'sleep', expect=False)
                require(wake(*queue, task, 1) == 1, 'wake')
                f.compare(key, cpu, 'wake', expect=True)
            if cycle != 63:
                f.apply('suspend', key, cpu, old, new, expect=cycle+3)
                f.compare(key, cpu, 'old_generation', expect=False)
                f.apply('replay', key, cpu, new, old, expect=0)
            require(finish(*queue, key, 128 if cycle == 63 else 3) == 1, 'release ticket')
            f.compare(key, cpu, 'after_release', expect=False)
    require(take(*queue, 0, 1) == 0 and all(f.table[256:]), 'retired or sampled peak')
    require(before == sha256(pages).digest(), 'changed stack backing')


def campaign(compiler, ready_source):
    compiler = compiler.resolve(strict=True)
    ready_source = ready_source.resolve(strict=True)
    require(FRAME == 56 and InactiveTaskFrame.bp.offset == 40 and
            InactiveTaskFrame.ret_addr.offset == 48 and BIAS == 8, 'inactive frame layout')
    require(sha256(compiler.read_bytes()).hexdigest() == select.COMPILER, 'compiler identity')
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        compile_unit = select.compile_unit
        updates, digest = compile_unit(compiler, SOURCE, OBJECT, folder/'updates')
        selector, selector_hash = compile_unit(compiler, select.SOURCE, select.SELECTOR_OBJECT, folder/'selector')
        ready, ready_hash = compile_unit(compiler, ready_source, select.READY_OBJECT, folder/'ready')
        charges = stack_bounds(folder/'updates.o')
        f = Fixture(updates, selector)
        boundaries(f)
        synthetic(f)
        composed(f, ready)
    require(sha256(compiler.read_bytes()).hexdigest() == select.COMPILER and
            sha256(SOURCE.read_bytes()).hexdigest() == digest and
            sha256(select.SOURCE.read_bytes()).hexdigest() == selector_hash and
            sha256(ready_source.read_bytes()).hexdigest() == ready_hash, 'input drift')
    return dict(scope='exclusive stable table and serial native tickets', source_sha256=digest,
                object_sha256=OBJECT, selector_sha256=selector_hash, ready_sha256=ready_hash,
                compiler_sha256=select.COMPILER, inactive_frame_bytes=FRAME,
                native_stack_bytes_including_call=charges, table_calls=dict(f.updates),
                selector_cases=dict(f.counts), guest_boots=0, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=select.READY)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler, args.ready_source), sort_keys=True, indent=2))

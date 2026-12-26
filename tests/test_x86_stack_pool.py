#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Race native HIA slot reservations, then check full allocation and retirement state."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_task_handoff import api, compile_unit, require, selector, token, update

SOURCE = selector.ROOT/'src/x86_stack_pool_v1.hepta'
OBJECT = '780090c8d8f8f24530a52a91a2348a4c8f54430c7c9b55bcda1b0fa257e48f7c'
PAGE = 4096
STRIDE = 8*PAGE
SIZE = 4*PAGE
MAX_GEN = (1 << 39)-1


def stopped(task, generation):
    return (generation << 24) | (task << 8) | 128


class Pool:
    def __init__(self, modules, slots, cpus, counts):
        self.counts = counts
        self.slots = slots
        self.cpus = cpus
        self.length = PAGE + slots*STRIDE
        self.memory = C.create_string_buffer(self.length+cpus*65536+4*PAGE)
        self.origin = C.addressof(self.memory)
        self.base = (self.origin+2*PAGE-1) & -PAGE
        self.controllers = self.base+self.length
        C.memset(self.origin, 0xa5, len(self.memory))
        C.memset(self.base, 0, self.length)
        self.words = (C.c_uint64*(self.length//8)).from_address(self.base)
        self.words[0:2] = (self.controllers, cpus)
        self.epochs = [1]*(slots+1)
        self.prior = {}
        self.take, self.arm, self.close, self.confirm, self.free, self.cancel = api(
            modules[0], (5, 5, 6, 6, 6, 5))
        _, _, self.claim, self.finish = api(modules[1], (3, 4, 4, 4))
        self.choose, self.inspect = api(modules[2], (6, 6))
        _, self.suspend = api(modules[3], (5, 6))
        for task in range(1, slots+1):
            addr = self.slot(task)
            C.memset(addr+PAGE, task, PAGE)
            C.memset(addr+6*PAGE, 255-task, 2*PAGE)

    def slot(self, task):
        return self.base+PAGE+(task-1)*STRIDE

    def args(self, cpu, *values):
        return (self.base, self.length, cpu, *values, self.controllers+(cpu+1)*65536-256)

    def refuse(self, name, fn, *args):
        before = self.memory.raw
        require(fn(*args) == 0 and self.memory.raw == before, 'changed state or accepted '+name)
        self.counts['refused_'+name] += 1

    def reservation(self, cpu, hint=1):
        return self.take(*self.args(cpu, hint))

    def validate(self, cpu, lease, visits, cancel=False, intensive=True):
        task = (lease >> 8) & 255
        require(1 <= task <= self.slots, 'slot index')
        generation = self.epochs[task]+1
        require(lease == token(task, cpu, generation), 'lease generation, slot or owner')
        addr = self.slot(task)
        base, top = addr+2*PAGE, addr+6*PAGE
        slot = (C.c_uint64*(STRIDE//8)).from_address(addr)
        ready = (addr+64, 512)
        table = (addr+576, 2560)
        row = 72+4*(task-1)
        q = 7+task
        require(slot[0] == (lease | 1) and not slot[1] and C.string_at(base, SIZE) == bytes(SIZE),
                'new reservation')
        args = self.args(cpu, lease)
        if intensive:
            self.refuse('empty_frame', self.arm, *args)
            self.refuse('wrong_owner', self.cancel, *self.args(cpu ^ 1, lease))
            if task in self.prior:
                old_args = self.prior[task]
                self.refuse('stale_release', self.free, *old_args)
                self.refuse('stale_ack', self.confirm, *old_args)
        # Fill every task-stack byte with a nonzero pattern before preparing
        # the eight-word entry fixture. Host-side addresses are never executed.
        C.memset(base, 0x5b, SIZE)
        if cancel:
            expected = bytearray(self.memory.raw)
            struct.pack_into('<Q', expected, addr-self.origin, stopped(task, generation))
            struct.pack_into('<Q', expected, addr+8*q-self.origin, stopped(task, generation))
            expected[base-self.origin:top-self.origin] = bytes(SIZE)
            require(self.cancel(*args) == base and self.memory.raw == expected, 'cancel and scrub')
            self.refuse('duplicate_cancel', self.cancel, *args)
            self.epochs[task] = generation
            self.counts['cancelled'] += 1
            return
        C.memset(top-64, 0, 64)
        C.c_uint64.from_address(top-16).value = 0x100100
        require(self.arm(*args) == top-64 and slot[0] == (lease | 2), 'activate')
        if intensive:
            self.refuse('duplicate_arm', self.arm, *args)
            self.refuse('late_cancel', self.cancel, *args)
        sp = top-64
        for visit in range(visits):
            key = self.claim(*ready, cpu, 1)
            require(key == token(task, cpu, generation+visit), 'ready claim generation')
            require(self.choose(*ready, *table, key, cpu) == sp, 'stack selection')
            if intensive:
                self.refuse('running', self.close, *self.args(cpu, lease, key))
                self.refuse('stale_ready', self.inspect, *ready, *table, key-(1 << 24), cpu)
            final = visit+1 == visits
            if not final:
                new = top-392-192*(visit % 4)
                require(self.suspend(*table, key, cpu, sp, new) == generation+visit+1, 'save')
                sp = new
            require(self.finish(*ready, key, 128 if final else 3) == 1, 'finish')
            self.counts['claims'] += 1
        owner = self.args(cpu, lease, key)
        peer = self.args(cpu ^ 1, lease, key)
        if intensive:
            self.refuse('missing_owner', self.confirm, *peer)
            self.refuse('missing_owner', self.free, *peer)
            self.refuse('wrong_generation', self.close, *self.args(cpu, lease, key ^ (1 << 24)))
            self.refuse('task_witness', self.close, *owner[:-1], base+128)
        require(self.close(*owner) == key and slot[0] == (lease | 4) and slot[1] == key, 'owner ack')
        if intensive:
            self.refuse('missing_peer', self.free, *peer)
            self.refuse('wrong_peer', self.confirm, *owner)
        require(self.confirm(*peer) == key and slot[0] == (lease | 5), 'peer ack')
        if intensive:
            self.refuse('duplicate_ack', self.confirm, *peer)
            self.refuse('wrong_peer', self.free, *owner)
            if task in self.prior:
                self.refuse('stale_release', self.free, *self.prior[task])
                old = self.prior[task][4]
                self.refuse('stale_ticket', self.free, *self.args(cpu ^ 1, lease, old))
            for offset in (1, q, row, row+1, row+2, row+3, 8 if task != 1 else 9,
                           72 if task != 1 else 76):
                slot[offset] ^= 8
                self.refuse('altered_metadata', self.free, *peer)
                slot[offset] ^= 8
        terminal = generation+visits-1
        expected = bytearray(self.memory.raw)
        struct.pack_into('<QQ', expected, addr-self.origin, stopped(task, terminal), 0)
        struct.pack_into('<4Q', expected, addr+8*row-self.origin, 0, 0, 0, 0)
        expected[base-self.origin:top-self.origin] = bytes(SIZE)
        require(self.free(*peer) == base and self.memory.raw == expected, 'release extent')
        if intensive:
            self.refuse('duplicate_release', self.free, *peer)
        self.prior[task] = peer
        self.epochs[task] = terminal
        self.counts['released'] += 1


def exercise(modules, counts):
    one = Pool(modules, 1, 2, counts)
    args = one.args(0, 1)
    for index, replacement in ((0, 0), (0, one.base+1), (0, (1 << 64)-PAGE),
                               (1, one.length-1), (1, PAGE+65*STRIDE), (2, 2),
                               (3, 0), (3, 2), (4, one.controllers+120), (4, one.base+PAGE)):
        changed = list(args)
        changed[index] = replacement
        one.refuse('bad_geometry', one.take, *changed)
    for field, wrong in ((0, one.base), (0, 0), (1, 1), (1, 3), (1, 66)):
        old = one.words[field]
        one.words[field] = wrong
        one.refuse('bad_header', one.take, *args)
        one.words[field] = old

    for cycle in range(32):
        lease = one.reservation(0)
        one.refuse('full', one.take, *one.args(1, 1))
        one.validate(0, lease, cycle % 5+1, cancel=cycle % 7 == 6)
    boundary = Pool(modules, 1, 2, counts)
    boundary.words[512] = boundary.words[520] = stopped(1, MAX_GEN-2)
    boundary.epochs[1] = MAX_GEN-2
    boundary.validate(1, boundary.reservation(1), 2)
    boundary.refuse('exhausted', boundary.take, *boundary.args(0, 1))
    # Exercise both extreme IDs, a wrapping full scan and all intermediate slots.
    full = Pool(modules, 64, 64, counts)
    leases = [(cpu, full.reservation(cpu, 64)) for cpu in range(64)]
    require([(key >> 8) & 255 for _, key in leases] == [64, *range(1, 64)], 'wrap scan')
    full.refuse('full', full.take, *full.args(63, 64))
    for cpu, lease in leases:
        full.validate(cpu, lease, 2, intensive=False)

    # ctypes.CDLL releases the GIL during native calls. No winner can
    # release a slot until all eight callers have finished scanning.
    pool = Pool(modules, 3, 8, counts)
    with ThreadPoolExecutor(max_workers=8) as workers:
        for _ in range(64):
            gate = Barrier(8, timeout=30)

            def race(cpu):
                gate.wait()
                return cpu, pool.reservation(cpu)

            results = list(workers.map(race, range(8)))
            won = [(cpu, key) for cpu, key in results if key]
            require(len(won) == 3 and {(key >> 8) & 255 for _, key in won} == {1, 2, 3},
                    'duplicate or missing concurrent reservation')
            counts['contended_rounds'] += 1
            counts['contended_denials'] += 5
            for cpu, lease in won:
                pool.validate(cpu, lease, 2)


def suite(compiler, ready_source):
    paths = (SOURCE, ready_source, selector.SOURCE, update.SOURCE)
    expected = (OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT, update.OBJECT)
    snapshots = [path.read_bytes() for path in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        for i, (data, digest) in enumerate(zip(snapshots, expected, strict=True)):
            path = Path(tmp)/f'module{i}.hepta'
            path.write_bytes(data)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        exercise(modules, counts)
    require(snapshots == [path.read_bytes() for path in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')), object_sha256=OBJECT,
                source_sha256=sha256(snapshots[0]).hexdigest(), full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=selector.READY)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.ready_source), sort_keys=True))

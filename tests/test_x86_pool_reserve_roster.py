#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify one-pass roster construction under reservation pressure."""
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

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import test_x86_stack_pool as pools
from test_x86_stack_pool import Pool, api, compile_unit, require, selector, update, token
import compose_x86_pool_reserve_roster as roster

PROGRAM = 'b555bbea147128199e550341c06fe97bf541e5599f3c145145e7aedf00726d35'
OBJECT = '71640141341d3953eb4412ac0a4b0f47ce2e2433e12a46305522533f0f324ba9'


class Trial(Pool):
    def __init__(self, modules, slots, cpus, counts):
        super().__init__(modules, slots, cpus, counts)
        self.reserve, = api(modules[4], (6,))

    def output(self, cpu):
        return self.controllers+65536*cpu+128

    def invalid(self, cpu):
        start = self.output(cpu)
        end = self.controllers+(cpu+1)*65536
        C.memset(start, 0, self.slots*8)
        for case, address, count in (
                ('zero', start, 0), ('size', start, self.slots+1),
                ('overflow', start, (1 << 64)-1), ('null', 0, 1),
                ('guard', start-8, 1), ('cross', end-8, 2),
                ('other_cpu', self.output(cpu ^ 1), 1), ('alignment', start+1, 1),
                ('pool', self.base, 1), ('task_stack', self.slot(1)+8192, 1),
                ('wrapped', (1 << 64)-8, 2)):
            self.refuse(case, self.reserve, *self.args(cpu, address, count))
        self.refuse('overlap', self.reserve, self.base, self.length, cpu, start, self.slots,
                    start+8*(self.slots-1))
        C.c_uint64.from_address(start+8*(self.slots-1)).value = 1
        self.refuse('dirty_tail', self.reserve, *self.args(cpu, start, self.slots))

    def batch(self, cpus, request, unavailable=()):
        for cpu in cpus:
            C.memset(self.output(cpu), 0, request*8)
        gate = Barrier(len(cpus))

        def build(cpu):
            gate.wait(timeout=20)
            return self.reserve(*self.args(cpu, self.output(cpu), request))

        before = self.memory.raw
        with ThreadPoolExecutor(max_workers=len(cpus)) as workers:
            results = list(workers.map(build, cpus))
        expected = bytearray(before)
        claimed = {}
        for cpu, count in zip(cpus, results, strict=True):
            require(0 <= count <= request, 'returned count')
            self.counts['short'] += int(0 < count < request)
            self.counts['empty'] += int(count == 0)
            prior = 0
            for index in range(count):
                addr = self.output(cpu)+index*8
                lease = C.c_uint64.from_address(addr).value
                task = (lease >> 8) & 255
                require(prior < task <= self.slots and task not in claimed and task not in unavailable,
                        'unique ordered assignment')
                require(lease == token(task, cpu, self.epochs[task]+1), 'reservation generation')
                struct.pack_into('<Q', expected, addr-self.origin, lease)
                struct.pack_into('<Q', expected, self.slot(task)-self.origin, lease | 1)
                claimed[task] = (cpu, lease)
                prior = task
        require(len(claimed) == min(request*len(cpus), self.slots-len(unavailable)), 'left capacity')
        require(self.memory.raw == expected, 'reservation differential')
        self.counts['reserved'] += len(claimed)
        self.counts['batches'] += len(cpus)
        self.counts['races'] += int(len(cpus) > 1)
        for task, (cpu, lease) in claimed.items():
            require(self.cancel(*self.args(cpu, lease)) == self.slot(task)+8192, 'owner cancellation')
            self.epochs[task] += 1
        if claimed:
            cpu, lease = next(iter(claimed.values()))
            self.refuse('stale_cancel', self.cancel, *self.args(cpu, lease))


def suite(compiler, ready_source):
    paths = (pools.SOURCE, ready_source, selector.SOURCE, update.SOURCE, roster.SOURCE)
    snapshots = [path.read_bytes() for path in paths]
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT, update.OBJECT, OBJECT)
    program = roster.compose(snapshots[-1], snapshots[0])
    require(sha256(program).hexdigest() == PROGRAM and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'program inputs')
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        inputs = snapshots[:-1]+[program]
        for i, (data, digest) in enumerate(zip(inputs, expected, strict=True)):
            path = Path(tmp)/f'module{i}.hepta'
            path.write_bytes(data)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        for slots, cpus in ((1, 2), (4, 4), (17, 8), (64, 64)):
            trial = Trial(modules, slots, cpus, counts)
            trial.invalid(cpus-1)
            trial.batch([cpus-1], slots)
            if slots > 1:
                # Leave one reserved slot intact and skip an exhausted
                # generation while filling all other available positions.
                held = trial.reservation(0, 1)
                require((held >> 8) & 255 == 1, 'retained lease')
                last = 512+4096*(slots-1)
                exhausted = pools.stopped(slots, pools.MAX_GEN-1)
                trial.words[last] = trial.words[last+7+slots] = exhausted
                trial.batch([1], slots, {1, slots})
                require(trial.cancel(*trial.args(0, held)) == trial.slot(1)+8192, 'retained cancellation')
                trial.epochs[1] += 1
            for _ in range(3):
                trial.batch(list(range(cpus)), min(slots, 3), {slots} if slots > 1 else set())
    require(snapshots == [path.read_bytes() for path in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')), object_sha256=OBJECT,
                program_sha256=PROGRAM, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=selector.READY)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.ready_source), sort_keys=True))

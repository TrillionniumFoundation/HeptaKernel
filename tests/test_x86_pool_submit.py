#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the combined HIA owner submission with separate deadline and mailbox calls."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_x86_pool_completion import SOURCE
import compose_x86_pool_lapic_wait as rearm
import compose_x86_pool_submit as owner
import test_x86_pool_pair_clock as paired
import test_x86_reschedule_mailbox as requests
import test_x86_counted_completion as completions
import test_x86_pool_deadline as deadlines
import test_x86_pool_wait as waiting
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

PROGRAM = 'e76656d0f3c3ae99caaa3d1e2402947bc3e3ac07d29afd169384b83f26fe54b7'
OBJECT = '4c9087edc2fdf00cffdb3002e91351b9ce2cef3de520da8bec11d68327589082'


class Trial(dispatch.Trial):
    def __init__(self, modules, counts, slots, cpus):
        super().__init__(modules, slots, cpus, counts)
        self.open, self.submit, self.resolve, self.post = api(modules[7], (5, 6, 6, 6))
        self.publish, self.peek, self.commit = api(modules[6], (4, 5, 6))
        _, self.register, _, _ = api(modules[5], (5, 6, 6, 6))
        self.mail = (self.base+3072, 1024)

    def run(self, cpu, task, period, workers=None):
        pair = 2+cpu//2
        self.words[pair] = (MAX-2 if workers else 100+task)
        due = (self.words[pair]+period) & MAX
        lease = self.reservation(cpu, task)
        require(lease == token(task, cpu, self.epochs[task]+1), 'reservation')
        page = (C.c_uint64*4096).from_address(self.slot(task))
        page[3070] = 0x100100
        top = self.slot(task)+24576
        args = self.args(cpu, lease, lease)
        start = self.args(cpu, lease)
        peer = self.args(cpu ^ 1, lease, lease)
        incoming = self.arm(*start)
        require(self.enter(*args) == incoming == top-64, 'dispatch')
        saved = top-616
        record = (C.c_uint64*4).from_address(args[-1])
        record[:] = [incoming, saved, 1, period]
        future = lease+(1 << 24)
        resume = self.args(cpu, lease, future)
        lane = 384+cpu
        slot = 447+task
        if workers:
            self.refuse('unopened', self.submit, *args)
        require(self.open(*start) == lease >> 24, 'completion epoch')
        credit = bool(period & 1)
        if credit:
            require(self.post(*self.args(cpu ^ 2, lease, 1)) == 1, 'preposted credit')
        if workers:
            self.refuse('wrong_pair', self.submit, *self.args(cpu ^ 1, lease, lease))
            self.refuse('different_ticket', self.submit, *resume)
            self.refuse('partial_record', self.submit, *args[:-1],
                        self.controllers+65536*(cpu+1)-24)
            for pos, invalid in ((0, incoming+16), (1, saved+1), (2, 0), (3, 0), (3, 65536)):
                old = record[pos]
                record[pos] = invalid
                self.refuse('invalid_record', self.submit, *args)
                record[pos] = old
            old = self.words[slot]
            for tag in (1, 2, 4, 8):
                self.words[lane] = lease | tag
                self.refuse('occupied_lane', self.submit, *args)
                self.words[lane] = 0
                self.words[slot] = lease | tag
                self.refuse('held_or_replayed_slot', self.submit, *args)
                self.words[slot] = old
            self.words[lane] = self.words[slot] = lease | 8
            for state, actor in ((1, cpu ^ 1), (2, cpu)):
                self.refuse('peek_staged', self.peek, *self.mail, actor, cpu, state)
                self.refuse('commit_staged', self.commit, *self.mail, actor, cpu, lease, state)
            self.words[lane], self.words[slot] = 0, old
        # The reference is evaluated from the same addresses and restored
        # before the combined call. Compare every byte of the allocation.
        before = self.memory.raw
        require(self.register(*args) == future, 'reference registration')
        require(self.publish(*self.mail, cpu, lease) == lease, 'reference publication')
        reference = self.memory.raw
        C.memmove(self.origin, before, len(before))
        if workers:
            barrier = Barrier(8, timeout=30)

            def compete(_):
                barrier.wait()
                return self.submit(*args)

            replies = list(workers.map(compete, range(8)))
            require(sorted(replies) == [0]*7+[future], 'multiple submissions')
            self.counts['races'] += 1
        else:
            require(self.submit(*args) == future, 'owner submission')
        require(self.memory.raw == reference, 'combined registration and publication differential')
        self.counts['differentials'] += 1
        require(self.peek(*self.mail, cpu ^ 1, cpu, 1) == lease, 'peer mailbox')
        require(page[2:4] == [lease, due], 'deadline')
        if workers:
            self.refuse('duplicate_submission', self.submit, *args)
        if not credit:
            self.words[pair] = due
        require(self.resolve(*peer) == lease | (1 if credit else 2), 'wake')
        require(self.commit(*self.mail, cpu ^ 1, cpu, lease, 1) == lease, 'promote')
        require(self.peek(*self.mail, cpu, cpu, 2) == lease, 'resolved')
        require(self.enter(*resume) == saved, 'resume')
        require(self.commit(*self.mail, cpu, cpu, lease, 2) == lease, 'acknowledge')
        require(self.retire(*resume) == future, 'retire')
        final = self.args(cpu ^ 1, lease, future)
        require(self.confirm(*final) == future and self.free(*final) == top-16384, 'release')
        self.epochs[task] = future >> 24
        self.counts['credit' if credit else 'timeout'] += 1


def suite(compiler, source_dir):
    paths = (SOURCE, completions.SOURCE, deadlines.SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    clock = rearm.SOURCE.read_bytes()
    extras = (owner.SOURCE, owner.SLOT, requests.SOURCE, rearm.SOURCE)
    fragments = [path.read_bytes() for path in extras]
    reference = rearm.operations(clock, *snapshots)
    program = owner.operations(*fragments, *snapshots)
    require(sha256(reference).hexdigest() == paired.PROGRAM, 'paired operations')
    parent = dispatch.compose(*snapshots[5:])
    require(sha256(program).hexdigest() == PROGRAM, 'composition')
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, dispatch.OBJECT, paired.OBJECT, requests.OBJECT, OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        inputs = snapshots[6:]+[parent, reference, fragments[2], program]
        for index, (source, digest) in enumerate(zip(inputs, expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        small = Trial(modules, counts, 2, 4)
        with ThreadPoolExecutor(max_workers=8) as workers:
            for i in range(32):
                small.run((i+i//2) % 4, i % 2+1, (1, 2, 3, 65535)[i % 4], workers)
        complete = Trial(modules, counts, 64, 64)
        for cpu in range(64):
            complete.run(cpu, 64-cpu, cpu+1)
    require(fragments == [path.read_bytes() for path in extras] and
            clock == rearm.SOURCE.read_bytes() and snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')), object_sha256=OBJECT, program_sha256=PROGRAM,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.source_dir), sort_keys=True))

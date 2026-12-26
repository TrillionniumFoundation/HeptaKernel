#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded HIA wait queues against independent park, publish and wake operations."""
import argparse
from collections import Counter
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_x86_pool_completion import SOURCE
import compose_x86_pool_lapic_wait as rearm
import compose_x86_pool_submit as owner
import compose_x86_pool_resubmit as repeat
import compose_x86_pool_wait_queue as queue
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import test_x86_pool_pair_clock as paired
import test_x86_reschedule_mailbox as requests
import test_x86_counted_completion as completions
import test_x86_pool_deadline as deadlines
import test_x86_pool_wait as waiting
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

PROGRAM = '35dad48ff148f8f646501c2767315212e84973829e9f63501290c2d296aca0d7'
OBJECT = '26e01eac8b6543536028aade278aa2f4920ef86c5f8ed19360c66085f13eb8d5'
SCAN = '049f117d92121e09ee9af11563d912c32084c5b2e4efd2d5a7ffd5f51f789721'
SCAN_OBJECT = '9e82cbc9416e159f966aafd72ff7fab2467c79572e8fece79ff0ab1a83cfb9bd'


class Trial(dispatch.Trial):
    def __init__(self, modules, counts, slots, cpus):
        super().__init__(modules, slots, cpus, counts)
        self.open, self.submit, self.resolve, self.post = api(modules[7], (5, 6, 6, 6))
        self.publish, self.peek, self.commit = api(modules[6], (4, 5, 6))
        _, self.register, _, _ = api(modules[5], (5, 6, 6, 6))
        self.scan, = api(modules[8], (4,))
        self.mail = (self.base+3072, 1024)
        self.cursor = [0]*cpus

    def enqueue(self, cpu, task, delay):
        lease = self.reservation(cpu, task)
        epoch = self.epochs[task]+1
        require(lease == token(task, cpu, epoch), 'reservation')
        page = (C.c_uint64*4096).from_address(self.slot(task))
        page[3070] = 0x100100
        top = self.slot(task)+24576
        incoming = self.arm(*self.args(cpu, lease))
        args = self.args(cpu, lease, lease)
        require(self.enter(*args) == incoming == top-64, 'dispatch')
        require(self.open(*self.args(cpu, lease)) == epoch, 'completion epoch')
        saved = top-424-192*(task % 4)
        record = (C.c_uint64*4).from_address(args[-1])
        record[:] = [incoming, saved, 1, delay]
        future = lease+(1 << 24)
        lane = 384+cpu
        self.words[lane] = 16
        self.refuse('scan_busy', self.submit, *args)
        self.words[lane] = 0
        before = self.memory.raw
        require(self.register(*args) == future, 'reference park')
        require(self.publish(*self.mail, cpu, lease) == lease, 'reference publication')
        self.words[lane] = 0
        expected = self.memory.raw
        C.memmove(self.origin, before, len(before))
        require(self.submit(*args) == future and self.memory.raw == expected, 'submission differential')
        self.refuse('duplicate', self.submit, *args)
        self.counts['submissions'] += 1
        return lease, saved, delay

    def select(self, cpu, task, request, credit, race):
        key, saved, _ = request
        peer = cpu ^ 1
        args = self.args(peer)
        expected = key | (1 if credit else 2)
        before = self.memory.raw
        require(self.resolve(*self.args(peer, key, key)) == expected, 'reference resolve')
        self.words[384+cpu] = key | 2
        self.words[64+cpu] = task
        after = self.memory.raw
        C.memmove(self.origin, before, len(before))
        if race:
            barrier = Barrier(8)

            def attempt(_):
                barrier.wait(timeout=10)
                return self.scan(*args)

            with ThreadPoolExecutor(max_workers=8) as workers:
                results = sorted(workers.map(attempt, range(8)))
            require(results == [0]*7+[expected], 'multiple selectors')
            self.counts['eight_scanners'] += 1
        else:
            require(self.scan(*args) == expected, 'cyclic winner')
        require(self.memory.raw == after, 'wake differential')
        self.cursor[cpu] = task
        self.refuse('awaiting_ack', self.scan, *args)
        self.refuse('wrong_ack', self.commit, *self.mail, peer, cpu, key, 2)
        require(self.peek(*self.mail, cpu, cpu, 2) == key, 'resolved')
        future = key+(1 << 24)
        resume = self.args(cpu, key, future)
        require(self.enter(*resume) == saved, 'selected stack')
        require(self.commit(*self.mail, cpu, cpu, key, 2) == key, 'acknowledge')
        self.refuse('stale_ack', self.commit, *self.mail, cpu, cpu, key, 2)
        require(self.retire(*resume) == future, 'retirement')
        final = self.args(peer, key, future)
        require(self.confirm(*final) == future and self.free(*final) == self.slot(task)+8192, 'release')
        self.epochs[task] = future >> 24
        self.counts['credits' if credit else 'timeouts'] += 1

    def episode(self, cpu, cycle):
        clock = 2+cpu//2
        start = MAX-2
        self.words[clock] = start
        args = self.args(cpu ^ 1)
        self.refuse('empty', self.scan, *args)
        pending = {task: self.enqueue(cpu, task, (task*5+cycle) % 7+1)
                   for task in range(self.slots, 0, -1)}
        self.refuse('all_early', self.scan, *args)
        self.refuse('invalid_span', self.scan, self.base, self.length-8, *args[2:])
        self.refuse('cross_stack', self.scan, *args[:-1], self.args(cpu)[-1])
        posted = {t for t in pending if (t+cycle) % 3 == 0}
        for task in posted:
            require(self.post(*self.args(cpu ^ 2, pending[task][0], 1)) == pending[task][0], 'signal waiting task')
        self.refuse('wrong_peer', self.scan, *self.args(cpu ^ 3))
        self.words[64+cpu] = self.slots+1
        self.refuse('bad_cursor', self.scan, *args)
        self.words[64+cpu] = self.cursor[cpu]
        self.words[384+cpu] = 8
        self.refuse('submit_busy', self.scan, *args)
        self.words[384+cpu] = 0
        if posted:
            for t in posted:
                self.words[447+t] ^= 1 << 24
            self.refuse('stale_history', self.scan, *args)
            for t in posted:
                self.words[447+t] ^= 1 << 24
        for now in range(8):
            self.words[clock] = (start+now) & MAX
            while pending:
                order = [(self.cursor[cpu]+i) % self.slots+1 for i in range(self.slots)]
                task = next((t for t in order if t in pending and
                             (t in posted or pending[t][2] <= now)), None)
                if not task:
                    break
                self.select(cpu, task, pending[task], task in posted, len(pending) % 8 == 0)
                del pending[task]
            self.refuse('none_eligible', self.scan, *args)
        require(not pending, 'starved task')
        self.counts['episodes'] += 1


def suite(compiler, source_dir):
    paths = (SOURCE, completions.SOURCE, deadlines.SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    extras = (queue.ENQUEUE, repeat.SOURCE, owner.SLOT, requests.SOURCE, rearm.SOURCE,
              queue.SOURCE, queue.ENTRY, *queue.callbacks(queue.SOURCE.parent))
    fragments = [path.read_bytes() for path in extras]
    reference = rearm.operations(fragments[4], *snapshots)
    program = queue.operations(*fragments[:5], *snapshots)
    scan = queue.scanner(queue.compose(*fragments[5:], *snapshots))
    require(sha256(reference).hexdigest() == paired.PROGRAM, 'paired operations')
    parent = dispatch.compose(*snapshots[5:])
    require(sha256(program).hexdigest() == PROGRAM and sha256(scan).hexdigest() == SCAN, 'composition')
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, dispatch.OBJECT, paired.OBJECT, requests.OBJECT, OBJECT, SCAN_OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        inputs = snapshots[6:]+[parent, reference, fragments[3], program, scan]
        for index, (source, digest) in enumerate(zip(inputs, expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        for slots, cpus, owners in ((1, 4, (1, 2)), (2, 4, (1, 1, 2, 2)), (64, 64, (63, 63, 0))):
            trial = Trial(modules, counts, slots, cpus)
            for cycle, cpu in enumerate(owners):
                trial.episode(cpu, cycle)
    require(fragments == [path.read_bytes() for path in extras] and
            snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')), object_sha256=OBJECT, program_sha256=PROGRAM,
                scanner_object_sha256=SCAN_OBJECT, scanner_sha256=SCAN,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.source_dir), sort_keys=True))

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify one-shot claims across multiple wait generations on the same active lease."""
import argparse
from collections import Counter
import ctypes as C
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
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
import test_x86_pool_pair_clock as paired
import test_x86_reschedule_mailbox as requests
import test_x86_counted_completion as completions
import test_x86_pool_deadline as deadlines
import test_x86_pool_wait as waiting
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

import compose_x86_pool_return_claim as claim
import test_x86_pool_wait_queue as previous

import compose_x86_pool_return_owner as recovery
import test_x86_pool_return_claim as base

REPORT_OBJECT = '315e4c092fa2f7714bdf90d5f27a7e7926ea9228ab2480e02efbd2ef9d4af18e'
CONTROLLER = 'cacb8ec5e88ad0ec78b2d6ac305745819ab0ca2de20f6d59e198c5cabc561883'
CONTROLLER_OBJECT = 'a955166889fce8b24ca3c2548d5584c42e6f0f544fcb59b2961b26339ec00156'


class Trial(base.Trial):
    def __init__(self, modules, counts, slots, cpus):
        super().__init__(modules, counts, slots, cpus)
        self.pending, self.consume, self.recover = api(modules[10], (4, 5, 5))

    def repeat(self, cpu, task, turns):
        clock = 2+cpu//2
        self.words[clock] = MAX-1
        lease, saved, _ = self.enqueue(cpu, task, 1)
        top = self.slot(task)+24576
        for turn in range(turns):
            key = lease+(turn << 24)
            prior = key-(1 << 24)
            future = key+(1 << 24)
            args = self.args(cpu, key)
            step = self.args(cpu, lease, key)
            if turn:
                record = (C.c_uint64*4).from_address(step[-1])
                before, saved = saved, top-424-192*((task+turn) % 4)
                record[:] = before, saved, 1, 1
                self.refuse('previous_submit', self.submit, *self.args(cpu, lease, prior))
                self.refuse('changed_lease', self.submit, *self.args(cpu, key, key))
                require(self.submit(*step) == future, 'second park')
                self.counts['resubmissions'] += 1
            self.refuse('blocked_owner', self.recover, *args)
            credit = turn % 3 == 1
            if credit:
                require(self.post(*self.args(cpu ^ 2, lease, 1)) == key, 'posted')
            else:
                self.words[clock] = (self.words[clock]+1) & MAX
            require(self.scan(*self.args(cpu ^ 1)) == key | (1 if credit else 2), 'winner')
            resume = self.args(cpu, lease, future)
            require(self.irq_dispatch(*resume) == saved, 'AP dispatch')
            self.refuse('unpublished_owner', self.recover, *args)
            require(self.issue(*self.args(cpu, key, saved)) == saved, 'AP receipt')
            self.refuse('previous_owner', self.recover, *self.args(cpu, prior))
            self.refuse('future_owner', self.recover, *self.args(cpu, future))
            self.refuse('peer_owner', self.recover, *self.args(cpu ^ 1, key))
            self.refuse('retire_early', self.retire, *resume)
            slot = 512+(task-1)*4096
            self.words[slot+5] = saved+16
            self.refuse('changed_pointer', self.recover, *args)
            self.words[slot+5] = saved
            before = self.memory.raw
            require(self.pending(*self.args(cpu)) == key and self.recover(*args) == lease and
                    self.memory.raw == before, 'read-only lease recovery')
            require(self.consume(*args) == saved, 'SP claim')
            self.refuse('old_receipt', self.recover, *args)
            self.refuse('repeat_claim', self.consume, *args)
            self.counts['claims'] += 1
        require(self.retire(*resume) == future, 'terminal')
        final = self.args(cpu ^ 1, lease, future)
        require(self.confirm(*final) == future and self.free(*final) == top-16384, 'final release')
        self.epochs[task] = future >> 24
        self.counts['lifetimes'] += 1


def first_report(module, counts):
    record, = api(module, (3,))
    cells = (C.c_uint64*3)(123, 0, 456)
    address = C.addressof(cells)+8
    for i in range(16):
        cells[1] = 0
        barrier = Barrier(4)

        def submit(cpu):
            barrier.wait(timeout=20)
            return record(address, cpu, 400+i+cpu)

        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(submit, range(4)))
        cpu = (cells[1] >> 16)-1
        require(0 <= cpu < 4 and cells[1] == ((cpu+1) << 16) | (400+i+cpu), 'report origin')
        require(results == [cells[1] if c == cpu else 0 for c in range(4)], 'multiple reporters')
        require(list(cells) == [123, cells[1], 456], 'report guards')
        counts['report_races'] += 1


def suite(compiler, source_dir):
    paths = (SOURCE, completions.SOURCE, deadlines.SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    extras = (queue.ENQUEUE, repeat.SOURCE, owner.SLOT, requests.SOURCE, rearm.SOURCE,
              *claim.paths(queue.SOURCE.parent), recovery.SOURCE, claim.GUARD)
    fragments = [path.read_bytes() for path in extras]
    reference = rearm.operations(fragments[4], *snapshots)
    program = queue.operations(*fragments[:5], *snapshots)
    irq = claim.compose(*fragments[5:-2], *snapshots)
    scan = queue.scanner(irq)
    helper = claim.operations(irq, True)
    controller = recovery.controller(fragments[-2], irq)
    require(sha256(reference).hexdigest() == paired.PROGRAM, 'paired operations')
    parent = dispatch.compose(*snapshots[5:])
    require(sha256(program).hexdigest() == previous.PROGRAM and sha256(scan).hexdigest() == previous.SCAN,
            'composition')
    require(sha256(helper).hexdigest() == base.PROGRAM and sha256(controller).hexdigest() == CONTROLLER,
            'return claim composition')
    guard = fragments[-1]
    pool = claim.protected_pool(guard, snapshots[6])
    guarded = claim.protected_dispatch(guard, parent)
    require(sha256(pool).hexdigest() == base.POOL and sha256(guarded).hexdigest() == base.DISPATCH,
            'quiescence checks')
    expected = (base.POOL_OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, base.DISPATCH_OBJECT, paired.OBJECT, requests.OBJECT,
                previous.OBJECT, previous.SCAN_OBJECT, base.OBJECT, CONTROLLER_OBJECT, dispatch.OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        inputs = [pool]+snapshots[7:]+[guarded, reference, fragments[3], program, scan, helper,
                                      controller, parent]
        for index, (source, digest) in enumerate(zip(inputs, expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        report = recovery.REPORT.read_bytes()
        path = Path(tmp)/'report.hepta'
        path.write_bytes(report)
        first_report(compile_unit(compiler, path, REPORT_OBJECT, path.with_suffix(''))[0], counts)
        require(report == recovery.REPORT.read_bytes(), 'report source drift')
        small = Trial(modules, counts, 4, 4)
        for i, waits in enumerate((2, 4, 6, 8, 16, 32, 63, 64)):
            small.repeat((i+i//4) % 4, 1+i % 4, waits)
        large = Trial(modules, counts, 64, 64)
        large.repeat(63, 64, 2)
        large.repeat(0, 64, 2)
    require(fragments == [path.read_bytes() for path in extras] and
            snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')),
                controller_sha256=CONTROLLER, controller_object_sha256=CONTROLLER_OBJECT,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.source_dir), sort_keys=True))

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise paired HIA completion delivery after suspension and before deadline arbitration."""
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
import compose_x86_pool_signal_waiter as sender
from test_x86_pool_return_owner import Trial as Receiver, CONTROLLER, CONTROLLER_OBJECT

PROGRAM = '19ee3c216722c2bb6a678038d4ebb5b440857caaa28bdd539d121853a322220b'
OBJECT = '1a2681d8b0a07a0f8293eea8539a2ade928959778f7375b7d41f4d59a24f9871'


class Trial(Receiver):
    def __init__(self, modules, counts, slots, cpus):
        super().__init__(modules, counts, slots, cpus)
        self.signal, = api(modules[12], (5,))

    def delivery(self, cpu, task, key, mode):
        args = self.args(cpu ^ 1, key)
        scan = self.args(cpu ^ 1)
        page = 512+4096*(task-1)
        cell = 128+4*(task-1)
        self.refuse('wrong_owner', self.signal, *self.args(cpu, key))
        self.refuse('wrong_peer', self.signal, *self.args(cpu ^ 3, key))
        self.refuse('stale', self.signal, *self.args(cpu ^ 1, key-(1 << 24)))
        self.refuse('future', self.signal, *self.args(cpu ^ 1, key+(1 << 24)))
        self.refuse('bad_witness', self.signal, *args[:-1], self.args(cpu)[-1])
        self.refuse('bad_tag', self.signal, *self.args(cpu ^ 1, key | 1))
        for tag, index, mask in (('lease', page, 1), ('slot', page+2, 1),
                                 ('ready', page+7+task, 1), ('busy', cell, 1 << 63),
                                 ('count', cell+1, 1), ('waiter', cell+2, 1),
                                 ('previous', cell+3, 1), ('history', 447+task, 1)):
            self.words[index] ^= mask
            self.refuse(tag, self.signal, *args)
            self.words[index] ^= mask
        if mode == 0:
            # The whole allocation must equal one ordinary credit post.
            before = self.memory.raw
            lease = self.words[page]-2
            require(self.post(*self.args(cpu ^ 1, lease, 1)) == key, 'reference post')
            expected = self.memory.raw
            C.memmove(self.origin, before, len(before))
            self.race(self.signal, args, key)
            require(self.memory.raw == expected, 'peer credit differential')
            self.refuse('already_sent', self.signal, *args)
            result = self.scan(*scan)
            require(result == key | 1, 'completion result')
        else:
            clock = 2+cpu//2
            self.words[clock] = (self.words[clock]+1) & MAX
            if mode == 1:
                result = self.scan(*scan)
                require(result == key | 2, 'deadline result')
            else:
                barrier = Barrier(2)

                def invoke(call):
                    barrier.wait(timeout=20)
                    return call[0](*call[1])

                with ThreadPoolExecutor(max_workers=2) as workers:
                    pair = [(self.signal, args), (self.scan, scan)]
                    order = -1 if (key >> 24) & 1 else 1
                    sent, result = list(workers.map(invoke, pair[::order]))[::order]
                if result == 0:
                    result = self.scan(*scan)
                require(sent in (0, key) and result == key | (1 if sent else 2), 'race resolution')
                self.counts['races_with_timeout'] += 1
                self.counts['signal_first' if sent else 'timeout_first'] += 1
        self.refuse('resolved', self.signal, *args)
        require(self.words[cell+1] == self.words[cell+2] == 0, 'unconsumed sender state')
        self.counts['signaled' if result & 1 else 'timeouts'] += 1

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
            self.delivery(cpu, task, key, turn % 3)
            resume = self.args(cpu, lease, future)
            require(self.irq_dispatch(*resume) == saved, 'AP dispatch')
            require(self.issue(*self.args(cpu, key, saved)) == saved, 'AP receipt')
            require(self.recover(*args) == lease and self.consume(*args) == saved, 'owner claim')
            self.counts['claims'] += 1
        require(self.retire(*resume) == future, 'terminal')
        final = self.args(cpu ^ 1, lease, future)
        require(self.confirm(*final) == future and self.free(*final) == top-16384, 'final release')
        self.refuse('released', self.signal, *self.args(cpu ^ 1, key))
        self.epochs[task] = future >> 24
        self.counts['lifetimes'] += 1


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
    peer_source = sender.SOURCE.read_bytes()
    peer = sender.compose(peer_source, irq)
    require(sha256(peer).hexdigest() == PROGRAM, 'paired sender program')
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        inputs = [pool]+snapshots[7:]+[guarded, reference, fragments[3], program, scan, helper,
                                      controller, parent, peer]
        for index, (source, digest) in enumerate(zip(inputs, expected+(OBJECT,), strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        small = Trial(modules, counts, 4, 4)
        for i, waits in enumerate((2, 4, 6, 8, 16, 32, 63, 64)):
            small.repeat((i+i//4) % 4, 1+i % 4, waits)
        large = Trial(modules, counts, 64, 64)
        large.repeat(63, 64, 2)
        large.repeat(0, 64, 2)
    require(sender.SOURCE.read_bytes() == peer_source and fragments == [path.read_bytes() for path in extras] and
            snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')),
                sender_sha256=PROGRAM, sender_object_sha256=OBJECT,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.source_dir), sort_keys=True))

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate exact-tick HIA delivery to a suspended peer before deadline arbitration."""
import argparse
from collections import Counter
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
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, update

import compose_x86_pool_return_claim as claim
import test_x86_pool_wait_queue as previous

import compose_x86_pool_return_owner as recovery
import test_x86_pool_return_claim as base
import compose_x86_pool_signal_waiter as sender
from test_x86_pool_return_owner import Trial as Receiver, CONTROLLER, CONTROLLER_OBJECT

from test_x86_pool_signal_waiter import Trial as Delivery
import compose_x86_pool_signal_at as timed

PROGRAM = '7e06526b5856c558178ebadfa068cf60fca155bef23535744655d9ff64e309a3'
OBJECT = 'e689eb4770fa125a8c778e52094ca8289465c8b766a1d41ec653d6cafcd1b4b5'


class Trial(Delivery):
    def __init__(self, modules, counts, slots, cpus):
        Receiver.__init__(self, modules, counts, slots, cpus)
        self.at, = api(modules[12], (6,))

    def signal(self, *args):
        return self.at(*args, self.words[2+args[2]//2])

    def delivery(self, cpu, task, key, mode):
        args = self.args(cpu ^ 1, key)
        clock = 2+cpu//2
        now = self.words[clock]
        self.refuse('prior_tick', self.at, *args, (now-1) & MAX)
        self.refuse('next_tick', self.at, *args, (now+1) & MAX)
        self.refuse('other_epoch', self.at, *args, now ^ (1 << 63))
        if mode == 0:
            # Before the controller enters the callback, advance one tick
            # exactly to the deadline. A successful credit wins the tie.
            self.words[clock] = (now+1) & MAX
            self.refuse('missed_tick', self.at, *args, now)
            self.counts['deadline_ties'] += 1
        if now == 0:
            self.counts['zero_ticks'] += 1
        super().delivery(cpu, task, key, mode)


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
    tick_source = timed.SOURCE.read_bytes()
    peer = timed.operation(peer_source, tick_source, irq)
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
    require(timed.SOURCE.read_bytes() == tick_source and sender.SOURCE.read_bytes() == peer_source and fragments == [path.read_bytes() for path in extras] and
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

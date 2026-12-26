#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify HIA roster selection, one-shot return claims and packed offsets."""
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
import compose_x86_pool_claim_choice as choice
from test_x86_pool_return_owner import Trial as Receiver, CONTROLLER, CONTROLLER_OBJECT

PROGRAM = '7a8b1b1a5a189f43b36e66c653668f91b5fc0616a720a859e06cb71b068ec351'
OBJECT = '65d30dc92987ac49f583ca12250c38cb3697f48b6f3e708602656e11598447cf'


class Trial(Receiver):
    def __init__(self, modules, counts, slots, cpus):
        super().__init__(modules, counts, slots, cpus)
        self.choose, = api(modules[12], (6,))

    def check(self, cpu, task, turn, roster, key, saved):
        address = C.addressof(roster)
        args = self.args(cpu, address, self.slots)
        lease = roster[task-1]
        expected = (turn << 24) | (task << 16) | (saved-self.slot(task))
        page = 512+(task-1)*4096
        before = self.memory.raw
        require(self.pending(*self.args(cpu)) == key and self.recover(*self.args(cpu, key)) == lease,
                'reference pending owner')
        require(self.memory.raw == before and self.consume(*self.args(cpu, key)) == saved,
                'reference receipt')
        after = self.memory.raw
        C.memmove(self.origin, before, len(before))
        if task in (1, self.slots):
            for case, ptr, count in (
                    ('empty', address, 0), ('excess', address, self.slots+1),
                    ('huge', address, MAX), ('unaligned', address+1, 1),
                    ('pool_alias', self.base, 1), ('stack_alias', self.slot(task)+8192, 1),
                    ('foreign', self.args(cpu ^ 1)[-1], 1), ('null', 0, 1),
                    ('guard', self.controllers+cpu*65536+120, 1),
                    ('overrun', self.controllers+(cpu+1)*65536-8, 2),
                    ('wrapped', MAX-7, 2)):
                self.refuse(case, self.choose, *self.args(cpu, ptr, count))
            if self.slots > 1:
                self.refuse('missing', self.choose,
                            *self.args(cpu, address+8*(task == 1), self.slots-1))
                roster[0], roster[-1] = roster[-1], roster[0]
                self.refuse('unordered', self.choose, *args)
                roster[0], roster[-1] = roster[-1], roster[0]
                old = roster[-1]
                roster[-1] = roster[0]
                self.refuse('duplicate_owner', self.choose, *args)
                roster[-1] = old
                for pos in (0, -1):
                    roster[pos] += 1 << 24
                    self.refuse('alternate_epoch', self.choose, *args)
                    roster[pos] -= 1 << 24
        for pos, mask, case in ((page, 1, 'transition'), (page+1, 1, 'active_receipt'),
                                (page+5, 16, 'pointer'), (page+4, 1, 'changed_receipt')):
            self.words[pos] ^= mask
            self.refuse(case, self.choose, *args)
            self.words[pos] ^= mask
        if task > 1 and self.words[512] == (roster[0] | 4):
            self.words[513] ^= 1
            self.refuse('retired_epoch', self.choose, *args)
            self.words[513] ^= 1
            self.counts['retired_peers'] += 1
        require(self.memory.raw == before, 'negative tests changed state')
        if task in (1, self.slots) and turn in (0, 1):
            self.race(self.choose, args, expected)
        else:
            require(self.choose(*args) == expected, 'packed result')
        require(self.memory.raw == after, 'return claim differential')
        self.refuse('repeated_claim', self.choose, *args)
        self.counts['claims'] += 1

    def episode(self, cpu, turns):
        clock = 2+cpu//2
        self.words[clock] = MAX
        entries = range(1, self.slots+1)
        roster = (C.c_uint64*self.slots).from_address(self.controllers+65536*cpu+128)
        stacks = {}
        for task in entries:
            roster[task-1], stacks[task], _ = self.enqueue(cpu, task, 1)
        for turn in range(turns):
            self.words[clock] = (self.words[clock]+1) & MAX
            for task in entries:
                lease = roster[task-1]
                key = lease+(turn << 24)
                future = key+(1 << 24)
                saved = stacks[task]
                require(self.scan(*self.args(cpu ^ 1)) == key | 2, 'timer selection')
                args = self.args(cpu, lease, future)
                require(self.irq_dispatch(*args) == saved, 'AP dispatch')
                require(self.issue(*self.args(cpu, key, saved)) == saved, 'AP receipt')
                self.check(cpu, task, turn, roster, key, saved)
                if turn+1 == turns:
                    require(self.retire(*args) == future, 'retirement')
                else:
                    stacks[task] = self.slot(task)+24576-424-192*((task+turn+1) % 4)
                    record = (C.c_uint64*4).from_address(args[-1])
                    record[:] = saved, stacks[task], 1, 1
                    require(self.submit(*args) == future+(1 << 24), 'next wait')
        for task in entries:
            lease = roster[task-1]
            terminal = lease+(turns << 24)
            args = self.args(cpu ^ 1, lease, terminal)
            require(self.confirm(*args) == terminal and self.free(*args) == self.slot(task)+8192,
                    'released after all claims')
            self.epochs[task] = terminal >> 24
            self.counts['releases'] += 1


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
    peer_source = choice.SOURCE.read_bytes()
    peer = choice.compose(peer_source, fragments[-2], irq)
    require(sha256(peer).hexdigest() == PROGRAM, 'roster claim program')
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        inputs = [pool]+snapshots[7:]+[guarded, reference, fragments[3], program, scan, helper,
                                      controller, parent, peer]
        for index, (source, digest) in enumerate(zip(inputs, expected+(OBJECT,), strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        for slots, cpus, cpu, turns in ((1, 64, 63, 64), (2, 4, 0, 3), (4, 4, 2, 5),
                                         (64, 4, 1, 2)):
            trial = Trial(modules, counts, slots, cpus)
            trial.episode(cpu, turns)
    require(choice.SOURCE.read_bytes() == peer_source and fragments == [path.read_bytes() for path in extras] and
            snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')),
                choice_sha256=PROGRAM, choice_object_sha256=OBJECT,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.source_dir), sort_keys=True))

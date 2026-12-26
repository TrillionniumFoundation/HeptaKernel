#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check native post-interrupt delivery publication and one-shot claim."""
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
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import compose_x86_pool_return_claim as claim
import test_x86_pool_wait_queue as previous

PROGRAM = '45a56f946aa85b60d1492b844eac655546e852f25e75710d3e873b7699be21dd'
OBJECT = '6c62832be44e1a9a02ce2cf29b3df22dedcb28a56db572f583d830356054622e'
CONTROLLER = '2dd95c109622f88f82e5747f2fa935ac607fa2f5945e6c4601be1ce6db48d9db'
CONTROLLER_OBJECT = '15d40cf341372841f312a5d7f277321aabd2d1ba74272a7f94643d27c58a1877'

POOL = '3be127fd283e747e9a766d0cc7dbb3097e342634cb5a06d774097ab781f4c745'
POOL_OBJECT = 'ddf29f206de227acfcc9b4fd498f7b640c0f2be0985fe262d69ba62b2d6f741e'
DISPATCH = '04998ff6b7e31a7e7353f4673b6686d8b6fc15b1db175d22f2b5baa045746698'
DISPATCH_OBJECT = '7cd44feaf4b2daa361a9069ccf8f37fea601223a1a3af9306e6eb535a365991c'


class Trial(previous.Trial):
    def __init__(self, modules, counts, slots, cpus):
        super().__init__(modules, counts, slots, cpus)
        self.irq_dispatch, _, _ = api(modules[11], (6, 6, 6))
        self.inspect, self.issue, self.take_host = api(modules[9], (4, 6, 5))
        self.pending, self.consume = api(modules[10], (4, 5))

    def race(self, operation, args, value):
        barrier = Barrier(8)

        def attempt(_):
            barrier.wait(timeout=20)
            return operation(*args)

        with ThreadPoolExecutor(max_workers=8) as workers:
            results = sorted(workers.map(attempt, range(8)))
        require(results == [0]*7+[value], 'one winner')
        self.counts['races'] += 1

    def lifetime(self, cpu, task, credit):
        probe = self.args(cpu)
        self.refuse('empty', self.pending, *probe)
        clock = 2+cpu//2
        self.words[clock] = MAX
        key, saved, _ = self.enqueue(cpu, task, 1)
        issue = self.args(cpu, key, saved)
        take = self.args(cpu, key)
        self.refuse('queued', self.issue, *issue)
        self.refuse('unsignaled', self.consume, *take)
        if credit:
            require(self.post(*self.args(cpu ^ 2, key, 1)) == key, 'completion')
        else:
            self.words[clock] = 0
        answer = self.scan(*self.args(cpu ^ 1))
        require(answer == key | (1 if credit else 2), 'resolver')
        self.refuse('before_dispatch', self.issue, *issue)
        self.refuse('before_claim', self.consume, *take)
        future = key+(1 << 24)
        resume = self.args(cpu, key, future)
        self.refuse('direct_dispatch', self.enter, *resume)
        require(self.irq_dispatch(*resume) == saved, 'IRQ dispatch')
        self.refuse('early_retire', self.retire, *resume)
        self.refuse('unpublished', self.pending, *probe)
        self.refuse('absent', self.consume, *take)
        self.refuse('wrong_publish_cpu', self.issue, *self.args(cpu ^ 1, key, saved))
        for sp in (0, saved+8, saved-16, self.slot(task)+24512):
            self.refuse('wrong_publish_sp', self.issue, *self.args(cpu, key, sp))
        slot = 512+(task-1)*4096
        self.words[slot+5] = saved+16
        self.refuse('occupied', self.issue, *issue)
        self.words[slot+5] = 0
        before = self.memory.raw
        self.words[slot+4:slot+6] = (key | 2, saved)
        expected = self.memory.raw
        C.memmove(self.origin, before, len(before))
        self.race(self.issue, issue, saved)
        require(self.memory.raw == expected, 'publication bytes')
        require(self.pending(*probe) == self.inspect(*probe) == key, 'pending ticket')
        self.refuse('retire_with_claim', self.retire, *resume)
        self.refuse('duplicate_publish', self.issue, *issue)
        self.refuse('other_task', self.consume, *self.args(cpu, key ^ 256))
        self.refuse('stale', self.consume, *self.args(cpu, key-(1 << 24)))
        self.refuse('future', self.consume, *self.args(cpu, future))
        self.refuse('wrong_cpu', self.consume, *self.args(cpu ^ 1, key))
        self.refuse('wrong_stack', self.consume, *take[:-1], self.args(cpu ^ 1)[-1])
        self.refuse('resolver', self.scan, *self.args(cpu ^ 1))
        cell = 128+4*(task-1)
        row = slot+72+4*(task-1)
        for label, offset, value in (
                ('lane', 384+cpu, 0), ('history', 447+task, key | 4),
                ('receipt', slot+4, future | 2), ('pointer', slot+5, saved+16),
                ('metadata', row+3, saved+16), ('epoch', row, key >> 24),
                ('blocked', slot+7+task, key), ('guard', row+3, self.slot(task)+8200),
                ('active', slot, key | 1), ('retired', slot+1, future),
                ('registration', slot+2, key), ('deadline', slot+3, 1),
                ('cell_epoch', cell, 0), ('waiter', cell+2, key), ('last', cell+3, future)):
            prior = self.words[offset]
            self.words[offset] = value
            self.refuse(label, self.consume, *take)
            self.words[offset] = prior
        before = self.memory.raw
        require(self.commit(*self.mail, cpu, cpu, key, 2) == key, 'reference ack')
        self.words[slot+4:slot+6] = (0, 0)
        expected = self.memory.raw
        C.memmove(self.origin, before, len(before))
        require(self.take_host(*take) == saved and self.memory.raw == expected, 'host claim')
        C.memmove(self.origin, before, len(before))
        self.race(self.consume, take, saved)
        require(self.memory.raw == expected, 'claim bytes')
        self.refuse('repeat', self.consume, *take)
        self.refuse('republish', self.issue, *issue)
        self.refuse('consumed', self.pending, *probe)
        require(self.retire(*resume) == future, 'retire')
        final = self.args(cpu ^ 1, key, future)
        self.words[slot+4] = key | 2
        self.refuse('peer_with_claim', self.confirm, *final)
        self.words[slot+4] = 0
        require(self.confirm(*final) == future, 'peer acknowledgement')
        for index, value in ((slot+2, key), (slot+3, 1), (slot+4, key | 2), (slot+5, saved),
                             (447+task, key | 1)):
            old = self.words[index]
            self.words[index] = value
            self.refuse('release_with_claim', self.free, *final)
            self.words[index] = old
        require(self.free(*final) == self.slot(task)+8192, 'release')
        self.refuse('released', self.consume, *take)
        self.epochs[task] = future >> 24
        self.counts['claims'] += 1


def suite(compiler, source_dir):
    paths = (SOURCE, completions.SOURCE, deadlines.SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    extras = (queue.ENQUEUE, repeat.SOURCE, owner.SLOT, requests.SOURCE, rearm.SOURCE,
              *claim.paths(queue.SOURCE.parent), claim.GUARD)
    fragments = [path.read_bytes() for path in extras]
    reference = rearm.operations(fragments[4], *snapshots)
    program = queue.operations(*fragments[:5], *snapshots)
    irq = claim.compose(*fragments[5:-1], *snapshots)
    scan = queue.scanner(irq)
    helper = claim.operations(irq, True)
    controller = claim.operations(irq)
    require(sha256(reference).hexdigest() == paired.PROGRAM, 'paired operations')
    parent = dispatch.compose(*snapshots[5:])
    require(sha256(program).hexdigest() == previous.PROGRAM and sha256(scan).hexdigest() == previous.SCAN,
            'composition')
    require(sha256(helper).hexdigest() == PROGRAM and sha256(controller).hexdigest() == CONTROLLER,
            'return claim composition')
    guard = fragments[-1]
    pool = claim.protected_pool(guard, snapshots[6])
    guarded = claim.protected_dispatch(guard, parent)
    require(sha256(pool).hexdigest() == POOL and sha256(guarded).hexdigest() == DISPATCH,
            'quiescence checks')
    expected = (POOL_OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, DISPATCH_OBJECT, paired.OBJECT, requests.OBJECT,
                previous.OBJECT, previous.SCAN_OBJECT, OBJECT, CONTROLLER_OBJECT, dispatch.OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        inputs = [pool]+snapshots[7:]+[guarded, reference, fragments[3], program, scan, helper,
                                      controller, parent]
        for index, (source, digest) in enumerate(zip(inputs, expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        small = Trial(modules, counts, 4, 4)
        for i in range(16):
            small.lifetime((i+i//4) % 4, 1+i % 4, i % 3 == 1)
        large = Trial(modules, counts, 64, 64)
        large.lifetime(63, 64, True)
        large.lifetime(0, 64, False)
    require(fragments == [path.read_bytes() for path in extras] and
            snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')), object_sha256=OBJECT, program_sha256=PROGRAM,
                controller_sha256=CONTROLLER, controller_object_sha256=CONTROLLER_OBJECT,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.source_dir), sort_keys=True))

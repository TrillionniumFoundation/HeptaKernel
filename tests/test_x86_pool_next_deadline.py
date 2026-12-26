#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify earliest future wait selection on the actual HIA queue state."""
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

import compose_x86_pool_queue_rearm as early
import test_x86_pool_wait_queue as previous

PROGRAM = '09e0989ea479692bbe386c33091cb1befdee4e6999b9ed409aad89324ad6efd5'
OBJECT = '1273567295d7d78a7ea5e4011588ff151bec2f10884bfd39dab58c99dc88e980'


class Trial(previous.Trial):
    def __init__(self, modules, counts, slots, cpus):
        super().__init__(modules, counts, slots, cpus)
        self.earliest, = api(modules[9], (4,))

    def validate(self, cpu, waits):
        args = self.args(cpu ^ 1)
        self.refuse('empty', self.earliest, *args)
        clock = 2+cpu//2
        start = MAX-3
        self.words[clock] = start
        pending = {task: self.enqueue(cpu, task, period) for task, period in enumerate(waits, 1)}
        self.refuse('foreign', self.earliest, *self.args(cpu ^ 3))
        self.refuse('wrong_stack', self.earliest, *args[:-1], self.args(cpu)[-1])
        self.refuse('misaligned', self.earliest, *args[:-1], args[-1]+1)
        self.refuse('span', self.earliest, self.base, self.length-1, *args[2:])
        last = len(waits)
        cell = 128+4*(last-1)
        slot = 512+4096*(last-1)
        for label, offset, value in (
                ('lane', 384+cpu, 16), ('cursor', 64+cpu, self.slots+1),
                ('history_id', 447+last, self.words[447+last] ^ 256),
                ('history_epoch', 447+last, self.words[447+last] ^ (1 << 24)),
                ('lease', slot, self.words[slot] ^ 1), ('ready', slot+7+last, 0),
                ('registered', slot+2, 0), ('due', slot+3, start),
                ('far', slot+3, (start+65536) & MAX), ('epoch', cell, 0),
                ('waiter', cell+2, 0), ('credit', cell+1, 1)):
            saved = self.words[offset]
            self.words[offset] = value
            self.refuse(label, self.earliest, *args)
            self.words[offset] = saved
        while pending:
            task = min(pending, key=lambda t: (pending[t][2], t))
            key, _, deadline = pending[task]
            before = self.memory.raw
            require(self.earliest(*args) == key and before == self.memory.raw, 'earliest ticket')
            self.counts['earliest'] += 1
            if deadline == 65535:
                require(self.post(*self.args(cpu ^ 2, key, 1)) == key, 'credit')
                self.refuse('signaled', self.earliest, *args)
                self.select(cpu, task, pending.pop(task), True, False)
                continue
            self.words[clock] = (start+deadline) & MAX
            while any(rec[2] == deadline for rec in pending.values()):
                self.refuse('eligible', self.earliest, *args)
                order = [(self.cursor[cpu]+i) % self.slots+1 for i in range(self.slots)]
                winner = next(t for t in order if t in pending and pending[t][2] == deadline)
                self.select(cpu, winner, pending.pop(winner), False, False)
        self.refuse('released', self.earliest, *args)
        self.counts['episodes'] += 1


def suite(compiler, source_dir):
    paths = (SOURCE, completions.SOURCE, deadlines.SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    extras = (queue.ENQUEUE, repeat.SOURCE, owner.SLOT, requests.SOURCE, rearm.SOURCE,
              *early.paths(queue.SOURCE.parent))
    fragments = [path.read_bytes() for path in extras]
    reference = rearm.operations(fragments[4], *snapshots)
    program = queue.operations(*fragments[:5], *snapshots)
    irq = early.compose(*fragments[5:], *snapshots)
    scan = queue.scanner(irq)
    helper = early.next_deadline(irq)
    require(sha256(reference).hexdigest() == paired.PROGRAM, 'paired operations')
    parent = dispatch.compose(*snapshots[5:])
    require(sha256(program).hexdigest() == previous.PROGRAM and sha256(scan).hexdigest() == previous.SCAN,
            'composition')
    require(sha256(helper).hexdigest() == PROGRAM, 'future helper')
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, dispatch.OBJECT, paired.OBJECT, requests.OBJECT,
                previous.OBJECT, previous.SCAN_OBJECT, OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        inputs = snapshots[6:]+[parent, reference, fragments[3], program, scan, helper]
        for index, (source, digest) in enumerate(zip(inputs, expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        for cpu, periods in ((1, (1,)), (2, (65535,)), (1, (3, 2, 2, 4)),
                             (63, tuple(range(64, 0, -1))), (0, (65535, 1, 65534, 65535))):
            trial = Trial(modules, counts, len(periods), 64)
            trial.validate(cpu, periods)
    require(fragments == [path.read_bytes() for path in extras] and
            snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')), object_sha256=OBJECT, program_sha256=PROGRAM,
                scanner_object_sha256=previous.SCAN_OBJECT, scanner_sha256=previous.SCAN,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.source_dir), sort_keys=True))

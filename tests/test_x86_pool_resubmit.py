#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Repeat HIA submissions for one live stack, including stale generations and history gaps."""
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
import test_x86_pool_pair_clock as paired
import test_x86_reschedule_mailbox as requests
import test_x86_counted_completion as completions
import test_x86_pool_deadline as deadlines
import test_x86_pool_wait as waiting
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

PROGRAM = '6773ee2512e2792b31ab98527d8741418a88dae1957b461bfd4020f04a355335'
OBJECT = '315cb46632061659cf708f08bd76486a82600b60ca9e37171a07266416e8db47'


class Trial(dispatch.Trial):
    def __init__(self, modules, counts, slots, cpus):
        super().__init__(modules, slots, cpus, counts)
        self.open, self.submit, self.resolve, self.post = api(modules[7], (5, 6, 6, 6))
        self.publish, self.peek, self.commit = api(modules[6], (4, 5, 6))
        _, self.register, _, _ = api(modules[5], (5, 6, 6, 6))
        self.mail = (self.base+3072, 1024)

    def episode(self, cpu, task, waits):
        clock = 2+cpu//2
        self.words[clock] = MAX-2
        lease = self.reservation(cpu, task)
        epoch = self.epochs[task]+1
        require(lease == token(task, cpu, epoch), 'reservation')
        page = (C.c_uint64*4096).from_address(self.slot(task))
        page[3070] = 0x100100
        top = self.slot(task)+24576
        key = lease
        incoming = self.arm(*self.args(cpu, lease))
        require(self.enter(*self.args(cpu, lease, key)) == incoming == top-64, 'dispatch')
        require(self.open(*self.args(cpu, lease)) == epoch, 'completion epoch')
        for turn in range(waits):
            args = self.args(cpu, lease, key)
            peer = self.args(cpu ^ 1, lease, key)
            saved = top-(424+192*(turn % 4))
            period = (2, 3, 1, 65535)[turn % 4]
            record = (C.c_uint64*4).from_address(args[-1])
            record[:] = [incoming, saved, 1, period]
            future = key+(1 << 24)
            due = (self.words[clock]+period) & MAX
            credit = turn % 3 == 0
            if credit:
                require(self.post(*self.args(cpu ^ 2, lease, 1)) == 1, 'preposted credit')
            if turn:
                old_key = key-(1 << 24)
                previous = self.words[447+task]
                require(previous == old_key | 4, 'prior acknowledgement')
                self.refuse('previous', self.submit, *self.args(cpu, lease, old_key))
                self.refuse('changed_lease', self.submit, *self.args(cpu, key, key))
                self.refuse('earlier_completion', self.resolve, *self.args(cpu ^ 1, lease, old_key))
                self.refuse('reopen', self.open, *self.args(cpu, lease))
                for corrupted in (0, previous-(1 << 24), previous ^ (1 << 16), old_key | 1):
                    self.words[447+task] = corrupted
                    self.refuse('history', self.submit, *args)
                self.words[447+task] = previous
            self.refuse('skipped', self.submit, *self.args(cpu, lease, future))
            before = self.memory.raw
            require(self.register(*args) == future, 'reference registration')
            require(self.publish(*self.mail, cpu, key) == key, 'reference publication')
            after = self.memory.raw
            C.memmove(self.origin, before, len(before))
            require(self.submit(*args) == future and self.memory.raw == after, 'submission differential')
            self.counts['submissions'] += 1
            require(self.peek(*self.mail, cpu ^ 1, cpu, 1) == key, 'peer mailbox')
            require(page[2:4] == [key, due], 'deadline')
            self.refuse('duplicate', self.submit, *args)
            if not credit:
                self.refuse('early', self.resolve, *peer)
                self.words[clock] = due
            require(self.resolve(*peer) == key | (1 if credit else 2), 'wake')
            require(self.commit(*self.mail, cpu ^ 1, cpu, key, 1) == key, 'promote')
            require(self.peek(*self.mail, cpu, cpu, 2) == key, 'resolved')
            require(self.enter(*self.args(cpu, lease, future)) == saved, 'resume')
            require(self.commit(*self.mail, cpu, cpu, key, 2) == key, 'acknowledge')
            self.refuse('stale_ack', self.commit, *self.mail, cpu, cpu, key, 2)
            self.refuse('old_retire', self.retire, *args)
            self.refuse('old_release', self.free, *peer)
            require(page[0] == lease | 2 and not page[1], 'active lease retention')
            self.counts['credit' if credit else 'timeout'] += 1
            key, incoming = future, saved
        require(self.retire(*self.args(cpu, lease, key)) == key, 'retire')
        final = self.args(cpu ^ 1, lease, key)
        require(self.confirm(*final) == key and self.free(*final) == top-16384, 'release')
        self.epochs[task] = key >> 24
        self.counts['lifetimes'] += 1


def suite(compiler, source_dir):
    paths = (SOURCE, completions.SOURCE, deadlines.SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    clock = rearm.SOURCE.read_bytes()
    extras = (repeat.SOURCE, owner.SLOT, requests.SOURCE, rearm.SOURCE)
    fragments = [path.read_bytes() for path in extras]
    reference = rearm.operations(clock, *snapshots)
    program = repeat.operations(*fragments, *snapshots)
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
        for i in range(24):
            small.episode((i+i//2) % 4, i % 2+1, i % 8+2)
        small.episode(1, 1, 64)
        small.episode(2, 2, 64)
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

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Model slot deadlines on the native HIA object with injected clock values."""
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
from compose_x86_pool_deadline import SOURCE, compose
import test_x86_pool_wait as waiting
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

PROGRAM = '9d1a1ab93a98e12a7789fb0d5c4e1b0542aa6ac08f40d71ad195cd1dd6c7dacc'
OBJECT = '0085e826c113c262a98c7d045de98728c414941501e2fb6f1e07717e7fec8260'


class Trial(dispatch.Trial):
    def __init__(self, modules, counts):
        super().__init__(modules, 2, 4, counts)
        self.deadline, self.fire, self.pulse, self.await_deadline = api(modules[5], (6, 6, 4, 6))
        self.stale = {}

    def run(self, cpu, task, now, delay, late):
        self.words[2] = now
        lease = self.reservation(cpu, task)
        require(lease == token(task, cpu, self.epochs[task]+1), 'lease')
        page = (C.c_uint64*4096).from_address(self.slot(task))
        base = self.slot(task)+8192
        top = base+16384
        page[3070] = 0x100100
        args = self.args(cpu, lease, lease)
        peer = self.args(cpu ^ 1, lease, lease)
        incoming = self.arm(*self.args(cpu, lease))
        require(incoming == top-64 and self.enter(*args) == incoming, 'dispatch')
        record = (C.c_uint64*4).from_address(args[-1])
        saved = top-616
        record[:] = [incoming, saved, 1, delay]
        future = lease+(1 << 24)
        resume = self.args(cpu, lease, future)
        for index, bad in ((0, incoming+16), (1, base+120), (2, 2), (3, 0), (3, 65536), (3, MAX)):
            old = record[index]
            record[index] = bad
            self.refuse('malformed_record', self.deadline, *args)
            record[index] = old
        self.refuse('truncated_record', self.deadline, *args[:-1], args[-1]+232)
        self.refuse('wrong_owner', self.deadline, *peer)
        self.refuse('not_armed', self.fire, *peer)
        for index in (2, 3):
            page[index] = 1
            self.refuse('nonempty_timer', self.deadline, *args)
            page[index] = 0
        due = (now+delay) & MAX
        require(self.deadline(*args) == future and page[2:4] == [lease, due], 'deadline arm')
        require(page[7+task] == ((lease & ~0xff0000) | 1), 'parked timer')
        self.refuse('already_armed', self.deadline, *args)
        self.refuse('before_deadline', self.fire, *peer)
        self.refuse('early_dispatch', self.enter, *resume)
        self.words[2] = (due-1) & MAX
        self.refuse('one_tick_short', self.fire, *peer)
        self.words[2] = (due+late) & MAX
        self.refuse('wrong_peer', self.fire, *args)
        self.refuse('wrong_generation', self.fire, *self.args(cpu ^ 1, lease, future))
        if task in self.stale:
            self.refuse('earlier_lifetime', self.fire, *self.stale[task])
        self.stale[task] = peer
        parked = page[7+task]
        page[7+task] = parked ^ 3
        self.refuse('wrong_wait_class', self.fire, *peer)
        page[7+task] = parked
        operation = self.await_deadline if cpu & 1 else self.fire
        require(operation(*peer) == future and page[2:4] == [0, 0], 'expired wake')
        self.refuse('duplicate_fire', self.fire, *peer)
        require(self.enter(*resume) == saved and self.retire(*resume) == future, 'resume')
        end = self.args(cpu ^ 1, lease, future)
        require(self.confirm(*end) == future and self.free(*end) == base, 'reclaim')
        self.refuse('after_release', self.fire, *peer)
        self.epochs[task] = future >> 24
        self.counts['expired'] += 1
        self.counts['wrapped'] += int(due < now)
        self.counts['late'] += int(late != 0)


def suite(compiler, source_dir):
    paths = (SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    program = compose(*snapshots)
    parent = dispatch.compose(*snapshots[3:])
    require(sha256(program).hexdigest() == PROGRAM, 'composition')
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, dispatch.OBJECT, OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        for index, (source, digest) in enumerate(zip(snapshots[4:]+[parent, program], expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        trial = Trial(modules, counts)
        # The valid privileged pulse path runs only in the freestanding guest.
        for cpu in (0, 2, 3):
            trial.refuse('wrong_clock_cpu', trial.pulse, *trial.args(cpu))
        for now in (0, 17, (1 << 63)-1, MAX-1, MAX):
            for delay in (1, 2, 7, 65535):
                for cpu in range(4):
                    trial.run(cpu, 1+cpu//2, now, delay, 0 if cpu < 2 else 9)
    require(snapshots == [p.read_bytes() for p in paths] and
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

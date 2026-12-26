#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check paired CPU clocks, timeout isolation, wrap and exact suspended contexts."""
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
import test_x86_counted_completion as completions
import test_x86_pool_deadline as deadlines
import test_x86_pool_wait as waiting
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

PROGRAM = 'fb5947b1f6d03841f56e0e113c3cce03d5b532596a45f4154f614fe3ae5f7880'
OBJECT = 'a64c0cc69b3182ecfa43a5fcb425e54e648753f10f181bfcc63a2b166facc05e'


class Trial(dispatch.Trial):
    def __init__(self, modules, counts):
        super().__init__(modules, 64, 64, counts)
        self.open, self.arm_timer, self.resolve, self.post = api(modules[5], (5, 6, 6, 6))

    def run(self, number):
        pair = number % 32
        cpu = 2*pair+((number//32) % 2)
        task = (2*pair+number//32) % 64+1
        index = 2+pair
        period = (1, 2, 3, 65535)[(pair+number//32) % 4]
        start = (MAX-(period-1) if number < 32 else MAX-pair if number < 64 else 0x5000+number*15)
        due = (start+period) & MAX
        # Every unrelated CPU pair already appears overdue.
        self.words[2:34] = [(due+i+1) & MAX for i in range(32)]
        self.words[index] = start
        lease = self.reservation(cpu, task)
        epoch = lease >> 24
        require(lease == token(task, cpu, self.epochs[task]+1), 'lease')
        page = (C.c_uint64*4096).from_address(self.slot(task))
        page[3070] = 0x100100
        top = self.slot(task)+24576
        args = self.args(cpu, lease, lease)
        peer = self.args(cpu ^ 1, lease, lease)
        incoming = self.arm(*self.args(cpu, lease))
        require(self.enter(*args) == incoming == top-64, 'dispatch')
        require(self.open(*self.args(cpu, lease)) == epoch, 'completion epoch')
        saved = top-616
        record = (C.c_uint64*4).from_address(args[-1])
        record[:] = [incoming, saved, 1, period]
        future = lease+(1 << 24)
        resume = self.args(cpu, lease, future)
        require(self.arm_timer(*args) == future and page[2:4] == [lease, due], 'paired deadline')
        self.refuse('unrelated_clock', self.resolve, *peer)
        self.words[index] = (due-1) & MAX
        self.refuse('early', self.resolve, *peer)
        self.refuse('other_peer', self.resolve, *self.args(cpu ^ 2, lease, lease))
        self.refuse('still_parked', self.enter, *resume)
        credit = number % 5 == 0
        if credit:
            require(self.post(*self.args(cpu ^ 2, lease, 1)) == lease, 'early completion')
        else:
            self.words[index] = due
        clocks_before = self.words[2:34]
        expected = lease | (1 if credit else 2)
        require(self.resolve(*peer) == expected and page[2:4] == [0, 0], 'exact winner')
        self.refuse('consumed', self.resolve, *peer)
        require(self.enter(*resume) == saved and self.retire(*resume) == future, 'resume')
        final = self.args(cpu ^ 1, lease, future)
        require(self.confirm(*final) == future and self.free(*final) == top-16384, 'release')
        require(self.words[2:34] == clocks_before, 'clock corruption')
        self.epochs[task] = future >> 24
        self.counts['early_completion' if credit else 'timeout'] += 1
        self.counts['wrap'] += int(due < start)
        self.counts['zero_deadline'] += int(due == 0)


def suite(compiler, source_dir):
    paths = (SOURCE, completions.SOURCE, deadlines.SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    clock = rearm.SOURCE.read_bytes()
    program = rearm.operations(clock, *snapshots)
    parent = dispatch.compose(*snapshots[5:])
    require(sha256(program).hexdigest() == PROGRAM, 'composition')
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, dispatch.OBJECT, OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        for index, (source, digest) in enumerate(zip(snapshots[6:]+[parent, program], expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        trial = Trial(modules, counts)
        for iteration in range(128):
            trial.run(iteration)
    require(clock == rearm.SOURCE.read_bytes() and snapshots == [p.read_bytes() for p in paths] and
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

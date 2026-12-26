#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check counted completion against timeout with one claimant and exact wake."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_x86_pool_completion import SOURCE, compose
import test_x86_counted_completion as completions
import test_x86_pool_deadline as deadlines
import test_x86_pool_wait as waiting
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

PROGRAM = 'b8c3f7961e68b17698d2582b80e335888d7c1b4cf6111250570b6076fb1e0037'
OBJECT = 'e0400910b53ca5ed256da7b4e91f00fe92c74e89c22c3e3fad920424bd751825'


class Trial(dispatch.Trial):
    def __init__(self, modules, counts):
        super().__init__(modules, 2, 4, counts)
        self.open, self.arm_timer, self.resolve, self.post = api(modules[5], (5, 6, 6, 6))
        self.stale = {}

    def run(self, number, workers):
        cpu = number % 4
        task = cpu//2+1
        mode = (number//4) % 7
        now = (MAX-1+number*13) & MAX
        self.words[2] = now
        lease = self.reservation(cpu, task)
        epoch = lease >> 24
        require(lease == token(task, cpu, self.epochs[task]+1), 'reservation')
        cell = 128+4*(task-1)
        page = (C.c_uint64*4096).from_address(self.slot(task))
        top = self.slot(task)+24576
        page[3070] = 0x100100
        start = self.args(cpu, lease)
        args = self.args(cpu, lease, lease)
        peer = self.args(cpu ^ 1, lease, lease)
        post = self.args(cpu ^ 2, lease, 1)
        self.refuse('not_active', self.open, *start)
        incoming = self.arm(*start)
        require(self.enter(*args) == incoming == top-64, 'dispatch')
        self.refuse('not_initialized', self.post, *post)
        require(self.open(*start) == epoch and self.words[cell:cell+4] == [epoch, 0, 0, 0],
                'lease-specific completion reset')
        self.refuse('duplicate_open', self.open, *start)
        self.refuse('operation', self.post, *self.args(cpu ^ 2, lease, 2))
        saved = top-616
        record = (C.c_uint64*4).from_address(args[-1])
        record[:] = [incoming, saved, 1, 2]
        future = lease+(1 << 24)
        resume = self.args(cpu, lease, future)
        due = (now+2) & MAX
        if task in self.stale:
            self.refuse('stale_post', self.post, *self.stale[task])
        self.stale[task] = post
        if mode == 0:
            require(self.post(*post) == self.post(*post) == 1, 'preposted credits')
        if mode == 4:
            require(self.post(*self.args(cpu ^ 2, lease, completions.ALL)) == 1, 'complete all')
        record[3] = 0
        self.refuse('invalid_timer', self.arm_timer, *args)
        record[3] = 2
        require(self.arm_timer(*args) == future, 'arm with completion')
        require(self.words[cell+2] == lease and page[2:4] == [lease, due], 'armed metadata')
        self.refuse('duplicate_arm', self.arm_timer, *args)
        self.refuse('other_peer', self.resolve, *args)
        self.refuse('wrong_generation', self.resolve, *self.args(cpu ^ 1, lease, future))
        self.refuse('not_runnable', self.enter, *resume)
        if mode not in (0, 4):
            self.refuse('no_winner', self.resolve, *peer)
        if mode in (1, 3):
            if mode == 3:
                self.words[2] = due
            require(self.post(*post) == lease, 'registered signal')
        if mode in (2, 5, 6):
            self.words[2] = due
        if mode in (5, 6):
            barrier = Barrier(2, timeout=20)

            def race(fn, values):
                barrier.wait()
                for _ in range(4096):
                    answer = fn(*values)
                    if answer:
                        return answer
                raise ValueError('contention bound')

            sender = workers.submit(race, self.post, post)
            receiver = workers.submit(race, self.resolve, peer)
            sent, result = sender.result(), receiver.result()
            require((sent, result) in ((lease, lease | 1), (1, lease | 2)), 'race linearization')
            self.counts['races'] += 1
        else:
            result = self.resolve(*peer)
            require(result == (lease | (2 if mode == 2 else 1)), 'completion or timeout')
            if mode == 2:
                require(self.post(*post) == 1, 'late completion preserved')
        credits = completions.ALL if mode == 4 else int(mode == 0 or result == (lease | 2))
        require(self.words[cell:cell+4] == [epoch, credits, 0, lease], 'winner and residual count')
        require(page[2:4] == [0, 0] and page[7+task] == (lease & ~0xff0000), 'timer disarmed')
        for _ in range(2):
            self.refuse('already_chosen', self.resolve, *peer)
        require(self.enter(*resume) == saved and self.retire(*resume) == future, 'resume and retire')
        final = self.args(cpu ^ 1, lease, future)
        require(self.confirm(*final) == future and self.free(*final) == top-16384, 'reclaim')
        self.refuse('after_release', self.post, *post)
        self.epochs[task] = future >> 24
        self.counts['completed' if result == (lease | 1) else 'timed_out'] += 1


def suite(compiler, source_dir):
    paths = (SOURCE, completions.SOURCE, deadlines.SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             dispatch.SOURCE, pools.SOURCE, source_dir/'x86_ready_set_v1.hepta',
             selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    program = compose(*snapshots)
    parent = dispatch.compose(*snapshots[5:])
    require(sha256(program).hexdigest() == PROGRAM, 'composition')
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, dispatch.OBJECT, OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=2) as workers:
        modules = []
        for index, (source, digest) in enumerate(zip(snapshots[6:]+[parent, program], expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        trial = Trial(modules, counts)
        for iteration in range(224):
            trial.run(iteration, workers)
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

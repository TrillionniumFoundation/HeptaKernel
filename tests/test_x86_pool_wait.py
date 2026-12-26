#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the HIA wait and peer wake races on real native objects and synthetic frames."""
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
from compose_x86_pool_wait import SOURCE, compose
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

PROGRAM = 'b9964fe83df975ebec9e99be1f36574eee595c74a50e332c9c664f1c0ad001ce'
OBJECT = '9591bcaf4168aa94bf26622239b090cc5702192b4b48d4e64841266502340e5d'


class Trial(dispatch.Trial):
    def __init__(self, modules, slots, cpus, counts):
        super().__init__(modules, slots, cpus, counts)
        self.prepare, self.commit, self.wake = api(modules[5], (6, 6, 6))
        _, self.signal, _, _ = api(modules[1], (3, 4, 4, 4))
        self.stale = {}

    def run(self, cpu, task, repeats, workers, detailed=False):
        lease = self.reservation(cpu, task)
        require(lease == token(task, cpu, self.epochs[task]+1), 'initial generation')
        page = (C.c_uint64*4096).from_address(self.slot(task))
        ready = self.slot(task)+64, 512
        table = self.slot(task)+576, 2560
        top = self.slot(task)+24576
        page[3070] = 0x100100
        key = lease
        incoming = self.arm(*self.args(cpu, lease))
        require(incoming == top-64, 'activate')
        args = self.args(cpu, lease, key)
        require(self.enter(*args) == incoming, 'dispatch')
        request = (C.c_uint64*3).from_address(args[-1])
        for n in range(repeats):
            args = self.args(cpu, lease, key)
            kind = 1+n % 2
            marked = key | kind
            future = key+(1 << 24)
            wake = self.args(cpu ^ 1, lease, marked)
            resume = self.args(cpu, lease, future)
            saved = top-424-192*(n % 4)
            request[:] = [incoming, saved, kind]
            self.refuse('early_wake', self.wake, *wake)
            self.refuse('early_commit', self.commit, *args)
            if detailed:
                for mode in (0, 3, 128, MAX):
                    request[2] = mode
                    self.refuse('bad_kind', self.prepare, *args)
                request[2] = kind
                request[0] = incoming-16
                self.refuse('bad_old_sp', self.prepare, *args)
                request[0] = incoming
                for invalid in (top-16384+120, saved-8, top-40):
                    request[1] = invalid
                    self.refuse('bad_saved_sp', self.prepare, *args)
                request[1] = saved
                self.refuse('short_record', self.prepare, *args[:-1], args[-1]+240)
                self.refuse('bad_owner', self.prepare, *self.args(cpu ^ 1, lease, key))
                self.refuse('bad_generation', self.prepare, *resume)

                def mark():
                    require(self.suspend(*table, key, cpu, incoming, saved) == future >> 24,
                            'advance table')
                    require(self.finish(*ready, key, kind) == 1, 'mark ready')
                    return marked

                self.equivalent(mark, lambda: self.prepare(*args), marked)
            else:
                require(self.prepare(*args) == marked, 'wait marked')
            require(page[7+task] == marked, 'owned wait')
            self.refuse('wrong_wait_class', self.wake, *self.args(cpu ^ 1, lease, marked ^ 3))
            self.refuse('wrong_peer', self.wake, *self.args(cpu, lease, marked))
            self.refuse('invalid_tag', self.wake, *self.args(cpu ^ 1, lease, key | 3))
            self.refuse('repeat_prepare', self.prepare, *args)
            self.refuse('premature_resume', self.enter, *resume)
            self.refuse('premature_retire', self.retire, *args)
            if task in self.stale:
                self.refuse('prior_wait', self.wake, *self.stale[task])
            self.stale[task] = wake
            if n % 3 == 2:
                barrier = Barrier(2, timeout=20)

                def race(operation, values):
                    barrier.wait()
                    return operation(*values)

                commit = workers.submit(race, self.commit, args)
                signal = workers.submit(race, self.wake, wake)
                require(commit.result() == signal.result() == future, 'wake and release race')
                self.counts['simultaneous_attempts'] += 1
            else:
                def release():
                    require(self.finish(*ready, key, 3) == 1, 'legacy release')
                    return future

                def notify():
                    require(self.signal(*ready, task, kind) == 1, 'legacy notification')
                    return future

                if n % 3 == 0:
                    self.equivalent(notify, lambda: self.wake(*wake), future)
                    require(page[7+task] == key, 'cleared owned signal')
                    self.refuse('duplicate_held_wake', self.wake, *wake)
                    self.refuse('resume_before_commit', self.enter, *resume)
                    self.equivalent(release, lambda: self.commit(*args), future)
                    self.counts['wake_first'] += 1
                else:
                    self.equivalent(release, lambda: self.commit(*args), future)
                    require(page[7+task] == (marked & ~0xff0000), 'parked signal')
                    self.refuse('resume_before_wake', self.enter, *resume)
                    self.refuse('wrong_parked_class', self.wake, *self.args(cpu ^ 1, lease, marked ^ 3))
                    self.equivalent(notify, lambda: self.wake(*wake), future)
                    self.counts['commit_first'] += 1
            require(page[7+task] == (key & ~0xff0000), 'exact runnable generation')
            self.refuse('duplicate_commit', self.commit, *args)
            self.refuse('duplicate_wake', self.wake, *wake)
            self.refuse('stale_resume', self.enter, *args)
            require(self.enter(*resume) == saved, 'resumed suspended context')
            incoming, key = saved, future
            self.counts['resumed'] += 1
        args = self.args(cpu, lease, key)
        if key >> 24 == pools.MAX_GEN:
            request[:] = [incoming, top-424, 1]
            self.refuse('maximum_generation', self.prepare, *args)
        require(self.retire(*args) == key, 'retire')
        self.refuse('terminal_wake', self.wake, *self.stale[task])
        final = self.args(cpu ^ 1, lease, key)
        require(self.confirm(*final) == key and self.free(*final) == self.slot(task)+8192, 'scrub')
        self.refuse('released_wake', self.wake, *self.stale[task])
        self.epochs[task] = key >> 24
        self.counts['retired'] += 1


def suite(compiler, ready_source):
    paths = (SOURCE, dispatch.SOURCE, pools.SOURCE, ready_source, selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    program = compose(*snapshots)
    parent = dispatch.compose(*snapshots[1:])
    require(sha256(program).hexdigest() == PROGRAM, 'composition')
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT,
                update.OBJECT, dispatch.OBJECT, OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=2) as workers:
        modules = []
        for index, (source, digest) in enumerate(zip(snapshots[2:]+[parent, program], expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        trial = Trial(modules, 2, 4, counts)
        for n in range(32):
            trial.run((n+n//2) % 4, 1+n%2, 12, workers, detailed=n < 4)
        end = Trial(modules, 1, 2, counts)
        end.epochs[1] = pools.MAX_GEN-2
        end.words[512] = end.words[520] = pools.stopped(1, end.epochs[1])
        end.run(1, 1, 1, workers, detailed=True)
    require(snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), unchanged_refusals=sum(n for key, n in counts.items()
                if key.startswith('refused_')), object_sha256=OBJECT, program_sha256=PROGRAM,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=selector.READY)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.ready_source), sort_keys=True))

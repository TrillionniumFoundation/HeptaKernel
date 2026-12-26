#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise HIA event subscription and notification across the task yield boundary."""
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
from compose_x86_pool_notify import SOURCE, compose
import test_x86_pool_dispatch as dispatch
from test_x86_pool_dispatch import MAX, api, compile_unit, pools, require, selector, token, update

PROGRAM = '1ad9d86864ef484a769bab1fc0077dc475be8ebc8d505f5c58874704e989d4e6'
OBJECT = '21f34561473e9177529cdecfc41c813be15bbfadf83a3d7baa38105791b98180'


class Trial(dispatch.Trial):
    def __init__(self, modules, slots, cpus, counts):
        super().__init__(modules, slots, cpus, counts)
        self.subscribe, self.notify, self.park = api(modules[5], (6, 6, 6))
        _, self.generic_wake, _, _ = api(modules[1], (3, 4, 4, 4))
        self.stale = {}

    def run(self, cpu, task, repeats, workers, detailed=False):
        lease = self.reservation(cpu, task)
        require(lease == token(task, cpu, self.epochs[task]+1), 'lease generation')
        page = (C.c_uint64*4096).from_address(self.slot(task))
        row = 72+4*(task-1)
        ready = 7+task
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
            tag = key | (4*kind)
            pending = tag | 16
            future = key+(1 << 24)
            idle = key & ~0xff0000
            parked = (tag & ~0xff0000) | 32
            start = self.args(cpu, lease, key | kind)
            event = self.args(cpu ^ 1, lease, tag)
            resume = self.args(cpu, lease, future)
            saved = top-424-192*(n % 4)
            request[:] = [incoming, saved, kind]
            self.refuse('not_subscribed', self.notify, *event)
            self.refuse('not_armed', self.park, *args)
            if detailed:
                for invalid in (0, 3, 4, 8, 128):
                    self.refuse('bad_class', self.subscribe, *self.args(cpu, lease, key | invalid))
                self.refuse('foreign_owner', self.subscribe, *self.args(cpu ^ 1, lease, key | kind))
                self.refuse('old_generation', self.subscribe, *self.args(cpu, lease, (key-(1<<24)) | kind))
            require(self.subscribe(*start) == page[ready] == tag, 'subscription')
            self.refuse('duplicate_start', self.subscribe, *start)
            self.refuse('premature_retire', self.retire, *args)
            self.refuse('plain_suspend', self.save, *args)
            self.refuse('wrong_peer', self.notify, *self.args(cpu, lease, tag))
            self.refuse('wrong_class', self.notify, *self.args(cpu ^ 1, lease, tag ^ 12))
            self.refuse('legacy_wake', self.generic_wake, self.slot(task)+64, 512, task, 3)
            if task in self.stale:
                self.refuse('stale_event', self.notify, *self.stale[task])
            self.stale[task] = event
            if detailed:
                request[2] ^= 3
                self.refuse('wrong_record_class', self.park, *args)
                request[2] = kind
                request[0] += 16
                self.refuse('stale_old_sp', self.park, *args)
                request[0] = incoming
                self.refuse('short_record', self.park, *args[:-1], args[-1]+240)
                for invalid in (0, top-16384+120, top-40, MAX):
                    request[1] = invalid
                    self.refuse('bad_frame', self.park, *args)
                request[1] = saved

            # Reference all bytes against the legacy runnable yield,
            # evaluating the event handoff itself independently below.
            snapshot = self.memory.raw
            page[ready] = key
            require(self.suspend(*table, key, cpu, incoming, saved) == future >> 24, 'reference SP')
            require(self.finish(self.slot(task)+64, 512, key, 3) == 1, 'reference ready')
            after = self.memory.raw
            C.memmove(self.origin, snapshot, len(snapshot))
            if n % 3 == 0:
                require(self.notify(*event) == 1 and page[ready] == pending, 'notification before yield')
                require(page[row] == key >> 24 and page[row+3] == incoming, 'unexpected early SP change')
                self.refuse('duplicate_early', self.notify, *event)
                self.refuse('early_resume', self.enter, *resume)
                request[0] = incoming+16
                self.refuse('retain_pending', self.park, *args)
                request[0] = incoming
                require(self.park(*args) == future, 'consume queued event')
                self.counts['early'] += 1
            elif n % 3 == 1:
                require(self.park(*args) == future and page[ready] == parked, 'park first')
                self.refuse('wrong_parked_class', self.notify, *self.args(cpu ^ 1, lease, tag ^ 12))
                self.refuse('legacy_parked', self.generic_wake, self.slot(task)+64, 512, task, 3)
                self.refuse('blocked_resume', self.enter, *resume)
                require(self.notify(*event) == 2, 'peer unpark')
                self.counts['late'] += 1
            else:
                gate = Barrier(2, timeout=20)

                def race(fn, params):
                    gate.wait()
                    return fn(*params)

                release = workers.submit(race, self.park, args)
                wake = workers.submit(race, self.notify, event)
                result = wake.result()
                require(release.result() == future and result in (1, 2), 'concurrent release')
                self.counts['racing_queued' if result == 1 else 'racing_delivered'] += 1
            require(self.memory.raw == after and page[ready] == idle, 'full transition differential')
            self.refuse('duplicate_signal', self.notify, *event)
            self.refuse('duplicate_park', self.park, *args)
            self.refuse('old_dispatch', self.enter, *args)
            require(self.enter(*resume) == saved, 'dispatch to actual SP')
            incoming, key = saved, future
            self.counts['differentials'] += 1
        args = self.args(cpu, lease, key)
        if key >> 24 == pools.MAX_GEN:
            self.refuse('generation_limit', self.subscribe, *self.args(cpu, lease, key | 1))
        require(self.retire(*args) == key, 'retire')
        self.refuse('terminal_event', self.notify, *self.stale[task])
        final = self.args(cpu ^ 1, lease, key)
        require(self.confirm(*final) == key and self.free(*final) == self.slot(task)+8192, 'release')
        self.refuse('released_event', self.notify, *self.stale[task])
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

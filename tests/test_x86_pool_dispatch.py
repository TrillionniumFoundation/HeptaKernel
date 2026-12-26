#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Differential check of combined HIA dispatch against the independent native calls."""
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
from compose_x86_pool_dispatch import SOURCE, compose
import test_x86_stack_pool as pools
from test_x86_task_handoff import MAX, api, compile_unit, require, selector, token, update

PROGRAM = '7137a73712897563dad992d24faec19a500477ad25414e1f9d4cd38ec90cfb73'
OBJECT = '53eb436eb3beb44da4f6ee4bd1926b1a3d760790fd7939d1eddfbfa2af332997'


class Trial(pools.Pool):
    def __init__(self, modules, slots, cpus, counts):
        super().__init__(modules, slots, cpus, counts)
        self.enter, self.save, self.retire = api(modules[4], (6, 6, 6))

    def equivalent(self, reference, combined, expected):
        # Run both on exactly the same addresses. Preserve every guard,
        # stack byte and controller-local word in the differential check.
        before = self.memory.raw
        require(reference() == expected, 'individual native calls')
        after = self.memory.raw
        C.memmove(self.origin, before, len(before))
        require(combined() == expected and self.memory.raw == after, 'dispatch differential')
        self.counts['differentials'] += 1

    def lifetime(self, cpu, hint, visits, exhaustive=True):
        lease = self.reservation(cpu, hint)
        task = (lease >> 8) & 255
        initial = lease >> 24
        require(lease == token(hint, cpu, self.epochs[hint]+1), 'reservation')
        slot = self.slot(task)
        page = (C.c_uint64*4096).from_address(slot)
        row = 72+4*(task-1)
        base, top = slot+8192, slot+24576
        ready, table = (slot+64, 512), (slot+576, 2560)
        args = self.args(cpu, lease)
        witness = args[-1]
        request = (C.c_uint64*2).from_address(witness)
        page[3070] = 0x100100
        if exhaustive:
            self.refuse('reserved', self.enter, *self.args(cpu, lease, lease))
        selected = top-64
        require(self.arm(*args) == selected, 'activation')
        for n in range(visits):
            key = token(task, cpu, initial+n)
            step = self.args(cpu, lease, key)
            old = key-(1 << 24)
            previous = self.args(cpu, lease, old)
            if exhaustive:
                self.refuse('idle_retire', self.retire, *step)
                self.refuse('idle_save', self.save, *step)
                self.refuse('stale_enter', self.enter, *previous)
                self.refuse('foreign', self.enter, *self.args(cpu ^ 1, lease, key))
                self.refuse('cross_cpu', self.enter, *step[:-1], witness+65536)
                self.refuse('newer_key', self.enter, *self.args(cpu, lease, key+(1 << 24)))
                self.refuse('other_lease', self.enter, *self.args(cpu, lease+(1 << 24), key))
                # Corrupt the other ready word and table row without
                # changing the target row. Even a valid second row is forbidden.
                other = 3-task
                other_row = 72+4*(other-1)
                other_slot = self.slot(other)
                page[other_row:other_row+4] = [2, other_slot+8192, other_slot+24576, other_slot+24512]
                self.refuse('sibling_table', self.enter, *step)
                page[other_row:other_row+4] = [0]*4
                for index, value in ((0, lease | 1), (1, key), (7+other, (1 << 24) | (other << 8)),
                                     (7+task, 0), (row, initial+n+1), (row+1, base+4096),
                                     (row+2, top-4096), (row+3, base+120), (328+cpu, 16264),
                                     (328+cpu, 7)):
                    prior = page[index]
                    page[index] = value
                    self.refuse('malformed_enter', self.enter, *step)
                    page[index] = prior

            def take():
                require(self.claim(*ready, cpu, task) == key, 'ready ticket')
                return self.choose(*ready, *table, key, cpu)

            if exhaustive:
                self.equivalent(take, lambda: self.enter(*step), selected)
            else:
                require(self.enter(*step) == selected, 'dispatch')
            require(page[7+task] == key and self.inspect(*ready, *table, key, cpu) == selected,
                    'selected owner')
            self.counts['dispatches'] += 1
            # Exercise both inclusive frame boundaries, plus ordinary nested frames.
            saved = [base+136, top-56, top-424, top-616, top-808][n % 5]
            request[:] = [selected, saved]
            if exhaustive:
                self.refuse('already_running', self.enter, *step)
                self.refuse('old_retire', self.retire, *previous)
                self.refuse('old_save', self.save, *previous)
                self.refuse('short_record', self.save, *step[:-1], witness+248)
                self.refuse('unaligned', self.save, *step[:-1], witness+1)
                self.refuse('bad_pointer', self.save, *step[:-1], MAX-7)
                self.refuse('task_record', self.save, *step[:-1], base+128)
                request[0] = selected+16
                self.refuse('wrong_old_sp', self.save, *step)
                request[0] = selected
                for bad in (0, base+120, base+128, top-48, top-40, MAX):
                    request[1] = bad
                    self.refuse('wrong_new_sp', self.save, *step)
                request[1] = saved
                page[1] = key
                self.refuse('receipt', self.retire, *step)
                self.refuse('receipt', self.save, *step)
                page[1] = 0
            if n+1 == visits:
                if key >> 24 == pools.MAX_GEN:
                    self.refuse('exhausted_save', self.save, *step)

                def finish():
                    require(self.finish(*ready, key, 128) == 1, 'ready retire')
                    return self.close(*step)

                if exhaustive:
                    self.equivalent(finish, lambda: self.retire(*step), key)
                    self.refuse('repeat_retire', self.retire, *step)
                    self.refuse('terminal', self.enter, *step)
                else:
                    require(self.retire(*step) == key, 'retire')
                self.counts['retirements'] += 1
            else:
                future = key+(1 << 24)

                def yield_task():
                    require(self.suspend(*table, key, cpu, selected, saved) == future >> 24, 'save')
                    require(self.finish(*ready, key, 3) == 1, 'ready yield')
                    return future

                if exhaustive:
                    self.equivalent(yield_task, lambda: self.save(*step), future)
                    self.refuse('repeat_save', self.save, *step)
                else:
                    require(self.save(*step) == future, 'suspend')
                self.counts['suspensions'] += 1
                selected = saved
        peer = self.args(cpu ^ 1, lease, key)
        require(self.confirm(*peer) == key and self.free(*peer) == base, 'peer release')
        self.epochs[task] = key >> 24
        if exhaustive:
            self.refuse('freed', self.enter, *step)


def suite(compiler, ready_source):
    paths = (SOURCE, pools.SOURCE, ready_source, selector.SOURCE, update.SOURCE)
    snapshots = [p.read_bytes() for p in paths]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    program = compose(*snapshots)
    require(sha256(program).hexdigest() == PROGRAM, 'composition')
    expected = (pools.OBJECT, selector.READY_OBJECT, selector.SELECTOR_OBJECT, update.OBJECT, OBJECT)
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        for index, (source, digest) in enumerate(zip(snapshots[1:]+[program], expected, strict=True)):
            path = Path(tmp)/f'module{index}.hepta'
            path.write_bytes(source)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        small = Trial(modules, 2, 4, counts)
        for i in range(24):
            small.lifetime((i+i//2) % 4, i % 2+1, i % 8+1)
        end = Trial(modules, 1, 2, counts)
        end.epochs[1] = pools.MAX_GEN-2
        end.words[512] = end.words[520] = pools.stopped(1, end.epochs[1])
        end.lifetime(1, 1, 2)
        end.refuse('permanent_exhaustion', end.take, *end.args(1, 1))
        full = Trial(modules, 64, 64, counts)
        for cpu in range(64):
            full.lifetime(cpu, 64-cpu, 3, exhaustive=False)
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

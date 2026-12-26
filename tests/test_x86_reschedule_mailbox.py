#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check HIA reschedule requests against a two-index model and race native callers."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_task_handoff import api, compile_unit, require, selector, token

SOURCE = selector.ROOT/'src/x86_reschedule_mailbox_v1.hepta'
PROGRAM = 'aa0d318f7df5b0d2a276a7eab82b1d5af8bf601b0661ad2a220b63920e7f2387'
OBJECT = 'c290ced4aef0ab015a2f67182fabf7738c2996b14e58c3fa39a0c3b74ff52a3c'
LAST = (1 << 39)-2
MAX = (1 << 64)-1


class Mailbox:
    """The model tracks owner requests separately from completed task generations."""

    def __init__(self, module, counts):
        self.counts = counts
        self.post, self.peek, self.commit = api(module, (4, 5, 6))
        self.memory = C.create_string_buffer(1152)
        self.address = C.addressof(self.memory)+64
        self.table = (self.address, 1024)
        self.words = (C.c_uint64*128).from_address(self.address)
        C.memset(C.addressof(self.memory), 0xa5, 1152)
        C.memset(self.address, 0, 1024)
        self.pending = {}
        self.history = {}
        self.verify()

    def verify(self):
        lanes = [0]*64
        slots = [0]*64
        for task, key in self.history.items():
            slots[task-1] = key | 4
        held = set()
        for cpu, (key, state) in self.pending.items():
            task = (key >> 8) & 255
            require(task not in held, 'duplicate slot')
            held.add(task)
            lanes[cpu] = key | state
            slots[task-1] = key | 1
        require(list(self.words) == lanes+slots, 'mailbox memory differs from model')
        require(self.memory.raw[:64] == self.memory.raw[-64:] == b'\xa5'*64, 'mailbox red zone')

    def reference(self, op, args):
        if op == 0:
            cpu, key = args
            task, epoch = (key >> 8) & 255, key >> 24
            if not (cpu < 64 and 1 <= task <= 64 and 2 <= epoch <= LAST
                    and key == token(task, cpu, epoch)):
                return 0
            if cpu in self.pending or epoch <= (self.history.get(task, 0) >> 24):
                return 0
            if any((ticket >> 8) & 255 == task for ticket, _ in self.pending.values()):
                return 0
            self.pending[cpu] = (key, 1)
            return key
        actor, cpu, *ticket, state = args
        if state not in (1, 2) or cpu not in self.pending:
            return 0
        key, tag = self.pending[cpu]
        if tag != state or actor != (cpu ^ (state == 1)):
            return 0
        if op == 1:
            return key
        if ticket != [key]:
            return 0
        if state == 1:
            self.pending[cpu] = (key, 2)
        else:
            del self.pending[cpu]
            self.history[(key >> 8) & 255] = key
        return key

    def check(self, op, *args):
        expected = self.reference(op, args)
        fn = (self.post, self.peek, self.commit)[op]
        require(fn(*self.table, *args) == expected, 'mailbox differential')
        self.counts['accepted' if expected else 'refused'] += 1
        self.verify()
        return expected

    def refuse(self, fn, *args):
        before = self.memory.raw
        require(fn(*args) == 0 and self.memory.raw == before, 'malformed input changed state')
        self.counts['malformed_refused'] += 1

    def race(self, workers, op, choices):
        rendezvous = Barrier(len(choices), timeout=30)
        fn = (self.post, self.peek, self.commit)[op]

        def enter(args):
            rendezvous.wait()
            return fn(*self.table, *args)

        winners = [(args, reply) for args, reply in zip(choices, workers.map(enter, choices),
                                                       strict=True) if reply]
        require(len(winners) == 1, 'competing callers must have one winner')
        args, reply = winners[0]
        require(self.reference(op, args) == reply, 'unexpected race winner')
        self.verify()
        self.counts['races'] += 1
        self.counts['losers'] += len(choices)-1
        return args


def negative_cases(box):
    key = token(1, 0, 2)
    for addr, size in ((0, 1024), (4088, 1024), (box.address+1, 1024), (1 << 47, 1024),
                       ((1 << 47)-1016, 1024), (MAX-7, 1024), (box.address, 1023),
                       (box.address, 1025), (box.address, MAX)):
        box.refuse(box.post, addr, size, 0, key)
        box.refuse(box.peek, addr, size, 1, 0, 1)
        box.refuse(box.commit, addr, size, 1, 0, key, 1)
    for value in (key | 1, key | 2, key | 128, key ^ 256, key ^ 65536, 0, MAX,
                  token(65, 0, 2), token(1, 0, 1), token(1, 0, LAST+1)):
        box.refuse(box.post, *box.table, 0, value)
    for bad in (64, 255, MAX):
        box.refuse(box.post, *box.table, bad, key)
        box.refuse(box.peek, *box.table, 1, bad, 1)
        box.refuse(box.commit, *box.table, 1, bad, key, 1)
    for value in (1, MAX, key | 1, key | 2, key | 5, token(2, 0, 2) | 4):
        box.words[64] = value
        box.refuse(box.post, *box.table, 0, token(1, 0, 3))
    box.words[64] = 0
    box.words[0] = key | 1
    for value in (0, key | 4, key | 2, token(1, 1, 2) | 1):
        box.words[64] = value
        box.refuse(box.peek, *box.table, 1, 0, 1)
        box.refuse(box.commit, *box.table, 1, 0, key, 1)
    box.words[0] = box.words[64] = 0
    box.verify()


def exercise(module, counts):
    box = Mailbox(module, counts)
    negative_cases(box)
    # Rotate the task assignment. A task's retired generation survives CPU changes.
    for epoch in (2, 5, 9, LAST):
        for cpu in range(64):
            task = (cpu+epoch) % 64+1
            key = token(task, cpu, epoch)
            require(box.check(0, cpu, key) == key, 'fresh task')
            box.check(0, cpu, key)
            box.check(0, cpu ^ 1, token(task, cpu ^ 1, epoch+1))
        for state in (1, 2):
            for cpu in range(64):
                key, _ = box.pending[cpu]
                actor = cpu ^ (state == 1)
                box.check(1, actor ^ 1, cpu, state)
                box.check(1, actor, cpu, state ^ 3)
                box.check(2, actor, cpu, key-(1 << 24), state)
                require(box.check(1, actor, cpu, state) == key, 'observe pending')
                require(box.check(2, actor, cpu, key, state) == key, 'commit exact')
                box.check(2, actor, cpu, key, state)
                if state == 2:
                    task = (key >> 8) & 255
                    box.check(0, cpu ^ 1, token(task, cpu ^ 1, epoch))
                    box.check(0, cpu, key)
    # Include collisions, skipped generations, partial occupancy and arbitrary actors.
    rng = random.Random(0x52455343)
    box = Mailbox(module, counts)
    for _ in range(5000):
        cpu = rng.randrange(8)
        task = 1+rng.randrange(8)
        op = rng.randrange(3)
        if not op:
            box.check(0, cpu, token(task, cpu, rng.randrange(2, 80)))
            continue
        current, state = box.pending.get(cpu, (0, 1))
        actor = (cpu ^ (state == 1)) if rng.randrange(4) else rng.randrange(8)
        if not rng.randrange(5):
            state = rng.choice((0, 3, MAX))
        if op == 1:
            box.check(1, actor, cpu, state)
        else:
            box.check(2, actor, cpu, current if rng.randrange(4) else 0, state)
    box = Mailbox(module, counts)
    with ThreadPoolExecutor(max_workers=8) as workers:
        for i in range(72):
            epoch = 2+i
            # Same lane, same task, then entirely duplicate requests.
            choices = [(n if i % 3 == 1 else 0, 1+n if i % 3 == 0 else 1) for n in range(8)]
            cpu, key = box.race(workers, 0, [(c, token(t, c, epoch)) for c, t in choices])
            box.race(workers, 2, [(cpu ^ 1, cpu, key, 1)]*8)
            box.race(workers, 2, [(cpu, cpu, key, 2)]*8)
            require(box.check(0, cpu, key) == 0, 'retired request replay')


def suite(compiler):
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    require(sha256(SOURCE.read_bytes()).hexdigest() == PROGRAM, 'mailbox program')
    counts = Counter()
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'requests.hepta'
        path.write_bytes(SOURCE.read_bytes())
        module = compile_unit(compiler, path, OBJECT, path.with_suffix(''))[0]
        exercise(module, counts)
    require(sha256(SOURCE.read_bytes()).hexdigest() == PROGRAM and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return dict(counts=dict(counts), object_sha256=OBJECT, source_sha256=PROGRAM,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    print(json.dumps(suite(parser.parse_args().compiler.resolve()), sort_keys=True))

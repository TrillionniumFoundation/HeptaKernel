#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate the HIA fixed-pool reclaimer against real ready and handoff state."""
import argparse
from collections import Counter
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_task_handoff as handoff
from test_x86_task_handoff import LENGTH, api, compile_unit, require, selector, token, update

SOURCE = selector.ROOT/'src/x86_task_reclaim_v1.hepta'
OBJECT = 'c697adb0f5f8fd56f1952259dfe4cfcc157ab709e28e13b5010cb36dd05e847d'
POOL = 49152
CONTROL = 4*65536
PAGE = 4096
SIZE = selector.SIZE


def run_case(modules, rounds, reverse, counts):
    bind, acknowledge, reclaim = api(modules[0], (6, 6, 6))
    acquire, enter, publish = api(modules[1], (4, 6, 6))
    create, wake, claim, finish = api(modules[2], (3, 4, 4, 4))
    choose, inspect = api(modules[3], (6, 6))
    init, suspend = api(modules[4], (5, 6))
    memory = C.create_string_buffer(LENGTH + POOL + CONTROL + 4*PAGE)
    start = C.addressof(memory)
    arena = (start + 2*PAGE-1) & -PAGE
    pool = arena + LENGTH
    controllers = pool + POOL
    C.memset(start, 0xa5, len(memory))
    C.memset(arena, 0, LENGTH)
    words = (C.c_uint64*(LENGTH//8)).from_address(arena)

    def reject(kind, fn, *args):
        before = memory.raw
        require(fn(*args) == 0 and memory.raw == before, kind+' changed state or succeeded')
        counts[kind] += 1

    def witness(cpu):
        return controllers + (cpu+1)*65536-512

    for turn in range(rounds):
        for pair in range(2):
            cpu = pair*2 + turn % 2
            key = token(1, cpu, turn+2)
            args = (arena, LENGTH, cpu, turn)
            rec = 512*(pair+1)
            ready = (arena+rec*8+64, 512)
            table = (arena+rec*8+576, 2560)
            base = pool + pair*(SIZE+2*PAGE) + PAGE
            top = base+SIZE
            require(acquire(*args) == turn*8+1, 'acquire')
            if turn == 0:
                require(init(*table, 1, base, top-64) == 2 and create(*ready, 1) == 1, 'init')
                binding = [arena, LENGTH, cpu, pool, POOL, controllers]
                for field, invalid in ((0, 0), (0, arena+1), (0, (1 << 64)-PAGE), (1, LENGTH-1),
                                       (2, 4), (2, cpu ^ 1), (3, pool+PAGE), (3, pool+1),
                                       (3, arena), (3, 1 << 47), (4, POOL-1), (5, pool),
                                       (5, arena), (5, controllers-1), (5, (1 << 64)-PAGE)):
                    request = binding.copy()
                    request[field] = invalid
                    reject('geometry', bind, *request)
                require(bind(*binding) == base, 'bind stack and controllers')
                reject('duplicate_bind', bind, *binding)
            require(claim(*ready, cpu, 1) == key, 'claim')
            selected = choose(*ready, *table, key, cpu)
            require(selected != 0 and enter(*args, key, selected) == selected, 'authorized entry')
            probe = (arena, LENGTH, cpu, turn+2, pool, witness(cpu))
            reject('running', acknowledge, *probe)
            reject('running', reclaim, *probe)
            last = turn == rounds-1
            sp = 0 if last else top-392-(turn % 4)*192
            if not last:
                require(suspend(*table, key, cpu, selected, sp) == turn+3, 'save')
            require(finish(*ready, key, 128 if last else 3) == 1, 'release')
            reject('unpublished', acknowledge, *probe)
            require(publish(*args, key, sp) == (turn+1)*8+4*int(last), 'publishing')
            counts['turns'] += 1
            if not last:
                reject('still_live', acknowledge, *probe)

    gen = rounds+1
    for pair in (1, 0) if reverse else (0, 1):
        owner = 2*pair + gen % 2
        receiver = owner ^ 1
        rec = 512*(pair+1)
        page = arena + rec*8
        base = pool + pair*(SIZE+2*PAGE) + PAGE
        ready = (page+64, 512)
        table = (page+576, 2560)
        args = (arena, LENGTH, receiver, gen, pool, witness(receiver))
        other = (arena, LENGTH, owner, gen, pool, witness(owner))
        require(words[rec] == gen*8-4 and words[rec+8] == (gen << 24) | 384, 'terminal state')
        reject('no_ack', reclaim, *args)
        for fn in (acknowledge, reclaim):
            for field, bad in ((0, 0), (0, arena+1), (1, LENGTH-1), (2, 4), (3, gen-1),
                               (3, gen+1), (3, (1 << 39)-1), (4, pool+PAGE), (4, 0),
                               (5, base+256), (5, witness(owner)), (5, witness(receiver)+1),
                               (5, controllers+receiver*65536+120), (5, controllers+(receiver+1)*65536)):
                changed = list(args)
                changed[field] = bad
                reject('wrong_identity', fn, *changed)
        first, second = (args, other) if reverse else (other, args)
        require(acknowledge(*first) == gen, 'first ack')
        reject('duplicate_ack', acknowledge, *first)
        reject('one_ack', reclaim, *args)
        require(acknowledge(*second) == gen, 'second ack')
        reject('duplicate_ack', acknowledge, *second)
        reject('sender', reclaim, *other)
        # Change only one terminal invariant. Even with two acks, every
        # failed preflight must leave the entire allocation byte-identical.
        for offset, mask in ((0, 1), (1, 8), (2, 1), (3, 1), (4, PAGE), (5, 65536),
                             (6, 1), (7, 8), (8, 128), (8, 1 << 16), (8, 1 << 24),
                             (9, 1), (71, 1), (72, 1), (73, PAGE), (74, PAGE),
                             (75, 8), (76, 1), (327, 8)):
            words[rec+offset] ^= mask
            reject('altered_terminal', reclaim, *args)
            words[rec+offset] ^= mask
        expected = bytearray(memory.raw)
        expected[base-start:base-start+SIZE] = bytes(SIZE)
        struct.pack_into('<QQ', expected, page-start+48, gen, base)
        struct.pack_into('<4Q', expected, page-start+576, 0, 0, 0, 0)
        require(reclaim(*args) == base and memory.raw == expected, 'bounded scrub or metadata')
        counts['reclaimed'] += 1
        key = token(1, owner, gen)
        reject('repeat', reclaim, *args)
        reject('retired', acknowledge, *other)
        reject('retired', claim, *ready, receiver, 1)
        reject('retired', create, *ready, 1)
        reject('retired', wake, *ready, 1, 3)
        reject('retired', inspect, *ready, *table, key, owner)
        reject('retired', acquire, arena, LENGTH, receiver, rounds)
        reject('retired', enter, arena, LENGTH, owner, rounds-1, key, base+SIZE-64)
        require(memory.raw == expected, 'post-reclamation write')


def suite(compiler, ready_source):
    inputs = ((SOURCE, OBJECT), (handoff.SOURCE, handoff.OBJECT),
              (ready_source, selector.READY_OBJECT), (selector.SOURCE, selector.SELECTOR_OBJECT),
              (update.SOURCE, update.OBJECT))
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'kernel compiler')
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = [compile_unit(compiler, path, digest, Path(tmp)/path.stem)[0]
                   for path, digest in inputs]
        for rounds in (1, 2, 3, 16, 17):
            for reverse in (False, True):
                run_case(modules, rounds, reverse, counts)
    total = sum(n for key, n in counts.items() if key not in ('reclaimed', 'turns'))
    return dict(object_sha256=OBJECT, source_sha256=sha256(SOURCE.read_bytes()).hexdigest(),
                counts=dict(counts), no_write_refusals=total, guest_switches=0,
                scrubbed_bytes=SIZE*counts['reclaimed'], full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=selector.READY)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.ready_source), sort_keys=True))

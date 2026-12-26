#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One bounded task-2 activation in each independently released task-1 slot."""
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
import test_x86_task_reclaim as reclaim
from test_x86_task_reclaim import (
    LENGTH, POOL, CONTROL, PAGE, SIZE, api, compile_unit, handoff, require, selector, token, update,
)

SOURCE = selector.ROOT/'src/x86_task_reuse_v1.inc.hepta'
RECLAIMER = '7698ee053e6f85cb1a80bca9eb61302eceb58e712df35c33dbc09fcabc6bf05b'
MAX_GEN = (1 << 39)-1


def source(extension, retired):
    require(sha256(retired).hexdigest() == RECLAIMER, 'different reclaimer input')
    header = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1)\n'
    first = retired[retired.index(b'fn f3('):retired.index(b'fn f5(')]
    last = retired[retired.index(b'fn f6('):retired.index(b'fn f9(')]
    front, sep, check = extension.partition(b'fn f5(')
    require(sep and front.count(b'fn ') == 3 and b'fn ' not in check, 'reuse topology')
    return header + front + first + sep + check + last

OBJECT = 'a56120e6bcbcaa56fe4f1f8a37cc029088dd4055208d1c93eca983386ef90305'


def run_case(modules, gen, pair, counts):
    reserve, activate = api(modules[0], (6, 6))
    bind, acknowledge, release = api(modules[1], (6, 6, 6))
    acquire, enter, publish = api(modules[2], (4, 6, 6))
    create, wake, claim, finish = api(modules[3], (3, 4, 4, 4))
    choose, inspect = api(modules[4], (6, 6))
    init, suspend = api(modules[5], (5, 6))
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

    slot = (pair+1)*512
    ptr = arena+slot*8
    ready = (ptr+64, 512)
    table = (ptr+576, 2560)
    base = pool + pair*(SIZE+2*PAGE) + PAGE
    other = pool + (pair ^ 1)*(SIZE+2*PAGE) + PAGE
    top = base+SIZE
    first = 2*pair
    owner = first + gen % 2
    cpu = owner ^ 1
    args = (arena, LENGTH, cpu, gen, pool, witness(cpu))
    sender = (arena, LENGTH, owner, gen, pool, witness(owner))
    require(acquire(arena, LENGTH, first, 0) == 1 and init(*table, 1, base, top-64) == 2 and
            create(*ready, 1) == 1 and bind(arena, LENGTH, first, pool, POOL, controllers) == base,
            'bind old task')
    if gen < 20:
        turns = range(gen-1)
    else:
        # Set up the penultimate ready word at the representable boundary.
        # The actual final claim, retirement, acks and release still run.
        turns = [gen-2]
        words[slot] = (gen-2)*8
        words[slot+1] = words[slot+75] = top-392
        words[slot+8] = ((gen-1) << 24) | 256
        words[slot+72] = gen
    for turn in turns:
        actor = first + turn % 2
        lease = (arena, LENGTH, actor, turn)
        if turn:
            require(acquire(*lease) == turn*8+1, 'old turn')
        ticket = claim(*ready, actor, 1)
        sp = choose(*ready, *table, ticket, actor)
        require(ticket == token(1, actor, turn+2) and sp and enter(*lease, ticket, sp) == sp,
                'old task entry')
        reject('still_running', reserve, *args)
        last = turn+2 == gen
        saved = 0 if last else top-392-(turn % 4)*192
        if not last:
            require(suspend(*table, ticket, actor, sp, saved) == turn+3, 'old suspension')
        require(finish(*ready, ticket, 128 if last else 3) == 1 and
                publish(*lease, ticket, saved) == (turn+1)*8+4*int(last), 'old release')
    reject('not_released', reserve, *args)
    require(acknowledge(*sender) == gen, 'sender ack')
    reject('not_released', reserve, *args)
    require(acknowledge(*args) == gen, 'receiver ack')
    reject('not_released', reserve, *args)
    require(release(*args) == base and C.string_at(base, SIZE) == bytes(SIZE), 'exact scrub')
    reject('not_reserved', activate, *args)
    if gen > MAX_GEN-2:
        reject('generation_exhausted', reserve, *args)
        return

    for field, bad in ((0, 0), (0, arena+1), (1, LENGTH-1), (2, 4), (3, gen-2),
                       (3, gen+2), (3, MAX_GEN), (4, pool+PAGE), (5, base+128),
                       (5, witness(owner)), (5, witness(cpu)+1)):
        changed = list(args)
        changed[field] = bad
        reject('invalid_request', reserve, *changed)
    reject('wrong_receiver', reserve, *sender)
    for index in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 71, 72, 75, 76, 79, 327):
        words[slot+index] ^= 8
        reject('altered_state', reserve, *args)
        words[slot+index] ^= 8
    for index in (0, SIZE//2, SIZE-1):
        C.c_ubyte.from_address(base+index).value = 1
        reject('dirty_stack', reserve, *args)
        C.c_ubyte.from_address(base+index).value = 0
    expected = bytearray(memory.raw)
    struct.pack_into('<QQ', expected, ptr-start+48, (1 << 63) | gen, 0)
    require(reserve(*args) == base and memory.raw == expected, 'reservation changes')
    reject('duplicate', reserve, *args)
    reject('empty_frame', activate, *args)
    # Nonzero entry sentinel for metadata-only checks. No host switch.
    C.c_uint64.from_address(top-16).value = 0x100100
    for off in (0, 40, 56):
        cell = C.c_uint64.from_address(top-64+off)
        cell.value = 1
        reject('malformed_frame', activate, *args)
        cell.value = 0
    reject('wrong_receiver', activate, *sender)
    expected = bytearray(memory.raw)
    struct.pack_into('<Q', expected, ptr-start+48, (1 << 62) | gen)
    struct.pack_into('<Q', expected, ptr-start+72, (gen << 24) | 512)
    struct.pack_into('<4Q', expected, ptr-start+608, gen+1, base, top, top-64)
    require(activate(*args) == gen+1 and memory.raw == expected, 'new task publication')
    reject('duplicate', activate, *args)
    reject('retired_id', create, *ready, 1)
    reject('retired_id', wake, *ready, 1, 3)
    old = token(1, owner, gen)
    for visit in range(2):
        key = claim(*ready, cpu, 1)
        sp = choose(*ready, *table, key, cpu)
        require(key == token(2, cpu, gen+1+visit) and sp == top-(392 if visit else 64), 'new selection')
        for stale, target in ((old, owner), (token(2, cpu, gen+visit), cpu)):
            reject('stale_ticket', inspect, *ready, *table, stale, target)
            reject('stale_ticket', finish, *ready, stale, 128)
            reject('stale_ticket', suspend, *table, stale, target, sp, top-584)
        if not visit:
            require(suspend(*table, key, cpu, sp, top-392) == gen+2, 'second generation')
        require(finish(*ready, key, 128 if visit else 3) == 1, 'new finish')
        counts['new_claims'] += 1
    reject('duplicate', reserve, *args)
    reject('duplicate', release, *args)
    reject('retired_id', claim, *ready, cpu, 1)
    require(words[slot+8] == ((gen << 24) | 384) and
            words[slot+9] == (((gen+2) << 24) | 640) and
            words[slot] == gen*8-4 and not any(words[slot+72:slot+76]), 'retired generation drift')
    require(C.string_at(other, SIZE) == bytes([0xa5])*SIZE, 'nonreleased stack changed')
    counts['slots_reused'] += 1


def suite(compiler, ready_source):
    paths = [SOURCE, reclaim.SOURCE, handoff.SOURCE, ready_source, selector.SOURCE, update.SOURCE]
    digests = [OBJECT, reclaim.OBJECT, handoff.OBJECT, selector.READY_OBJECT,
               selector.SELECTOR_OBJECT, update.OBJECT]
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'kernel compiler')
    snapshots = [p.read_bytes() for p in paths]
    inputs = [source(*snapshots[:2]), *snapshots[1:]]
    counts = Counter()
    with TemporaryDirectory() as tmp:
        modules = []
        for i, (data, digest) in enumerate(zip(inputs, digests, strict=True)):
            path = Path(tmp)/f'module{i}.hepta'
            path.write_bytes(data)
            modules.append(compile_unit(compiler, path, digest, path.with_suffix(''))[0])
        for gen in (2, 3, 17, 18, MAX_GEN-2, MAX_GEN-1):
            for pair in (0, 1):
                run_case(modules, gen, pair, counts)
    require(snapshots == [p.read_bytes() for p in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    refused = sum(n for k, n in counts.items() if k not in ('slots_reused', 'new_claims'))
    return dict(counts=dict(counts), no_write_refusals=refused, object_sha256=OBJECT,
                program_sha256=sha256(inputs[0]).hexdigest(), guest_switches=0, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=selector.READY)
    args = parser.parse_args()
    print(json.dumps(suite(args.compiler.resolve(), args.ready_source), sort_keys=True))

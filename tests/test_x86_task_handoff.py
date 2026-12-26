#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the two disjoint single-task handoff records with the actual native HIA modules."""
import argparse
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_task_stack_selector as selector
import test_x86_task_stack_update as update
from test_x86_task_stack_selector import MAX, SIZE, compile_unit, require, token

SOURCE = selector.ROOT/'src/x86_task_handoff_v1.hepta'
OBJECT = 'ed32406ad4e85130314b01dd928cb8fac01b6b8cb026fc7ff7e05efe0e14f7df'
LENGTH = 36864
CAP = (1 << 39)-3


def api(library, widths):
    for i, width in enumerate(widths):
        proc = getattr(library, f'f{i}')
        proc.argtypes = [C.c_uint64]*width
        proc.restype = C.c_uint64
        yield proc


def suite(compiler, ready_source, folder):
    guard, digest = compile_unit(compiler, SOURCE, OBJECT, folder/'guard')
    ready, _ = compile_unit(compiler, ready_source, selector.READY_OBJECT, folder/'ready')
    pick, _ = compile_unit(compiler, selector.SOURCE, selector.SELECTOR_OBJECT, folder/'pick')
    save, _ = compile_unit(compiler, update.SOURCE, update.OBJECT, folder/'save')
    acquire, enter, publish = api(guard, (4, 6, 6))
    create, wake, claim, finish = api(ready, (3, 4, 4, 4))
    choose, inspect = api(pick, (6, 6))
    init, suspend = api(save, (5, 6))
    memory = (C.c_uint64*(LENGTH//8))()
    arena = C.addressof(memory)
    negatives = 0

    def reject(fn, *args):
        nonlocal negatives
        before = bytes(memory)
        require(fn(*args) == 0 and bytes(memory) == before, 'refusal changed memory')
        negatives += 1

    for base, width, cpu, turn in ((0, LENGTH, 0, 0), (arena+1, LENGTH, 0, 0),
                                   (MAX-7, LENGTH, 0, 0), (arena, LENGTH-1, 0, 0),
                                   (arena, LENGTH+1, 0, 0), (arena, LENGTH, 4, 0),
                                   (arena, LENGTH, 0, 1), (arena, LENGTH, 0, 2),
                                   (arena, LENGTH, 1, CAP), (arena, LENGTH, 1, MAX)):
        args = (base, width, cpu, turn)
        reject(acquire, *args)
        reject(enter, *args, token(1, cpu, turn+2) & MAX, 0x1010)
        reject(publish, *args, token(1, cpu, turn+2) & MAX, 0)

    rounds = 64
    for turn in range(rounds):
        for pair in range(2):
            cpu = 2*pair + turn % 2
            rec = (pair+1)*512
            ready_args = (arena + rec*8 + 64, 512)
            table_args = (arena + rec*8 + 576, 2560)
            auth = (arena, LENGTH, cpu, turn)
            key = token(1, cpu, turn+2)
            base = 0x200000 + pair*SIZE
            top = base + SIZE
            old = top-64 if not turn else top-(408 + ((turn-1) % 4)*192)
            new = top-(408 + (turn % 4)*192)
            wrong = (arena, LENGTH, cpu ^ 1, turn)
            reject(acquire, *wrong)
            reject(enter, *auth, key, old)
            require(acquire(*auth) == turn*8+1, 'acquire')
            reject(acquire, *auth)
            if not turn:
                require(init(*table_args, 1, base, old) == 2 and create(*ready_args, 1) == 1, 'admit')
            require(claim(*ready_args, cpu, 1) == key, 'ownership')
            selected = choose(*ready_args, *table_args, key, cpu)
            require(selected == old, 'selector')
            reject(enter, *wrong, key, old)
            reject(enter, *auth, key ^ (1 << 24), old)
            reject(enter, *auth, key, old-16)
            # A valid aligned address in the current stack can be stale. Even
            # an internally consistent selector row must agree with publication.
            memory[rec+75] = old-16
            require(inspect(*ready_args, *table_args, key, cpu) == old-16, 'stale control')
            reject(enter, *auth, key, old-16)
            memory[rec+75] = old
            reject(publish, *auth, key, new)
            require(enter(*auth, key, old) == old, 'one-time authorization')
            reject(enter, *auth, key, old)
            reject(publish, *auth, key, new)
            last = turn+1 == rounds
            if not last:
                require(suspend(*table_args, key, cpu, old, new) == turn+3, 'record suspension')
                reject(publish, *auth, key, new)
            require(finish(*ready_args, key, 128 if last else 3) == 1, 'release')
            reject(publish, *wrong, key, new)
            reject(publish, *auth, key, old)
            reject(publish, *auth, key, new if last else 0)
            reject(publish, *auth, key ^ (1 << 24), new)
            arg = 0 if last else new
            phase = (turn+1)*8 + (4 if last else 0)
            require(publish(*auth, key, arg) == phase and
                    tuple(memory[rec:rec+2]) == (phase, arg), 'publish')
            reject(publish, *auth, key, arg)
            reject(acquire, *auth)
            if last:
                next_args = (arena, LENGTH, cpu ^ 1, turn+1)
                reject(acquire, *next_args)
                reject(enter, *next_args, token(1, cpu ^ 1, turn+3), old)
                reject(enter, *auth, key, old)
                reject(claim, *ready_args, cpu ^ 1, 1)
                reject(wake, *ready_args, 1, 3)
    require(not any(memory[:512]) and not any(memory[1536:]), 'unrelated arena')
    return dict(source_sha256=digest, object_sha256=OBJECT, turns=2*rounds, retired=2,
                no_write_refusals=negatives, guest_switches=0, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=selector.READY)
    args = parser.parse_args()
    require(sha256(args.compiler.read_bytes()).hexdigest() == selector.COMPILER, 'kernel compiler')
    with TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.compiler.resolve(), args.ready_source, Path(tmp)), sort_keys=True))

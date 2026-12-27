#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two private worker tables and two independent IPI sources."""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_idle_worker as single

PAIR = single.ROOT/'x86_smp_idle_pair_v1.inc.hepta'
once = single.once


def shift(body):
    # Relocate only the worker's 32 KiB reservation. The AP3 stack,
    # IDT and local APIC stay put.
    def address(m):
        v = int(m[1])
        return str(v+65536).encode() if 0x5a0000 <= v <= 0x5a8000 else m[1]
    return re.sub(rb'(?<="value":)([0-9]+)', address, body)


def worker(ready, selector, update, ipi, body, pair):
    code = single.worker(ready, selector, update, ipi, body)
    prefix = b'exports(f0,f1,f2,f3)\n'
    controller, helpers = body.split(b'fn f7(', 1)
    left = once(controller, b'owner:u64 = const() {"value":5901312}',
                b'owner:u64 = const() {"value":5966848}')
    right = shift(controller)
    # AP3 changes its GS base at setup and restores it once both contexts retire.
    before, retire = right.split(b'fn f3(', 1)
    right = once(before, b'previous:u64 = const() {"value":4220424}',
                 b'previous:u64 = const() {"value":5901312}')+b'fn f3('+retire
    right = once(right, b'bit:u32 = const() {"value":524288}',
                 b'bit:u32 = const() {"value":1048576}')

    def specialize(block, bias):
        active, finish = block.split(b'fn f3(', 1)
        finish = once(finish, b'previous:u64 = const() {"value":4220424}',
                      b'previous:u64 = const() {"value":5966848}')
        return re.sub(rb'\bfn f([0-3])\(', lambda m: f'fn f{int(m[1])+bias}('.encode(),
                      active+b'fn f3('+finish)

    roles = pair+specialize(left, 40)+specialize(right, 50)+b'fn f7('+helpers
    return once(code, prefix+body, b'exports(f0,f1,f2,f3,f4)\n'+roles)


def compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, callback):
    original = single.compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, callback)
    if cpu == 1:
        return original
    # Keep AP2's weights, page tables and local sleep path. Attach the
    # same publication logic, addressed to the second AP3 worker.
    first = single.compose(1, ready, user, timer, timed, wait, ipi, dispatch, callback)
    tail = shift(first[first.index(b'fn f19('):])
    tail = once(tail, b'  current:u64 = call(core) {"function":"f22"}',
                b'  cpu_id:u64 = const() {"value":2}\n  current:u64 = call(cpu_id) {"function":"f22"}')
    tail = once(tail, b'self:u64 = const() {"value":4202496}', b'self:u64 = const() {"value":4210688}')
    tail = once(tail, b'first:u64 = const() {"value":48}', b'first:u64 = const() {"value":49}')
    return once(original, wait, tail)

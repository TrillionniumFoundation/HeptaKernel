#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Hold the selected stack until an exact, one-shot post-interrupt claim."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_wait_queue as queue

from compose_x86_pool_lapic_wait import splice
from compose_x86_pool_dispatch import HEADER, symbols

import compose_x86_pool_queue_rearm as rearm

SOURCE = rearm.SOURCE.parent/'x86_pool_return_claim_v1.inc.hepta'
ENTRY = SOURCE.parent/'x86_pool_return_irq_v1.inc.hepta'
GUARD = SOURCE.parent/'x86_pool_delivery_clear_v1.inc.hepta'
REFERENCE = 'f66e1ffd4aaa3a256d13c3a38c3bf0fab8e315b401078da11193d0968e1f0058'


def compose(helper, entry, *inputs):
    original = rearm.compose(*inputs)
    if sha256(original).hexdigest() != REFERENCE or not helper.startswith(b'fn f62('):
        raise ValueError('queue input drift')
    program = splice(original, b'branch claimed record(sa,sc,sf,sr,sk,sp,si) fail()',
                     b'branch claimed handoff(sa,sc,sf,sr,sb,sn,sk,sp,si) fail()')
    start, stop = program.index(b'fn f8('), program.index(b'fn f9(')
    callback = program[start:stop]
    begin = callback.index(b'block record(p:')
    end = callback.index(b'block acknowledge(addr:')
    if not entry.startswith(b'block handoff(') or helper.count(b'\nfn ') != 4:
        raise ValueError('return claim inventory')
    return program[:start]+callback[:begin]+entry+callback[end:]+program[stop:]+helper


def operations(program, host=False):
    # The post-interrupt controller can inspect and consume the selection.
    # Only the IRQ program and the native test get a publication entry.
    exports = (62, 63, 64) if host else (62, 64)
    interface = b'exports(f0,f1,f2)\n' if host else b'exports(f0,f1)\n'
    functions = (*exports, 65, 66, *range(13, 18), *range(27, 38), *range(41, 53), 57)
    return HEADER+interface+symbols(program, functions, 0)


def protected_pool(guard, pool):
    # Both programs call the same pool validation helper at f12.
    # f7 has already checked the task, lease, pool span and controller.
    if pool.count(b'\nfn ') != 20:
        raise ValueError('pool inventory')
    return guard_ack(pool, 20)+splice(guard, b'fn f42(', b'fn f20(')


def guard_ack(program, number):
    start, stop = program.index(b'fn f12('), program.index(b'fn f13(')
    body = splice(program[start:stop], b'branch held check(page,lease,ticket,phase,zero) refuse()',
                  b'clear:u64 = call(page,lease,ticket) {"function":"f%d"}\n' % number+
                  b'  idle:bool = compare.ne(clear,zero)\n'
                  b'  safe:bool = bool.and(held,idle)\n'
                  b'  branch safe check(page,lease,ticket,phase,zero) refuse()')
    return program[:start]+body+program[stop:]


def protected_dispatch(guard, program):
    # Refuse before changing the ready word or the stack generation.
    if program.count(b'\nfn ') != 42 or not guard.startswith(b'fn f42('):
        raise ValueError('dispatch inventory')
    program = splice(program, b'branch valid active(page,cpu,lease,ticket,none0) refuse()',
                     b'branch valid quiescent(page,cpu,lease,ticket,none0) refuse()\n'
                     b'block quiescent(qp:u64,qc:u64,qk:u64,qt:u64,qz:u64)\n'
                     b'  vacant:u64 = call(qp,qk,qt) {"function":"f42"}\n'
                     b'  cleared:bool = compare.ne(vacant,qz)\n'
                     b'  branch cleared active(qp,qc,qk,qt,qz) refuse()')
    return guard_ack(program, 42)+guard


def paths(source):
    return [source/SOURCE.name, source/ENTRY.name, *rearm.paths(source)]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    parser.add_argument('--target', choices=['irq', 'host', 'controller', 'pool', 'dispatch'], default='irq')
    args = parser.parse_args()
    source = args.source_dir
    inputs = paths(source)+[source/queue.ipi.arbiter.SOURCE.name,
                            source/'x86_counted_completion_v1.hepta',
                            source/'x86_pool_deadline_v1.inc.hepta', source/'x86_pit_timeout_v1.inc.hepta',
                            source/'x86_pool_wait_v1.inc.hepta', source/'x86_pool_dispatch_v1.inc.hepta']
    inputs += [source/f'x86_{name}_v1.hepta' for name in
               ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    program = compose(*(p.read_bytes() for p in inputs))
    if args.target == 'pool':
        program = protected_pool((source/GUARD.name).read_bytes(), inputs[-4].read_bytes())
    elif args.target == 'dispatch':
        from compose_x86_pool_dispatch import compose as dispatch
        original = dispatch(*(p.read_bytes() for p in inputs[-5:]))
        program = protected_dispatch((source/GUARD.name).read_bytes(), original)
    elif args.target != 'irq':
        program = operations(program, args.target == 'host')
    sys.stdout.buffer.write(program)

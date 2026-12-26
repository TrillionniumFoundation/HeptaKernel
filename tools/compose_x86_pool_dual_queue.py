#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two disjoint timer/worker pairs sharing one four-slot HIA pool."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_wait_queue as queue
from compose_x86_pool_mailbox import replace_block

SOURCE = queue.SOURCE.parent/'x86_pool_dual_queue_v1.inc.hepta'
REFERENCE = 'd60e78fd4142ea94338d181acdfcd339f7d80723814e701ae7fabc5632c23012'
SLOTS = 4
STRIDE = 32768
EXTRA = (SLOTS-2)*STRIDE
STACK = 4415488+EXTRA
POOL = 4681728+EXTRA
LENGTH = 4096+SLOTS*STRIDE


def compose(roles, *inputs):
    original = queue.compose(*inputs)
    if sha256(original).hexdigest() != REFERENCE:
        raise ValueError('wait queue input drift')
    # Expanding the final snapshot moves controller stacks and the live pool.
    # The IDT, APIC log, descriptor and interrupt records precede the snapshot.
    geometry = ((4415488, STACK, 1), (4681728, POOL, 4), (69632, LENGTH, 1),
                (4684800, POOL+3072, 2), (4694144, POOL+4096+8192+128, 1),
                (4743112, POOL+4096+(SLOTS-1)*STRIDE+24576-56, 1),
                (4685824, POOL+4096, 1))
    program = original
    for prior, value, count in geometry:
        old = b'const() {"value":%d}' % prior
        if program.count(old) != count:
            raise ValueError('unexpected layout constant')
        program = program.replace(old, b'const() {"value":%d}' % value)
    start, end = program.index(b'fn f8('), program.index(b'fn f9(')
    first, second = roles.split(b'block complete(')
    callback = replace_block(program[start:end], b'block task(a:', b'block scan(aa:', first)
    callback = replace_block(callback, b'block complete(mp:', b'block commit(bp:',
                             b'block complete('+second)
    program = program[:start]+callback+program[end:]
    if queue.scanner(program) != queue.scanner(original):
        raise ValueError('scanner changed')
    return program


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    source = args.source_dir
    paths = [source/SOURCE.name, source/queue.SOURCE.name, source/queue.ENTRY.name,
             *queue.callbacks(source), source/queue.ipi.arbiter.SOURCE.name,
             source/'x86_counted_completion_v1.hepta', source/'x86_pool_deadline_v1.inc.hepta',
             source/'x86_pit_timeout_v1.inc.hepta', source/'x86_pool_wait_v1.inc.hepta',
             source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))

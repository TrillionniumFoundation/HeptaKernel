#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the BSP IRQ0 controller and callback to the pool completion arbiter."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_completion as arbiter
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = arbiter.SOURCE.parent/'x86_pool_irq_v1.inc.hepta'


def compose(fragment, *inputs):
    combined = arbiter.compose(*inputs)
    return (HEADER + b'exports(f0,f1,f2,f3,f4,f5)\n' + fragment
            + symbols(combined, range(39), 2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    source = parser.parse_args().source_dir
    paths = [source/SOURCE.name, source/arbiter.SOURCE.name,
             source/'x86_counted_completion_v1.hepta', source/'x86_pool_deadline_v1.inc.hepta',
             source/'x86_pit_timeout_v1.inc.hepta', source/'x86_pool_wait_v1.inc.hepta',
             source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))

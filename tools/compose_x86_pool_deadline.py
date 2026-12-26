#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join pool wait and wake to the existing PIT channel 2 pulse observer."""
import argparse
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_wait as waiting
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = waiting.SOURCE.parent/'x86_pool_deadline_v1.inc.hepta'


def compose(fragment, pit, *inputs):
    helpers = symbols(waiting.compose(*inputs), range(42), 4)
    functions = re.findall(rb'^fn f10\(.*?^end\n', pit, flags=re.S | re.M)
    if len(functions) != 1 or b'call(' in functions[0]:
        raise ValueError('unexpected PIT channel 2 fragment')
    pulse = functions[0].replace(b'fn f10(', b'fn f46(', 1)
    return HEADER + b'exports(f0,f1,f2,f3)\n' + fragment + helpers + pulse


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    source = parser.parse_args().source_dir
    paths = [source/SOURCE.name, source/'x86_pit_timeout_v1.inc.hepta',
             source/waiting.SOURCE.name, source/waiting.dispatch.SOURCE.name]
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))

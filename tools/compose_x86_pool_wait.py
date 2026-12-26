#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse the pool dispatch helpers for generation-specific sleep and peer wake."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_dispatch as dispatch

SOURCE = dispatch.SOURCE.parent/'x86_pool_wait_v1.inc.hepta'


def compose(fragment, *inputs):
    program = dispatch.compose(*inputs)
    helpers = dispatch.symbols(program, range(3, 42), 3)
    return dispatch.HEADER + b'exports(f0,f1,f2)\n' + fragment + helpers


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    source = parser.parse_args().source_dir
    paths = [source/SOURCE.name, source/dispatch.SOURCE.name]
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))

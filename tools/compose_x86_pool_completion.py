#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a generation-tagged HIA completion to a parked deadline in one slot."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_deadline as timers
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = timers.SOURCE.parent/'x86_pool_completion_v1.inc.hepta'


def compose(fragment, completions, *inputs):
    deadlines = timers.compose(*inputs)
    # Keep deadline arm and its dependencies, including exact peer wake.
    # Only the combined winner may clear the timer in this profile.
    need = (0, 4, 5, 6, 7, 8, 10, 11, 12, 13, 15, 17, 19, 20, 21, 25, 26, *range(37, 46))
    helpers = symbols(deadlines, need, 5)
    helpers += symbols(completions, (1, *range(6, 12)), 31)
    exports, split, arbiter = fragment.partition(b'fn f38(')
    if not split:
        raise ValueError('missing completion arbiter')
    return HEADER + b'exports(f0,f1,f2,f3)\n' + exports + helpers + split + arbiter


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    source = parser.parse_args().source_dir
    paths = [source/SOURCE.name, source/'x86_counted_completion_v1.hepta',
             source/timers.SOURCE.name, source/'x86_pit_timeout_v1.inc.hepta',
             source/'x86_pool_wait_v1.inc.hepta', source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))

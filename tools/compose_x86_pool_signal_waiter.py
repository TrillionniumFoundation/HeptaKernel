#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the paired sender operation from the existing pool and completion helpers."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_return_owner as owner
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = owner.SOURCE.parent/'x86_pool_signal_waiter_v1.inc.hepta'


def compose(signal, irq):
    if sha256(irq).hexdigest() != owner.REFERENCE or not signal.startswith(b'fn f67('):
        raise ValueError('unexpected peer signal inputs')
    entries = (67, 11, *range(13, 24), 57)
    return HEADER+b'exports(f0)\n'+symbols(irq+signal, entries, 0)


def paths(source):
    deps = owner.claim.paths(source)
    deps += [source/f'x86_{name}_v1{suffix}.hepta' for name, suffix in (
        ('pool_completion', '.inc'), ('counted_completion', ''), ('pool_deadline', '.inc'),
        ('pit_timeout', '.inc'), ('pool_wait', '.inc'), ('pool_dispatch', '.inc'),
        ('stack_pool', ''), ('ready_set', ''), ('task_stack_selector', ''), ('task_stack_update', ''))]
    return deps


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    irq = owner.claim.compose(*(p.read_bytes() for p in paths(args.source_dir)))
    sys.stdout.buffer.write(compose((args.source_dir/SOURCE.name).read_bytes(), irq))

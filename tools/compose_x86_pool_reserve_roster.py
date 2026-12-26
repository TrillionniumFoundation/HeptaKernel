#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reserve an ordered prefix without revisiting slots released behind the scan."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = Path(__file__).resolve().parents[1]/'src/x86_pool_reserve_roster_v1.inc.hepta'
POOL = '9dce8bbdf346487dac737a484a0267985261c14fb0e358c0b5c1930e947c9fbc'


def compose(batch, pool):
    if sha256(pool).hexdigest() != POOL or not batch.startswith(b'fn f20('):
        raise ValueError('unexpected reservation sources')
    # Retain the exact proposal and atomic transition. A successful
    # proposal advances the next hint past the slot, so disable wrap.
    old = b'  retry:bool = compare.ne(remaining,stop)\n'
    new = b'  retry:bool = compare.lt(bt,bn)\n'
    if pool.count(old) != 1:
        raise ValueError('reservation scan terminator')
    pool = pool.replace(old, new)
    return HEADER+b'exports(f0)\n'+symbols(pool+batch, (20, 0, *range(5, 20)), 0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    source = args.source_dir
    sys.stdout.buffer.write(compose((source/SOURCE.name).read_bytes(),
                                    (source/'x86_stack_pool_v1.hepta').read_bytes()))

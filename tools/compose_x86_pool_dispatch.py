#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join the three dispatch operations to the native HIA pool, ready set and stack tables."""
import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT/'src/x86_pool_dispatch_v1.inc.hepta'
HEADER = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n'


def symbols(source, indices, start):
    """Renumber definitions and direct calls only. Unlisted dependencies are errors."""
    definitions = re.findall(rb'^fn f(\d+)\(.*?^end\n', source, re.M | re.S)
    if definitions != [str(n).encode() for n in range(len(definitions))]:
        raise ValueError('noncontiguous HIA functions')
    bodies = re.findall(rb'^fn f\d+\(.*?^end\n', source, re.M | re.S)
    mapping = dict(zip(indices, range(start, start+len(indices)), strict=True))

    def change(match):
        return match[1] + str(mapping[int(match[2])]).encode()

    return re.sub(rb'(^fn f|"function":"f)(\d+)', change,
                  b''.join(bodies[i] for i in indices), flags=re.M)


def compose(fragment, pool, ready, selector, update):
    # f5 is the pool's owner acknowledgement. Bind its original helpers
    # at f6..f19, then the ready claim, finish and address calculation.
    program = HEADER + b'exports(f0,f1,f2)\n' + fragment
    program += symbols(pool, (2, *range(6, 20)), 5)
    program += symbols(ready, range(2, 5), 20)
    program += symbols(selector, range(10), 23)
    program += symbols(update, range(1, 10), 33)
    if re.findall(rb'^fn f(\d+)\(', program, re.M) != [str(i).encode() for i in range(42)]:
        raise ValueError('unexpected dispatch symbol inventory')
    return program


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    source = parser.parse_args().source_dir
    paths = [source/f'x86_{name}_v1.hepta' for name in
             ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(SOURCE.read_bytes(), *(p.read_bytes() for p in paths)))

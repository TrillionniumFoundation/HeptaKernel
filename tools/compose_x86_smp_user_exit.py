#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the paired AP retirement callback to the existing HIA ready set."""
import argparse
from pathlib import Path
import sys

SOURCE = Path(__file__).resolve().parents[1]/'src/x86_smp_user_exit_v1.inc.hepta'


def compose(ready, terminal):
    old = b'exports(f0,f1,f2,f3)'
    if ready.count(old) != 1 or terminal.count(b'fn ') != 4:
        raise ValueError('unexpected exit composition')
    return ready.replace(old, b'exports(f5)')+terminal


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    sys.stdout.buffer.write(compose((args.source_dir/'x86_ready_set_v1.hepta').read_bytes(),
                                    SOURCE.read_bytes()))

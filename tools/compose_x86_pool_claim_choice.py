#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select a suspended task from a bounded controller roster and consume its receipt."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_signal_waiter as peer
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = peer.SOURCE.parent/'x86_pool_claim_choice_v1.inc.hepta'


def compose(choice, recovery, irq):
    peer.owner.controller(recovery, irq)
    if not choice.startswith(b'fn f68(') or choice.count(b'\nfn ') != 1:
        raise ValueError('choice inventory')
    entries = (68, 69, 62, 64, 65, 66, 67, *range(13, 18), *range(27, 38), *range(41, 53), 57)
    return HEADER+b'exports(f0)\n'+symbols(irq+recovery+choice, entries, 0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    source = args.source_dir
    irq = peer.owner.claim.compose(*(p.read_bytes() for p in peer.paths(source)))
    sys.stdout.buffer.write(compose((source/SOURCE.name).read_bytes(),
                                    (source/peer.owner.SOURCE.name).read_bytes(), irq))

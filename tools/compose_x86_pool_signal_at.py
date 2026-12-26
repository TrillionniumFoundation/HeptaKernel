#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Combine a tick-qualified paired completion with the existing HIA timer callback."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_signal_waiter as sender
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = sender.SOURCE.parent/'x86_pool_signal_at_v1.inc.hepta'
STIMULUS = SOURCE.parent.parent/'tests/fixtures/x86_pool_signal_at/stimulus.inc.hepta'


def operation(signal, timed, irq):
    sender.compose(signal, irq)
    entries = (68, 67, 11, *range(13, 24), 56, 57)
    return HEADER+b'exports(f0)\n'+symbols(irq+signal+timed, entries, 0)


def compose(irq, idle, signal, timed, stimulus):
    base = sender.owner.interrupts(irq, idle)
    if sha256(base).hexdigest() != 'ca46328e54648fc1d15fcdc9afa249a15c87e8a32d7532592982742c2a3fbca8':
        raise ValueError('unexpected IRQ baseline')
    marker = b'  branch timer scan(a,c,f,r,b,n,isr) receive(a,c,f,r,b,n,unit,isr)\n'
    hook = b'''  branch timer stimulus(a,c,f,r,b,n,isr,unit) receive(a,c,f,r,b,n,unit,isr)
block stimulus(h0:u64,h1:u64,h2:u64,h3:u64,h4:u64,h5:u64,h6:u64,h7:u64)
  granted:u64 = call(h4,h5,h1,h2,h3) {"function":"f69"}
  proceed:bool = compare.eq(granted,h7)
  branch proceed scan(h0,h1,h2,h3,h4,h5,h6) fail()
'''
    if base.count(marker) != 1 or not stimulus.startswith(b'fn f69('):
        raise ValueError('timer scan location')
    return base.replace(marker, hook)+signal+timed+stimulus


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    parser.add_argument('--irq', action='store_true')
    args = parser.parse_args()
    source = args.source_dir
    irq = sender.owner.claim.compose(*(p.read_bytes() for p in sender.paths(source)))
    signal, timed = [(source/p.name).read_bytes() for p in (sender.SOURCE, SOURCE)]
    if args.irq:
        idle = (source/sender.owner.IDLE.name).read_bytes()
        program = compose(irq, idle, signal, timed, STIMULUS.read_bytes())
    else:
        program = operation(signal, timed, irq)
    sys.stdout.buffer.write(program)

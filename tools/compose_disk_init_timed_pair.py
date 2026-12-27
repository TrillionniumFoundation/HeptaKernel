#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the disk-init PIT callback with the two-job HIA scheduler."""


def once(data, old, new):
    if data.count(old) != 1:
        raise ValueError('disk timer boundary '+str(old))
    return data.replace(old, new)


def compose(timer, ready, user, timed, blocked, pair):
    first = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1,f2,f3)\n'
    if not ready.startswith(first):
        raise ValueError('ready exports')
    create = once(ready[len(first):], b'fn f0(', b'fn f5(')
    frames = user[user.index(b'fn f11('):]
    frames = once(frames, b'"value":1073741824', b'"value":1073742208')
    frames = once(frames, b'"value":1073754112', b'"value":1073774576')
    wait = once(blocked, b'"value":1664', b'"value":1280')
    irq = once(timer, b'fn f0(frame:u64,state:u64) -> (u64) effects(privilege,read,write,trap)',
               b'fn f0(frame:u64,state:u64) -> (u64) effects(privilege,atomic,read,write,trap)')
    irq = once(irq, b'  success:u64 = const() {"value":0}\n  ret(success)\n',
               b'''  raw_at:u64 = const() {"value":56}
  raw_frame:u64 = call(a_state,raw_at) {"function":"load64"}
  decision:u64 = call(raw_frame,a_state,a_ticks) {"function":"f20"}
  ret(decision)
''')
    return irq+create+frames+timed+wait+pair

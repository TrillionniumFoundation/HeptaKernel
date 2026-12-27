#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose a suspended AP3 worker with independent AP1 and AP2 timers."""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_user_weighted as weighted

ROOT = Path(__file__).resolve().parent.parent/'src'
WORKER = ROOT/'x86_smp_idle_worker_v1.inc.hepta'
DISPATCH = ROOT/'x86_smp_idle_dispatch_v1.inc.hepta'


def once(source, before, after):
    if source.count(before) != 1:
        raise ValueError('idle composition '+repr(before[:60]))
    return source.replace(before, after)


def rename(source, offset):
    head, exports, body = source.split(b'\n', 2)
    if head != b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf' or not exports.startswith(b'exports('):
        raise ValueError('worker import')
    return re.sub(rb'\bf(\d+)\b', lambda match: f'f{offset+int(match[1])}'.encode(), body)


def apic(ipi):
    sender = ipi[ipi.index(b'fn f5('):ipi.index(b'fn f6(')]
    identity = ipi[ipi.index(b'fn f6('):ipi.index(b'fn f7(')]
    return sender, identity


def worker(ready, selector, update, ipi, body):
    header = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1,f2,f3)\n'
    return (header+body+apic(ipi)[1]+rename(ready, 10)+rename(selector, 20)+rename(update, 30))


def compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, callback):
    service = weighted.compose(cpu, ready, user, timer, callback, timed)
    queue = weighted.lapic.BASE+(cpu-1)*weighted.lapic.STRIDE
    check = f'''  job_table:u64 = const() {{"value":{queue}}}
  processor:u64 = const() {{"value":{cpu}}}
  waiting:u64 = call(accounting,job_table,owner_ticket,processor,action) {{"function":"f19"}}
  safe_wait:bool = compare.eq(waiting,wi)
  choice:u64 = select(safe_wait,action,wz)
  change:bool = compare.eq(choice,wi)
'''
    service = once(service, b'  change:bool = compare.eq(action,wi)\n', check.encode())
    service = once(service, b'continue_task(wf,action,wi,wz)', b'continue_task(wf,choice,wi,wz)')
    service = once(service, b'  ticket:u64 = x86.atomic.cmpxchg64(dc,dz,dz)\n',
                   b'''  prepared:u64 = x86.atomic.cmpxchg64(dc,dz,dz)
  mask_ticket:u64 = const() {"value":18446744073709551614}
  clean_ticket:u64 = bit.and(prepared,mask_ticket)
  sleep_once:bool = compare.eq(dn,dz)
  ticket:u64 = select(sleep_once,clean_ticket,prepared)
''')
    if cpu == 2:
        return service+wait
    if cpu != 1:
        raise ValueError('AP identity')
    signal = b'''  worker:u64 = const() {"value":5898240}
  destination:u64 = const() {"value":3}
  bad_queue:u64 = call(ptr,destination) {"function":"f20"}
  bad_target:u64 = call(worker,slot) {"function":"f20"}
  sent:u64 = call(worker,destination) {"function":"f20"}
  rejected_ipi:u64 = bit.or(bad_queue,bad_target)
  refused_ipi:bool = compare.eq(rejected_ipi,reset)
  issued:bool = compare.eq(sent,slot)
  posted:bool = bool.and(refused_ipi,issued)
  local_wake:u64 = call(ptr,total,slot,slot) {"function":"f1"}
  woke:u64 = select(posted,local_wake,reset)
'''
    wait = once(wait, b'  woke:u64 = call(ptr,total,slot,slot) {"function":"f1"}\n', signal)
    send, identify = apic(ipi)
    return (service+wait+dispatch+once(send, b'fn f5(', b'fn f21(')
            +once(identify, b'fn f6(', b'fn f22('))

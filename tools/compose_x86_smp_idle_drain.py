#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Specialize two HIA senders and AP3 for a shared notification slot."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_idle_pair as pair

once = pair.once
PENDING = pair.single.ROOT/'x86_smp_idle_pending_v1.inc.hepta'
DRAIN = pair.single.ROOT/'x86_smp_idle_drain_v1.inc.hepta'


def compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, callback, pending):
    data = pair.compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, callback)
    home = 0x590000+cpu*65536
    data = once(data, b'  sent:u64 = call(receiver) {"function":"f21"}\n', f'''  table:u64 = const() {{"value":{home}}}
  result_at:u64 = const() {{"value":{home+0xd60}}}
  joined:u64 = const() {{"value":2}}
  mode:u64 = call(table) {{"function":"f23"}}
  prior_mode:u64 = x86.atomic.cmpxchg64(result_at,none,mode)
  elected:bool = compare.ne(mode,none)
  clean:bool = compare.eq(prior_mode,none)
  recorded:bool = bool.and(elected,clean)
  local_delivery:bool = compare.eq(mode,joined)
  branch recorded decide(receiver,success,none,local_delivery) fail()
block decide(ap:u64,ok:u64,nil:u64,combined:bool)
  branch combined done(ok) ring(ap,ok,nil)
block done(yes_queued:u64)
  ret(yes_queued)
block ring(remote_ap:u64,one_result:u64,refused:u64)
  sent:u64 = call(remote_ap) {{"function":"f21"}}
'''.encode())
    data = once(data, b'compare.eq(sent,receiver)', b'compare.eq(sent,remote_ap)')
    data = once(data, b'select(issued,success,none)', b'select(issued,one_result,refused)')
    return data+pending[:pending.index(b'fn f60(')]


def worker(ready, selector, update, ipi, body, controller, pending, drain):
    data = pair.worker(ready, selector, update, ipi, body, controller)
    data = once(data, b'  available:bool = bool.and(known,empty)\n', b'''  pending_cell:u64 = const() {"value":5901680}
  pending_flag:u64 = const() {"value":1}
  pending_worker:u64 = x86.atomic.cmpxchg64(pending_cell,zero,zero)
  combined:u64 = bit.or(worker,pending_flag)
  sole:bool = compare.eq(pending_worker,worker)
  multiple:bool = compare.eq(pending_worker,combined)
  notified:bool = bool.or(sole,multiple)
  expected:bool = bool.and(known,empty)
  available:bool = bool.and(notified,expected)
''')
    data = once(data, b'  branch initial ready(single) another(who,previous,unused)\n', b'''  mode:u64 = call(who) {"function":"f60"}
  joined:u64 = const() {"value":2}
  direct:bool = compare.eq(mode,joined)
  isolated:bool = compare.eq(mode,single)
  possible:bool = bool.and(initial,direct)
  branch isolated separate(who,previous,unused,single,initial) control(who,possible)
block control(last:u64,valid_handoff:bool)
  branch valid_handoff drain(last) fail()
block drain(exited:u64)
  picked:u64 = call(exited) {"function":"f61"}
  ret(picked)
block separate(completed_task:u64,earlier_task:u64,blank_input:u64,again:u64,first_step:bool)
  branch first_step ready(again) another(completed_task,earlier_task,blank_input)
''')
    return data+pending[pending.index(b'fn f60('):]+drain


def harness(fixture):
    # Return code 3 already holds the second selected stack. Keep IF clear.
    return once(fixture, b'    je idle_again\n    cmp $2,%rax\n',
                b'    je idle_again\n    cmp $3,%rax\n    je idle_delivered\n    cmp $2,%rax\n')

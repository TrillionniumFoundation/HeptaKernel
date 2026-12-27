#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Use a single HPET epoch across generation-checked poll waits."""
from pathlib import Path
from compose_disk_init_timed_pair import once

SRC = Path(__file__).resolve().parents[1] / 'src'


def compose(program):
    # The poll controller retains milliseconds whereas the futex controller
    # owns a nanosecond budget. Both sample the same 100 MHz HPET.
    start = program.index(b'fn f53(')
    clock = program[start:program.index(b'fn f54(', start)]
    clock = once(clock, b'fn f53(', b'fn f56(')
    clock = once(clock, b'  budget_at:u64 = const() {"value":2288}',
                 b'  budget_at:u64 = const() {"value":880}')
    clock = once(clock, b'  ns:u64 = call(queue,budget_at) {"function":"load64"}',
                 b'''  ms:u64 = call(queue,budget_at) {"function":"load64"}
  million:u64 = const() {"value":1000000}
  ns:u64 = int.mul.wrap(ms,million)''')
    program += clock + (SRC / 'disk_init_poll_hpet_v1.inc.hepta').read_bytes()
    program = once(program, b'  branch valid park(frame,base,held,ms,ticks,span,one,zero) fail()',
                   b'''  branch valid arm_clock(frame,base,held,ms,ticks,span,one,zero) fail()
block arm_clock(buf:u64,root:u64,key_id:u64,wait_ms:u64,first_tick:u64,window:u64,inc:u64,nil_word:u64)
  armed:u64 = call(wait_ms,first_tick) {"function":"f55"}
  online:bool = compare.eq(armed,nil_word)
  branch online park(buf,root,key_id,wait_ms,first_tick,window,inc,nil_word) fail()''')
    program = once(program, b'  d:bool = compare.le(next,due)', b'  d:bool = compare.gt(next,prior)')
    program = once(program, b'  pending:bool = compare.lt(prior,due)',
                   b'  pending:bool = compare.gt(due,first)')
    program = once(program, b'''  reached:bool = compare.eq(next,due)
  branch valid service(fp,queue,next,reached) fail()
block service(ptr:u64,tasks:u64,now:u64,expire:bool)
  answer:u64 = call(ptr,tasks,now,expire) {"function":"f34"}
  ret(answer)''', b'''  branch valid sample(fp,queue,next,first,prior) fail()
block sample(buf:u64,table:u64,tick:u64,opened:u64,last:u64)
  live:u64 = call(table,opened,last) {"function":"f56"}
  clock_ptr:u64 = const() {"value":5054464}
  end_at:u64 = const() {"value":8}
  sentinel:u64 = const() {"value":18446744073709551615}
  clock_ok:bool = compare.ne(live,sentinel)
  deadline:u64 = call(clock_ptr,end_at) {"function":"load64"}
  reached:bool = compare.ge(live,deadline)
  branch clock_ok service(buf,table,tick,reached,live) fail()
block service(ptr:u64,tasks:u64,now:u64,expire:bool,reading:u64)
  answer:u64 = call(ptr,tasks,now,expire) {"function":"f34"}
  success:u64 = const() {"value":0}
  done:bool = compare.eq(answer,success)
  branch done record(tasks,reading,now,expire,answer) fail()
block record(target:u64,instant:u64,stamp:u64,final:bool,result:u64)
  _ = call(target,instant,stamp,final) {"function":"f57"}
  ret(result)''')
    # Replace the nominal interval test only after an actual user handoff.
    return once(program, b'  wait_ok:bool = compare.eq(elapsed,span)',
                b'  wait_ok:bool = call(start,target,delay,age) {"function":"f58"}')

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Time the private futex with HPET while PIT still drives scheduler entries."""
from pathlib import Path
from compose_disk_init_timed_pair import once

SRC = Path(__file__).resolve().parents[1] / 'src'


def compose(program):
    clock = (SRC / 'x86_hpet_syscall_v1.hepta').read_bytes()

    def function(old, new):
        header = b'fn ' + old + b'('
        pos = clock.index(header)
        return once(clock[pos:clock.index(b'\nend\n', pos)+5], header, b'fn '+new+b'(')

    init = once(function(b'f6', b'f50'), b'"function":"f2"', b'"function":"store64"')
    init = once(init, b'"function":"f4"', b'"function":"f51"')
    out = program + init + function(b'f4', b'f51') + function(b'f3', b'f52')
    out += (SRC / 'disk_init_futex_hpet_v1.inc.hepta').read_bytes()
    out = once(out, b'  branch valid issue(request,width,call_nr,tagged,ticks,ns,none) fail()',
               b'''  branch valid prepare(request,width,call_nr,tagged,ticks,ns,none) fail()
block prepare(arg:u64,sz:u64,op_id:u64,word_arg:u64,at:u64,delay:u64,ok_value:u64)
  configured:u64 = call(delay,at) {"function":"f49"}
  online:bool = compare.eq(configured,ok_value)
  branch online issue(arg,sz,op_id,word_arg,at,delay,ok_value) fail()''')
    # Keep the old tick receipt and prior-event continuity, but never
    # infer a duration from the number of PIT deliveries.
    out = once(out, b'  early:bool = compare.lt(prior,target)',
               b'''  limit_tick:u64 = const() {"value":18446744073709551615}
  early:bool = compare.lt(prior,limit_tick)''')
    out = once(out, b'''  target:u64 = call(table,begin) {"function":"f45"}
  now:u64 = int.add.wrap(prior,one)
  due:bool = compare.eq(now,target)''', b'  now:u64 = int.add.wrap(prior,one)')
    out = once(out, b'''  branch valid service(fp,table,now,due) fail()
block service(input:u64,tasks:u64,value:u64,expire:bool)''',
               b'''  branch valid elapsed_time(fp,table,now,begin,prior) fail()
block elapsed_time(buf:u64,taskset:u64,turn_id:u64,initial_tick:u64,previous_tick:u64)
  reading:u64 = call(taskset,initial_tick,previous_tick) {"function":"f53"}
  clock_ptr:u64 = const() {"value":5054464}
  end_at:u64 = const() {"value":8}
  invalid_read:u64 = const() {"value":18446744073709551615}
  measured:bool = compare.ne(reading,invalid_read)
  deadline:u64 = call(clock_ptr,end_at) {"function":"load64"}
  due:bool = compare.ge(reading,deadline)
  branch measured service(buf,taskset,turn_id,due,reading) fail()
block service(input:u64,tasks:u64,value:u64,expire:bool,instant:u64)''')
    return once(out, b'''  branch success publish(input,tasks,value,expire,zero) fail()
block publish(view:u64,base:u64,tick:u64,expired:bool,nil:u64)''',
                b'''  branch success publish(input,tasks,value,expire,zero,instant) fail()
block publish(view:u64,base:u64,tick:u64,expired:bool,nil:u64,actual_time:u64)
  _ = call(actual_time,tick) {"function":"f54"}''')

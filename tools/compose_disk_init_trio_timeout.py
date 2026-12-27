# SPDX-License-Identifier: GPL-2.0-only
"""Attach the existing bounded timespec decoder to the three-thread waiter."""
from pathlib import Path

from compose_disk_init_child_join import once

SRC = Path(__file__).resolve().parents[1]/'src'


def change(program, name, pairs):
    marker = b'\nfn '+name+b'('
    prefix, sep, rest = program.partition(marker)
    body, end, suffix = rest.partition(b'\nend\n')
    if not sep or not end or marker in suffix:
        raise ValueError('timer function site')
    for old, new in pairs:
        body = once(body, old, new)
    return prefix+sep+body+end+suffix


def compose(program):
    program = once(program, b'call(word_frame,word_input) {"function":"f81"}',
                   b'call(word_frame,word_input) {"function":"f91"}')
    program = change(program, b'f81', [
        (b'frame:u64,sampled:u64) ->', b'frame:u64,sampled:u64,timeptr:u64) ->'),
        (b'block start(frame:u64,sampled:u64)', b'block start(frame:u64,sampled:u64,timeptr:u64)'),
        (b'turn,goal,first,slot) fail()', b'turn,goal,first,slot,timeptr) fail()'),
        (b'begin:u64,index:u64)', b'begin:u64,index:u64,timeout:u64)'),
        (b'  sleeping:bool = bool.and(b,success)',
         b'''  resolution_at:u64 = const() {"value":888}
  resolution:u64 = call(base,resolution_at) {"function":"load64"}
  earlier_wake:bool = compare.eq(resolution,nil)
  eligible_b:bool = bool.and(b,success)
  sleeping:bool = bool.and(eligible_b,earlier_wake)'''),
        (b'call(input,total,id,arg,futex)', b'call(input,total,id,arg,futex,timeout)'),
    ])
    program = change(program, b'f82', [
        (b'sample:u64,sys:u64) ->', b'sample:u64,sys:u64,timeout:u64) ->'),
        (b'sample:u64,sys:u64)\n', b'sample:u64,sys:u64,timeout:u64)\n'),
        (b'''  r10_expected:u64 = const() {"value":0}
  r10_ok:bool = compare.eq(r10,r10_expected)''', b'  r10_ok:bool = compare.eq(r10,timeout)'),
    ])
    program = change(program, b'f84', [
        (b'call(base,key_at,key_end) {"function":"f72"}', b'call(base,total) {"function":"f93"}'),
    ])
    program = change(program, b'f86', [
        (b'call(packet,goal,actor,value,zero) {"function":"f82"}',
         b'call(packet,queue,goal,value) {"function":"f92"}'),
    ])
    program = change(program, b'f87', [
        (b'call(parent,goal,one,word,zero) {"function":"f82"}',
         b'call(parent,base,goal,word) {"function":"f92"}'),
        (b'  _ = call(queue,state,actor) {"function":"store64"}',
         b'''  start_loc:u64 = const() {"value":856}
  reason_loc:u64 = const() {"value":888}
  started:u64 = call(queue,start_loc) {"function":"load64"}
  previous:u64 = call(queue,reason_loc) {"function":"load64"}
  scheduled:bool = compare.ne(started,nil)
  won:bool = compare.ne(number,nil)
  signal:bool = bool.and(scheduled,won)
  reason:u64 = select(signal,number,previous)
  _ = call(queue,reason_loc,reason) {"function":"store64"}
  _ = call(queue,state,actor) {"function":"store64"}'''),
    ])
    program = change(program, b'f73', [
        (b'  branch weighted schedule(raw,clock,prior,base,goal) fallback(raw,clock,prior,specific)',
         b'''  branch weighted timer_path(raw,clock,prior,base,goal) fallback(raw,clock,prior,specific)
block timer_path(user:u64,source_clock:u64,past:u64,waiting_table:u64,batches:u64)
  began_at:u64 = const() {"value":856}
  empty:u64 = const() {"value":0}
  begin_wait:u64 = call(waiting_table,began_at) {"function":"load64"}
  has_timer:bool = compare.ne(begin_wait,empty)
  branch has_timer service_wait(user,source_clock,past,waiting_table,batches) schedule(user,source_clock,past,waiting_table,batches)
block service_wait(active_user:u64,hardware:u64,then:u64,pool:u64,groups:u64)
  decision:u64 = call(active_user,hardware,then,pool,groups) {"function":"f95"}
  ret(decision)'''),
    ])
    # Both loops have identical registers except for their instruction positions.
    pairs = [(b'block start(frame:u64,goal:u64,step:u64,id:u64)',
              b'''block start(frame:u64,goal:u64,step:u64,id:u64)
  z:u64 = const() {"value":0}
  regular:bool = compare.ne(z,z)
  checked:bool = call(frame,goal,step,id,regular) {"function":"f94"}
  ret(checked)
end
fn f94(frame:u64,goal:u64,step:u64,id:u64,passive:bool) -> (bool) effects(privilege,atomic,read,write,trap) entry(start)
block start(frame:u64,goal:u64,step:u64,id:u64,passive:bool)''')]
    for name, offset in [('inc', 0), ('save', 3), ('check', 8), ('jump_ip', 12)]:
        normal = '  '+name+':u64 = const() {"value":'+str(0x40000780+offset)+'}'
        sleep = '  '+name+'_sleep:u64 = const() {"value":'+str(0x40000900+offset)+'}'
        choice = f'  {name}:u64 = select(passive,{name}_sleep,{name}_normal)'
        pairs.append((normal.encode(), ('\n'.join([normal.replace(':u64', '_normal:u64'), sleep, choice])).encode()))
    program = change(program, b'f74', pairs)
    return program + (SRC/'disk_init_trio_timeout_v1.inc.hepta').read_bytes()

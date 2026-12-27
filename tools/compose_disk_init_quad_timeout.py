# SPDX-License-Identifier: GPL-2.0-only
"""A relative timeout can release the second waiter before a counted wake."""
from pathlib import Path

from compose_disk_init_trio_timeout import change

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    # Only an unrecognized key reaches this additional routing test.
    # Preserve the old paired and successor dispatch through their own
    # branches. The high duration field and the exact low ticket must
    # both be present before looking for the extended group marker.
    program = change(program, b'f46', [
        (b'  branch old_ok choose(old_ptr,old_clock,old_n,old_rows,old_begin,old_mark,old_timed,old_zero) fail()',
         b'''  branch old_ok choose(old_ptr,old_clock,old_n,old_rows,old_begin,old_mark,old_timed,old_zero) verify_tail(old_ptr,old_clock,old_n,old_rows,old_begin)
block verify_tail(tail_frame:u64,tail_clock:u64,tail_ticks:u64,tail_tasks:u64,tail_start:u64)
  token_mask:u64 = const() {"value":4294967295}
  expected_tail:u64 = const() {"value":184615424}
  required_tick:u64 = const() {"value":35}
  token_at:u64 = const() {"value":848}
  token:u64 = call(tail_tasks,token_at) {"function":"load64"}
  tail_low:u64 = bit.and(token,token_mask)
  tagged_tail:bool = compare.gt(token,token_mask)
  tail_id:bool = compare.eq(tail_low,expected_tail)
  tail:bool = bool.and(tagged_tail,tail_id)
  tick_valid:bool = compare.eq(tail_start,required_tick)
  scope:bool = bool.and(tail,tick_valid)
  branch scope four_tasks(tail_frame,tail_clock,tail_ticks,tail_tasks) fail()
block four_tasks(tf:u64,tc:u64,tn:u64,tt:u64)
  required_group:u64 = const() {"value":1364541764}
  group_at:u64 = const() {"value":2464}
  group:u64 = call(tt,group_at) {"function":"load64"}
  group_valid:bool = compare.eq(group,required_group)
  branch group_valid quantum(tf,tc,tn) fail()'''),
    ])
    program = change(program, b'f65', [
        (b'call(word_frame,word_input) {"function":"f106"}',
         b'call(word_frame,word_input) {"function":"f113"}'),
    ])
    program = change(program, b'f106', [
        (b'frame:u64,input:u64) ->', b'frame:u64,input:u64,timeout:u64) ->'),
        (b'frame:u64,input:u64)\n', b'frame:u64,input:u64,timeout:u64)\n'),
        (b'check(frame,input,base)', b'check(frame,input,base,timeout)'),
        (b'check(fp:u64,tag:u64,table:u64)', b'check(fp:u64,tag:u64,table:u64,pointer:u64)'),
        (b'call(fp,three,id,argument,futex,zero,op,two)',
         b'call(fp,three,id,argument,futex,pointer,op,two)'),
        # When a relative timer is active the third thread must request both
        # waiters. It receives one if the second has already timed out.
        (b'  args:bool = bool.and(amount,small)',
         b'''  timer_at:u64 = const() {"value":856}
  timer:u64 = call(table,timer_at) {"function":"load64"}
  delayed:bool = compare.ne(timer,zero)
  caller_c:bool = compare.eq(id,three)
  timed_wake:bool = bool.and(delayed,caller_c)
  both:bool = compare.ge(argument,two)
  permitted:bool = select(timed_wake,both,amount)
  sufficient:bool = bool.and(permitted,small)
  args:bool = call(table,sufficient) {"function":"f116"}'''),
    ])
    program = change(program, b'f97', [
        (b'call(table,start_time,end_time) {"function":"f72"}',
         b'call(table,start_time,end_time) {"function":"f114"}'),
    ])
    program = change(program, b'f102', [
        (b'  second_needed:bool = bool.and(d,single)',
         b'''  winner_at:u64 = const() {"value":888}
  winner:u64 = call(table,winner_at) {"function":"load64"}
  expired:bool = compare.eq(winner,two)
  normal:bool = compare.ne(winner,two)
  partial:bool = bool.and(normal,single)
  second_needed:bool = bool.and(d,partial)'''),
        (b'  left:bool = bool.and(c,single)', b'  left:bool = bool.and(c,partial)'),
        (b'  mask:u64 = select(blocked,earlier_mask,later_mask)',
         b'''  original_mask:u64 = select(expired,one,earlier_mask)
  mask:u64 = select(blocked,original_mask,later_mask)'''),
    ])
    program = change(program, b'f108', [
        (b'  exact:bool = compare.eq(result,target)',
         b'''  end_at:u64 = const() {"value":888}
  reason:u64 = call(table,end_at) {"function":"load64"}
  expired:bool = compare.eq(reason,next)
  required:u64 = select(expired,zero,target)
  exact:bool = compare.eq(result,required)'''),
    ])
    program = change(program, b'f109', [
        (b'  _ = call(base,off,id) {"function":"store64"}',
         b'''  start_at:u64 = const() {"value":856}
  outcome_at:u64 = const() {"value":888}
  initial:u64 = call(base,start_at) {"function":"load64"}
  previous:u64 = call(base,outcome_at) {"function":"load64"}
  one:u64 = const() {"value":1}
  three:u64 = const() {"value":3}
  delayed:bool = compare.ne(initial,zero)
  pending:bool = compare.eq(previous,zero)
  notifier:bool = compare.eq(id,three)
  active:bool = bool.and(delayed,pending)
  won:bool = bool.and(active,notifier)
  reason:u64 = select(won,one,previous)
  _ = call(base,outcome_at,reason) {"function":"store64"}
  _ = call(base,off,id) {"function":"store64"}'''),
    ])
    program = change(program, b'f110', [
        (b'  valid:bool = call(frame,total,id,sample,neutral,neutral,op,count)',
         b'''  tasks:u64 = const() {"value":5052160}
  initial_at:u64 = const() {"value":856}
  result_at:u64 = const() {"value":888}
  timespec:u64 = const() {"value":6291464}
  timeout:u64 = const() {"value":18446744073709551506}
  initial:u64 = call(tasks,initial_at) {"function":"load64"}
  result:u64 = call(tasks,result_at) {"function":"load64"}
  timed:bool = compare.ne(initial,neutral)
  worker:bool = compare.eq(id,count)
  scheduled:bool = bool.and(timed,worker)
  expired:bool = compare.eq(result,count)
  error:bool = bool.and(expired,scheduled)
  pointer:u64 = select(scheduled,timespec,neutral)
  value:u64 = select(error,timeout,neutral)
  valid:bool = call(frame,total,id,sample,value,pointer,op,count)'''),
    ])
    # Keep the exit-before-resume path confined to the untimed pair.
    program = change(program, b'f111', [
        (b'  current:bool = compare.eq(state,expected)',
         b'''  time_at:u64 = const() {"value":856}
  first:u64 = call(table,time_at) {"function":"load64"}
  zero:u64 = const() {"value":0}
  untimed:bool = compare.eq(first,zero)
  same:bool = compare.eq(state,expected)
  current:bool = bool.and(untimed,same)'''),
    ])
    # The early completion path uses the same IRQ counter and late-ticket
    # checks as a single three-way wait, with the appropriate owner lookup.
    program = change(program, b'f95', [
        (b'  updated:u64 = call(current,state,counter,queue,total) {"function":"f88"}',
         b'''  four:u64 = const() {"value":4}
  width:u64 = call(queue) {"function":"f99"}
  quad:bool = compare.eq(width,four)
  branch quad pair(current,state,counter,queue,total) single(current,state,counter,queue,total)
block pair(user:u64,clock_in:u64,tick:u64,table:u64,budget:u64)
  serviced:u64 = call(user,clock_in,tick,table,budget) {"function":"f115"}
  ret(serviced)
block single(view:u64,pit:u64,before:u64,rows:u64,cycles:u64)
  updated:u64 = call(view,pit,before,rows,cycles) {"function":"f88"}'''),
        (b'  three:u64 = const() {"value":3}', b'  members:u64 = call(tasks) {"function":"f99"}'),
        (b'int.mul.wrap(rounds,three)', b'int.mul.wrap(rounds,members)'),
        (b'  ticket:u64 = call(tasks,turn,rounds) {"function":"f67"}',
         b'''  regular:bool = compare.eq(one,nil)
  ticket:u64 = call(tasks,turn,rounds,regular) {"function":"f97"}'''),
    ])
    return program + (SRC/'disk_init_quad_timeout_v1.inc.hepta').read_bytes()

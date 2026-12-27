# SPDX-License-Identifier: GPL-2.0-only
"""Reuse the preflight, lookup, handoff and group exit for an optional fourth clone."""
from pathlib import Path

from compose_disk_init_trio_timeout import change
from compose_disk_init_timed_pair import once

SRC = Path(__file__).resolve().parents[1]/'src'


def layout(script):
    cut = b'        trio_end = .;\n'
    return once(script, cut, cut+b'        quad_state = .;\n        . += 256;\n        quad_end = .;\n')


def compose(program):
    program = change(program, b'f65', [
        (b'call(source,rows,budget) {"function":"f66"}',
         b'call(source,rows,budget) {"function":"f98"}'),
        (b'call(tasks,turn,total,end_all) {"function":"f96"}',
         b'call(tasks,turn,total,end_all) {"function":"f97"}'),
        (b'  three:u64 = const() {"value":3}', b'  count_per_round:u64 = call(tasks) {"function":"f99"}'),
        (b'int.mul.wrap(total,three)', b'int.mul.wrap(total,count_per_round)'),
        (b'  magic_ok:bool = compare.eq(magic,magic_expected)',
         b'''  extended_magic:u64 = const() {"value":1364541764}
  initial:bool = compare.eq(magic,magic_expected)
  expanded:bool = compare.eq(magic,extended_magic)
  magic_ok:bool = bool.or(initial,expanded)'''),
        (b'  n:u64 = const() {"value":3}', b'  n:u64 = call(table) {"function":"f99"}'),
    ])
    program = change(program, b'f68', [
        (b'  peer:u64 = select(b,sb,sc)',
         b'''  four:u64 = const() {"value":4}
  sd:u64 = const() {"value":1073762288}
  d:bool = compare.eq(id,four)
  last:u64 = select(d,sd,sc)
  peer:u64 = select(b,sb,last)'''),
    ])
    # Records for the fourth task are outside the earlier sibling status area.
    program = change(program, b'f69', [
        (b'''  peer:u64 = select(b,second,third)
  saved:u64 = select(a,first,peer)
  following:u64 = select(b,third,first)''',
         b'''  fourth:u64 = const() {"value":5054720}
  members:u64 = call(base) {"function":"f99"}
  last:bool = compare.eq(id,members)
  extra:bool = compare.lt(id,members)
  source_c:u64 = select(c,third,fourth)
  peer:u64 = select(b,second,source_c)
  saved:u64 = select(a,first,peer)
  after_c:u64 = select(extra,fourth,first)
  following:u64 = select(b,third,after_c)'''),
        (b'  next:u64 = select(c,one,candidate)', b'  next:u64 = select(last,one,candidate)'),
        (b'  iteration:u64 = int.div.checked(index,give_up)',
         b'''  members_count:u64 = call(queue) {"function":"f99"}
  iteration:u64 = int.div.checked(index,members_count)'''),
        (b'  first_worker:u64 = select(b_next,first_b,first_c)',
         b'''  initial_d:u64 = const() {"value":33620992}
  new_id:u64 = const() {"value":4}
  to_d:bool = compare.eq(desired,new_id)
  start_age:u64 = select(to_d,initial_d,first_c)
  first_worker:u64 = select(b_next,first_b,start_age)'''),
        (b'  displacement:u64 = int.mul.wrap(tid,word)',
         b'''  final_id:u64 = const() {"value":4}
  tail:u64 = const() {"value":480}
  fourth_member:bool = compare.eq(tid,final_id)
  original:u64 = int.mul.wrap(tid,word)
  displacement:u64 = select(fourth_member,tail,original)'''),
    ])
    # Both new children enter through the clone site on the first dispatch.
    program = change(program, b'f70', [
        (b'  three:u64 = const() {"value":3}', b'  count_per_round:u64 = call(table) {"function":"f99"}'),
        (b'int.div.checked(next,three)', b'int.div.checked(next,count_per_round)'),
        (b'  first:bool = compare.eq(count,one)',
         b'''  two:u64 = const() {"value":2}
  four:u64 = const() {"value":4}
  c_initial:bool = compare.eq(count,one)
  d_member:bool = compare.eq(member,four)
  d_first:bool = compare.eq(count,two)
  d_initial:bool = bool.and(d_member,d_first)
  first:bool = bool.or(c_initial,d_initial)'''),
    ])
    return program + (SRC/'disk_init_thread_quad_v1.inc.hepta').read_bytes()

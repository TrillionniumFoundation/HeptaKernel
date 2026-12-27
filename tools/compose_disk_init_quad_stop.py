# SPDX-License-Identifier: GPL-2.0-only
"""Exit a four-thread group from any current member during its weighted phase."""
from pathlib import Path

from compose_disk_init_trio_timeout import change

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    program = change(program, b'f97', [
        (b'  allowed:bool = select(stop,final,within)',
         b'''  begun:bool = compare.ge(round,i)
  following:u64 = int.add.wrap(round,i)
  earlier:bool = compare.lt(following,budget)
  in_phase:bool = bool.and(begun,earlier)
  exit_allowed:bool = bool.or(final,in_phase)
  allowed:bool = select(stop,exit_allowed,within)'''),
    ])
    program = change(program, b'f78', [
        (b'  three:u64 = const() {"value":3}', b'  size:u64 = call(queue) {"function":"f99"}'),
        (b'int.div.checked(turn,three)', b'int.div.checked(turn,size)'),
        (b'compare.ge(turn,three)', b'compare.ge(turn,size)'),
        (b'  count:u64 = const() {"value":3}', b'  count:u64 = call(base) {"function":"f99"}'),
        (b'  cycle:u64 = const() {"value":7}',
         b'''  prefix_c:u64 = const() {"value":7}
  quad_span:u64 = const() {"value":8}
  has_four:bool = compare.eq(count,prefix_a)
  cycle:u64 = select(has_four,quad_span,prefix_c)'''),
        (b'  peer:u64 = select(b,prefix_a,prefix_b)',
         b'''  fourth:bool = compare.eq(id,prefix_a)
  previous:u64 = select(fourth,prefix_c,prefix_b)
  peer:u64 = select(b,prefix_a,previous)'''),
    ])
    program = change(program, b'f79', [
        (b'  closed:u64 = call(base,width,ticket,stop) {"function":"f3"}',
         b'''  slot_d:u64 = const() {"value":24}
  d:u64 = call(base,slot_d) {"function":"load64"}
  closed:u64 = call(base,width,ticket,stop) {"function":"f3"}'''),
        (b'siblings(base,ticket,actor,status,a,b,c)', b'siblings(base,ticket,actor,status,a,b,c,d)'),
        (b'first:u64,second:u64,third:u64)', b'first:u64,second:u64,third:u64,fourth:u64)'),
        (b'  all:bool = bool.and(check1,stopped_c)',
         b'''  stopped_d:bool = call(table,fourth,owner) {"function":"f101"}
  check2:bool = bool.and(stopped_c,stopped_d)
  all:bool = bool.and(check1,check2)'''),
        (b'  others:u64 = const() {"value":2}',
         b'''  members:u64 = call(root) {"function":"f99"}
  active:u64 = const() {"value":1}
  others:u64 = int.sub.wrap(members,active)'''),
    ])
    return program + (SRC/'disk_init_quad_stop_v1.inc.hepta').read_bytes()

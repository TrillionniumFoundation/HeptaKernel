# SPDX-License-Identifier: GPL-2.0-only
"""Add a fourth slice to the existing three-way PIT dispatch."""
from pathlib import Path

from compose_disk_init_trio_timeout import change

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    program = change(program, b'f97', [
        (b'  start_record:u64 = const() {"value":2496}\n  end_record:u64 = const() {"value":2560}\n', b''),
        (b'call(table,start_record,end_record) {"function":"f72"}',
         b'call(table,count,budget) {"function":"f100"}'),
    ])
    program = change(program, b'f73', [
        (b'  recognized:bool = compare.eq(kind,stamp)',
         b'''  quad:u64 = const() {"value":1364541764}
  triple:bool = compare.eq(kind,stamp)
  four_tasks:bool = compare.eq(kind,quad)
  recognized:bool = bool.or(triple,four_tasks)'''),
        (b'  end_at:u64 = const() {"value":77}',
         b'''  stop_three:u64 = const() {"value":77}
  stop_four:u64 = const() {"value":83}
  four_count:u64 = const() {"value":4}
  participants:u64 = call(tasks) {"function":"f99"}
  extended:bool = compare.eq(participants,four_count)
  end_at:u64 = select(extended,stop_four,stop_three)'''),
        (b'''  cycles:u64 = int.div.checked(used,seven)
  charged:u64 = int.mul.wrap(cycles,seven)''',
         b'''  eight:u64 = const() {"value":8}
  width:u64 = call(table) {"function":"f99"}
  extra:bool = compare.eq(width,four)
  cycle:u64 = select(extra,eight,seven)
  cycles:u64 = int.div.checked(used,cycle)
  charged:u64 = int.mul.wrap(cycles,cycle)'''),
        (b'  peer:u64 = select(second,two,three)',
         b'''  third:bool = compare.lt(inside,seven)
  last_tid:u64 = select(third,three,four)
  peer:u64 = select(second,two,last_tid)'''),
        (b'  sibling_end:u64 = select(second,six,seven)',
         b'''  outer_end:u64 = select(third,seven,eight)
  sibling_end:u64 = select(second,six,outer_end)'''),
        (b'int.mul.wrap(complete,three)', b'int.mul.wrap(complete,width)'),
        (b'  ticket:u64 = call(table,turn,budget) {"function":"f67"}',
         b'''  is_exit:bool = compare.ne(none,none)
  ticket:u64 = call(table,turn,budget,is_exit) {"function":"f97"}'''),
    ])
    program = change(program, b'f75', [
        (b'  three:u64 = const() {"value":3}', b'  width:u64 = call(base) {"function":"f99"}'),
        (b'int.div.checked(following,three)', b'int.div.checked(following,width)'),
    ])
    return program + (SRC/'disk_init_quad_quantum_v1.inc.hepta').read_bytes()

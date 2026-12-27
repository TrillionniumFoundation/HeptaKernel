# SPDX-License-Identifier: GPL-2.0-only
"""Queue two waits and allow bounded FIFO wake in the four-member user group."""
from pathlib import Path

from compose_disk_init_trio_timeout import change

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    program = change(program, b'f65', [
        (b'call(tasks,turn,total,end_all) {"function":"f97"}',
         b'call(tasks,turn,total,end_all,reading) {"function":"f103"}'),
        (b'call(word_frame,word_input) {"function":"f91"}',
         b'call(word_frame,word_input) {"function":"f106"}'),
    ])
    # Share the complete frame checker with the three-member path. Only the
    # expected operation and iteration differ in this four-task workload.
    program = change(program, b'f82', [
        (b'  tag_base:u64 = const() {"value":256}\n', b''),
        (b'''  tag:u64 = int.add.wrap(tag_base,id)
  sp:u64 = call(id) {"function":"f68"}
''', b''),
        (b'  op:u64 = select(parent,wait_op,wake_op)',
         b'''  op:u64 = select(parent,wait_op,wake_op)
  checked:bool = call(frame,goal,id,sample,sys,timeout,op,iter) {"function":"f104"}
  ret(checked)
end
fn f104(frame:u64,goal:u64,id:u64,sample:u64,sys:u64,timeout:u64,op:u64,iter:u64) -> (bool) effects(privilege,atomic,read,write,trap) entry(start)
block start(frame:u64,goal:u64,id:u64,sample:u64,sys:u64,timeout:u64,op:u64,iter:u64)
  zero:u64 = const() {"value":0}
  tag_base:u64 = const() {"value":256}
  tag:u64 = int.add.wrap(tag_base,id)
  sp:u64 = call(id) {"function":"f68"}'''),
    ])
    program = change(program, b'f97', [
        (b'  start_end:u64 = const() {"value":2744}\n  extent:u64 = const() {"value":2816}\n', b''),
        (b'call(table,start_end,extent) {"function":"f72"}',
         b'call(table,count,budget) {"function":"f102"}'),
        (b'  entry:u64 = select(held,ticket,free)',
         b'''  normal:u64 = select(held,ticket,free)
  entry:u64 = call(rows,id,normal) {"function":"f105"}'''),
    ])
    # The two saved wait frames are restored once each before normal yields.
    program = change(program, b'f86', [
        (b'  branch resume wake(frame,base,turn,id) regular(frame,base,turn,id)',
         b'''  branch resume wake(frame,base,turn,id) lookup(frame,base,turn,id)
block lookup(view:u64,rows:u64,index:u64,member:u64)
  phase_at:u64 = const() {"value":2744}
  four:u64 = const() {"value":4}
  seven:u64 = const() {"value":7}
  eight:u64 = const() {"value":8}
  count:u64 = call(rows) {"function":"f99"}
  quad:bool = compare.eq(count,four)
  begin:bool = compare.ge(index,seven)
  end_slot:bool = compare.le(index,eight)
  possible:bool = bool.and(begin,end_slot)
  candidate:bool = bool.and(quad,possible)
  branch candidate recorded(view,rows,index,member,phase_at,four) regular(view,rows,index,member)
block recorded(input:u64,pool:u64,sequence:u64,selected_id:u64,place:u64,done:u64)
  phase:u64 = call(pool,place) {"function":"load64"}
  resolved:bool = compare.eq(phase,done)
  branch resolved restored(input,selected_id) regular(input,pool,sequence,selected_id)
block restored(saved_frame:u64,tid_to_resume:u64)
  complete:bool = call(saved_frame,tid_to_resume) {"function":"f110"}
  ret(complete)'''),
    ])
    return program + (SRC/'disk_init_quad_futex_v1.inc.hepta').read_bytes()

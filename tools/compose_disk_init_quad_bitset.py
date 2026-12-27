# SPDX-License-Identifier: GPL-2.0-only
"""Apply private futex bitset matching to the four-member process."""
from pathlib import Path

from compose_disk_init_trio_timeout import change

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    # Word 107 distinguishes timed waits from requests with private masks.
    # f120 reconstructs the two wake counts and current pending bits.
    program = change(program, b'f114', [
        (b'  blank:bool = call(rows,lo,hi) {"function":"f72"}',
         b'''  masked:bool = call(rows) {"function":"f123"}
  branch masked replay(rows) ordinary(rows,lo,hi)
block replay(queue_data:u64)
  checked:bool = call(queue_data) {"function":"f120"}
  ret(checked)
block ordinary(view:u64,low:u64,high_limit:u64)
  blank:bool = call(view,low,high_limit) {"function":"f72"}'''),
    ])
    program = change(program, b'f102', [
        (b'  stored_2:bool = bool.and(last_key_ok,last_result_ok)\n  stored_3:bool = bool.and(waiting_ok,sample_ok)',
         b'''  bitset:bool = call(table) {"function":"f123"}
  wake_values:bool = bool.and(valid_result,last_result_ok)
  ordinary:bool = bool.and(wake_values,waiting_ok)
  proof:bool = bool.or(bitset,ordinary)
  stored_2:bool = bool.and(last_key_ok,sample_ok)
  stored_3:bool = bool.and(placed,proof)'''),
        (b'  timeline:bool = bool.and(placed,valid_result)\n  ready:bool = bool.and(extent,timeline)\n  legal:bool = bool.and(ready,stored)',
         b'  legal:bool = bool.and(extent,stored)'),
    ])
    program = change(program, b'f111', [
        (b'  untimed:bool = compare.eq(first,zero)',
         b'''  word_at:u64 = const() {"value":864}
  mask:u64 = call(table,word_at) {"function":"load64"}
  immediate:bool = compare.eq(first,zero)
  regular:bool = compare.eq(mask,zero)
  untimed:bool = bool.and(immediate,regular)'''),
    ])
    program = change(program, b'f106', [
        (b'  op:u64 = select(waiting,wait_op,wake_op)',
         b'''  wait_set:u64 = const() {"value":137}
  wake_set:u64 = const() {"value":138}
  operation_at:u64 = const() {"value":80}
  input_at:u64 = const() {"value":48}
  command:u64 = call(fp,operation_at) {"function":"load64"}
  offered:u64 = call(fp,input_at) {"function":"load64"}
  expected:u64 = select(waiting,wait_set,wake_set)
  masked:bool = compare.eq(command,expected)
  established:bool = call(table) {"function":"f123"}
  leading:bool = compare.eq(id,one)
  first_set:bool = bool.and(leading,masked)
  set_mode:bool = bool.or(first_set,established)
  conventional:u64 = select(waiting,wait_op,wake_op)
  op:u64 = select(set_mode,expected,conventional)
  in_range:bool = compare.le(offered,max_word)
  no_time:bool = compare.eq(pointer,zero)
  set_ok:bool = bool.and(no_time,in_range)
  true_value:bool = compare.eq(zero,zero)
  supported:bool = select(set_mode,set_ok,true_value)
  expected_r9:u64 = select(set_mode,offered,two)
  word_mask:u64 = select(set_mode,offered,zero)
  missing:bool = compare.eq(word_mask,zero)
  invalid_mask:bool = bool.and(set_mode,missing)'''),
        (b'call(fp,three,id,argument,futex,pointer,op,two)',
         b'call(fp,three,id,argument,futex,pointer,op,expected_r9)'),
        (b'  checked:bool = bool.and(valid,args)',
         b'''  operands:bool = bool.and(valid,args)
  checked:bool = bool.and(operands,supported)'''),
        (b'  branch ok choose(fp,table,turn,owner,id,argument,waiting,match) fail()',
         b'''  branch ok choose(fp,table,turn,owner,id,argument,waiting,match,word_mask,invalid_mask) fail()'''),
        (b'''sleep:bool,equal:bool)
  branch sleep compare(source,rows,index,key,actor,equal) notify(source,rows,key,actor,capacity)''',
         b'''sleep:bool,equal:bool,selector:u64,invalid:bool)
  branch invalid empty_mask(source) ready_op(source,rows,index,key,actor,capacity,sleep,equal,selector)
block empty_mask(refused:u64)
  errno_at:u64 = const() {"value":112}
  bad:u64 = const() {"value":18446744073709551594}
  serviced:u64 = const() {"value":0}
  _ = call(refused,errno_at,bad) {"function":"store64"}
  ret(serviced)
block ready_op(user:u64,team:u64,n:u64,k:u64,wait_actor:u64,cap:u64,parked:bool,matched:bool,mask:u64)
  branch parked compare(user,team,n,k,wait_actor,matched,mask) signal(user,team,k,wait_actor,cap,mask)
block signal(p:u64,q:u64,current:u64,caller_id:u64,how_many:u64,request:u64)
  empty:u64 = const() {"value":0}
  bits:bool = compare.ne(request,empty)
  branch bits selected(p,q,current,caller_id,how_many,request) notify(p,q,current,caller_id,how_many)
block selected(data_in:u64,list:u64,gate:u64,who_woke:u64,quota:u64,filter:u64)
  matches:u64 = call(data_in,list,gate,who_woke,quota,filter) {"function":"f119"}
  ret(matches)'''),
        (b'member:u64,same:bool)', b'member:u64,same:bool,wait_mask:u64)'),
        (b'park(view,tasks,count,token,member)', b'park(view,tasks,count,token,member,wait_mask)'),
        (b'block park(raw:u64,pool:u64,t:u64,stamp:u64,tid:u64)',
         b'block park(raw:u64,pool:u64,t:u64,stamp:u64,tid:u64,wait_bits:u64)'),
        (b'  ret(suspended)', b'''  outcome:u64 = call(pool,tid,wait_bits,suspended) {"function":"f122"}
  ret(outcome)'''),
    ])
    program = change(program, b'f110', [
        (b'  valid:bool = call(frame,total,id,sample,value,pointer,op,count) {"function":"f104"}',
         b'''  a_at:u64 = const() {"value":864}
  b_at:u64 = const() {"value":872}
  wait_set:u64 = const() {"value":137}
  mask_at:u64 = select(worker,b_at,a_at)
  saved:u64 = call(tasks,mask_at) {"function":"load64"}
  bitset:bool = call(tasks) {"function":"f123"}
  command:u64 = select(bitset,wait_set,op)
  r9:u64 = select(bitset,saved,count)
  valid:bool = call(frame,total,id,sample,value,pointer,command,r9) {"function":"f104"}'''),
    ])
    return program + (SRC/'disk_init_quad_bitset_v1.inc.hepta').read_bytes()

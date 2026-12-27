# SPDX-License-Identifier: GPL-2.0-only
"""Compose private waits on the final pass of the three-thread process."""
from pathlib import Path

from compose_disk_init_child_join import once

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    program = once(program,
                   b'  branch trio check(fp,nr,reply,pc,create,lookup,individual,group) prior(fp,size,nr,reply)',
                   b'''  branch trio member_call(fp,nr,reply,pc,create,lookup,individual,group,yield) prior(fp,size,nr,reply)
block member_call(uc_frame:u64,uc_nr:u64,uc_status:u64,uc_ip:u64,uc_new:bool,uc_tid:bool,uc_exit:bool,uc_group:bool,uc_yield:bool)
  wait_number:u64 = const() {"value":202}
  is_futex:bool = compare.eq(uc_nr,wait_number)
  at_futex:bool = bool.and(uc_yield,is_futex)
  branch at_futex wait_word(uc_frame,uc_status) check(uc_frame,uc_nr,uc_status,uc_ip,uc_new,uc_tid,uc_exit,uc_group)
block wait_word(word_frame:u64,word_input:u64)
  wait_reply:u64 = call(word_frame,word_input) {"function":"f81"}
  ret(wait_reply)''')
    signature = b'fn f67(base:u64,turn:u64,total:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)'
    program = once(program, signature+b'\nblock start(base:u64,turn:u64,total:u64)',
                   signature+b'''
block start(base:u64,turn:u64,total:u64)
  z:u64 = const() {"value":0}
  no_wait:bool = compare.ne(z,z)
  held:u64 = call(base,turn,total,no_wait) {"function":"f84"}
  ret(held)
end
fn f84(base:u64,turn:u64,total:u64,parked:bool) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)
block start(base:u64,turn:u64,total:u64,parked:bool)''')
    program = once(program, b'  row_a:u64 = select(a,a_held,a_word)',
                   b'''  normal_a:u64 = select(a,a_held,a_word)
  parent_waiting:u64 = bit.or(a_word,one)
  row_a:u64 = select(parked,parent_waiting,normal_a)''')
    program = once(program, b'  spare:bool = call(base,last_start,end_at) {"function":"f72"}',
                   b'  spare:bool = call(base,turn,total) {"function":"f85"}')
    program = once(program, b'  fallback:bool = call(raw,rows,index,member) {"function":"f70"}',
                   b'  fallback:bool = call(raw,rows,index,member) {"function":"f86"}')
    return program + (SRC/'disk_init_trio_futex_v1.inc.hepta').read_bytes()

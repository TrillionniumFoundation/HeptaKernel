# SPDX-License-Identifier: GPL-2.0-only
"""Retire a group from the first worker while the parent is waiting."""
from pathlib import Path

from compose_disk_init_trio_timeout import change

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    # Normal calls and unparked exits retain the existing owner lookup.
    program = change(program, b'f65', [
        (b'call(tasks,turn,total) {"function":"f67"}',
         b'call(tasks,turn,total,end_all) {"function":"f96"}'),
    ])
    # The final pass starts with a wait by the leader. The first worker
    # has not performed a new gettid or consumed an additional time slice.
    program = change(program, b'f78', [
        (b'  open:bool = bool.and(warmed,middle)',
         b'''  empty:u64 = const() {"value":0}
  parent_row:u64 = call(queue,empty) {"function":"load64"}
  state:u64 = bit.and(parent_row,one)
  asleep:bool = compare.eq(state,one)
  allowed:bool = bool.or(middle,asleep)
  open:bool = bool.and(warmed,allowed)'''),
        (b'  missing:u64 = select(a,z,peer)',
         b'''  last:u64 = int.add.wrap(round,i)
  paused:bool = compare.eq(last,total)
  beginning:bool = bool.or(a,paused)
  missing:u64 = select(beginning,z,peer)'''),
        (b'  observations:u64 = int.add.wrap(elapsed,pairs)',
         b'''  accepted_at:u64 = const() {"value":880}
  accepted_tick:u64 = call(base,accepted_at) {"function":"load64"}
  timed:bool = compare.ne(accepted_tick,z)
  waiting_timer:bool = bool.and(paused,timed)
  baseline:u64 = int.add.wrap(elapsed,pairs)
  observations:u64 = select(waiting_timer,accepted_tick,baseline)'''),
        (b'  queries:u64 = int.add.wrap(index,i)',
         b'''  normal_queries:u64 = int.add.wrap(index,i)
  queries:u64 = select(paused,index,normal_queries)'''),
        (b'  owner_key_ok:bool = compare.eq(owner_key,ticket)',
         b'''  prior_at:u64 = const() {"value":2520}
  prior_key:u64 = call(base,prior_at) {"function":"load64"}
  expected_key:u64 = select(paused,prior_key,ticket)
  owner_key_ok:bool = compare.eq(owner_key,expected_key)'''),
    ])
    # Keep the original waiting ticket in the audit words. The single
    # compare-and-exchange clears WAIT and marks the sibling terminal.
    program = change(program, b'f80', [
        (b'  next:u64 = bit.or(ready,stop)',
         b'''  keep:u64 = const() {"value":18446744073709551614}
  detached:u64 = bit.and(ready,keep)
  next:u64 = bit.or(detached,stop)'''),
    ])
    program = change(program, b'f79', [
        (b'  _ = call(root,value_at,value) {"function":"store64"}',
         b'''  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  cancelled:u64 = const() {"value":3}
  result_at:u64 = const() {"value":888}
  mask:u64 = bit.and(prior_a,one)
  waiting:bool = compare.eq(mask,one)
  resolution:u64 = select(waiting,cancelled,zero)
  _ = call(root,result_at,resolution) {"function":"store64"}
  _ = call(root,value_at,value) {"function":"store64"}'''),
    ])
    return program + (SRC/'disk_init_trio_cancel_v1.inc.hepta').read_bytes()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the pinned wait image with bounded two-slot generation arithmetic."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compose_disk_init_timed_pair import once

SERIES = Path(__file__).resolve().parents[1]/'src/disk_init_poll_series_v1.inc.hepta'


def compose(previous, series):
    program = previous
    # Each full round advances both slots. The second half-round hands
    # control back to A with one more generation than B.
    first = program.index(b'fn f24(')
    end = program.index(b'fn f25(', first)
    program = program[:first]+program[end:]+series
    program = once(program, b'  last:u64 = select(exiting,two,one)\n',
                   b'''  upper:u64 = call(fp,q,previous) {"function":"f36"}
  last:u64 = select(exiting,upper,one)
''')
    program = once(program, b'''  second:bool = compare.eq(count,one)
  expected:u64 = select(second,a,b)
''', b'''  distance:u64 = const() {"value":24}
  side:u64 = bit.and(count,one)
  previous:u64 = int.shr.checked(count,one)
  delta:u64 = int.shl.checked(previous,distance)
  second:bool = compare.eq(side,one)
  first_ticket:u64 = select(second,a,b)
  expected:u64 = int.add.wrap(first_ticket,delta)
''')
    program = once(program, b'  next_b:u64 = const() {"value":184615424}\n',
                   b'''  spacing:u64 = const() {"value":256}
  next_b:u64 = int.add.wrap(owner,spacing)
''')
    program = once(program, b'  ticket:u64 = call(base,zero,zero) {"function":"f24"}',
                   b'  ticket:u64 = call(base,turn,zero) {"function":"f24"}')
    program = once(program, b'''  c:bool = compare.eq(used,zero)
  d:bool = compare.eq(turn,zero)
''', b'''  c:bool = call(fp,base,turn,used,delay) {"function":"f35"}
  d:bool = compare.ne(ticket,zero)
''')
    program = once(program, b'  changed:u64 = call(fp,queue,none,key,two) {"function":"f25"}',
                   b'''  round_at:u64 = const() {"value":2240}
  current_round:u64 = call(queue,round_at) {"function":"load64"}
  changed:u64 = call(fp,queue,current_round,key,two) {"function":"f25"}''')
    program = once(program, b'  _ = call(rows,ms_at,n) {"function":"store64"}',
                   b'''  _ = call(rows,ms_at,n) {"function":"store64"}
  final_at:u64 = const() {"value":888}
  budget_at:u64 = const() {"value":2288}
  saved_count_at:u64 = const() {"value":536}
  saved_count:u64 = call(rows,saved_count_at) {"function":"load64"}
  original_budget:u64 = call(rows,budget_at) {"function":"load64"}
  unissued:bool = compare.eq(original_budget,nil)
  budget:u64 = select(unissued,saved_count,original_budget)
  _ = call(rows,budget_at,budget) {"function":"store64"}
  _ = call(rows,final_at,nil) {"function":"store64"}''')

    # The timer path checks the currently parked ticket rather than the
    # original first-yield receipt used for independent thread teardown.
    check = program[program.index(b'fn f30('):program.index(b'fn f31(')]
    check = once(check, b'fn f30(', b'fn f37(')
    check = once(check, b'  first:u64 = const() {"value":167837952}\n',
                 b'''  adjustment:u64 = const() {"value":65535}
''')
    check = once(check, b'  key:u64 = call(queue,receipt_at) {"function":"load64"}',
                 b'''  parked:u64 = call(queue,z) {"function":"load64"}
  first:u64 = int.add.wrap(parked,adjustment)
  key:u64 = call(queue,receipt_at) {"function":"load64"}''')
    program = once(program, b'call(base) {"function":"f30"}\n  resume_ok:',
                   b'call(base) {"function":"f37"}\n  resume_ok:')
    program = once(program, b'''  d:bool = compare.eq(step,i)
  e:bool = compare.eq(left,sleeping)
  f:bool = compare.eq(right,owned)
''', b'''  bound:u64 = const() {"value":64}
  shift:u64 = const() {"value":24}
  small:bool = compare.lt(step,bound)
  bit:u64 = bit.and(step,i)
  active:bool = compare.eq(bit,i)
  d:bool = bool.and(small,active)
  previous:u64 = int.shr.checked(step,i)
  advance:u64 = int.shl.checked(previous,shift)
  task_a:u64 = int.add.wrap(sleeping,advance)
  task_b:u64 = int.add.wrap(owned,advance)
  e:bool = compare.eq(left,task_a)
  f:bool = compare.eq(right,task_b)
''')
    program = once(program, b'  result:u64 = call(packet,rows,next,owner,next) {"function":"f25"}',
                   b'''  current_at:u64 = const() {"value":2240}
  current_turn:u64 = call(rows,current_at) {"function":"load64"}
  result:u64 = call(packet,rows,current_turn,owner,next) {"function":"f25"}''')
    program = once(program, b'  resume_ok:bool = bool.and(saved,pair)\n',
                   b'''  counters:bool = call(base,step) {"function":"f39"}
  saved_correct:bool = bool.and(saved,counters)
  resume_ok:bool = bool.and(saved_correct,pair)
''')
    return program+check

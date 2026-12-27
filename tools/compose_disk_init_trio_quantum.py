# SPDX-License-Identifier: GPL-2.0-only
"""Extend the trio scheduler with weighted timer slices in the middle rounds."""
from pathlib import Path

from compose_disk_init_child_join import once

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    # Keep the original waiting and clone-series callbacks on their direct path.
    program = once(program,
                   b'  branch prior_path regular(frame,state,ticks) keyed(frame,state,ticks,queue,start_tick,winner,futex,armed,z)',
                   b'''  branch prior_path choose_phase(frame,state,ticks,legacy) keyed(frame,state,ticks,queue,start_tick,winner,futex,armed,z)
block choose_phase(first_frame:u64,first_state:u64,first_ticks:u64,prior_phase:bool)
  branch prior_phase regular(first_frame,first_state,first_ticks) quantum(first_frame,first_state,first_ticks)
block quantum(user_frame:u64,clock_view:u64,old_ticks:u64)
  answer_quantum:u64 = call(user_frame,clock_view,old_ticks) {"function":"f73"}
  ret(answer_quantum)''')
    # One receipt in the old zero tail. Preserve all other reserved words.
    program = once(program, b'  reserved:bool = call(base,tail,end_at) {"function":"f72"}',
                   b'''  first_end:u64 = const() {"value":2504}
  last_start:u64 = const() {"value":2512}
  unused:bool = call(base,tail,first_end) {"function":"f72"}
  spare:bool = call(base,last_start,end_at) {"function":"f72"}
  receipt:bool = call(base,turn,total) {"function":"f77"}
  free_tail:bool = bool.and(unused,spare)
  reserved:bool = bool.and(free_tail,receipt)''')
    program = once(program, b'call(restore,base,turn,next) {"function":"f70"}',
                   b'call(restore,base,turn,next) {"function":"f75"}')
    # The saved syscall continuations and preempted loops use distinct PCs.
    program = once(program, b'  _ = call(raw,marker_at,i) {"function":"store64"}',
                   b'''  spin_start:u64 = const() {"value":1073743744}
  rip_at:u64 = const() {"value":120}
  resumed:u64 = const() {"value":2}
  pc:u64 = call(raw,rip_at) {"function":"load64"}
  spinning:bool = compare.ge(pc,spin_start)
  value:u64 = select(spinning,resumed,i)
  _ = call(raw,marker_at,value) {"function":"store64"}''')
    return program + (SRC/'disk_init_trio_quantum_v1.inc.hepta').read_bytes()

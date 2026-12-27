# SPDX-License-Identifier: GPL-2.0-only
"""Handle an exit_group request by one of three live trio members."""
from pathlib import Path

from compose_disk_init_child_join import once

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    # This site has checked the frame, group syscall, table and active generation.
    program = once(program,
                   b'  branch accepted perform(view,table,index,token,owner,id,read,retire,shutdown) fail()',
                   b'''  slot_limit:u64 = int.mul.wrap(groups,n)
  live_group:bool = compare.lt(index,slot_limit)
  stop_now:bool = bool.and(shutdown,live_group)
  branch stop_now cancel(view,table,index,groups,token,owner) normal(view,table,index,token,owner,id,read,retire,shutdown,accepted)
block cancel(stop_frame:u64,stop_table:u64,stop_at:u64,stop_goal:u64,stop_token:u64,stop_key:u64)
  stopped:u64 = call(stop_frame,stop_table,stop_at,stop_goal,stop_token,stop_key) {"function":"f78"}
  ret(stopped)
block normal(cont_frame:u64,cont_table:u64,cont_index:u64,cont_token:u64,cont_key:u64,cont_id:u64,cont_read:bool,cont_exit:bool,cont_finish:bool,cont_ok:bool)
  branch cont_ok perform(cont_frame,cont_table,cont_index,cont_token,cont_key,cont_id,cont_read,cont_exit,cont_finish) fail()''')
    return program + (SRC/'disk_init_group_stop_v1.inc.hepta').read_bytes()

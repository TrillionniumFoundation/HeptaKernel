#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the normal wait owner's read-only observation extension.

This is a new deterministic source author. No historical terminal/wait author
was recovered. The complete released four-export HIA source is embedded below
and checked by its original SHA256 before applying the small named changes.
This script renders source only; it never imports project modules or invokes
a compiler, HIA entry, host campaign, Linux reference, or guest.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Wait observation source author requires assertions enabled")

BASELINE_GIT_BLOB = "4e3b888353dc359f717af19304c7177f189d80a3"
BASELINE_SHA256 = "04ad76ec065938789e4a57807cb30103e8e941d71ba31ab42022610dae3c6669"
SOURCE_SHA256 = "324dac6112cd2663664f009e821ac5b874db9b4283a807c8f185a32d5d02ba3c"
BASELINE_FUNCTIONS = tuple(["native_task_normal_terminal_publish","native_task_wait_plan","native_task_wait_plan_validate","native_task_wait_consume","tw_publish_check","tw_wait_check","tw_wait_class","tw_plan_check","tw_plan_matches","tw_consume_check","tw_plan_write","tw_ledger_valid","tw_zero","tw_read","tw_mut_word","tw_write","tw_copy","tw_equal"])
EXPECTED_FUNCTIONS = BASELINE_FUNCTIONS + ("native_task_wait_observe", "tw_wait_common_check")
OLD_EXPORTS = "exports(native_task_normal_terminal_publish,native_task_wait_plan,native_task_wait_plan_validate,native_task_wait_consume)"
NEW_EXPORTS = "exports(native_task_normal_terminal_publish,native_task_wait_plan,native_task_wait_plan_validate,native_task_wait_consume,native_task_wait_observe)"

BASELINE_HIA = r"""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_task_normal_terminal_publish,native_task_wait_plan,native_task_wait_plan_validate,native_task_wait_consume)
fn native_task_normal_terminal_publish(start_q:readbuf,start_ledger:mutbuf,start_reply:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_q:readbuf,start_ledger:mutbuf,start_reply:mutbuf)
  v1:usize = buffer.len(start_q)
  v2:usize = const() {"value":64}
  v3:bool = compare.eq(v1,v2)
  v4:usize = buffer.len(start_ledger)
  v5:usize = const() {"value":128}
  v6:bool = compare.eq(v4,v5)
  v7:usize = buffer.len(start_reply)
  v8:usize = const() {"value":32}
  v9:bool = compare.eq(v7,v8)
  v10:bool = const() {"value":true}
  v11:bool = bool.and(v10,v3)
  v12:bool = bool.and(v11,v6)
  v13:bool = bool.and(v12,v9)
  branch v13 check(start_q,start_ledger,start_reply) shape()
block check(check_q:readbuf,check_ledger:mutbuf,check_reply:mutbuf)
  v14:readbuf = borrow.read(check_ledger)
  v15:u64 = call(check_q,v14) {"function":"tw_publish_check"}
  _ = loan.end(v14)
  v16:u64 = const() {"value":0}
  v17:bool = compare.eq(v15,v16)
  branch v17 publish(check_q,check_ledger,check_reply) refused(v15)
block publish(publish_q:readbuf,publish_ledger:mutbuf,publish_reply:mutbuf)
  v18:u64 = const() {"value":56}
  v19:u64 = call(publish_q,v18) {"function":"tw_read"}
  v20:u64 = const() {"value":255}
  v21:u64 = bit.and(v19,v20)
  v22:u64 = const() {"value":8}
  v23:u64 = int.shl.checked(v21,v22)
  v24:u64 = const() {"value":16}
  v25:u64 = call(publish_ledger,v24) {"function":"tw_mut_word"}
  v26:u64 = const() {"value":1}
  v27:u64 = int.add.wrap(v25,v26)
  v28:u64 = const() {"value":8}
  v29:u64 = call(publish_q,v28) {"function":"tw_read"}
  v30:u64 = const() {"value":48}
  v31:u64 = call(publish_ledger,v30) {"function":"tw_mut_word"}
  v32:u64 = const() {"value":88}
  v33:u32 = call(publish_ledger,v32,v23) {"function":"tw_write"}
  v34:u64 = const() {"value":96}
  v35:u32 = call(publish_ledger,v34,v27) {"function":"tw_write"}
  v36:u64 = const() {"value":0}
  v37:u64 = const() {"value":104}
  v38:u32 = call(publish_ledger,v37,v36) {"function":"tw_write"}
  v39:u64 = const() {"value":120}
  v40:u32 = call(publish_ledger,v39,v29) {"function":"tw_write"}
  v41:u64 = const() {"value":2}
  v42:u64 = const() {"value":80}
  v43:u32 = call(publish_ledger,v42,v41) {"function":"tw_write"}
  v44:u64 = const() {"value":16}
  v45:u32 = call(publish_ledger,v44,v27) {"function":"tw_write"}
  v46:u64 = const() {"value":0}
  v47:u32 = call(publish_reply,v46,v31) {"function":"tw_write"}
  v48:u64 = const() {"value":8}
  v49:u32 = call(publish_reply,v48,v23) {"function":"tw_write"}
  v50:u64 = const() {"value":16}
  v51:u32 = call(publish_reply,v50,v27) {"function":"tw_write"}
  v52:u64 = const() {"value":24}
  v53:u32 = call(publish_reply,v52,v29) {"function":"tw_write"}
  v54:u64 = const() {"value":0}
  ret(v54)
block refused(refused_status:u64)
  ret(refused_status)
block shape()
  v55:u64 = const() {"value":18446744073709551594}
  ret(v55)
end
fn native_task_wait_plan(start_q:readbuf,start_ledger:readbuf,start_plan:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf,start_plan:mutbuf)
  v1:usize = buffer.len(start_q)
  v2:usize = const() {"value":64}
  v3:bool = compare.eq(v1,v2)
  v4:usize = buffer.len(start_ledger)
  v5:usize = const() {"value":128}
  v6:bool = compare.eq(v4,v5)
  v7:usize = buffer.len(start_plan)
  v8:usize = const() {"value":288}
  v9:bool = compare.eq(v7,v8)
  v10:bool = const() {"value":true}
  v11:bool = bool.and(v10,v3)
  v12:bool = bool.and(v11,v6)
  v13:bool = bool.and(v12,v9)
  branch v13 check(start_q,start_ledger,start_plan) shape()
block check(check_q:readbuf,check_ledger:readbuf,check_plan:mutbuf)
  v14:u64 = call(check_q,check_ledger) {"function":"tw_wait_check"}
  v15:u64 = const() {"value":0}
  v16:bool = compare.eq(v14,v15)
  branch v16 plan(check_q,check_ledger,check_plan) refused(v14)
block plan(plan_q:readbuf,plan_ledger:readbuf,plan_plan:mutbuf)
  v17:u64 = call(plan_q,plan_ledger,plan_plan) {"function":"tw_plan_write"}
  ret(v17)
block refused(refused_status:u64)
  ret(refused_status)
block shape()
  v18:u64 = const() {"value":18446744073709551594}
  ret(v18)
end
fn native_task_wait_plan_validate(start_q:readbuf,start_ledger:readbuf,start_plan:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf,start_plan:readbuf)
  v1:usize = buffer.len(start_q)
  v2:usize = const() {"value":64}
  v3:bool = compare.eq(v1,v2)
  v4:usize = buffer.len(start_ledger)
  v5:usize = const() {"value":128}
  v6:bool = compare.eq(v4,v5)
  v7:usize = buffer.len(start_plan)
  v8:usize = const() {"value":288}
  v9:bool = compare.eq(v7,v8)
  v10:bool = const() {"value":true}
  v11:bool = bool.and(v10,v3)
  v12:bool = bool.and(v11,v6)
  v13:bool = bool.and(v12,v9)
  branch v13 check(start_q,start_ledger,start_plan) shape()
block check(check_q:readbuf,check_ledger:readbuf,check_plan:readbuf)
  v14:u64 = call(check_q,check_ledger,check_plan) {"function":"tw_plan_check"}
  ret(v14)
block shape()
  v15:u64 = const() {"value":18446744073709551594}
  ret(v15)
end
fn native_task_wait_consume(start_plan:readbuf,start_ledger:mutbuf,start_reply:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_plan:readbuf,start_ledger:mutbuf,start_reply:mutbuf)
  v1:usize = buffer.len(start_plan)
  v2:usize = const() {"value":288}
  v3:bool = compare.eq(v1,v2)
  v4:usize = buffer.len(start_ledger)
  v5:usize = const() {"value":128}
  v6:bool = compare.eq(v4,v5)
  v7:usize = buffer.len(start_reply)
  v8:usize = const() {"value":32}
  v9:bool = compare.eq(v7,v8)
  v10:bool = const() {"value":true}
  v11:bool = bool.and(v10,v3)
  v12:bool = bool.and(v11,v6)
  v13:bool = bool.and(v12,v9)
  branch v13 check(start_plan,start_ledger,start_reply) shape()
block check(check_plan:readbuf,check_ledger:mutbuf,check_reply:mutbuf)
  v14:readbuf = borrow.read(check_ledger)
  v15:u64 = call(check_plan,v14) {"function":"tw_consume_check"}
  _ = loan.end(v14)
  v16:u64 = const() {"value":0}
  v17:bool = compare.eq(v15,v16)
  branch v17 event(check_plan,check_ledger,check_reply) refused(v15)
block event(event_plan:readbuf,event_ledger:mutbuf,event_reply:mutbuf)
  v18:u64 = const() {"value":40}
  v19:u64 = call(event_plan,v18) {"function":"tw_read"}
  v20:u64 = const() {"value":3}
  v21:bool = compare.eq(v19,v20)
  branch v21 consume(event_plan,event_ledger,event_reply) reply(event_plan,event_reply)
block consume(consume_plan:readbuf,consume_ledger:mutbuf,consume_reply:mutbuf)
  v22:u64 = const() {"value":16}
  v23:u64 = call(consume_ledger,v22) {"function":"tw_mut_word"}
  v24:u64 = const() {"value":1}
  v25:u64 = int.add.wrap(v23,v24)
  v26:u64 = const() {"value":104}
  v27:u32 = call(consume_ledger,v26,v25) {"function":"tw_write"}
  v28:u64 = const() {"value":3}
  v29:u64 = const() {"value":80}
  v30:u32 = call(consume_ledger,v29,v28) {"function":"tw_write"}
  v31:u64 = const() {"value":16}
  v32:u32 = call(consume_ledger,v31,v25) {"function":"tw_write"}
  jump reply(consume_plan,consume_reply)
block reply(reply_plan:readbuf,reply_reply:mutbuf)
  v33:u64 = const() {"value":40}
  v34:u64 = call(reply_plan,v33) {"function":"tw_read"}
  v35:u64 = const() {"value":0}
  v36:u32 = call(reply_reply,v35,v34) {"function":"tw_write"}
  v37:u64 = const() {"value":48}
  v38:u64 = call(reply_plan,v37) {"function":"tw_read"}
  v39:u64 = const() {"value":8}
  v40:u32 = call(reply_reply,v39,v38) {"function":"tw_write"}
  v41:u64 = const() {"value":56}
  v42:u64 = call(reply_plan,v41) {"function":"tw_read"}
  v43:u64 = const() {"value":16}
  v44:u32 = call(reply_reply,v43,v42) {"function":"tw_write"}
  v45:u64 = const() {"value":272}
  v46:u64 = call(reply_plan,v45) {"function":"tw_read"}
  v47:u64 = const() {"value":24}
  v48:u32 = call(reply_reply,v47,v46) {"function":"tw_write"}
  v49:u64 = const() {"value":0}
  ret(v49)
block refused(refused_status:u64)
  ret(refused_status)
block shape()
  v50:u64 = const() {"value":18446744073709551594}
  ret(v50)
end
fn tw_publish_check(start_q:readbuf,start_ledger:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf)
  v1:u64 = const() {"value":0}
  v2:u64 = call(start_q,v1) {"function":"tw_read"}
  v3:u64 = const() {"value":1}
  v4:bool = compare.eq(v2,v3)
  branch v4 kind(start_q,start_ledger) format()
block kind(kind_q:readbuf,kind_ledger:readbuf)
  v5:u64 = const() {"value":8}
  v6:u64 = call(kind_q,v5) {"function":"tw_read"}
  v7:u64 = const() {"value":60}
  v8:bool = compare.eq(v6,v7)
  v9:u64 = const() {"value":231}
  v10:bool = compare.eq(v6,v9)
  v11:bool = bool.or(v8,v10)
  branch v11 canonical(kind_q,kind_ledger) unsupported()
block canonical(canonical_q:readbuf,canonical_ledger:readbuf)
  v12:bool = call(canonical_ledger) {"function":"tw_ledger_valid"}
  branch v12 handles(canonical_q,canonical_ledger) bad_ledger()
block handles(handles_q:readbuf,handles_ledger:readbuf)
  v13:u64 = const() {"value":16}
  v14:u64 = call(handles_q,v13) {"function":"tw_read"}
  v15:u64 = const() {"value":16}
  v16:u64 = call(handles_ledger,v15) {"function":"tw_read"}
  v17:bool = compare.eq(v14,v16)
  v18:u64 = const() {"value":24}
  v19:u64 = call(handles_q,v18) {"function":"tw_read"}
  v20:u64 = const() {"value":48}
  v21:u64 = call(handles_ledger,v20) {"function":"tw_read"}
  v22:bool = compare.eq(v19,v21)
  v23:u64 = const() {"value":32}
  v24:u64 = call(handles_q,v23) {"function":"tw_read"}
  v25:u64 = const() {"value":56}
  v26:u64 = call(handles_ledger,v25) {"function":"tw_read"}
  v27:bool = compare.eq(v24,v26)
  v28:u64 = const() {"value":40}
  v29:u64 = call(handles_q,v28) {"function":"tw_read"}
  v30:u64 = const() {"value":24}
  v31:u64 = call(handles_ledger,v30) {"function":"tw_read"}
  v32:bool = compare.eq(v29,v31)
  v33:u64 = const() {"value":48}
  v34:u64 = call(handles_q,v33) {"function":"tw_read"}
  v35:u64 = const() {"value":32}
  v36:u64 = call(handles_ledger,v35) {"function":"tw_read"}
  v37:bool = compare.eq(v34,v36)
  v38:bool = const() {"value":true}
  v39:bool = bool.and(v38,v17)
  v40:bool = bool.and(v39,v22)
  v41:bool = bool.and(v40,v27)
  v42:bool = bool.and(v41,v32)
  v43:bool = bool.and(v42,v37)
  branch v43 state(handles_ledger) stale()
block state(state_ledger:readbuf)
  v44:u64 = const() {"value":80}
  v45:u64 = call(state_ledger,v44) {"function":"tw_read"}
  v46:u64 = const() {"value":1}
  v47:bool = compare.eq(v45,v46)
  branch v47 room(state_ledger) nonlive()
block room(room_ledger:readbuf)
  v48:u64 = const() {"value":16}
  v49:u64 = call(room_ledger,v48) {"function":"tw_read"}
  v50:u64 = const() {"value":18446744073709551615}
  v51:bool = compare.ne(v49,v50)
  branch v51 okay() exhausted()
block okay()
  v52:u64 = const() {"value":0}
  ret(v52)
block format()
  v53:u64 = const() {"value":18446744073709551594}
  ret(v53)
block unsupported()
  v54:u64 = const() {"value":18446744073709551521}
  ret(v54)
block bad_ledger()
  v55:u64 = const() {"value":18446744073709551611}
  ret(v55)
block stale()
  v56:u64 = const() {"value":18446744073709551605}
  ret(v56)
block nonlive()
  v57:u64 = const() {"value":18446744073709551502}
  ret(v57)
block exhausted()
  v58:u64 = const() {"value":18446744073709551541}
  ret(v58)
end
fn tw_wait_check(start_q:readbuf,start_ledger:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf)
  v1:u64 = const() {"value":0}
  v2:u64 = call(start_q,v1) {"function":"tw_read"}
  v3:u64 = const() {"value":1}
  v4:bool = compare.eq(v2,v3)
  v5:u64 = const() {"value":56}
  v6:u64 = call(start_q,v5) {"function":"tw_read"}
  v7:u64 = const() {"value":0}
  v8:bool = compare.eq(v6,v7)
  v9:bool = const() {"value":true}
  v10:bool = bool.and(v9,v4)
  v11:bool = bool.and(v10,v8)
  branch v11 selector(start_q,start_ledger) format()
block selector(selector_q:readbuf,selector_ledger:readbuf)
  v12:u64 = const() {"value":32}
  v13:u64 = call(selector_q,v12) {"function":"tw_read"}
  v14:u64 = const() {"value":40}
  v15:u64 = call(selector_q,v14) {"function":"tw_read"}
  v16:u64 = const() {"value":0}
  v17:bool = compare.eq(v13,v16)
  v18:u64 = const() {"value":0}
  v19:bool = compare.eq(v15,v18)
  v20:bool = const() {"value":true}
  v21:bool = bool.and(v20,v17)
  v22:bool = bool.and(v21,v19)
  v23:u64 = const() {"value":1}
  v24:bool = compare.eq(v13,v23)
  v25:u64 = const() {"value":0}
  v26:bool = compare.gt(v15,v25)
  v27:u64 = const() {"value":2147483647}
  v28:bool = compare.le(v15,v27)
  v29:bool = const() {"value":true}
  v30:bool = bool.and(v29,v26)
  v31:bool = bool.and(v30,v28)
  v32:bool = const() {"value":true}
  v33:bool = bool.and(v32,v24)
  v34:bool = bool.and(v33,v31)
  v35:bool = bool.or(v22,v34)
  branch v35 options(selector_q,selector_ledger) format()
block options(options_q:readbuf,options_ledger:readbuf)
  v36:u64 = const() {"value":48}
  v37:u64 = call(options_q,v36) {"function":"tw_read"}
  v38:u64 = const() {"value":1}
  v39:bool = compare.le(v37,v38)
  branch v39 canonical(options_q,options_ledger) unsupported()
block canonical(canonical_q:readbuf,canonical_ledger:readbuf)
  v40:bool = call(canonical_ledger) {"function":"tw_ledger_valid"}
  branch v40 handles(canonical_q,canonical_ledger) bad_ledger()
block handles(handles_q:readbuf,handles_ledger:readbuf)
  v41:u64 = const() {"value":8}
  v42:u64 = call(handles_q,v41) {"function":"tw_read"}
  v43:u64 = const() {"value":16}
  v44:u64 = call(handles_ledger,v43) {"function":"tw_read"}
  v45:bool = compare.eq(v42,v44)
  v46:u64 = const() {"value":16}
  v47:u64 = call(handles_q,v46) {"function":"tw_read"}
  v48:u64 = const() {"value":24}
  v49:u64 = call(handles_ledger,v48) {"function":"tw_read"}
  v50:bool = compare.eq(v47,v49)
  v51:u64 = const() {"value":24}
  v52:u64 = call(handles_q,v51) {"function":"tw_read"}
  v53:u64 = const() {"value":32}
  v54:u64 = call(handles_ledger,v53) {"function":"tw_read"}
  v55:bool = compare.eq(v52,v54)
  v56:bool = const() {"value":true}
  v57:bool = bool.and(v56,v45)
  v58:bool = bool.and(v57,v50)
  v59:bool = bool.and(v58,v55)
  branch v59 headroom(handles_q,handles_ledger) stale()
block headroom(headroom_q:readbuf,headroom_ledger:readbuf)
  v60:u64 = call(headroom_q,headroom_ledger) {"function":"tw_wait_class"}
  v61:u64 = const() {"value":3}
  v62:bool = compare.ne(v60,v61)
  v63:u64 = const() {"value":16}
  v64:u64 = call(headroom_ledger,v63) {"function":"tw_read"}
  v65:u64 = const() {"value":18446744073709551615}
  v66:bool = compare.ne(v64,v65)
  v67:bool = bool.or(v62,v66)
  branch v67 okay() exhausted()
block okay()
  v68:u64 = const() {"value":0}
  ret(v68)
block format()
  v69:u64 = const() {"value":18446744073709551594}
  ret(v69)
block unsupported()
  v70:u64 = const() {"value":18446744073709551521}
  ret(v70)
block bad_ledger()
  v71:u64 = const() {"value":18446744073709551611}
  ret(v71)
block stale()
  v72:u64 = const() {"value":18446744073709551605}
  ret(v72)
block exhausted()
  v73:u64 = const() {"value":18446744073709551541}
  ret(v73)
end
fn tw_wait_class(start_q:readbuf,start_ledger:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf)
  v1:u64 = const() {"value":80}
  v2:u64 = call(start_ledger,v1) {"function":"tw_read"}
  v3:u64 = const() {"value":0}
  v4:bool = compare.eq(v2,v3)
  v5:u64 = const() {"value":3}
  v6:bool = compare.eq(v2,v5)
  v7:bool = bool.or(v4,v6)
  branch v7 none() selector(start_q,start_ledger)
block selector(selector_q:readbuf,selector_ledger:readbuf)
  v8:u64 = const() {"value":32}
  v9:u64 = call(selector_q,v8) {"function":"tw_read"}
  v10:u64 = const() {"value":0}
  v11:bool = compare.eq(v9,v10)
  v12:u64 = const() {"value":40}
  v13:u64 = call(selector_q,v12) {"function":"tw_read"}
  v14:u64 = const() {"value":48}
  v15:u64 = call(selector_ledger,v14) {"function":"tw_read"}
  v16:bool = compare.eq(v13,v15)
  v17:bool = bool.or(v11,v16)
  branch v17 event(selector_q,selector_ledger) none()
block event(event_q:readbuf,event_ledger:readbuf)
  v18:u64 = const() {"value":80}
  v19:u64 = call(event_ledger,v18) {"function":"tw_read"}
  v20:u64 = const() {"value":2}
  v21:bool = compare.eq(v19,v20)
  branch v21 ready() live(event_q)
block live(live_q:readbuf)
  v22:u64 = const() {"value":48}
  v23:u64 = call(live_q,v22) {"function":"tw_read"}
  v24:u64 = const() {"value":1}
  v25:bool = compare.eq(v23,v24)
  v26:u64 = const() {"value":1}
  v27:u64 = const() {"value":0}
  v28:u64 = select(v25,v26,v27)
  ret(v28)
block none()
  v29:u64 = const() {"value":2}
  ret(v29)
block ready()
  v30:u64 = const() {"value":3}
  ret(v30)
end
fn tw_plan_check(start_q:readbuf,start_ledger:readbuf,start_plan:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf,start_plan:readbuf)
  v1:u64 = call(start_q,start_ledger) {"function":"tw_wait_check"}
  v2:u64 = const() {"value":0}
  v3:bool = compare.eq(v1,v2)
  branch v3 matches(start_q,start_ledger,start_plan) refused(v1)
block matches(matches_q:readbuf,matches_ledger:readbuf,matches_plan:readbuf)
  v4:bool = call(matches_q,matches_ledger,matches_plan) {"function":"tw_plan_matches"}
  branch v4 okay() bad()
block refused(refused_status:u64)
  ret(refused_status)
block okay()
  v5:u64 = const() {"value":0}
  ret(v5)
block bad()
  v6:u64 = const() {"value":18446744073709551611}
  ret(v6)
end
fn tw_plan_matches(start_q:readbuf,start_ledger:readbuf,start_plan:readbuf) -> (bool) effects(read,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf,start_plan:readbuf)
  v1:u64 = call(start_q,start_ledger) {"function":"tw_wait_class"}
  v2:u64 = const() {"value":3}
  v3:bool = compare.eq(v1,v2)
  v4:u64 = const() {"value":48}
  v5:u64 = call(start_ledger,v4) {"function":"tw_read"}
  v6:u64 = const() {"value":2}
  v7:bool = compare.eq(v1,v6)
  v8:u64 = const() {"value":18446744073709551606}
  v9:u64 = const() {"value":0}
  v10:u64 = select(v7,v8,v9)
  v11:u64 = select(v3,v5,v10)
  v12:u64 = const() {"value":88}
  v13:u64 = call(start_ledger,v12) {"function":"tw_read"}
  v14:u64 = const() {"value":0}
  v15:u64 = select(v3,v13,v14)
  v16:u64 = const() {"value":0}
  v17:u64 = call(start_plan,v16) {"function":"tw_read"}
  v18:u64 = const() {"value":3544421242746521928}
  v19:bool = compare.eq(v17,v18)
  v20:u64 = const() {"value":8}
  v21:u64 = call(start_plan,v20) {"function":"tw_read"}
  v22:u64 = const() {"value":1}
  v23:bool = compare.eq(v21,v22)
  v24:u64 = const() {"value":16}
  v25:u64 = call(start_plan,v24) {"function":"tw_read"}
  v26:u64 = const() {"value":64}
  v27:bool = compare.eq(v25,v26)
  v28:u64 = const() {"value":24}
  v29:u64 = call(start_plan,v28) {"function":"tw_read"}
  v30:u64 = const() {"value":128}
  v31:bool = compare.eq(v29,v30)
  v32:u64 = const() {"value":32}
  v33:u64 = call(start_plan,v32) {"function":"tw_read"}
  v34:u64 = const() {"value":288}
  v35:bool = compare.eq(v33,v34)
  v36:u64 = const() {"value":40}
  v37:u64 = call(start_plan,v36) {"function":"tw_read"}
  v38:bool = compare.eq(v37,v1)
  v39:u64 = const() {"value":48}
  v40:u64 = call(start_plan,v39) {"function":"tw_read"}
  v41:bool = compare.eq(v40,v11)
  v42:u64 = const() {"value":56}
  v43:u64 = call(start_plan,v42) {"function":"tw_read"}
  v44:bool = compare.eq(v43,v15)
  v45:bool = const() {"value":true}
  v46:bool = bool.and(v45,v19)
  v47:bool = bool.and(v46,v23)
  v48:bool = bool.and(v47,v27)
  v49:bool = bool.and(v48,v31)
  v50:bool = bool.and(v49,v35)
  v51:bool = bool.and(v50,v38)
  v52:bool = bool.and(v51,v41)
  v53:bool = bool.and(v52,v44)
  branch v53 body(start_q,start_ledger,start_plan,v1) no()
block body(body_q:readbuf,body_ledger:readbuf,body_plan:readbuf,body_d:u64)
  v54:u64 = const() {"value":0}
  v55:u64 = const() {"value":64}
  v56:u64 = const() {"value":64}
  v57:bool = call(body_q,body_plan,v54,v55,v56) {"function":"tw_equal"}
  v58:u64 = const() {"value":0}
  v59:u64 = const() {"value":128}
  v60:u64 = const() {"value":128}
  v61:bool = call(body_ledger,body_plan,v58,v59,v60) {"function":"tw_equal"}
  v62:u64 = const() {"value":3}
  v63:bool = compare.eq(body_d,v62)
  v64:u64 = const() {"value":1}
  v65:u64 = const() {"value":0}
  v66:u64 = select(v63,v64,v65)
  v67:u64 = const() {"value":0}
  v68:bool = compare.ne(body_d,v67)
  v69:u64 = const() {"value":1}
  v70:u64 = const() {"value":0}
  v71:u64 = select(v68,v69,v70)
  v72:u64 = const() {"value":256}
  v73:u64 = call(body_plan,v72) {"function":"tw_read"}
  v74:bool = compare.eq(v73,v66)
  v75:u64 = const() {"value":264}
  v76:u64 = call(body_plan,v75) {"function":"tw_read"}
  v77:bool = compare.eq(v76,v71)
  v78:u64 = const() {"value":272}
  v79:u64 = call(body_plan,v78) {"function":"tw_read"}
  v80:bool = compare.eq(v79,v66)
  v81:u64 = const() {"value":280}
  v82:u64 = call(body_plan,v81) {"function":"tw_read"}
  v83:u64 = const() {"value":0}
  v84:bool = compare.eq(v82,v83)
  v85:bool = const() {"value":true}
  v86:bool = bool.and(v85,v57)
  v87:bool = bool.and(v86,v61)
  v88:bool = bool.and(v87,v74)
  v89:bool = bool.and(v88,v77)
  v90:bool = bool.and(v89,v80)
  v91:bool = bool.and(v90,v84)
  ret(v91)
block no()
  v92:bool = const() {"value":false}
  ret(v92)
end
fn tw_consume_check(start_plan:readbuf,start_ledger:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_plan:readbuf,start_ledger:readbuf)
  v1:usize = const() {"value":64}
  v2:usize = const() {"value":64}
  v3:readbuf = borrow.read_range(start_plan,v1,v2)
  v4:usize = const() {"value":0}
  v5:usize = const() {"value":288}
  v6:readbuf = borrow.read_range(start_plan,v4,v5)
  v7:u64 = call(v3,start_ledger,v6) {"function":"tw_plan_check"}
  _ = loan.end(v6)
  _ = loan.end(v3)
  ret(v7)
end
fn tw_plan_write(start_q:readbuf,start_ledger:readbuf,start_plan:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf,start_plan:mutbuf)
  v1:u64 = call(start_q,start_ledger) {"function":"tw_wait_class"}
  v2:u64 = const() {"value":3}
  v3:bool = compare.eq(v1,v2)
  v4:u64 = const() {"value":48}
  v5:u64 = call(start_ledger,v4) {"function":"tw_read"}
  v6:u64 = const() {"value":2}
  v7:bool = compare.eq(v1,v6)
  v8:u64 = const() {"value":18446744073709551606}
  v9:u64 = const() {"value":0}
  v10:u64 = select(v7,v8,v9)
  v11:u64 = select(v3,v5,v10)
  v12:u64 = const() {"value":88}
  v13:u64 = call(start_ledger,v12) {"function":"tw_read"}
  v14:u64 = const() {"value":0}
  v15:u64 = select(v3,v13,v14)
  v16:u64 = const() {"value":1}
  v17:u64 = const() {"value":0}
  v18:u64 = select(v3,v16,v17)
  v19:u64 = const() {"value":0}
  v20:bool = compare.ne(v1,v19)
  v21:u64 = const() {"value":1}
  v22:u64 = const() {"value":0}
  v23:u64 = select(v20,v21,v22)
  v24:usize = const() {"value":0}
  v25:usize = const() {"value":288}
  v26:u8 = const() {"value":0}
  _ = buffer.fill_range(start_plan,v24,v25,v26)
  v27:u64 = const() {"value":0}
  v28:u64 = const() {"value":64}
  v29:u64 = const() {"value":64}
  v30:u32 = call(start_q,start_plan,v27,v28,v29) {"function":"tw_copy"}
  v31:u64 = const() {"value":0}
  v32:u64 = const() {"value":128}
  v33:u64 = const() {"value":128}
  v34:u32 = call(start_ledger,start_plan,v31,v32,v33) {"function":"tw_copy"}
  v35:u64 = const() {"value":1}
  v36:u64 = const() {"value":64}
  v37:u64 = const() {"value":128}
  v38:u64 = const() {"value":288}
  v39:u64 = const() {"value":0}
  v40:u64 = const() {"value":8}
  v41:u32 = call(start_plan,v40,v35) {"function":"tw_write"}
  v42:u64 = const() {"value":16}
  v43:u32 = call(start_plan,v42,v36) {"function":"tw_write"}
  v44:u64 = const() {"value":24}
  v45:u32 = call(start_plan,v44,v37) {"function":"tw_write"}
  v46:u64 = const() {"value":32}
  v47:u32 = call(start_plan,v46,v38) {"function":"tw_write"}
  v48:u64 = const() {"value":40}
  v49:u32 = call(start_plan,v48,v1) {"function":"tw_write"}
  v50:u64 = const() {"value":48}
  v51:u32 = call(start_plan,v50,v11) {"function":"tw_write"}
  v52:u64 = const() {"value":56}
  v53:u32 = call(start_plan,v52,v15) {"function":"tw_write"}
  v54:u64 = const() {"value":256}
  v55:u32 = call(start_plan,v54,v18) {"function":"tw_write"}
  v56:u64 = const() {"value":264}
  v57:u32 = call(start_plan,v56,v23) {"function":"tw_write"}
  v58:u64 = const() {"value":272}
  v59:u32 = call(start_plan,v58,v18) {"function":"tw_write"}
  v60:u64 = const() {"value":280}
  v61:u32 = call(start_plan,v60,v39) {"function":"tw_write"}
  v62:u64 = const() {"value":3544421242746521928}
  v63:u64 = const() {"value":0}
  v64:u32 = call(start_plan,v63,v62) {"function":"tw_write"}
  v65:u64 = const() {"value":0}
  ret(v65)
end
fn tw_ledger_valid(start_ledger:readbuf) -> (bool) effects(read,trap) entry(start)
block start(start_ledger:readbuf)
  v1:u64 = const() {"value":24}
  v2:u64 = call(start_ledger,v1) {"function":"tw_read"}
  v3:u64 = const() {"value":0}
  v4:u64 = call(start_ledger,v3) {"function":"tw_read"}
  v5:u64 = const() {"value":3544386011129792840}
  v6:bool = compare.eq(v4,v5)
  v7:u64 = const() {"value":8}
  v8:u64 = call(start_ledger,v7) {"function":"tw_read"}
  v9:u64 = const() {"value":1}
  v10:bool = compare.eq(v8,v9)
  v11:u64 = const() {"value":16}
  v12:u64 = call(start_ledger,v11) {"function":"tw_read"}
  v13:u64 = const() {"value":0}
  v14:bool = compare.ne(v12,v13)
  v15:u64 = const() {"value":0}
  v16:bool = compare.gt(v2,v15)
  v17:u64 = const() {"value":2147483647}
  v18:bool = compare.le(v2,v17)
  v19:bool = const() {"value":true}
  v20:bool = bool.and(v19,v16)
  v21:bool = bool.and(v20,v18)
  v22:u64 = const() {"value":32}
  v23:u64 = call(start_ledger,v22) {"function":"tw_read"}
  v24:u64 = const() {"value":0}
  v25:bool = compare.ne(v23,v24)
  v26:u64 = const() {"value":40}
  v27:u64 = call(start_ledger,v26) {"function":"tw_read"}
  v28:bool = compare.eq(v27,v2)
  v29:u64 = const() {"value":80}
  v30:u64 = call(start_ledger,v29) {"function":"tw_read"}
  v31:u64 = const() {"value":3}
  v32:bool = compare.le(v30,v31)
  v33:bool = const() {"value":true}
  v34:bool = bool.and(v33,v6)
  v35:bool = bool.and(v34,v10)
  v36:bool = bool.and(v35,v14)
  v37:bool = bool.and(v36,v21)
  v38:bool = bool.and(v37,v25)
  v39:bool = bool.and(v38,v28)
  v40:bool = bool.and(v39,v32)
  branch v40 state(start_ledger) no()
block state(state_ledger:readbuf)
  v41:u64 = const() {"value":80}
  v42:u64 = call(state_ledger,v41) {"function":"tw_read"}
  v43:u64 = const() {"value":0}
  v44:bool = compare.eq(v42,v43)
  branch v44 empty(state_ledger) occupied(state_ledger)
block empty(empty_ledger:readbuf)
  v45:u64 = const() {"value":48}
  v46:u64 = const() {"value":80}
  v47:bool = call(empty_ledger,v45,v46) {"function":"tw_zero"}
  ret(v47)
block occupied(occupied_ledger:readbuf)
  v48:u64 = const() {"value":48}
  v49:u64 = call(occupied_ledger,v48) {"function":"tw_read"}
  v50:u64 = const() {"value":0}
  v51:bool = compare.gt(v49,v50)
  v52:u64 = const() {"value":2147483647}
  v53:bool = compare.le(v49,v52)
  v54:bool = const() {"value":true}
  v55:bool = bool.and(v54,v51)
  v56:bool = bool.and(v55,v53)
  v57:u64 = const() {"value":56}
  v58:u64 = call(occupied_ledger,v57) {"function":"tw_read"}
  v59:u64 = const() {"value":0}
  v60:bool = compare.ne(v58,v59)
  v61:u64 = const() {"value":24}
  v62:u64 = call(occupied_ledger,v61) {"function":"tw_read"}
  v63:bool = compare.ne(v49,v62)
  v64:u64 = const() {"value":64}
  v65:u64 = call(occupied_ledger,v64) {"function":"tw_read"}
  v66:u64 = const() {"value":24}
  v67:u64 = call(occupied_ledger,v66) {"function":"tw_read"}
  v68:bool = compare.eq(v65,v67)
  v69:u64 = const() {"value":72}
  v70:u64 = call(occupied_ledger,v69) {"function":"tw_read"}
  v71:u64 = const() {"value":32}
  v72:u64 = call(occupied_ledger,v71) {"function":"tw_read"}
  v73:bool = compare.eq(v70,v72)
  v74:u64 = const() {"value":112}
  v75:u64 = call(occupied_ledger,v74) {"function":"tw_read"}
  v76:bool = compare.eq(v75,v49)
  v77:bool = const() {"value":true}
  v78:bool = bool.and(v77,v56)
  v79:bool = bool.and(v78,v60)
  v80:bool = bool.and(v79,v63)
  v81:bool = bool.and(v80,v68)
  v82:bool = bool.and(v81,v73)
  v83:bool = bool.and(v82,v76)
  branch v83 live_or_event(occupied_ledger) no()
block live_or_event(live_or_event_ledger:readbuf)
  v84:u64 = const() {"value":80}
  v85:u64 = call(live_or_event_ledger,v84) {"function":"tw_read"}
  v86:u64 = const() {"value":1}
  v87:bool = compare.eq(v85,v86)
  branch v87 live(live_or_event_ledger) event(live_or_event_ledger)
block live(live_ledger:readbuf)
  v88:u64 = const() {"value":88}
  v89:u64 = call(live_ledger,v88) {"function":"tw_read"}
  v90:u64 = const() {"value":0}
  v91:bool = compare.eq(v89,v90)
  v92:u64 = const() {"value":96}
  v93:u64 = call(live_ledger,v92) {"function":"tw_read"}
  v94:u64 = const() {"value":0}
  v95:bool = compare.eq(v93,v94)
  v96:u64 = const() {"value":104}
  v97:u64 = call(live_ledger,v96) {"function":"tw_read"}
  v98:u64 = const() {"value":0}
  v99:bool = compare.eq(v97,v98)
  v100:u64 = const() {"value":120}
  v101:u64 = call(live_ledger,v100) {"function":"tw_read"}
  v102:u64 = const() {"value":0}
  v103:bool = compare.eq(v101,v102)
  v104:bool = const() {"value":true}
  v105:bool = bool.and(v104,v91)
  v106:bool = bool.and(v105,v95)
  v107:bool = bool.and(v106,v99)
  v108:bool = bool.and(v107,v103)
  ret(v108)
block event(event_ledger:readbuf)
  v109:u64 = const() {"value":88}
  v110:u64 = call(event_ledger,v109) {"function":"tw_read"}
  v111:u64 = const() {"value":96}
  v112:u64 = call(event_ledger,v111) {"function":"tw_read"}
  v113:u64 = const() {"value":120}
  v114:u64 = call(event_ledger,v113) {"function":"tw_read"}
  v115:u64 = const() {"value":18446744073709486335}
  v116:u64 = bit.and(v110,v115)
  v117:u64 = const() {"value":0}
  v118:bool = compare.eq(v116,v117)
  v119:u64 = const() {"value":0}
  v120:bool = compare.gt(v112,v119)
  v121:u64 = const() {"value":16}
  v122:u64 = call(event_ledger,v121) {"function":"tw_read"}
  v123:bool = compare.le(v112,v122)
  v124:u64 = const() {"value":60}
  v125:bool = compare.eq(v114,v124)
  v126:u64 = const() {"value":231}
  v127:bool = compare.eq(v114,v126)
  v128:bool = bool.or(v125,v127)
  v129:bool = const() {"value":true}
  v130:bool = bool.and(v129,v118)
  v131:bool = bool.and(v130,v120)
  v132:bool = bool.and(v131,v123)
  v133:bool = bool.and(v132,v128)
  branch v133 event_state(event_ledger) no()
block event_state(event_state_ledger:readbuf)
  v134:u64 = const() {"value":80}
  v135:u64 = call(event_state_ledger,v134) {"function":"tw_read"}
  v136:u64 = const() {"value":2}
  v137:bool = compare.eq(v135,v136)
  branch v137 waiting(event_state_ledger) consumed(event_state_ledger)
block waiting(waiting_ledger:readbuf)
  v138:u64 = const() {"value":104}
  v139:u64 = call(waiting_ledger,v138) {"function":"tw_read"}
  v140:u64 = const() {"value":0}
  v141:bool = compare.eq(v139,v140)
  ret(v141)
block consumed(consumed_ledger:readbuf)
  v142:u64 = const() {"value":104}
  v143:u64 = call(consumed_ledger,v142) {"function":"tw_read"}
  v144:u64 = const() {"value":96}
  v145:u64 = call(consumed_ledger,v144) {"function":"tw_read"}
  v146:bool = compare.gt(v143,v145)
  v147:u64 = const() {"value":16}
  v148:u64 = call(consumed_ledger,v147) {"function":"tw_read"}
  v149:bool = compare.le(v143,v148)
  v150:bool = const() {"value":true}
  v151:bool = bool.and(v150,v146)
  v152:bool = bool.and(v151,v149)
  ret(v152)
block no()
  v153:bool = const() {"value":false}
  ret(v153)
end
fn tw_zero(start_bytes:readbuf,start_at:u64,start_size:u64) -> (bool) effects(read,trap) entry(start)
block start(start_bytes:readbuf,start_at:u64,start_size:u64)
  v1:u64 = const() {"value":0}
  jump loop(start_bytes,start_at,start_size,v1)
block loop(loop_bytes:readbuf,loop_at:u64,loop_size:u64,loop_i:u64)
  v2:bool = compare.lt(loop_i,loop_size)
  branch v2 byte(loop_bytes,loop_at,loop_size,loop_i) yes()
block byte(byte_bytes:readbuf,byte_at:u64,byte_size:u64,byte_i:u64)
  v3:u64 = int.add.wrap(byte_at,byte_i)
  v4:usize = int.cast(v3) {"mode":"wrap"}
  v5:u8 = buffer.load(byte_bytes,v4)
  v6:u8 = const() {"value":0}
  v7:bool = compare.eq(v5,v6)
  branch v7 next(byte_bytes,byte_at,byte_size,byte_i) no()
block next(next_bytes:readbuf,next_at:u64,next_size:u64,next_i:u64)
  v8:u64 = const() {"value":1}
  v9:u64 = int.add.wrap(next_i,v8)
  jump loop(next_bytes,next_at,next_size,v9)
block yes()
  v10:bool = const() {"value":true}
  ret(v10)
block no()
  v11:bool = const() {"value":false}
  ret(v11)
end
fn tw_read(start_bytes:readbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)
block start(start_bytes:readbuf,start_at:u64)
  v1:u64 = const() {"value":0}
  v2:u64 = const() {"value":0}
  jump loop(start_bytes,start_at,v1,v2)
block loop(loop_bytes:readbuf,loop_at:u64,loop_i:u64,loop_value:u64)
  v3:u64 = const() {"value":8}
  v4:bool = compare.lt(loop_i,v3)
  branch v4 byte(loop_bytes,loop_at,loop_i,loop_value) done(loop_value)
block byte(byte_bytes:readbuf,byte_at:u64,byte_i:u64,byte_value:u64)
  v5:u64 = int.add.wrap(byte_at,byte_i)
  v6:usize = int.cast(v5) {"mode":"wrap"}
  v7:u8 = buffer.load(byte_bytes,v6)
  v8:u64 = int.cast(v7) {"mode":"wrap"}
  v9:u64 = const() {"value":8}
  v10:u64 = int.mul.wrap(byte_i,v9)
  v11:u64 = int.shl.checked(v8,v10)
  v12:u64 = const() {"value":1}
  v13:u64 = int.add.wrap(byte_i,v12)
  v14:u64 = bit.or(byte_value,v11)
  jump loop(byte_bytes,byte_at,v13,v14)
block done(done_value:u64)
  ret(done_value)
end
fn tw_mut_word(start_bytes:mutbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)
block start(start_bytes:mutbuf,start_at:u64)
  v1:readbuf = borrow.read(start_bytes)
  v2:u64 = call(v1,start_at) {"function":"tw_read"}
  _ = loan.end(v1)
  ret(v2)
end
fn tw_write(start_bytes:mutbuf,start_at:u64,start_value:u64) -> (u32) effects(write,trap) entry(start)
block start(start_bytes:mutbuf,start_at:u64,start_value:u64)
  v1:u64 = const() {"value":0}
  jump loop(start_bytes,start_at,start_value,v1)
block loop(loop_bytes:mutbuf,loop_at:u64,loop_value:u64,loop_i:u64)
  v2:u64 = const() {"value":8}
  v3:bool = compare.lt(loop_i,v2)
  branch v3 byte(loop_bytes,loop_at,loop_value,loop_i) done()
block byte(byte_bytes:mutbuf,byte_at:u64,byte_value:u64,byte_i:u64)
  v4:u64 = int.add.wrap(byte_at,byte_i)
  v5:usize = int.cast(v4) {"mode":"wrap"}
  v6:u64 = const() {"value":8}
  v7:u64 = int.mul.wrap(byte_i,v6)
  v8:u64 = int.shr.checked(byte_value,v7)
  v9:u8 = int.cast(v8) {"mode":"wrap"}
  _ = buffer.store(byte_bytes,v5,v9)
  v10:u64 = const() {"value":1}
  v11:u64 = int.add.wrap(byte_i,v10)
  jump loop(byte_bytes,byte_at,byte_value,v11)
block done()
  v12:u32 = const() {"value":0}
  ret(v12)
end
fn tw_copy(start_source:readbuf,start_target:mutbuf,start_from:u64,start_to:u64,start_size:u64) -> (u32) effects(read,write,trap) entry(start)
block start(start_source:readbuf,start_target:mutbuf,start_from:u64,start_to:u64,start_size:u64)
  v1:u64 = const() {"value":0}
  jump loop(start_source,start_target,start_from,start_to,start_size,v1)
block loop(loop_source:readbuf,loop_target:mutbuf,loop_from:u64,loop_to:u64,loop_size:u64,loop_i:u64)
  v2:bool = compare.lt(loop_i,loop_size)
  branch v2 byte(loop_source,loop_target,loop_from,loop_to,loop_size,loop_i) done()
block byte(byte_source:readbuf,byte_target:mutbuf,byte_from:u64,byte_to:u64,byte_size:u64,byte_i:u64)
  v3:u64 = int.add.wrap(byte_from,byte_i)
  v4:usize = int.cast(v3) {"mode":"wrap"}
  v5:u64 = int.add.wrap(byte_to,byte_i)
  v6:usize = int.cast(v5) {"mode":"wrap"}
  v7:u8 = buffer.load(byte_source,v4)
  _ = buffer.store(byte_target,v6,v7)
  v8:u64 = const() {"value":1}
  v9:u64 = int.add.wrap(byte_i,v8)
  jump loop(byte_source,byte_target,byte_from,byte_to,byte_size,v9)
block done()
  v10:u32 = const() {"value":0}
  ret(v10)
end
fn tw_equal(start_left:readbuf,start_right:readbuf,start_lo:u64,start_ro:u64,start_size:u64) -> (bool) effects(read,trap) entry(start)
block start(start_left:readbuf,start_right:readbuf,start_lo:u64,start_ro:u64,start_size:u64)
  v1:u64 = const() {"value":0}
  jump loop(start_left,start_right,start_lo,start_ro,start_size,v1)
block loop(loop_left:readbuf,loop_right:readbuf,loop_lo:u64,loop_ro:u64,loop_size:u64,loop_i:u64)
  v2:bool = compare.lt(loop_i,loop_size)
  branch v2 byte(loop_left,loop_right,loop_lo,loop_ro,loop_size,loop_i) yes()
block byte(byte_left:readbuf,byte_right:readbuf,byte_lo:u64,byte_ro:u64,byte_size:u64,byte_i:u64)
  v3:u64 = int.add.wrap(byte_lo,byte_i)
  v4:usize = int.cast(v3) {"mode":"wrap"}
  v5:u64 = int.add.wrap(byte_ro,byte_i)
  v6:usize = int.cast(v5) {"mode":"wrap"}
  v7:u8 = buffer.load(byte_left,v4)
  v8:u8 = buffer.load(byte_right,v6)
  v9:bool = compare.eq(v7,v8)
  branch v9 next(byte_left,byte_right,byte_lo,byte_ro,byte_size,byte_i) no()
block next(next_left:readbuf,next_right:readbuf,next_lo:u64,next_ro:u64,next_size:u64,next_i:u64)
  v10:u64 = const() {"value":1}
  v11:u64 = int.add.wrap(next_i,v10)
  jump loop(next_left,next_right,next_lo,next_ro,next_size,v11)
block yes()
  v12:bool = const() {"value":true}
  ret(v12)
block no()
  v13:bool = const() {"value":false}
  ret(v13)
end
"""

WAIT_CHECK = r"""fn tw_wait_check(start_q:readbuf,start_ledger:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf)
  wait_check_mode:u64 = const() {"value":0}
  wait_check_status:u64 = call(start_q,start_ledger,wait_check_mode) {"function":"tw_wait_common_check"}
  wait_check_zero:u64 = const() {"value":0}
  wait_check_accepted:bool = compare.eq(wait_check_status,wait_check_zero)
  branch wait_check_accepted headroom(start_q,start_ledger) refused(wait_check_status)
block headroom(headroom_q:readbuf,headroom_ledger:readbuf)
  v60:u64 = call(headroom_q,headroom_ledger) {"function":"tw_wait_class"}
  v61:u64 = const() {"value":3}
  v62:bool = compare.ne(v60,v61)
  v63:u64 = const() {"value":16}
  v64:u64 = call(headroom_ledger,v63) {"function":"tw_read"}
  v65:u64 = const() {"value":18446744073709551615}
  v66:bool = compare.ne(v64,v65)
  v67:bool = bool.or(v62,v66)
  branch v67 okay() exhausted()
block okay()
  v68:u64 = const() {"value":0}
  ret(v68)
block refused(refused_status:u64)
  ret(refused_status)
block exhausted()
  v73:u64 = const() {"value":18446744073709551541}
  ret(v73)
end
"""

OBSERVE = r"""fn native_task_wait_observe(start_q:readbuf,start_ledger:readbuf,start_reply:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf,start_reply:mutbuf)
  observe_q_size:usize = buffer.len(start_q)
  observe_q_wanted:usize = const() {"value":64}
  observe_q_ok:bool = compare.eq(observe_q_size,observe_q_wanted)
  observe_ledger_size:usize = buffer.len(start_ledger)
  observe_ledger_wanted:usize = const() {"value":128}
  observe_ledger_ok:bool = compare.eq(observe_ledger_size,observe_ledger_wanted)
  observe_reply_size:usize = buffer.len(start_reply)
  observe_reply_wanted:usize = const() {"value":32}
  observe_reply_ok:bool = compare.eq(observe_reply_size,observe_reply_wanted)
  observe_reads_ok:bool = bool.and(observe_q_ok,observe_ledger_ok)
  observe_shapes_ok:bool = bool.and(observe_reads_ok,observe_reply_ok)
  branch observe_shapes_ok check(start_q,start_ledger,start_reply) shape()
block check(check_q:readbuf,check_ledger:readbuf,check_reply:mutbuf)
  observe_mode:u64 = const() {"value":1}
  observe_checked:u64 = call(check_q,check_ledger,observe_mode) {"function":"tw_wait_common_check"}
  observe_success:u64 = const() {"value":0}
  observe_accepted:bool = compare.eq(observe_checked,observe_success)
  branch observe_accepted emit(check_q,check_ledger,check_reply) refused(observe_checked)
block emit(emit_q:readbuf,emit_ledger:readbuf,emit_reply:mutbuf)
  observe_disposition:u64 = call(emit_q,emit_ledger) {"function":"tw_wait_class"}
  observe_normal:u64 = const() {"value":3}
  observe_event:bool = compare.eq(observe_disposition,observe_normal)
  observe_none:u64 = const() {"value":2}
  observe_no_child:bool = compare.eq(observe_disposition,observe_none)
  observe_zero:u64 = const() {"value":0}
  observe_echild:u64 = const() {"value":18446744073709551606}
  observe_no_event_result:u64 = select(observe_no_child,observe_echild,observe_zero)
  observe_pid_at:u64 = const() {"value":48}
  observe_pid:u64 = call(emit_ledger,observe_pid_at) {"function":"tw_read"}
  observe_result:u64 = select(observe_event,observe_pid,observe_no_event_result)
  observe_status_at:u64 = const() {"value":88}
  observe_status:u64 = call(emit_ledger,observe_status_at) {"function":"tw_read"}
  observe_wait_status:u64 = select(observe_event,observe_status,observe_zero)
  observe_one:u64 = const() {"value":1}
  observe_present:u64 = select(observe_event,observe_one,observe_zero)
  observe_disposition_at:u64 = const() {"value":0}
  observe_disposition_written:u32 = call(emit_reply,observe_disposition_at,observe_disposition) {"function":"tw_write"}
  observe_result_at:u64 = const() {"value":8}
  observe_result_written:u32 = call(emit_reply,observe_result_at,observe_result) {"function":"tw_write"}
  observe_reply_status_at:u64 = const() {"value":16}
  observe_status_written:u32 = call(emit_reply,observe_reply_status_at,observe_wait_status) {"function":"tw_write"}
  observe_present_at:u64 = const() {"value":24}
  observe_present_written:u32 = call(emit_reply,observe_present_at,observe_present) {"function":"tw_write"}
  ret(observe_zero)
block refused(refused_status:u64)
  ret(refused_status)
block shape()
  observe_shape_error:u64 = const() {"value":18446744073709551594}
  ret(observe_shape_error)
end
"""

COMMON_CHECK = r"""fn tw_wait_common_check(start_q:readbuf,start_ledger:readbuf,start_mode:u64) -> (u64) effects(read,trap) entry(start)
block start(start_q:readbuf,start_ledger:readbuf,start_mode:u64)
  v1:u64 = const() {"value":0}
  v2:u64 = call(start_q,v1) {"function":"tw_read"}
  v3:u64 = const() {"value":1}
  v4:bool = compare.eq(v2,v3)
  v5:u64 = const() {"value":56}
  v6:u64 = call(start_q,v5) {"function":"tw_read"}
  v7:u64 = const() {"value":0}
  v8:bool = compare.eq(v6,v7)
  v9:bool = const() {"value":true}
  v10:bool = bool.and(v9,v4)
  v11:bool = bool.and(v10,v8)
  branch v11 selector(start_q,start_ledger,start_mode) format()
block selector(selector_q:readbuf,selector_ledger:readbuf,selector_mode:u64)
  v12:u64 = const() {"value":32}
  v13:u64 = call(selector_q,v12) {"function":"tw_read"}
  v14:u64 = const() {"value":40}
  v15:u64 = call(selector_q,v14) {"function":"tw_read"}
  v16:u64 = const() {"value":0}
  v17:bool = compare.eq(v13,v16)
  v18:u64 = const() {"value":0}
  v19:bool = compare.eq(v15,v18)
  v20:bool = const() {"value":true}
  v21:bool = bool.and(v20,v17)
  v22:bool = bool.and(v21,v19)
  v23:u64 = const() {"value":1}
  v24:bool = compare.eq(v13,v23)
  v25:u64 = const() {"value":0}
  v26:bool = compare.gt(v15,v25)
  v27:u64 = const() {"value":2147483647}
  v28:bool = compare.le(v15,v27)
  v29:bool = const() {"value":true}
  v30:bool = bool.and(v29,v26)
  v31:bool = bool.and(v30,v28)
  v32:bool = const() {"value":true}
  v33:bool = bool.and(v32,v24)
  v34:bool = bool.and(v33,v31)
  v35:bool = bool.or(v22,v34)
  branch v35 options(selector_q,selector_ledger,selector_mode) format()
block options(options_q:readbuf,options_ledger:readbuf,options_mode:u64)
  v36:u64 = const() {"value":48}
  v37:u64 = call(options_q,v36) {"function":"tw_read"}
  v38:u64 = const() {"value":1}
  v39:bool = compare.le(v37,v38)
  common_mode_zero:u64 = const() {"value":0}
  common_legacy_mode:bool = compare.eq(options_mode,common_mode_zero)
  common_observe_mode:bool = compare.eq(options_mode,v38)
  common_nowait:u64 = const() {"value":16777216}
  common_nowait_nohang:u64 = const() {"value":16777217}
  common_observe_wait:bool = compare.eq(v37,common_nowait)
  common_observe_nohang:bool = compare.eq(v37,common_nowait_nohang)
  common_observe_options:bool = bool.or(common_observe_wait,common_observe_nohang)
  common_legacy_ok:bool = bool.and(common_legacy_mode,v39)
  common_observe_ok:bool = bool.and(common_observe_mode,common_observe_options)
  common_options_ok:bool = bool.or(common_legacy_ok,common_observe_ok)
  branch common_options_ok canonical(options_q,options_ledger) unsupported()
block canonical(canonical_q:readbuf,canonical_ledger:readbuf)
  v40:bool = call(canonical_ledger) {"function":"tw_ledger_valid"}
  branch v40 handles(canonical_q,canonical_ledger) bad_ledger()
block handles(handles_q:readbuf,handles_ledger:readbuf)
  v41:u64 = const() {"value":8}
  v42:u64 = call(handles_q,v41) {"function":"tw_read"}
  v43:u64 = const() {"value":16}
  v44:u64 = call(handles_ledger,v43) {"function":"tw_read"}
  v45:bool = compare.eq(v42,v44)
  v46:u64 = const() {"value":16}
  v47:u64 = call(handles_q,v46) {"function":"tw_read"}
  v48:u64 = const() {"value":24}
  v49:u64 = call(handles_ledger,v48) {"function":"tw_read"}
  v50:bool = compare.eq(v47,v49)
  v51:u64 = const() {"value":24}
  v52:u64 = call(handles_q,v51) {"function":"tw_read"}
  v53:u64 = const() {"value":32}
  v54:u64 = call(handles_ledger,v53) {"function":"tw_read"}
  v55:bool = compare.eq(v52,v54)
  v56:bool = const() {"value":true}
  v57:bool = bool.and(v56,v45)
  v58:bool = bool.and(v57,v50)
  v59:bool = bool.and(v58,v55)
  branch v59 okay() stale()
block okay()
  v68:u64 = const() {"value":0}
  ret(v68)
block format()
  v69:u64 = const() {"value":18446744073709551594}
  ret(v69)
block unsupported()
  v70:u64 = const() {"value":18446744073709551521}
  ret(v70)
block bad_ledger()
  v71:u64 = const() {"value":18446744073709551611}
  ret(v71)
block stale()
  v72:u64 = const() {"value":18446744073709551605}
  ret(v72)
end
"""


def _replace_once(source: str, old: str, new: str) -> str:
    if source.count(old) != 1:
        raise ValueError("Expected one exact source replacement")
    return source.replace(old, new, 1)


def _functions(source: str) -> dict[str, str]:
    entries = [(match.group(1), match.group(0)) for match in re.finditer(
        r"^fn (\w+)[^\n]*\n[\s\S]*?^end\n", source, re.MULTILINE)]
    result = dict(entries)
    if len(result) != len(entries):
        raise ValueError("Duplicate HIA function name")
    return result


def render() -> str:
    if hashlib.sha256(BASELINE_HIA.encode("utf-8")).hexdigest() != BASELINE_SHA256:
        raise ValueError("Frozen original HIA source differs")
    baseline_functions = _functions(BASELINE_HIA)
    if tuple(baseline_functions) != BASELINE_FUNCTIONS:
        raise ValueError("Frozen original function inventory differs")
    result = _replace_once(BASELINE_HIA, OLD_EXPORTS, NEW_EXPORTS)
    result = _replace_once(result, baseline_functions["tw_wait_check"], WAIT_CHECK)
    classification = _replace_once(
        baseline_functions["tw_wait_class"],
        "  v25:bool = compare.eq(v23,v24)\n",
        "  class_nohang_flags:u64 = bit.and(v23,v24)\n"
        "  v25:bool = compare.eq(class_nohang_flags,v24)\n")
    result = _replace_once(result, baseline_functions["tw_wait_class"], classification)
    result = result.rstrip("\n") + "\n" + OBSERVE + COMMON_CHECK
    functions = _functions(result)
    if tuple(functions) != EXPECTED_FUNCTIONS:
        raise ValueError("Candidate function inventory differs")
    for name, body in baseline_functions.items():
        if name not in ("tw_wait_check", "tw_wait_class") and functions[name] != body:
            raise ValueError("Changed retained function body: " + name)
    for anchor in ("v29:u64", "v30:u64", "select(v25,v26,v27)", "bool.or(v11,v16)"):
        if anchor not in functions["tw_wait_class"]:
            raise ValueError("Lost legacy source-control anchor: " + anchor)
    if not result.endswith("\n") or result.endswith("\n\n"):
        raise ValueError("HIA source requires exactly one final LF")
    if any(not line.strip() for line in result.splitlines()):
        raise ValueError("HIA source must not contain blank top-level lines")
    if hashlib.sha256(result.encode("utf-8")).hexdigest() != SOURCE_SHA256:
        raise ValueError("Candidate HIA source hash differs")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--check", type=Path, help="Compare an existing HIA file without writing")
    choice.add_argument("--output", type=Path, help="Write a fresh HIA file; refuse an existing path")
    args = parser.parse_args()
    raw = render().encode("utf-8")
    if args.check is not None:
        if args.check.read_bytes() != raw:
            raise SystemExit("Authored HIA differs from the supplied source")
        status = "SOURCE_REPRODUCTION_MATCH"
        path = args.check
    else:
        path = args.output
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            written = stream.write(raw)
            if written != len(raw):
                raise OSError("Incomplete source write")
        status = "SOURCE_RENDERED"
    print(json.dumps(dict(status=status, path=str(path), bytes=len(raw),
        source_sha256=hashlib.sha256(raw).hexdigest(), baseline_git_blob=BASELINE_GIT_BLOB,
        baseline_sha256=BASELINE_SHA256, compiler_executions=0, native_entries=0,
        linux_wait_syscalls=0, guest_executions=0), sort_keys=True))


if __name__ == "__main__":
    main()

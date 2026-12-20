#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the ordinary waitid normal-step caller's exact reviewed HIA source.

This new deterministic source author emits text only. It imports no project
modules and invokes no compiler, HIA entry, host campaign, Linux syscall or guest.
Provider sources and released compiler policies are not modified.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Waitid normal-step source author requires unoptimized Python")

SOURCE_SHA256 = "ed8241250a392f968d0b5d9b6123ff629d21d800a9e0ab569d84655d367e8a1a"
EXPECTED_FUNCTIONS = tuple(json.loads("[\"native_task_waitid_normal_step\",\"wid_step_raw_check\",\"wid_step_profile_check\",\"wid_step_stage\",\"wid_step_publish\",\"wid_step_read\",\"wid_step_mut_word\",\"wid_step_write\"]"))
PROVIDER_SOURCE_BLOBS = {
    "admission": "62b7bbb920d67f83883411a972b06762e637e836",
    "owner": "34e801b1c9819ac3cfe5e5dd9c0c5ab02d364e0b",
}
HIA_SOURCE = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_task_waitid_normal_step)
import native_task_waitid_admit(readbuf,mutbuf) -> (u64) effects(read,write,trap)
import native_task_wait_plan(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)
import native_task_wait_consume(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)
import native_task_wait_observe(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn native_task_waitid_normal_step(start_raw:readbuf,start_ledger:mutbuf,start_work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_raw:readbuf,start_ledger:mutbuf,start_work:mutbuf)
  start_raw_bytes:usize = buffer.len(start_raw)
  start_raw_wanted:usize = const() {"value":64}
  start_raw_ok:bool = compare.eq(start_raw_bytes,start_raw_wanted)
  start_ledger_bytes:usize = buffer.len(start_ledger)
  start_ledger_wanted:usize = const() {"value":128}
  start_ledger_ok:bool = compare.eq(start_ledger_bytes,start_ledger_wanted)
  start_work_bytes:usize = buffer.len(start_work)
  start_work_wanted:usize = const() {"value":544}
  start_work_ok:bool = compare.eq(start_work_bytes,start_work_wanted)
  start_pair_ok:bool = bool.and(start_raw_ok,start_ledger_ok)
  start_shapes_ok:bool = bool.and(start_pair_ok,start_work_ok)
  branch start_shapes_ok format(start_raw,start_ledger,start_work) invalid()
block format(format_raw:readbuf,format_ledger:mutbuf,format_work:mutbuf)
  format_status:u64 = call(format_raw) {"function":"wid_step_raw_check"}
  format_zero:u64 = const() {"value":0}
  format_ok:bool = compare.eq(format_status,format_zero)
  branch format_ok admit(format_raw,format_ledger,format_work) refused(format_status)
block admit(admit_raw:readbuf,admit_ledger:mutbuf,admit_work:mutbuf)
  admit_input_at:usize = const() {"value":0}
  admit_input_bytes:usize = const() {"value":24}
  admit_output_at:usize = const() {"value":128}
  admit_output_bytes:usize = const() {"value":32}
  admit_input:readbuf = borrow.read_range(admit_raw,admit_input_at,admit_input_bytes)
  admit_output:mutbuf = borrow.mut_range(admit_work,admit_output_at,admit_output_bytes)
  admit_status:u64 = call(admit_input,admit_output) {"function":"native_task_waitid_admit"}
  _ = loan.end(admit_output)
  _ = loan.end(admit_input)
  admit_zero:u64 = const() {"value":0}
  admit_ok:bool = compare.eq(admit_status,admit_zero)
  branch admit_ok profile(admit_raw,admit_ledger,admit_work) refused(admit_status)
block profile(profile_raw:readbuf,profile_ledger:mutbuf,profile_work:mutbuf)
  profile_at:usize = const() {"value":128}
  profile_bytes:usize = const() {"value":32}
  profile_admitted:readbuf = borrow.read_range(profile_work,profile_at,profile_bytes)
  profile_status:u64 = call(profile_admitted) {"function":"wid_step_profile_check"}
  _ = loan.end(profile_admitted)
  profile_zero:u64 = const() {"value":0}
  profile_ok:bool = compare.eq(profile_status,profile_zero)
  branch profile_ok stage(profile_raw,profile_ledger,profile_work) refused(profile_status)
block stage(stage_raw:readbuf,stage_ledger:mutbuf,stage_work:mutbuf)
  stage_options:u64 = call(stage_raw,stage_work) {"function":"wid_step_stage"}
  stage_wnowait:u64 = const() {"value":16777216}
  stage_observation_bits:u64 = bit.and(stage_options,stage_wnowait)
  stage_zero:u64 = const() {"value":0}
  stage_observation:bool = compare.ne(stage_observation_bits,stage_zero)
  branch stage_observation observe(stage_ledger,stage_work) plan(stage_ledger,stage_work)
block observe(observe_ledger:mutbuf,observe_work:mutbuf)
  observe_q_at:usize = const() {"value":160}
  observe_q_bytes:usize = const() {"value":64}
  observe_ledger_at:usize = const() {"value":0}
  observe_ledger_bytes:usize = const() {"value":128}
  observe_reply_at:usize = const() {"value":512}
  observe_reply_bytes:usize = const() {"value":32}
  observe_q:readbuf = borrow.read_range(observe_work,observe_q_at,observe_q_bytes)
  observe_current:readbuf = borrow.read_range(observe_ledger,observe_ledger_at,observe_ledger_bytes)
  observe_reply:mutbuf = borrow.mut_range(observe_work,observe_reply_at,observe_reply_bytes)
  observe_status:u64 = call(observe_q,observe_current,observe_reply) {"function":"native_task_wait_observe"}
  _ = loan.end(observe_reply)
  _ = loan.end(observe_current)
  _ = loan.end(observe_q)
  observe_zero:u64 = const() {"value":0}
  observe_ok:bool = compare.eq(observe_status,observe_zero)
  branch observe_ok publish(observe_ledger,observe_work) refused(observe_status)
block plan(plan_ledger:mutbuf,plan_work:mutbuf)
  plan_q_at:usize = const() {"value":160}
  plan_q_bytes:usize = const() {"value":64}
  plan_ledger_at:usize = const() {"value":0}
  plan_ledger_bytes:usize = const() {"value":128}
  plan_output_at:usize = const() {"value":224}
  plan_output_bytes:usize = const() {"value":288}
  plan_q:readbuf = borrow.read_range(plan_work,plan_q_at,plan_q_bytes)
  plan_current:readbuf = borrow.read_range(plan_ledger,plan_ledger_at,plan_ledger_bytes)
  plan_output:mutbuf = borrow.mut_range(plan_work,plan_output_at,plan_output_bytes)
  plan_status:u64 = call(plan_q,plan_current,plan_output) {"function":"native_task_wait_plan"}
  _ = loan.end(plan_output)
  _ = loan.end(plan_current)
  _ = loan.end(plan_q)
  plan_zero:u64 = const() {"value":0}
  plan_ok:bool = compare.eq(plan_status,plan_zero)
  branch plan_ok consume(plan_ledger,plan_work) refused(plan_status)
block consume(consume_ledger:mutbuf,consume_work:mutbuf)
  consume_plan_at:usize = const() {"value":224}
  consume_plan_bytes:usize = const() {"value":288}
  consume_reply_at:usize = const() {"value":512}
  consume_reply_bytes:usize = const() {"value":32}
  consume_plan:readbuf = borrow.read_range(consume_work,consume_plan_at,consume_plan_bytes)
  consume_reply:mutbuf = borrow.mut_range(consume_work,consume_reply_at,consume_reply_bytes)
  consume_status:u64 = call(consume_plan,consume_ledger,consume_reply) {"function":"native_task_wait_consume"}
  _ = loan.end(consume_reply)
  _ = loan.end(consume_plan)
  consume_zero:u64 = const() {"value":0}
  consume_ok:bool = compare.eq(consume_status,consume_zero)
  branch consume_ok publish(consume_ledger,consume_work) refused(consume_status)
block publish(publish_ledger:mutbuf,publish_work:mutbuf)
  publish_ledger_at:usize = const() {"value":0}
  publish_ledger_bytes:usize = const() {"value":128}
  publish_current:readbuf = borrow.read_range(publish_ledger,publish_ledger_at,publish_ledger_bytes)
  publish_written:u32 = call(publish_work,publish_current) {"function":"wid_step_publish"}
  _ = loan.end(publish_current)
  publish_success:u64 = const() {"value":0}
  ret(publish_success)
block refused(refused_status:u64)
  ret(refused_status)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
end
fn wid_step_raw_check(start_raw:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_raw:readbuf)
  start_version_at:u64 = const() {"value":24}
  start_version:u64 = call(start_raw,start_version_at) {"function":"wid_step_read"}
  start_one:u64 = const() {"value":1}
  start_version_ok:bool = compare.eq(start_version,start_one)
  start_reserved_at:u64 = const() {"value":56}
  start_reserved:u64 = call(start_raw,start_reserved_at) {"function":"wid_step_read"}
  start_zero:u64 = const() {"value":0}
  start_reserved_ok:bool = compare.eq(start_reserved,start_zero)
  start_format_ok:bool = bool.and(start_version_ok,start_reserved_ok)
  branch start_format_ok accepted() invalid()
block accepted()
  accepted_zero:u64 = const() {"value":0}
  ret(accepted_zero)
block invalid()
  invalid_error:u64 = const() {"value":18446744073709551594}
  ret(invalid_error)
end
fn wid_step_profile_check(start_admitted:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_admitted:readbuf)
  start_which_at:u64 = const() {"value":8}
  start_which:u64 = call(start_admitted,start_which_at) {"function":"wid_step_read"}
  start_pid_selector:u64 = const() {"value":1}
  start_selector_ok:bool = compare.le(start_which,start_pid_selector)
  start_options_at:u64 = const() {"value":24}
  start_options:u64 = call(start_admitted,start_options_at) {"function":"wid_step_read"}
  start_required_mask:u64 = const() {"value":4278190078}
  start_required_bits:u64 = bit.and(start_options,start_required_mask)
  start_wexited:u64 = const() {"value":4}
  start_options_ok:bool = compare.eq(start_required_bits,start_wexited)
  start_supported:bool = bool.and(start_selector_ok,start_options_ok)
  branch start_supported accepted() unsupported()
block accepted()
  accepted_zero:u64 = const() {"value":0}
  ret(accepted_zero)
block unsupported()
  unsupported_error:u64 = const() {"value":18446744073709551521}
  ret(unsupported_error)
end
fn wid_step_stage(start_raw:readbuf,start_work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_raw:readbuf,start_work:mutbuf)
  start_raw_epoch_at:u64 = const() {"value":32}
  start_epoch:u64 = call(start_raw,start_raw_epoch_at) {"function":"wid_step_read"}
  start_raw_parent_at:u64 = const() {"value":40}
  start_parent:u64 = call(start_raw,start_raw_parent_at) {"function":"wid_step_read"}
  start_raw_incarnation_at:u64 = const() {"value":48}
  start_incarnation:u64 = call(start_raw,start_raw_incarnation_at) {"function":"wid_step_read"}
  start_admitted_which_at:u64 = const() {"value":136}
  start_which:u64 = call(start_work,start_admitted_which_at) {"function":"wid_step_mut_word"}
  start_admitted_pid_at:u64 = const() {"value":144}
  start_pid:u64 = call(start_work,start_admitted_pid_at) {"function":"wid_step_mut_word"}
  start_admitted_raw_options_at:u64 = const() {"value":152}
  start_raw_options:u64 = call(start_work,start_admitted_raw_options_at) {"function":"wid_step_mut_word"}
  start_owner_options_mask:u64 = const() {"value":16777217}
  start_options:u64 = bit.and(start_raw_options,start_owner_options_mask)
  start_one:u64 = const() {"value":1}
  start_zero:u64 = const() {"value":0}
  start_version_at:u64 = const() {"value":160}
  start_version_written:u32 = call(start_work,start_version_at,start_one) {"function":"wid_step_write"}
  start_epoch_at:u64 = const() {"value":168}
  start_epoch_written:u32 = call(start_work,start_epoch_at,start_epoch) {"function":"wid_step_write"}
  start_parent_at:u64 = const() {"value":176}
  start_parent_written:u32 = call(start_work,start_parent_at,start_parent) {"function":"wid_step_write"}
  start_incarnation_at:u64 = const() {"value":184}
  start_incarnation_written:u32 = call(start_work,start_incarnation_at,start_incarnation) {"function":"wid_step_write"}
  start_selector_at:u64 = const() {"value":192}
  start_selector_written:u32 = call(start_work,start_selector_at,start_which) {"function":"wid_step_write"}
  start_pid_at:u64 = const() {"value":200}
  start_pid_written:u32 = call(start_work,start_pid_at,start_pid) {"function":"wid_step_write"}
  start_options_at:u64 = const() {"value":208}
  start_options_written:u32 = call(start_work,start_options_at,start_options) {"function":"wid_step_write"}
  start_reserved_at:u64 = const() {"value":216}
  start_reserved_written:u32 = call(start_work,start_reserved_at,start_zero) {"function":"wid_step_write"}
  start_plan_ready_at:u64 = const() {"value":224}
  start_plan_ready_written:u32 = call(start_work,start_plan_ready_at,start_zero) {"function":"wid_step_write"}
  ret(start_options)
end
fn wid_step_publish(start_work:mutbuf,start_current:readbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_work:mutbuf,start_current:readbuf)
  start_disposition_at:u64 = const() {"value":512}
  start_disposition:u64 = call(start_work,start_disposition_at) {"function":"wid_step_mut_word"}
  start_owner_result_at:u64 = const() {"value":520}
  start_owner_result:u64 = call(start_work,start_owner_result_at) {"function":"wid_step_mut_word"}
  start_owner_status_at:u64 = const() {"value":528}
  start_owner_status:u64 = call(start_work,start_owner_status_at) {"function":"wid_step_mut_word"}
  start_owner_options_at:u64 = const() {"value":208}
  start_owner_options:u64 = call(start_work,start_owner_options_at) {"function":"wid_step_mut_word"}
  start_epoch_after_at:u64 = const() {"value":16}
  start_epoch_after:u64 = call(start_current,start_epoch_after_at) {"function":"wid_step_read"}
  start_event_epoch_at:u64 = const() {"value":96}
  start_event_epoch:u64 = call(start_current,start_event_epoch_at) {"function":"wid_step_read"}
  start_zero:u64 = const() {"value":0}
  start_one:u64 = const() {"value":1}
  start_two:u64 = const() {"value":2}
  start_three:u64 = const() {"value":3}
  start_event:bool = compare.eq(start_disposition,start_three)
  start_present:bool = compare.ne(start_disposition,start_zero)
  start_no_child:bool = compare.eq(start_disposition,start_two)
  start_present_word:u64 = select(start_present,start_one,start_zero)
  start_event_word:u64 = select(start_event,start_one,start_zero)
  start_no_child_result:u64 = const() {"value":18446744073709551606}
  start_linux_result:u64 = select(start_no_child,start_no_child_result,start_zero)
  start_event_pid:u64 = select(start_event,start_owner_result,start_zero)
  start_event_status:u64 = select(start_event,start_owner_status,start_zero)
  start_exit_shift:u64 = const() {"value":8}
  start_exit_shifted:u64 = int.shr.checked(start_event_status,start_exit_shift)
  start_exit_mask:u64 = const() {"value":255}
  start_exit_code:u64 = bit.and(start_exit_shifted,start_exit_mask)
  start_visible_event_epoch:u64 = select(start_event,start_event_epoch,start_zero)
  start_wnowait:u64 = const() {"value":16777216}
  start_observation_bits:u64 = bit.and(start_owner_options,start_wnowait)
  start_observation:bool = compare.ne(start_observation_bits,start_zero)
  start_consuming:bool = compare.eq(start_observation_bits,start_zero)
  start_consumed:bool = bool.and(start_event,start_consuming)
  start_observation_word:u64 = select(start_observation,start_one,start_zero)
  start_consumed_word:u64 = select(start_consumed,start_one,start_zero)
  start_output_bytes:u64 = const() {"value":128}
  start_cld_exited:u64 = const() {"value":1}
  start_normal_code:u64 = select(start_event,start_cld_exited,start_zero)
  start_out_version_at:u64 = const() {"value":8}
  start_out_version_written:u32 = call(start_work,start_out_version_at,start_one) {"function":"wid_step_write"}
  start_out_bytes_at:u64 = const() {"value":16}
  start_out_bytes_written:u32 = call(start_work,start_out_bytes_at,start_output_bytes) {"function":"wid_step_write"}
  start_out_disposition_at:u64 = const() {"value":24}
  start_out_disposition_written:u32 = call(start_work,start_out_disposition_at,start_disposition) {"function":"wid_step_write"}
  start_out_present_at:u64 = const() {"value":32}
  start_out_present_written:u32 = call(start_work,start_out_present_at,start_present_word) {"function":"wid_step_write"}
  start_out_linux_result_at:u64 = const() {"value":40}
  start_out_linux_result_written:u32 = call(start_work,start_out_linux_result_at,start_linux_result) {"function":"wid_step_write"}
  start_out_event_at:u64 = const() {"value":48}
  start_out_event_written:u32 = call(start_work,start_out_event_at,start_event_word) {"function":"wid_step_write"}
  start_out_normal_code_at:u64 = const() {"value":56}
  start_out_normal_code_written:u32 = call(start_work,start_out_normal_code_at,start_normal_code) {"function":"wid_step_write"}
  start_out_pid_at:u64 = const() {"value":64}
  start_out_pid_written:u32 = call(start_work,start_out_pid_at,start_event_pid) {"function":"wid_step_write"}
  start_out_exit_code_at:u64 = const() {"value":72}
  start_out_exit_code_written:u32 = call(start_work,start_out_exit_code_at,start_exit_code) {"function":"wid_step_write"}
  start_out_wait_status_at:u64 = const() {"value":80}
  start_out_wait_status_written:u32 = call(start_work,start_out_wait_status_at,start_event_status) {"function":"wid_step_write"}
  start_out_consumed_at:u64 = const() {"value":88}
  start_out_consumed_written:u32 = call(start_work,start_out_consumed_at,start_consumed_word) {"function":"wid_step_write"}
  start_out_observation_at:u64 = const() {"value":96}
  start_out_observation_written:u32 = call(start_work,start_out_observation_at,start_observation_word) {"function":"wid_step_write"}
  start_out_epoch_after_at:u64 = const() {"value":104}
  start_out_epoch_after_written:u32 = call(start_work,start_out_epoch_after_at,start_epoch_after) {"function":"wid_step_write"}
  start_out_event_epoch_at:u64 = const() {"value":112}
  start_out_event_epoch_written:u32 = call(start_work,start_out_event_epoch_at,start_visible_event_epoch) {"function":"wid_step_write"}
  start_out_reserved_at:u64 = const() {"value":120}
  start_out_reserved_written:u32 = call(start_work,start_out_reserved_at,start_zero) {"function":"wid_step_write"}
  start_ready:u64 = const() {"value":3544407988527778120}
  start_ready_at:u64 = const() {"value":0}
  start_ready_written:u32 = call(start_work,start_ready_at,start_ready) {"function":"wid_step_write"}
  start_done:u32 = const() {"value":0}
  ret(start_done)
end
fn wid_step_read(start_bytes:readbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)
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
fn wid_step_mut_word(start_bytes:mutbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)
block start(start_bytes:mutbuf,start_at:u64)
  v1:readbuf = borrow.read(start_bytes)
  v2:u64 = call(v1,start_at) {"function":"wid_step_read"}
  _ = loan.end(v1)
  ret(v2)
end
fn wid_step_write(start_bytes:mutbuf,start_at:u64,start_value:u64) -> (u32) effects(write,trap) entry(start)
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
'''

def render() -> bytes:
    raw = HIA_SOURCE.encode("utf-8")
    if hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ValueError("Frozen caller source hash differs")
    if not raw.endswith(b"end\n") or raw.endswith(b"\n\n") or b"\n\n" in raw:
        raise ValueError("HIA source requires no blank lines and exactly one final LF")
    functions = tuple(name.decode("ascii") for name in
        re.findall(rb"^fn ([A-Za-z_0-9]+)\(", raw, re.MULTILINE))
    if functions != EXPECTED_FUNCTIONS:
        raise ValueError("Caller function inventory differs")
    if not raw.startswith(
        b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        b"exports(native_task_waitid_normal_step)\n"):
        raise ValueError("Caller profile/export differs")
    imports = re.findall(rb"^import ([A-Za-z_0-9]+)\(", raw, re.MULTILINE)
    expected = [b"native_task_waitid_admit", b"native_task_wait_plan",
                b"native_task_wait_consume", b"native_task_wait_observe"]
    if imports != expected:
        raise ValueError("Caller import inventory differs")
    for name in expected:
        if raw.count(b'{"function":"' + name + b'"}') != 1:
            raise ValueError("Expected one direct call site for " + name.decode("ascii"))
    return raw


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--check", type=Path, help="Compare an existing source without writing")
    choice.add_argument("--output", type=Path, help="Create a fresh source; refuse an existing path")
    args = parser.parse_args()
    raw = render()
    if args.check is not None:
        if args.check.read_bytes() != raw:
            raise SystemExit("Authored caller differs from the supplied HIA source")
        path = args.check
        status = "SOURCE_REPRODUCTION_MATCH"
    else:
        path = args.output
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            if stream.write(raw) != len(raw):
                raise OSError("Incomplete caller source write")
        status = "SOURCE_RENDERED"
    print(json.dumps(dict(status=status, path=str(path), bytes=len(raw),
        source_sha256=SOURCE_SHA256, provider_source_blobs=PROVIDER_SOURCE_BLOBS,
        compiler_executions=0, native_entries=0, linux_wait_syscalls=0,
        guest_executions=0, full_linux_acceptance="HOLD"), sort_keys=True))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Reproduce/check the frozen ordinary-owned wait4 normal-step HIA source only."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SOURCE_SHA256 = 'fbaa919f58f8082b17c2be0478920ba78f453b999b1a4ebf7af1e7ddc949694c'
FUNCTIONS = ('native_task_wait4_normal_step', 'w4s_publish', 'w4s_read64', 'w4s_write64', 'w4s_copy')
IMPORTS = ('native_task_wait4_plan', 'native_task_wait_consume')
HIA_SOURCE = 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_task_wait4_normal_step)\nimport native_task_wait4_plan(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\nimport native_task_wait_consume(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\nfn native_task_wait4_normal_step(start_raw:readbuf,start_live:mutbuf,start_work:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_raw:readbuf,start_live:mutbuf,start_work:mutbuf)\n  start_raw_bytes:usize = buffer.len(start_raw)\n  start_raw_wanted:usize = const() {"value":64}\n  start_raw_ok:bool = compare.eq(start_raw_bytes,start_raw_wanted)\n  start_live_bytes:usize = buffer.len(start_live)\n  start_live_wanted:usize = const() {"value":128}\n  start_live_ok:bool = compare.eq(start_live_bytes,start_live_wanted)\n  start_work_bytes:usize = buffer.len(start_work)\n  start_work_wanted:usize = const() {"value":640}\n  start_work_ok:bool = compare.eq(start_work_bytes,start_work_wanted)\n  start_pair_ok:bool = bool.and(start_raw_ok,start_live_ok)\n  start_shapes_ok:bool = bool.and(start_pair_ok,start_work_ok)\n  branch start_shapes_ok plan(start_raw,start_live,start_work) invalid()\nblock plan(plan_raw:readbuf,plan_live:mutbuf,plan_work:mutbuf)\n  plan_live_at:usize = const() {"value":0}\n  plan_live_bytes:usize = const() {"value":128}\n  plan_workspace_at:usize = const() {"value":256}\n  plan_workspace_bytes:usize = const() {"value":352}\n  plan_current:readbuf = borrow.read_range(plan_live,plan_live_at,plan_live_bytes)\n  plan_workspace:mutbuf = borrow.mut_range(plan_work,plan_workspace_at,plan_workspace_bytes)\n  plan_status:u64 = call(plan_raw,plan_current,plan_workspace) {"function":"native_task_wait4_plan"}\n  _ = loan.end(plan_workspace)\n  _ = loan.end(plan_current)\n  plan_zero:u64 = const() {"value":0}\n  plan_ok:bool = compare.eq(plan_status,plan_zero)\n  branch plan_ok stage(plan_live,plan_work) refused(plan_status)\nblock stage(stage_live:mutbuf,stage_work:mutbuf)\n  stage_original_at:usize = const() {"value":0}\n  stage_original_bytes:usize = const() {"value":128}\n  stage_private_at:usize = const() {"value":128}\n  stage_private_bytes:usize = const() {"value":128}\n  stage_original:readbuf = borrow.read_range(stage_live,stage_original_at,stage_original_bytes)\n  stage_private:mutbuf = borrow.mut_range(stage_work,stage_private_at,stage_private_bytes)\n  stage_copied:u32 = call(stage_original,stage_private) {"function":"w4s_copy"}\n  _ = loan.end(stage_private)\n  _ = loan.end(stage_original)\n  jump consume(stage_live,stage_work)\nblock consume(consume_live:mutbuf,consume_work:mutbuf)\n  consume_plan_at:usize = const() {"value":320}\n  consume_plan_bytes:usize = const() {"value":288}\n  consume_private_at:usize = const() {"value":128}\n  consume_private_bytes:usize = const() {"value":128}\n  consume_reply_at:usize = const() {"value":608}\n  consume_reply_bytes:usize = const() {"value":32}\n  consume_plan:readbuf = borrow.read_range(consume_work,consume_plan_at,consume_plan_bytes)\n  consume_private:mutbuf = borrow.mut_range(consume_work,consume_private_at,consume_private_bytes)\n  consume_reply:mutbuf = borrow.mut_range(consume_work,consume_reply_at,consume_reply_bytes)\n  consume_status:u64 = call(consume_plan,consume_private,consume_reply) {"function":"native_task_wait_consume"}\n  _ = loan.end(consume_reply)\n  _ = loan.end(consume_private)\n  _ = loan.end(consume_plan)\n  consume_zero:u64 = const() {"value":0}\n  consume_ok:bool = compare.eq(consume_status,consume_zero)\n  branch consume_ok commit(consume_live,consume_work) refused(consume_status)\nblock commit(commit_live:mutbuf,commit_work:mutbuf)\n  commit_done:u32 = call(commit_live,commit_work) {"function":"w4s_publish"}\n  commit_success:u64 = const() {"value":0}\n  ret(commit_success)\nblock refused(refused_status:u64)\n  ret(refused_status)\nblock invalid()\n  invalid_status:u64 = const() {"value":18446744073709551594}\n  ret(invalid_status)\nend\nfn w4s_publish(start_live:mutbuf,start_work:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(start_live:mutbuf,start_work:mutbuf)\n  read_at:usize = const() {"value":128}\n  read_bytes:usize = const() {"value":512}\n  private_read:readbuf = borrow.read_range(start_work,read_at,read_bytes)\n  disposition_at:u64 = const() {"value":480}\n  disposition:u64 = call(private_read,disposition_at) {"function":"w4s_read64"}\n  linux_result_at:u64 = const() {"value":488}\n  linux_result:u64 = call(private_read,linux_result_at) {"function":"w4s_read64"}\n  wait_status_at:u64 = const() {"value":496}\n  wait_status:u64 = call(private_read,wait_status_at) {"function":"w4s_read64"}\n  status_present_at:u64 = const() {"value":504}\n  status_present:u64 = call(private_read,status_present_at) {"function":"w4s_read64"}\n  return_present_at:u64 = const() {"value":456}\n  return_present:u64 = call(private_read,return_present_at) {"function":"w4s_read64"}\n  consumed_at:u64 = const() {"value":448}\n  consumed:u64 = call(private_read,consumed_at) {"function":"w4s_read64"}\n  epoch_after_at:u64 = const() {"value":16}\n  epoch_after:u64 = call(private_read,epoch_after_at) {"function":"w4s_read64"}\n  original_event_epoch_at:u64 = const() {"value":96}\n  original_event_epoch:u64 = call(private_read,original_event_epoch_at) {"function":"w4s_read64"}\n  _ = loan.end(private_read)\n  normal_disposition:u64 = const() {"value":3}\n  is_normal:bool = compare.eq(disposition,normal_disposition)\n  zero:u64 = const() {"value":0}\n  normal_child_pid:u64 = select(is_normal,linux_result,zero)\n  event_epoch:u64 = select(is_normal,original_event_epoch,zero)\n  version:u64 = const() {"value":1}\n  public_bytes:u64 = const() {"value":128}\n  public_8_at:u64 = const() {"value":8}\n  public_8_written:u32 = call(start_work,public_8_at,version) {"function":"w4s_write64"}\n  public_16_at:u64 = const() {"value":16}\n  public_16_written:u32 = call(start_work,public_16_at,public_bytes) {"function":"w4s_write64"}\n  public_24_at:u64 = const() {"value":24}\n  public_24_written:u32 = call(start_work,public_24_at,disposition) {"function":"w4s_write64"}\n  public_32_at:u64 = const() {"value":32}\n  public_32_written:u32 = call(start_work,public_32_at,return_present) {"function":"w4s_write64"}\n  public_40_at:u64 = const() {"value":40}\n  public_40_written:u32 = call(start_work,public_40_at,linux_result) {"function":"w4s_write64"}\n  public_48_at:u64 = const() {"value":48}\n  public_48_written:u32 = call(start_work,public_48_at,status_present) {"function":"w4s_write64"}\n  public_56_at:u64 = const() {"value":56}\n  public_56_written:u32 = call(start_work,public_56_at,wait_status) {"function":"w4s_write64"}\n  public_64_at:u64 = const() {"value":64}\n  public_64_written:u32 = call(start_work,public_64_at,normal_child_pid) {"function":"w4s_write64"}\n  public_72_at:u64 = const() {"value":72}\n  public_72_written:u32 = call(start_work,public_72_at,consumed) {"function":"w4s_write64"}\n  public_80_at:u64 = const() {"value":80}\n  public_80_written:u32 = call(start_work,public_80_at,epoch_after) {"function":"w4s_write64"}\n  public_88_at:u64 = const() {"value":88}\n  public_88_written:u32 = call(start_work,public_88_at,event_epoch) {"function":"w4s_write64"}\n  public_96_at:u64 = const() {"value":96}\n  public_96_written:u32 = call(start_work,public_96_at,zero) {"function":"w4s_write64"}\n  public_104_at:u64 = const() {"value":104}\n  public_104_written:u32 = call(start_work,public_104_at,zero) {"function":"w4s_write64"}\n  public_112_at:u64 = const() {"value":112}\n  public_112_written:u32 = call(start_work,public_112_at,zero) {"function":"w4s_write64"}\n  public_120_at:u64 = const() {"value":120}\n  public_120_written:u32 = call(start_work,public_120_at,zero) {"function":"w4s_write64"}\n  publish_ledger_at:usize = const() {"value":128}\n  publish_ledger_bytes:usize = const() {"value":128}\n  publish_ledger:readbuf = borrow.read_range(start_work,publish_ledger_at,publish_ledger_bytes)\n  publish_ledger_copied:u32 = call(publish_ledger,start_live) {"function":"w4s_copy"}\n  _ = loan.end(publish_ledger)\n  public_ready_at:u64 = const() {"value":0}\n  public_ready:u64 = const() {"value":3544424391007881544}\n  public_ready_written:u32 = call(start_work,public_ready_at,public_ready) {"function":"w4s_write64"}\n  done:u32 = const() {"value":0}\n  ret(done)\nend\nfn w4s_read64(start_bytes:readbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_bytes:readbuf,start_at:u64)\n  v1:u64 = const() {"value":0}\n  v2:u64 = const() {"value":0}\n  jump loop(start_bytes,start_at,v1,v2)\nblock loop(loop_bytes:readbuf,loop_at:u64,loop_i:u64,loop_value:u64)\n  v3:u64 = const() {"value":8}\n  v4:bool = compare.lt(loop_i,v3)\n  branch v4 byte(loop_bytes,loop_at,loop_i,loop_value) done(loop_value)\nblock byte(byte_bytes:readbuf,byte_at:u64,byte_i:u64,byte_value:u64)\n  v5:u64 = int.add.wrap(byte_at,byte_i)\n  v6:usize = int.cast(v5) {"mode":"wrap"}\n  v7:u8 = buffer.load(byte_bytes,v6)\n  v8:u64 = int.cast(v7) {"mode":"wrap"}\n  v9:u64 = const() {"value":8}\n  v10:u64 = int.mul.wrap(byte_i,v9)\n  v11:u64 = int.shl.checked(v8,v10)\n  v12:u64 = const() {"value":1}\n  v13:u64 = int.add.wrap(byte_i,v12)\n  v14:u64 = bit.or(byte_value,v11)\n  jump loop(byte_bytes,byte_at,v13,v14)\nblock done(done_value:u64)\n  ret(done_value)\nend\nfn w4s_write64(start_bytes:mutbuf,start_at:u64,start_value:u64) -> (u32) effects(write,trap) entry(start)\nblock start(start_bytes:mutbuf,start_at:u64,start_value:u64)\n  v1:u64 = const() {"value":0}\n  jump loop(start_bytes,start_at,start_value,v1)\nblock loop(loop_bytes:mutbuf,loop_at:u64,loop_value:u64,loop_i:u64)\n  v2:u64 = const() {"value":8}\n  v3:bool = compare.lt(loop_i,v2)\n  branch v3 byte(loop_bytes,loop_at,loop_value,loop_i) done()\nblock byte(byte_bytes:mutbuf,byte_at:u64,byte_value:u64,byte_i:u64)\n  v4:u64 = int.add.wrap(byte_at,byte_i)\n  v5:usize = int.cast(v4) {"mode":"wrap"}\n  v6:u64 = const() {"value":8}\n  v7:u64 = int.mul.wrap(byte_i,v6)\n  v8:u64 = int.shr.checked(byte_value,v7)\n  v9:u8 = int.cast(v8) {"mode":"wrap"}\n  _ = buffer.store(byte_bytes,v5,v9)\n  v10:u64 = const() {"value":1}\n  v11:u64 = int.add.wrap(byte_i,v10)\n  jump loop(byte_bytes,byte_at,byte_value,v11)\nblock done()\n  v12:u32 = const() {"value":0}\n  ret(v12)\nend\nfn w4s_copy(start_source:readbuf,start_destination:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(start_source:readbuf,start_destination:mutbuf)\n  start_length_usize:usize = buffer.len(start_source)\n  start_length:u64 = int.cast(start_length_usize) {"mode":"wrap"}\n  start_index:u64 = const() {"value":0}\n  jump loop(start_source,start_destination,start_length,start_index)\nblock loop(loop_source:readbuf,loop_destination:mutbuf,loop_length:u64,loop_index:u64)\n  loop_more:bool = compare.lt(loop_index,loop_length)\n  branch loop_more byte(loop_source,loop_destination,loop_length,loop_index) done()\nblock byte(byte_source:readbuf,byte_destination:mutbuf,byte_length:u64,byte_index:u64)\n  byte_at:usize = int.cast(byte_index) {"mode":"wrap"}\n  byte_value:u8 = buffer.load(byte_source,byte_at)\n  _ = buffer.store(byte_destination,byte_at,byte_value)\n  byte_one:u64 = const() {"value":1}\n  byte_next:u64 = int.add.wrap(byte_index,byte_one)\n  jump loop(byte_source,byte_destination,byte_length,byte_next)\nblock done()\n  done_status:u32 = const() {"value":0}\n  ret(done_status)\nend\n'

def render():
    raw = HIA_SOURCE.encode('utf-8')
    if hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ValueError('embedded source digest differs')
    if not raw.endswith(b'end\n') or b'\n\n' in raw:
        raise ValueError('source canonical line framing differs')
    if tuple(re.findall(r'^fn (\w+)\(', HIA_SOURCE, re.M)) != FUNCTIONS:
        raise ValueError('function inventory differs')
    if tuple(re.findall(r'^import (\w+)\(', HIA_SOURCE, re.M)) != IMPORTS:
        raise ValueError('external import inventory differs')
    if len(re.findall(r'^block ', HIA_SOURCE, re.M)) != 20:
        raise ValueError('block inventory differs')
    for name in IMPORTS:
        if HIA_SOURCE.count('{"function":"'+name+'"}') != 1:
            raise ValueError('external call count differs')
    top = HIA_SOURCE.split('fn w4s_publish(', 1)[0]
    gates = (
        'plan_ok:bool = compare.eq(plan_status,plan_zero)',
        'branch plan_ok stage(plan_live,plan_work) refused(plan_status)',
        'consume_ok:bool = compare.eq(consume_status,consume_zero)',
        'branch consume_ok commit(consume_live,consume_work) refused(consume_status)',
    )
    if not all(token in top for token in gates):
        raise ValueError('real full-u64 status gates differ')
    publication = HIA_SOURCE.split('fn w4s_publish(', 1)[1].split('fn w4s_read64(', 1)[0]
    if 'branch ' in publication or 'jump ' in publication:
        raise ValueError('publication contains an unexpected refusal edge')
    if not publication.index('public_120_written:') < publication.index('publish_ledger_copied:') < publication.index('public_ready_written:') < publication.index('ret(done)'):
        raise ValueError('payload / live-ledger / READY order differs')
    return raw

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', type=Path, metavar='SOURCE')
    mode.add_argument('--output', type=Path, metavar='NEW_SOURCE')
    mode.add_argument('--stdout', action='store_true')
    args = parser.parse_args()
    raw = render()
    if args.stdout:
        sys.stdout.buffer.write(raw)
        return
    if args.check is not None:
        path = args.check.resolve()
        if path.read_bytes() != raw:
            raise ValueError('candidate bytes differ from frozen author')
        status = 'SOURCE_REPRODUCTION_MATCH'
    else:
        path = args.output.resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            if stream.write(raw) != len(raw):
                raise OSError('short source write')
        if path.read_bytes() != raw:
            raise OSError('source readback differs')
        status = 'SOURCE_WRITTEN'
    print(json.dumps(dict(schema='heptakernel.task-wait4-normal-step-author.v1', status=status,
        path=str(path), bytes=len(raw), source_sha256=SOURCE_SHA256, functions=len(FUNCTIONS),
        blocks=20, exports=1, imports=2, source_only=True, compiler_executions=0,
        native_entries=0, Linux_wait_syscalls=0, guest_executions=0, full_linux_acceptance='HOLD'), sort_keys=True))

if __name__ == '__main__':
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the frozen ordinary waitid normal-step/siginfo composition source only."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Waitid composition source author requires unoptimized Python")

SOURCE_SHA256 = '7f1871c0871e00458e8bcf3cd2356d0d4531864a008b039c4348cb940abf0809'
FUNCTIONS = ('native_task_waitid_normal_siginfo_step', 'wic_request_valid', 'wic_stage', 'wic_publish', 'wic_read64', 'wic_write64', 'wic_copy')
IMPORTS = ('native_task_waitid_normal_step','native_task_waitid_siginfo_normal')
HIA_SOURCE = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_task_waitid_normal_siginfo_step)
import native_task_waitid_normal_step(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)
import native_task_waitid_siginfo_normal(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn native_task_waitid_normal_siginfo_step(start_request:readbuf,start_ledger:mutbuf,start_work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_request:readbuf,start_ledger:mutbuf,start_work:mutbuf)
  start_request_bytes:usize = buffer.len(start_request)
  start_request_wanted:usize = const() {"value":96}
  start_request_ok:bool = compare.eq(start_request_bytes,start_request_wanted)
  start_ledger_bytes:usize = buffer.len(start_ledger)
  start_ledger_wanted:usize = const() {"value":128}
  start_ledger_ok:bool = compare.eq(start_ledger_bytes,start_ledger_wanted)
  start_work_bytes:usize = buffer.len(start_work)
  start_work_wanted:usize = const() {"value":1088}
  start_work_ok:bool = compare.eq(start_work_bytes,start_work_wanted)
  start_pair_ok:bool = bool.and(start_request_ok,start_ledger_ok)
  start_shapes_ok:bool = bool.and(start_pair_ok,start_work_ok)
  branch start_shapes_ok header(start_request,start_ledger,start_work) invalid()
block header(header_request:readbuf,header_ledger:mutbuf,header_work:mutbuf)
  header_valid:bool = call(header_request) {"function":"wic_request_valid"}
  branch header_valid stage(header_request,header_ledger,header_work) invalid()
block stage(stage_request:readbuf,stage_ledger:mutbuf,stage_work:mutbuf)
  stage_ledger_at:usize = const() {"value":0}
  stage_ledger_bytes:usize = const() {"value":128}
  stage_original:readbuf = borrow.read_range(stage_ledger,stage_ledger_at,stage_ledger_bytes)
  stage_done:u32 = call(stage_request,stage_original,stage_work) {"function":"wic_stage"}
  _ = loan.end(stage_original)
  jump normal(stage_request,stage_ledger,stage_work)
block normal(normal_request:readbuf,normal_ledger:mutbuf,normal_work:mutbuf)
  normal_raw_at:usize = const() {"value":0}
  normal_raw_bytes:usize = const() {"value":64}
  normal_staged_ledger_at:usize = const() {"value":256}
  normal_staged_ledger_bytes:usize = const() {"value":128}
  normal_staged_work_at:usize = const() {"value":384}
  normal_staged_work_bytes:usize = const() {"value":544}
  normal_raw:readbuf = borrow.read_range(normal_request,normal_raw_at,normal_raw_bytes)
  normal_staged_ledger:mutbuf = borrow.mut_range(normal_work,normal_staged_ledger_at,normal_staged_ledger_bytes)
  normal_staged_work:mutbuf = borrow.mut_range(normal_work,normal_staged_work_at,normal_staged_work_bytes)
  normal_status:u64 = call(normal_raw,normal_staged_ledger,normal_staged_work) {"function":"native_task_waitid_normal_step"}
  _ = loan.end(normal_staged_work)
  _ = loan.end(normal_staged_ledger)
  _ = loan.end(normal_raw)
  normal_status_at:u64 = const() {"value":936}
  normal_status_written:u32 = call(normal_work,normal_status_at,normal_status) {"function":"wic_write64"}
  normal_zero:u64 = const() {"value":0}
  normal_ok:bool = compare.eq(normal_status,normal_zero)
  branch normal_ok format(normal_ledger,normal_work) refused(normal_status)
block format(format_ledger:mutbuf,format_work:mutbuf)
  format_context_at:usize = const() {"value":928}
  format_context_bytes:usize = const() {"value":32}
  format_result_at:usize = const() {"value":384}
  format_result_bytes:usize = const() {"value":128}
  format_siginfo_at:usize = const() {"value":960}
  format_siginfo_bytes:usize = const() {"value":128}
  format_context:readbuf = borrow.read_range(format_work,format_context_at,format_context_bytes)
  format_result:readbuf = borrow.read_range(format_work,format_result_at,format_result_bytes)
  format_siginfo:mutbuf = borrow.mut_range(format_work,format_siginfo_at,format_siginfo_bytes)
  format_status:u64 = call(format_context,format_result,format_siginfo) {"function":"native_task_waitid_siginfo_normal"}
  _ = loan.end(format_siginfo)
  _ = loan.end(format_result)
  _ = loan.end(format_context)
  format_zero:u64 = const() {"value":0}
  format_ok:bool = compare.eq(format_status,format_zero)
  branch format_ok commit(format_ledger,format_work) refused(format_status)
block commit(commit_ledger:mutbuf,commit_work:mutbuf)
  commit_done:u32 = call(commit_ledger,commit_work) {"function":"wic_publish"}
  commit_success:u64 = const() {"value":0}
  ret(commit_success)
block refused(refused_status:u64)
  ret(refused_status)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
end
fn wic_request_valid(start_request:readbuf) -> (bool) effects(read,trap) entry(start)
block start(start_request:readbuf)
  header_version_at:u64 = const() {"value":64}
  header_version:u64 = call(start_request,header_version_at) {"function":"wic_read64"}
  header_uid_at:u64 = const() {"value":72}
  header_uid:u64 = call(start_request,header_uid_at) {"function":"wic_read64"}
  header_reserved0_at:u64 = const() {"value":80}
  header_reserved0:u64 = call(start_request,header_reserved0_at) {"function":"wic_read64"}
  header_reserved1_at:u64 = const() {"value":88}
  header_reserved1:u64 = call(start_request,header_reserved1_at) {"function":"wic_read64"}
  header_one:u64 = const() {"value":1}
  header_uid_max:u64 = const() {"value":4294967295}
  header_zero:u64 = const() {"value":0}
  header_version_ok:bool = compare.eq(header_version,header_one)
  header_uid_ok:bool = compare.le(header_uid,header_uid_max)
  header_reserved0_ok:bool = compare.eq(header_reserved0,header_zero)
  header_reserved1_ok:bool = compare.eq(header_reserved1,header_zero)
  header_identity_ok:bool = bool.and(header_version_ok,header_uid_ok)
  header_reserved_ok:bool = bool.and(header_reserved0_ok,header_reserved1_ok)
  header_valid:bool = bool.and(header_identity_ok,header_reserved_ok)
  ret(header_valid)
end
fn wic_stage(start_request:readbuf,start_original:readbuf,start_work:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_request:readbuf,start_original:readbuf,start_work:mutbuf)
  stage_ledger_at:usize = const() {"value":256}
  stage_ledger_bytes:usize = const() {"value":128}
  stage_ledger:mutbuf = borrow.mut_range(start_work,stage_ledger_at,stage_ledger_bytes)
  stage_ledger_copied:u32 = call(start_original,stage_ledger) {"function":"wic_copy"}
  _ = loan.end(stage_ledger)
  stage_public_siginfo_at:usize = const() {"value":128}
  stage_public_siginfo_bytes:usize = const() {"value":128}
  stage_private_siginfo_at:usize = const() {"value":960}
  stage_private_siginfo_bytes:usize = const() {"value":128}
  stage_public_siginfo:readbuf = borrow.read_range(start_work,stage_public_siginfo_at,stage_public_siginfo_bytes)
  stage_private_siginfo:mutbuf = borrow.mut_range(start_work,stage_private_siginfo_at,stage_private_siginfo_bytes)
  stage_siginfo_copied:u32 = call(stage_public_siginfo,stage_private_siginfo) {"function":"wic_copy"}
  _ = loan.end(stage_private_siginfo)
  _ = loan.end(stage_public_siginfo)
  stage_uid_at:u64 = const() {"value":72}
  stage_uid:u64 = call(start_request,stage_uid_at) {"function":"wic_read64"}
  stage_one:u64 = const() {"value":1}
  stage_unavailable:u64 = const() {"value":18446744073709551605}
  stage_zero:u64 = const() {"value":0}
  stage_context_version_at:u64 = const() {"value":928}
  stage_context_version_written:u32 = call(start_work,stage_context_version_at,stage_one) {"function":"wic_write64"}
  stage_context_status_at:u64 = const() {"value":936}
  stage_context_status_written:u32 = call(start_work,stage_context_status_at,stage_unavailable) {"function":"wic_write64"}
  stage_context_uid_at:u64 = const() {"value":944}
  stage_context_uid_written:u32 = call(start_work,stage_context_uid_at,stage_uid) {"function":"wic_write64"}
  stage_context_reserved_at:u64 = const() {"value":952}
  stage_context_reserved_written:u32 = call(start_work,stage_context_reserved_at,stage_zero) {"function":"wic_write64"}
  stage_done:u32 = const() {"value":0}
  ret(stage_done)
end
fn wic_publish(start_ledger:mutbuf,start_work:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_ledger:mutbuf,start_work:mutbuf)
  publish_result_source_at:usize = const() {"value":392}
  publish_result_source_bytes:usize = const() {"value":120}
  publish_result_destination_at:usize = const() {"value":8}
  publish_result_destination_bytes:usize = const() {"value":120}
  publish_result_source:readbuf = borrow.read_range(start_work,publish_result_source_at,publish_result_source_bytes)
  publish_result_destination:mutbuf = borrow.mut_range(start_work,publish_result_destination_at,publish_result_destination_bytes)
  publish_result_copied:u32 = call(publish_result_source,publish_result_destination) {"function":"wic_copy"}
  _ = loan.end(publish_result_destination)
  _ = loan.end(publish_result_source)
  publish_signo_source_at:usize = const() {"value":960}
  publish_signo_source_bytes:usize = const() {"value":4}
  publish_signo_destination_at:usize = const() {"value":128}
  publish_signo_destination_bytes:usize = const() {"value":4}
  publish_signo_source:readbuf = borrow.read_range(start_work,publish_signo_source_at,publish_signo_source_bytes)
  publish_signo_destination:mutbuf = borrow.mut_range(start_work,publish_signo_destination_at,publish_signo_destination_bytes)
  publish_signo_copied:u32 = call(publish_signo_source,publish_signo_destination) {"function":"wic_copy"}
  _ = loan.end(publish_signo_destination)
  _ = loan.end(publish_signo_source)
  publish_errno_source_at:usize = const() {"value":964}
  publish_errno_source_bytes:usize = const() {"value":4}
  publish_errno_destination_at:usize = const() {"value":132}
  publish_errno_destination_bytes:usize = const() {"value":4}
  publish_errno_source:readbuf = borrow.read_range(start_work,publish_errno_source_at,publish_errno_source_bytes)
  publish_errno_destination:mutbuf = borrow.mut_range(start_work,publish_errno_destination_at,publish_errno_destination_bytes)
  publish_errno_copied:u32 = call(publish_errno_source,publish_errno_destination) {"function":"wic_copy"}
  _ = loan.end(publish_errno_destination)
  _ = loan.end(publish_errno_source)
  publish_code_source_at:usize = const() {"value":968}
  publish_code_source_bytes:usize = const() {"value":4}
  publish_code_destination_at:usize = const() {"value":136}
  publish_code_destination_bytes:usize = const() {"value":4}
  publish_code_source:readbuf = borrow.read_range(start_work,publish_code_source_at,publish_code_source_bytes)
  publish_code_destination:mutbuf = borrow.mut_range(start_work,publish_code_destination_at,publish_code_destination_bytes)
  publish_code_copied:u32 = call(publish_code_source,publish_code_destination) {"function":"wic_copy"}
  _ = loan.end(publish_code_destination)
  _ = loan.end(publish_code_source)
  publish_pid_source_at:usize = const() {"value":976}
  publish_pid_source_bytes:usize = const() {"value":4}
  publish_pid_destination_at:usize = const() {"value":144}
  publish_pid_destination_bytes:usize = const() {"value":4}
  publish_pid_source:readbuf = borrow.read_range(start_work,publish_pid_source_at,publish_pid_source_bytes)
  publish_pid_destination:mutbuf = borrow.mut_range(start_work,publish_pid_destination_at,publish_pid_destination_bytes)
  publish_pid_copied:u32 = call(publish_pid_source,publish_pid_destination) {"function":"wic_copy"}
  _ = loan.end(publish_pid_destination)
  _ = loan.end(publish_pid_source)
  publish_uid_source_at:usize = const() {"value":980}
  publish_uid_source_bytes:usize = const() {"value":4}
  publish_uid_destination_at:usize = const() {"value":148}
  publish_uid_destination_bytes:usize = const() {"value":4}
  publish_uid_source:readbuf = borrow.read_range(start_work,publish_uid_source_at,publish_uid_source_bytes)
  publish_uid_destination:mutbuf = borrow.mut_range(start_work,publish_uid_destination_at,publish_uid_destination_bytes)
  publish_uid_copied:u32 = call(publish_uid_source,publish_uid_destination) {"function":"wic_copy"}
  _ = loan.end(publish_uid_destination)
  _ = loan.end(publish_uid_source)
  publish_status_source_at:usize = const() {"value":984}
  publish_status_source_bytes:usize = const() {"value":4}
  publish_status_destination_at:usize = const() {"value":152}
  publish_status_destination_bytes:usize = const() {"value":4}
  publish_status_source:readbuf = borrow.read_range(start_work,publish_status_source_at,publish_status_source_bytes)
  publish_status_destination:mutbuf = borrow.mut_range(start_work,publish_status_destination_at,publish_status_destination_bytes)
  publish_status_copied:u32 = call(publish_status_source,publish_status_destination) {"function":"wic_copy"}
  _ = loan.end(publish_status_destination)
  _ = loan.end(publish_status_source)
  publish_ledger_at:usize = const() {"value":256}
  publish_ledger_bytes:usize = const() {"value":128}
  publish_ledger:readbuf = borrow.read_range(start_work,publish_ledger_at,publish_ledger_bytes)
  publish_ledger_copied:u32 = call(publish_ledger,start_ledger) {"function":"wic_copy"}
  _ = loan.end(publish_ledger)
  publish_ready_source_at:usize = const() {"value":384}
  publish_ready_source_bytes:usize = const() {"value":8}
  publish_ready_destination_at:usize = const() {"value":0}
  publish_ready_destination_bytes:usize = const() {"value":8}
  publish_ready_source:readbuf = borrow.read_range(start_work,publish_ready_source_at,publish_ready_source_bytes)
  publish_ready_destination:mutbuf = borrow.mut_range(start_work,publish_ready_destination_at,publish_ready_destination_bytes)
  publish_ready_copied:u32 = call(publish_ready_source,publish_ready_destination) {"function":"wic_copy"}
  _ = loan.end(publish_ready_destination)
  _ = loan.end(publish_ready_source)
  publish_done:u32 = const() {"value":0}
  ret(publish_done)
end
fn wic_read64(start_bytes:readbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)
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
fn wic_write64(start_bytes:mutbuf,start_at:u64,start_value:u64) -> (u32) effects(write,trap) entry(start)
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
fn wic_copy(start_source:readbuf,start_destination:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_source:readbuf,start_destination:mutbuf)
  start_length_usize:usize = buffer.len(start_source)
  start_length:u64 = int.cast(start_length_usize) {"mode":"wrap"}
  start_index:u64 = const() {"value":0}
  jump loop(start_source,start_destination,start_length,start_index)
block loop(loop_source:readbuf,loop_destination:mutbuf,loop_length:u64,loop_index:u64)
  loop_more:bool = compare.lt(loop_index,loop_length)
  branch loop_more byte(loop_source,loop_destination,loop_length,loop_index) done()
block byte(byte_source:readbuf,byte_destination:mutbuf,byte_length:u64,byte_index:u64)
  byte_at:usize = int.cast(byte_index) {"mode":"wrap"}
  byte_value:u8 = buffer.load(byte_source,byte_at)
  _ = buffer.store(byte_destination,byte_at,byte_value)
  byte_one:u64 = const() {"value":1}
  byte_next:u64 = int.add.wrap(byte_index,byte_one)
  jump loop(byte_source,byte_destination,byte_length,byte_next)
block done()
  done_status:u32 = const() {"value":0}
  ret(done_status)
end
'''

def render():
    raw=HIA_SOURCE.encode('utf-8')
    assert hashlib.sha256(raw).hexdigest()==SOURCE_SHA256
    assert raw.endswith(b'end\n') and not raw.endswith(b'\n\n') and b'\n\n' not in raw
    assert HIA_SOURCE.splitlines()[:2]==['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_task_waitid_normal_siginfo_step)']
    assert tuple(re.findall(r'^fn (\w+)\(',HIA_SOURCE,re.M))==FUNCTIONS
    assert tuple(re.findall(r'^import (\w+)\(',HIA_SOURCE,re.M))==IMPORTS
    assert len(re.findall(r'^block ',HIA_SOURCE,re.M))==23
    for name in IMPORTS:
        assert HIA_SOURCE.count('{"function":"'+name+'"}')==1
    top=HIA_SOURCE.split('fn wic_request_valid(',1)[0]
    assert top.index('normal_status:u64 = call(')<top.index('normal_status_written:u32 = call(')<top.index('branch normal_ok format(')
    assert 'call(normal_work,normal_status_at,normal_status) {"function":"wic_write64"}' in top
    assert 'branch normal_ok format(normal_ledger,normal_work) refused(normal_status)' in top
    assert 'branch format_ok commit(format_ledger,format_work) refused(format_status)' in top
    publication=HIA_SOURCE.split('fn wic_publish(',1)[1].split('fn wic_read64(',1)[0]
    assert 'branch ' not in publication and 'jump ' not in publication
    assert publication.index('publish_ledger_copied:')<publication.index('publish_ready_copied:')<publication.index('ret(publish_done)')
    assert publication.count('{"function":"wic_copy"}')==9
    return raw

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--check',type=Path,metavar='SOURCE')
    modes.add_argument('--output',type=Path,metavar='NEW_SOURCE')
    modes.add_argument('--stdout',action='store_true')
    args=parser.parse_args();raw=render()
    if args.stdout:
        sys.stdout.buffer.write(raw);return
    if args.check is not None:
        path=args.check.resolve();assert path.read_bytes()==raw
        status='SOURCE_REPRODUCTION_MATCH'
    else:
        path=args.output.resolve();path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as stream:assert stream.write(raw)==len(raw)
        assert path.read_bytes()==raw;status='SOURCE_WRITTEN'
    print(json.dumps(dict(schema='heptakernel.task-waitid-normal-siginfo-step-author.v1',status=status,path=str(path),bytes=len(raw),source_sha256=SOURCE_SHA256,functions=7,blocks=23,exports=1,imports=2,source_only=True,compiler_executions=0,native_entries=0,Linux_wait_syscalls=0,guest_executions=0,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()

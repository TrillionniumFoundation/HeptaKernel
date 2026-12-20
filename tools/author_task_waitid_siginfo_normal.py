#!/usr/bin/env python3
"""Reproduce the new ordinary waitid six-field formatter source only.

This author stores the canonical HIA text. Its structural checks do not execute or
interpret HIA and do not qualify a compiler, native object, Linux call or guest.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if not __debug__:
    raise SystemExit("Assertions must remain enabled for source reproduction")

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/task_waitid_siginfo_normal.hepta'
SOURCE_SHA256='b2c0ec6a185455f2064b613a41a2b2327118806e227282edc78656ca361bc58d'
FUNCTIONS=["native_task_waitid_siginfo_normal","wsi_context_valid","wsi_result_check","wsi_event_valid","wsi_publish","wsi_read64","wsi_write32"]
HIA_SOURCE=r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_task_waitid_siginfo_normal)
fn native_task_waitid_siginfo_normal(start_context:readbuf,start_result:readbuf,start_siginfo:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_context:readbuf,start_result:readbuf,start_siginfo:mutbuf)
  start_context_bytes:usize = buffer.len(start_context)
  start_context_wanted:usize = const() {"value":32}
  start_context_ok:bool = compare.eq(start_context_bytes,start_context_wanted)
  start_result_bytes:usize = buffer.len(start_result)
  start_result_wanted:usize = const() {"value":128}
  start_result_ok:bool = compare.eq(start_result_bytes,start_result_wanted)
  start_siginfo_bytes:usize = buffer.len(start_siginfo)
  start_siginfo_wanted:usize = const() {"value":128}
  start_siginfo_ok:bool = compare.eq(start_siginfo_bytes,start_siginfo_wanted)
  start_shapes_0:bool = const() {"value":true}
  start_shapes_1:bool = bool.and(start_shapes_0,start_context_ok)
  start_shapes_2:bool = bool.and(start_shapes_1,start_result_ok)
  start_shapes_3:bool = bool.and(start_shapes_2,start_siginfo_ok)
  branch start_shapes_3 prior(start_context,start_result,start_siginfo) invalid()
block prior(prior_context:readbuf,prior_result:readbuf,prior_siginfo:mutbuf)
  prior_component_status_at:u64 = const() {"value":8}
  prior_component_status:u64 = call(prior_context,prior_component_status_at) {"function":"wsi_read64"}
  prior_zero:u64 = const() {"value":0}
  prior_success:bool = compare.eq(prior_component_status,prior_zero)
  branch prior_success context(prior_context,prior_result,prior_siginfo) unavailable()
block context(context_context:readbuf,context_result:readbuf,context_siginfo:mutbuf)
  context_ok:bool = call(context_context) {"function":"wsi_context_valid"}
  branch context_ok result(context_context,context_result,context_siginfo) invalid()
block result(result_context:readbuf,result_result:readbuf,result_siginfo:mutbuf)
  result_status:u64 = call(result_result) {"function":"wsi_result_check"}
  result_zero:u64 = const() {"value":0}
  result_ok:bool = compare.eq(result_status,result_zero)
  branch result_ok publish(result_context,result_result,result_siginfo) refused(result_status)
block publish(publish_context:readbuf,publish_result:readbuf,publish_siginfo:mutbuf)
  publish_written:u32 = call(publish_context,publish_result,publish_siginfo) {"function":"wsi_publish"}
  publish_success:u64 = const() {"value":0}
  ret(publish_success)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
block unavailable()
  unavailable_status:u64 = const() {"value":18446744073709551605}
  ret(unavailable_status)
block refused(refused_status:u64)
  ret(refused_status)
end
fn wsi_context_valid(start_context:readbuf) -> (bool) effects(read,trap) entry(start)
block start(start_context:readbuf)
  context_version_at:u64 = const() {"value":0}
  context_version:u64 = call(start_context,context_version_at) {"function":"wsi_read64"}
  context_uid_at:u64 = const() {"value":16}
  context_uid:u64 = call(start_context,context_uid_at) {"function":"wsi_read64"}
  context_reserved_at:u64 = const() {"value":24}
  context_reserved:u64 = call(start_context,context_reserved_at) {"function":"wsi_read64"}
  context_one:u64 = const() {"value":1}
  context_uid_max:u64 = const() {"value":4294967295}
  context_zero:u64 = const() {"value":0}
  context_version_ok:bool = compare.eq(context_version,context_one)
  context_uid_ok:bool = compare.le(context_uid,context_uid_max)
  context_reserved_ok:bool = compare.eq(context_reserved,context_zero)
  context_valid_0:bool = const() {"value":true}
  context_valid_1:bool = bool.and(context_valid_0,context_version_ok)
  context_valid_2:bool = bool.and(context_valid_1,context_uid_ok)
  context_valid_3:bool = bool.and(context_valid_2,context_reserved_ok)
  ret(context_valid_3)
end
fn wsi_result_check(start_result:readbuf) -> (u64) effects(read,trap) entry(start)
block start(start_result:readbuf)
  check_magic_at:u64 = const() {"value":0}
  check_magic:u64 = call(start_result,check_magic_at) {"function":"wsi_read64"}
  check_version_at:u64 = const() {"value":8}
  check_version:u64 = call(start_result,check_version_at) {"function":"wsi_read64"}
  check_bytes_at:u64 = const() {"value":16}
  check_bytes:u64 = call(start_result,check_bytes_at) {"function":"wsi_read64"}
  check_disposition_at:u64 = const() {"value":24}
  check_disposition:u64 = call(start_result,check_disposition_at) {"function":"wsi_read64"}
  check_present_at:u64 = const() {"value":32}
  check_present:u64 = call(start_result,check_present_at) {"function":"wsi_read64"}
  check_linux_result_at:u64 = const() {"value":40}
  check_linux_result:u64 = call(start_result,check_linux_result_at) {"function":"wsi_read64"}
  check_event_present_at:u64 = const() {"value":48}
  check_event_present:u64 = call(start_result,check_event_present_at) {"function":"wsi_read64"}
  check_event_code_at:u64 = const() {"value":56}
  check_event_code:u64 = call(start_result,check_event_code_at) {"function":"wsi_read64"}
  check_consumed_at:u64 = const() {"value":88}
  check_consumed:u64 = call(start_result,check_consumed_at) {"function":"wsi_read64"}
  check_observing_at:u64 = const() {"value":96}
  check_observing:u64 = call(start_result,check_observing_at) {"function":"wsi_read64"}
  check_registry_epoch_at:u64 = const() {"value":104}
  check_registry_epoch:u64 = call(start_result,check_registry_epoch_at) {"function":"wsi_read64"}
  check_reserved_at:u64 = const() {"value":120}
  check_reserved:u64 = call(start_result,check_reserved_at) {"function":"wsi_read64"}
  check_ready:u64 = const() {"value":3544407988527778120}
  check_one:u64 = const() {"value":1}
  check_zero:u64 = const() {"value":0}
  check_size:u64 = const() {"value":128}
  check_disposition_max:u64 = const() {"value":3}
  check_echild_disposition:u64 = const() {"value":2}
  check_echild_result:u64 = const() {"value":18446744073709551606}
  check_magic_ok:bool = compare.eq(check_magic,check_ready)
  check_version_ok:bool = compare.eq(check_version,check_one)
  check_bytes_ok:bool = compare.eq(check_bytes,check_size)
  check_disposition_ok:bool = compare.le(check_disposition,check_disposition_max)
  check_observing_ok:bool = compare.le(check_observing,check_one)
  check_registry_ok:bool = compare.ne(check_registry_epoch,check_zero)
  check_reserved_ok:bool = compare.eq(check_reserved,check_zero)
  check_is_block:bool = compare.eq(check_disposition,check_zero)
  check_is_event:bool = compare.eq(check_disposition,check_disposition_max)
  check_is_echild:bool = compare.eq(check_disposition,check_echild_disposition)
  check_is_consuming:bool = compare.eq(check_observing,check_zero)
  check_consumes_event:bool = bool.and(check_is_event,check_is_consuming)
  check_present_wanted:u64 = select(check_is_block,check_zero,check_one)
  check_linux_wanted:u64 = select(check_is_echild,check_echild_result,check_zero)
  check_event_wanted:u64 = select(check_is_event,check_one,check_zero)
  check_consumed_wanted:u64 = select(check_consumes_event,check_one,check_zero)
  check_present_ok:bool = compare.eq(check_present,check_present_wanted)
  check_linux_ok:bool = compare.eq(check_linux_result,check_linux_wanted)
  check_event_present_ok:bool = compare.eq(check_event_present,check_event_wanted)
  check_event_code_ok:bool = compare.eq(check_event_code,check_event_wanted)
  check_consumed_ok:bool = compare.eq(check_consumed,check_consumed_wanted)
  check_common_0:bool = const() {"value":true}
  check_common_1:bool = bool.and(check_common_0,check_magic_ok)
  check_common_2:bool = bool.and(check_common_1,check_version_ok)
  check_common_3:bool = bool.and(check_common_2,check_bytes_ok)
  check_common_4:bool = bool.and(check_common_3,check_disposition_ok)
  check_common_5:bool = bool.and(check_common_4,check_observing_ok)
  check_common_6:bool = bool.and(check_common_5,check_registry_ok)
  check_common_7:bool = bool.and(check_common_6,check_reserved_ok)
  check_common_8:bool = bool.and(check_common_7,check_present_ok)
  check_common_9:bool = bool.and(check_common_8,check_linux_ok)
  check_common_10:bool = bool.and(check_common_9,check_event_present_ok)
  check_common_11:bool = bool.and(check_common_10,check_event_code_ok)
  check_common_12:bool = bool.and(check_common_11,check_consumed_ok)
  branch check_common_12 classify(start_result,check_disposition) invalid()
block classify(classify_result:readbuf,classify_disposition:u64)
  classify_event_disposition:u64 = const() {"value":3}
  classify_is_event:bool = compare.eq(classify_disposition,classify_event_disposition)
  branch classify_is_event event(classify_result) no_event(classify_result,classify_disposition)
block event(event_result:readbuf)
  event_ok:bool = call(event_result) {"function":"wsi_event_valid"}
  branch event_ok good() invalid()
block no_event(no_event_result:readbuf,no_event_disposition:u64)
  no_event_pid_at:u64 = const() {"value":64}
  no_event_pid:u64 = call(no_event_result,no_event_pid_at) {"function":"wsi_read64"}
  no_event_exit_code_at:u64 = const() {"value":72}
  no_event_exit_code:u64 = call(no_event_result,no_event_exit_code_at) {"function":"wsi_read64"}
  no_event_wait_status_at:u64 = const() {"value":80}
  no_event_wait_status:u64 = call(no_event_result,no_event_wait_status_at) {"function":"wsi_read64"}
  no_event_event_epoch_at:u64 = const() {"value":112}
  no_event_event_epoch:u64 = call(no_event_result,no_event_event_epoch_at) {"function":"wsi_read64"}
  no_event_pair:u64 = bit.or(no_event_pid,no_event_exit_code)
  no_event_triple:u64 = bit.or(no_event_pair,no_event_wait_status)
  no_event_fields:u64 = bit.or(no_event_triple,no_event_event_epoch)
  no_event_zero:u64 = const() {"value":0}
  no_event_valid:bool = compare.eq(no_event_fields,no_event_zero)
  branch no_event_valid completion(no_event_disposition) invalid()
block completion(completion_disposition:u64)
  completion_zero:u64 = const() {"value":0}
  completion_is_block:bool = compare.eq(completion_disposition,completion_zero)
  branch completion_is_block unavailable() good()
block good()
  good_status:u64 = const() {"value":0}
  ret(good_status)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
block unavailable()
  unavailable_status:u64 = const() {"value":18446744073709551605}
  ret(unavailable_status)
end
fn wsi_event_valid(start_result:readbuf) -> (bool) effects(read,trap) entry(start)
block start(start_result:readbuf)
  event_pid_at:u64 = const() {"value":64}
  event_pid:u64 = call(start_result,event_pid_at) {"function":"wsi_read64"}
  event_exit_code_at:u64 = const() {"value":72}
  event_exit_code:u64 = call(start_result,event_exit_code_at) {"function":"wsi_read64"}
  event_wait_status_at:u64 = const() {"value":80}
  event_wait_status:u64 = call(start_result,event_wait_status_at) {"function":"wsi_read64"}
  event_observing_at:u64 = const() {"value":96}
  event_observing:u64 = call(start_result,event_observing_at) {"function":"wsi_read64"}
  event_registry_epoch_at:u64 = const() {"value":104}
  event_registry_epoch:u64 = call(start_result,event_registry_epoch_at) {"function":"wsi_read64"}
  event_event_epoch_at:u64 = const() {"value":112}
  event_event_epoch:u64 = call(start_result,event_event_epoch_at) {"function":"wsi_read64"}
  event_zero:u64 = const() {"value":0}
  event_one:u64 = const() {"value":1}
  event_pid_max:u64 = const() {"value":2147483647}
  event_exit_max:u64 = const() {"value":255}
  event_status_unit:u64 = const() {"value":256}
  event_pid_positive:bool = compare.gt(event_pid,event_zero)
  event_pid_bounded:bool = compare.le(event_pid,event_pid_max)
  event_exit_bounded:bool = compare.le(event_exit_code,event_exit_max)
  event_encoded_wanted:u64 = int.mul.wrap(event_exit_code,event_status_unit)
  event_encoding_ok:bool = compare.eq(event_wait_status,event_encoded_wanted)
  event_epoch_positive:bool = compare.gt(event_event_epoch,event_zero)
  event_epoch_bounded:bool = compare.le(event_event_epoch,event_registry_epoch)
  event_is_observation:bool = compare.eq(event_observing,event_one)
  event_consumption_age:bool = compare.lt(event_event_epoch,event_registry_epoch)
  event_age_ok:bool = bool.or(event_is_observation,event_consumption_age)
  event_valid_0:bool = const() {"value":true}
  event_valid_1:bool = bool.and(event_valid_0,event_pid_positive)
  event_valid_2:bool = bool.and(event_valid_1,event_pid_bounded)
  event_valid_3:bool = bool.and(event_valid_2,event_exit_bounded)
  event_valid_4:bool = bool.and(event_valid_3,event_encoding_ok)
  event_valid_5:bool = bool.and(event_valid_4,event_epoch_positive)
  event_valid_6:bool = bool.and(event_valid_5,event_epoch_bounded)
  event_valid_7:bool = bool.and(event_valid_6,event_age_ok)
  ret(event_valid_7)
end
fn wsi_publish(start_context:readbuf,start_result:readbuf,start_siginfo:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_context:readbuf,start_result:readbuf,start_siginfo:mutbuf)
  publish_disposition_at:u64 = const() {"value":24}
  publish_disposition:u64 = call(start_result,publish_disposition_at) {"function":"wsi_read64"}
  publish_code_at:u64 = const() {"value":56}
  publish_code:u64 = call(start_result,publish_code_at) {"function":"wsi_read64"}
  publish_pid_at:u64 = const() {"value":64}
  publish_pid:u64 = call(start_result,publish_pid_at) {"function":"wsi_read64"}
  publish_exit_at:u64 = const() {"value":72}
  publish_exit:u64 = call(start_result,publish_exit_at) {"function":"wsi_read64"}
  publish_context_uid_at:u64 = const() {"value":16}
  publish_context_uid:u64 = call(start_context,publish_context_uid_at) {"function":"wsi_read64"}
  publish_event_disposition:u64 = const() {"value":3}
  publish_sigchld:u64 = const() {"value":17}
  publish_zero:u64 = const() {"value":0}
  publish_is_event:bool = compare.eq(publish_disposition,publish_event_disposition)
  publish_signo:u64 = select(publish_is_event,publish_sigchld,publish_zero)
  publish_uid:u64 = select(publish_is_event,publish_context_uid,publish_zero)
  publish_output_signo_at:u64 = const() {"value":0}
  publish_signo_written:u32 = call(start_siginfo,publish_output_signo_at,publish_signo) {"function":"wsi_write32"}
  publish_output_errno_at:u64 = const() {"value":4}
  publish_errno_written:u32 = call(start_siginfo,publish_output_errno_at,publish_zero) {"function":"wsi_write32"}
  publish_output_code_at:u64 = const() {"value":8}
  publish_code_written:u32 = call(start_siginfo,publish_output_code_at,publish_code) {"function":"wsi_write32"}
  publish_output_pid_at:u64 = const() {"value":16}
  publish_pid_written:u32 = call(start_siginfo,publish_output_pid_at,publish_pid) {"function":"wsi_write32"}
  publish_output_uid_at:u64 = const() {"value":20}
  publish_uid_written:u32 = call(start_siginfo,publish_output_uid_at,publish_uid) {"function":"wsi_write32"}
  publish_output_status_at:u64 = const() {"value":24}
  publish_status_written:u32 = call(start_siginfo,publish_output_status_at,publish_exit) {"function":"wsi_write32"}
  publish_done:u32 = const() {"value":0}
  ret(publish_done)
end
fn wsi_read64(start_bytes:readbuf,start_at:u64) -> (u64) effects(read,trap) entry(start)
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
fn wsi_write32(start_bytes:mutbuf,start_at:u64,start_value:u64) -> (u32) effects(write,trap) entry(start)
block start(start_bytes:mutbuf,start_at:u64,start_value:u64)
  v1:u64 = const() {"value":0}
  jump loop(start_bytes,start_at,start_value,v1)
block loop(loop_bytes:mutbuf,loop_at:u64,loop_value:u64,loop_i:u64)
  v2:u64 = const() {"value":4}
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

def render():
    raw=HIA_SOURCE.encode('utf-8')
    assert raw.endswith(b'\n') and not raw.endswith(b'\n\n')
    assert b'\n\n' not in raw
    assert hashlib.sha256(raw).hexdigest()==SOURCE_SHA256
    lines=HIA_SOURCE.splitlines()
    assert lines[:2]==['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf',
        'exports(native_task_waitid_siginfo_normal)']
    assert not any(line.startswith('import ') for line in lines)
    names=re.findall(r'^fn (\w+)\(',HIA_SOURCE,re.M)
    assert names==list(FUNCTIONS)
    definitions=set();blocks=set();block_count=0
    for line in lines:
        if line.startswith('fn '):
            definitions=set();blocks=set()
        elif line.startswith('block '):
            match=re.fullmatch(r'block (\w+)\((.*)\)',line)
            assert match is not None and match[1] not in blocks
            blocks.add(match[1]);block_count+=1
            for item in match[2].split(',') if match[2] else ():
                name=item.split(':',1)[0]
                assert name not in definitions,name
                definitions.add(name)
        else:
            match=re.match(r'  (\w+):[a-z0-9]+ = ',line)
            if match:
                name=match[1];assert name not in definitions,name
                definitions.add(name)
    assert block_count==27
    assert HIA_SOURCE.count('_ = buffer.store(')==1
    export=HIA_SOURCE.split('fn wsi_context_valid(',1)[0]
    assert export.index('branch start_shapes_3 prior(')<export.index('block prior(')
    assert export.index('branch prior_success context(')<export.index('block result(')
    assert 'branch prior_success context(prior_context,prior_result,prior_siginfo) unavailable()' in export
    assert 'call(prior_context,prior_component_status_at) {"function":"wsi_read64"}' in export
    assert 'call(prior_result' not in export
    publication=HIA_SOURCE.split('fn wsi_publish(',1)[1].split('fn wsi_read64(',1)[0]
    offsets=[int(value) for value in re.findall(
        r'publish_output_\w+_at:u64 = const\(\) \{"value":([0-9]+)\}',publication)]
    assert offsets==[0,4,8,16,20,24]
    assert publication.count('{"function":"wsi_write32"}')==6
    assert 'branch ' not in publication
    writer=HIA_SOURCE.split('fn wsi_write32(',1)[1]
    assert 'v2:u64 = const() {"value":4}' in writer
    assert 'v6:u64 = const() {"value":8}' in writer
    footprint={offset+byte for offset in offsets for byte in range(4)}
    assert footprint==set(range(0,12))|set(range(16,28))
    assert len(footprint)==24 and len(set(range(128))-footprint)==104
    return raw

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--check',type=Path,metavar='SOURCE')
    modes.add_argument('--output',type=Path,metavar='NEW_SOURCE')
    modes.add_argument('--stdout',action='store_true')
    args=parser.parse_args()
    raw=render()
    if args.stdout:
        sys.stdout.buffer.write(raw);return
    if args.check is not None:
        path=args.check.resolve()
        assert path.read_bytes()==raw
        status='SOURCE_REPRODUCTION_MATCH'
    else:
        path=args.output.resolve()
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as stream:
            assert stream.write(raw)==len(raw)
        assert path.read_bytes()==raw
        status='SOURCE_WRITTEN'
    print(json.dumps(dict(schema='heptakernel.task-waitid-siginfo-normal-author.v1',
        status=status,path=str(path),bytes=len(raw),source_sha256=SOURCE_SHA256,
        functions=len(FUNCTIONS),exports=1,imports=0,source_only=True,
        compiler_executions=0,native_entries=0,linux_wait_syscalls=0,
        guest_executions=0),sort_keys=True))

if __name__=='__main__':main()

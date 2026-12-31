#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author uname through the retained disk-init ownership and copy-out path."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_usercopy_frame as base
SOURCE=ROOT/'src/disk_init_uname_frame_v1.hepta'
ABI=ROOT/'compatibility/disk-init-uname-frame-v1-abi.json'
EXPORT='native_disk_init_uname_frame_v1'
OWNER='native_uname64_initial_uts_v1'
OWNER_SOURCE=ROOT/'src/uname64_initial_uts_v1.hepta'
BASE_SHA256='d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e'
OWNER_SHA256='3bc8346b765c680d2e823bf3783eed478985e34346c6600b4b7f2237d3b2f0e3'
UTS_BYTES=390
IMPORT='import '+OWNER+'(mutbuf) -> (u32) effects(write,trap)\n'
OLD_EDGE=' legacy(ucb_ioctl_select_io_raw,ucb_ioctl_select_io_user,ucb_ioctl_select_io_context)\n'
NEW_EDGE=' uname_select(ucb_ioctl_select_io_raw,ucb_ioctl_select_io_user,ucb_ioctl_select_io_context)\n'
ANCHOR='block legacy(ucb_legacy_lraw:mutbuf,ucb_legacy_luser:mutbuf,ucb_legacy_lcontext:mutbuf)\n'
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def blocks():
    t=base.Text();t.serial=100000
    t.line('block uname_select(raw:mutbuf,user:mutbuf,context:mutbuf)')
    nr=t.op('u64','bit.and',t.read('raw',112),t.c(0xffffffff,'u64'))
    selected=t.op('bool','compare.eq',nr,t.c(63,'u64'))
    t.line('  branch '+selected+' uname_process(raw,user,context) legacy(raw,user,context)')
    t.line('block uname_process(raw:mutbuf,user:mutbuf,context:mutbuf)')
    good=[t.op('bool','compare.eq',t.read('context',base.PROCESS_AT+8*i),t.c(0,'u64')) for i in range(4)]
    active=t.op('bool','bool.and',t.op('bool','bool.and',good[0],good[1]),t.op('bool','bool.and',good[2],good[3]))
    t.line('  branch '+active+' uname_initialize(raw,user,context) stopped()')
    t.line('block uname_initialize(raw:mutbuf,user:mutbuf,context:mutbuf)')
    t.write('context',base.ADAPTER_AT,t.c(0,'u64'))
    t.write('context',base.ADAPTER_AT+8,t.c(0,'u64'))
    status=t.call('u32','uc_frame_adapter_apply','raw','context')
    valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
    t.line('  branch '+valid+' uname_identity(raw,user,context) returned('+status+')')
    t.line('block uname_identity(raw:mutbuf,user:mutbuf,context:mutbuf)')
    t.call('u32','uc_frame_snapshot','context')
    uts=t.borrow('mutbuf','context',base.STAGE_AT,UTS_BYTES)
    status=t.call('u32',OWNER,uts);t.end(uts)
    valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
    t.line('  branch '+valid+' uname_address(raw,user,context) returned('+status+')')
    t.line('block uname_address(raw:mutbuf,user:mutbuf,context:mutbuf)')
    address=t.read('context',base.REQUEST_AT+24)
    legacy=t.op('bool','bool.and',
        t.op('bool','compare.ge',address,t.c(base.LEGACY_START,'u64')),
        t.op('bool','compare.lt',address,t.c(base.LEGACY_END,'u64')))
    t.line('  branch '+legacy+' uname_legacy(raw,user,context,'+address+') uname_plan(raw,context,'+address+')')
    t.line('block uname_legacy(raw:mutbuf,user:mutbuf,context:mutbuf,address:u64)')
    fits=t.op('bool','compare.le','address',t.c(base.LEGACY_END-UTS_BYTES,'u64'))
    error=t.c((1<<64)-14,'u64')
    t.line('  branch '+fits+' uname_legacy_copy(raw,user,context,address) result(raw,context,'+error+')')
    t.line('block uname_legacy_copy(raw:mutbuf,user:mutbuf,context:mutbuf,address:u64)')
    t.call('u32','uname_frame_store_legacy_v1','user','context','address')
    zero=t.c(0,'u64');t.line('  jump result(raw,context,'+zero+')')
    t.line('block uname_plan(raw:mutbuf,context:mutbuf,address:u64)')
    for index,value in enumerate((base.REQUEST_MAGIC,1,1,None,UTS_BYTES,0,0,0)):
        t.write('context',base.PLAN_REQUEST_AT+8*index,'address' if value is None else t.c(value,'u64'))
    request=t.borrow('readbuf','context',base.PLAN_REQUEST_AT,base.PLAN_REQUEST_BYTES)
    owners=t.borrow('readbuf','context',0,base.OWNER_BYTES)
    plan=t.borrow('mutbuf','context',base.PLAN_AT,base.PLAN_BYTES)
    status=t.call('u64','native_disk_init_usercopy_plan',request,owners,plan)
    t.end(request,owners,plan)
    valid=t.op('bool','compare.eq',status,t.c(0,'u64'))
    t.line('  branch '+valid+' uname_planned(raw,context) plan_error(raw,context,'+status+')')
    t.line('block uname_planned(raw:mutbuf,context:mutbuf)')
    planned=t.read('context',base.PLAN_AT+40)
    bounded=t.op('bool','compare.le',planned,t.c(UTS_BYTES,'u64'))
    error=t.c((1<<64)-5,'u64')
    t.line('  branch '+bounded+' uname_transfer(raw,context,'+planned+') result(raw,context,'+error+')')
    t.line('block uname_transfer(raw:mutbuf,context:mutbuf,planned:u64)')
    plan=t.borrow('readbuf','context',base.PLAN_AT,base.PLAN_BYTES)
    owners=t.borrow('readbuf','context',0,base.OWNER_BYTES)
    stage=t.borrow('mutbuf','context',base.STAGE_AT,base.STAGE_BYTES)
    copied=t.call('u64','native_disk_init_usercopy',plan,owners,stage)
    t.end(plan,owners,stage)
    exact=t.op('bool','compare.eq',copied,'planned')
    error=t.c((1<<64)-5,'u64')
    t.line('  branch '+exact+' uname_copied(raw,context,'+copied+') result(raw,context,'+error+')')
    t.line('block uname_copied(raw:mutbuf,context:mutbuf,copied:u64)')
    complete=t.op('bool','compare.eq','copied',t.c(UTS_BYTES,'u64'))
    result=t.op('u64','select',complete,t.c(0,'u64'),t.c((1<<64)-14,'u64'))
    t.line('  jump result(raw,context,'+result+')')
    return base.unique_block_parameters(t.text())

def helper():
    t=base.Text();t.serial=110000
    t.line('fn uname_frame_store_legacy_v1(user:mutbuf,context:mutbuf,address:u64) -> (u32) effects(read,write,trap) entry(start)')
    t.line('block start(user:mutbuf,context:mutbuf,address:u64)')
    relative=t.op('u64','int.sub.wrap','address',t.c(base.LEGACY_START,'u64'))
    offset=t.value('usize','int.cast('+relative+') {"mode":"wrap"}')
    zero=t.c(0)
    t.line('  jump copy(user,context,'+offset+','+zero+')')
    t.line('block copy(user:mutbuf,context:mutbuf,offset:usize,index:usize)')
    more=t.op('bool','compare.lt','index',t.c(UTS_BYTES))
    t.line('  branch '+more+' byte(user,context,offset,index) done()')
    t.line('block byte(user:mutbuf,context:mutbuf,offset:usize,index:usize)')
    source=t.op('usize','int.add.wrap',t.c(base.STAGE_AT),'index')
    byte=t.op('u8','buffer.load','context',source)
    target=t.op('usize','int.add.wrap','offset','index')
    t.line('  _ = buffer.store(user,'+target+','+byte+')')
    next_index=t.op('usize','int.add.wrap','index',t.c(1))
    t.line('  jump copy(user,context,offset,'+next_index+')')
    t.line('block done()')
    zero=t.c(0,'u32');t.line('  ret('+zero+')');t.line('end')
    return base.unique_block_parameters(t.text())

def compose():
    original,base_abi=base.compose()
    assert original==base.SOURCE.read_bytes()
    assert sha(original)==BASE_SHA256
    assert sha(OWNER_SOURCE.read_bytes())==OWNER_SHA256
    old=original.decode();new=old
    assert new.count('exports('+base.EXPORT+')\n')==1
    assert new.count('fn '+base.EXPORT+'(')==1
    new=new.replace('exports('+base.EXPORT+')\n','exports('+EXPORT+')\n'+IMPORT,1)
    new=new.replace('fn '+base.EXPORT+'(','fn '+EXPORT+'(',1)
    assert new.count(OLD_EDGE)==new.count(ANCHOR)==1
    added=blocks();added_helper=helper()
    new=new.replace(OLD_EDGE,NEW_EDGE,1).replace(ANCHOR,added+ANCHOR,1)+added_helper
    reverse=new.removesuffix(added_helper).replace(added+ANCHOR,ANCHOR,1).replace(NEW_EDGE,OLD_EDGE,1)
    reverse=reverse.replace(IMPORT,'',1).replace('exports('+EXPORT+')','exports('+base.EXPORT+')',1)
    reverse=reverse.replace('fn '+EXPORT+'(','fn '+base.EXPORT+'(',1)
    assert reverse==old
    source=new.encode()
    abi=dict(schema='heptakernel.disk-init-uname-frame-abi.v1',profile=base.PROFILE,
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),export=EXPORT,
        parameters=['mutbuf','mutbuf','mutbuf'],result='u32',
        effects=['privilege','read','write','trap'],root_bytes=[160,4096,base.CONTEXT_BYTES],
        regions=base_abi['regions'],
        retained=dict(source=str(base.SOURCE.relative_to(ROOT)),source_sha256=BASE_SHA256,
            abi=str(base.ABI.relative_to(ROOT)),abi_sha256=sha(base.ABI.read_bytes()),
            exact_inverse_reconstruction=True,all_previous_routes_unchanged=True),
        initial_identity=dict(source=str(OWNER_SOURCE.relative_to(ROOT)),source_sha256=OWNER_SHA256,
            export=OWNER,bytes=UTS_BYTES,field_count=6,field_bytes=65,stage_offset=base.STAGE_AT),
        dispatch=dict(syscall=63,syscall_mask=0xffffffff,pointer_saved_offset=24,pointer_raw_offset=72,
            process_state_must_be_zero=True,frame_adapter_unchanged=True,original_saved_snapshot_unchanged=True),
        legacy=dict(interval=[base.LEGACY_START,base.LEGACY_END],last_start=base.LEGACY_END-UTS_BYTES,
            full_interval_required=True,incomplete_no_write=True),
        owned=dict(planner='native_disk_init_usercopy_plan',transfer='native_disk_init_usercopy',
            direction=1,requested_bytes=UTS_BYTES,planned_prefix_bound_checked_before_transfer=True,
            incomplete_prefix_errno=-14,admitted_prefix_is_copied=True,
            transfer_must_equal_planned_prefix=True,unexpected_transfer_errno=-5,
            owner_memory_readonly=True,vfs_state_unchanged=True,stage_tail_unchanged=True),
        native_import_call_counts=dict(native_disk_init_usercopy_plan=6,native_disk_init_usercopy=6,
            native_uname64_initial_uts_v1=1),
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    return source,abi

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args();source,abi=compose()
    declared=(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==declared
    else:
        SOURCE.write_bytes(source);ABI.write_bytes(declared)
    print(json.dumps(dict(status='PASS',source=str(SOURCE),source_sha256=sha(source),
        exact_inverse_reconstruction=True,default_runtime_adopted=False)))
if __name__=='__main__':main()

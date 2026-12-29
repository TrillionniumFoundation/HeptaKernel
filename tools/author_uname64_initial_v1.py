#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the initial UTS identity and raw-frame uname HIA route."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('uname authoring requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from author_disk_init_vm_frame import Text
OWNER_EXPORT = 'native_uname64_initial_uts_v1'
FRAME_EXPORT = 'native_uname64_frame_v1'
OWNER_SOURCE = ROOT / 'src/uname64_initial_uts_v1.hepta'
FRAME_SOURCE = ROOT / 'src/x86_uname64_frame_v1.hepta'
ABI = ROOT / 'compatibility/uname64-initial-v1-abi.json'
ADAPTER = ROOT / 'src/x86_vfs_syscall_frame.hepta'
PROVIDER = ROOT / 'src/x86_uname64.hepta'
ADAPTER_SHA256 = '4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326'
PROVIDER_SHA256 = 'c31a231fd33d31250da87c8d0a3fa79065d399c964012395b911614e35cb67de'
PROFILE = 'hepta.hia.program.disjoint.v1'
FIELDS = {'sysname':'Linux', 'nodename':'heptakernel', 'release':'0.1.0-heptakernel',
          'version':'HIA native kernel', 'machine':'x86_64', 'domainname':'(none)'}
RECORD = b''.join(value.encode('ascii').ljust(65,b'\0') for value in FIELDS.values())
assert len(RECORD) == 390 and all(len(value.encode('ascii')) < 65 for value in FIELDS.values())
PRIVATE_NAMES = {'f0':'vf_adapter', 'read_req':'vf_read_req', 'read_frame':'vf_read_frame', 'write_word':'vf_write_word'}
def sha(data): return hashlib.sha256(data).hexdigest()

def owner_source():
    t = Text()
    t.line(f'hia-asm.v1 {PROFILE} selfhost_elf'); t.line(f'exports({OWNER_EXPORT})')
    t.line(f'fn {OWNER_EXPORT}(uts:mutbuf) -> (u32) effects(write,trap) entry(start)')
    t.line('block start(uts:mutbuf)')
    valid = t.op('bool','compare.eq',t.op('usize','buffer.len','uts'),t.c(390))
    t.line('  branch '+valid+' clear(uts,'+t.c(0)+') invalid()')
    t.line('block clear(clear_uts:mutbuf,clear_index:usize)')
    more = t.op('bool','compare.lt','clear_index',t.c(390))
    t.line('  branch '+more+' octet(clear_uts,clear_index) identity(clear_uts)')
    t.line('block octet(byte_uts:mutbuf,byte_index:usize)')
    zero = t.c(0,'u8'); t.line('  _ = buffer.store(byte_uts,byte_index,'+zero+')')
    following = t.op('usize','int.add.wrap','byte_index',t.c(1))
    t.line('  jump clear(byte_uts,'+following+')')
    t.line('block identity(identity_uts:mutbuf)')
    for index, byte in enumerate(RECORD):
        if byte:
            at, value = t.c(index),t.c(byte,'u8')
            t.line('  _ = buffer.store(identity_uts,'+at+','+value+')')
    t.line('  ret('+t.c(0,'u32')+')'); t.line('block invalid()')
    t.line('  ret('+t.c(22,'u32')+')'); t.line('end')
    return t.text().encode()

def adapter_body():
    raw=ADAPTER.read_bytes(); assert sha(raw)==ADAPTER_SHA256
    header,body=raw.split(b'\n',1)
    assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert set(re.findall(rb'^fn ([A-Za-z0-9_]+)\(',body,re.M))=={n.encode() for n in PRIVATE_NAMES}
    for old,new in PRIVATE_NAMES.items():
        body=body.replace(('fn '+old+'(').encode(),('fn '+new+'(').encode())
        body=body.replace(('"function":"'+old+'"').encode(),('"function":"'+new+'"').encode())
    return body

def frame_source():
    assert sha(PROVIDER.read_bytes())==PROVIDER_SHA256
    t=Text(); t.line(f'hia-asm.v1 {PROFILE} selfhost_elf'); t.line(f'exports({FRAME_EXPORT})')
    t.line(f'import {OWNER_EXPORT}(mutbuf) -> (u32) effects(write,trap)')
    t.line('import native_uname64(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)')
    t.line(f'fn {FRAME_EXPORT}(raw:mutbuf,user:mutbuf,workspace:mutbuf) -> (u32) effects(read,write,trap) entry(start)')
    t.line('block start(raw:mutbuf,user:mutbuf,workspace:mutbuf)')
    checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',name),t.c(size)) for name,size in (('raw',160),('user',4096),('workspace',544))]
    valid=t.op('bool','bool.and',t.op('bool','bool.and',checks[0],checks[1]),checks[2])
    t.line('  branch '+valid+' capture(raw,user,workspace) invalid()')
    t.line('block capture(craw:mutbuf,cuser:mutbuf,cworkspace:mutbuf)')
    zero=t.c(0,'u64'); t.write('cworkspace',128,zero); t.write('cworkspace',136,zero)
    request=t.borrow('readbuf','cworkspace',128,16); saved=t.borrow('mutbuf','cworkspace',0,128)
    status=t.call('u32','vf_adapter',request,saved,'craw'); t.endloan(saved); t.endloan(request)
    valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
    t.line('  branch '+valid+' identity(craw,cuser,cworkspace) returned('+status+')')
    t.line('block identity(iraw:mutbuf,iuser:mutbuf,iworkspace:mutbuf)')
    uts=t.borrow('mutbuf','iworkspace',144,390); status=t.call('u32',OWNER_EXPORT,uts); t.endloan(uts)
    valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
    t.line('  branch '+valid+' publish(iraw,iuser,iworkspace) returned('+status+')')
    t.line('block publish(praw:mutbuf,puser:mutbuf,pworkspace:mutbuf)')
    saved=t.borrow('readbuf','pworkspace',0,128); uts=t.borrow('readbuf','pworkspace',144,390)
    result=t.call('u64','native_uname64',saved,uts,'puser'); t.endloan(uts); t.endloan(saved)
    t.write('pworkspace',128,t.c(1,'u64')); t.write('pworkspace',136,result)
    request=t.borrow('readbuf','pworkspace',128,16); saved=t.borrow('mutbuf','pworkspace',0,128)
    status=t.call('u32','vf_adapter',request,saved,'praw'); t.endloan(saved); t.endloan(request)
    t.line('  ret('+status+')'); t.line('block returned(returned_status:u32)'); t.line('  ret(returned_status)')
    t.line('block invalid()'); t.line('  ret('+t.c(1,'u32')+')'); t.line('end')
    return t.text().encode()+adapter_body()

def contract():
    return dict(schema='heptakernel.uname64-initial-v1-abi.v1',profile=PROFILE,fields=FIELDS,uts_bytes=390,field_bytes=65,
        initial_namespace_immutable=True,identity_owned_by_hia_constants=True,release_identifies_heptakernel=True,
        owner=dict(source=str(OWNER_SOURCE.relative_to(ROOT)),source_sha256=sha(owner_source()),export=OWNER_EXPORT,
            parameters=['mutbuf'],root_bytes=[390],result='u32',effects=['write','trap'],invalid_size_status=22,complete_zero_padding=True),
        frame=dict(source=str(FRAME_SOURCE.relative_to(ROOT)),source_sha256=sha(frame_source()),export=FRAME_EXPORT,
            parameters=['mutbuf','mutbuf','mutbuf'],root_bytes=[160,4096,544],result='u32',effects=['read','write','trap'],
            regions={'saved':[0,128],'adapter':[128,16],'uts':[144,390],'reserved':[534,10]},
            user_virtual_window=[0x600000,0x601000],bytes_copied=390,invalid_shape_status=1,raw_rax_offset=112,
            non_rax_raw_bytes_preserved=True,private_workspace_required=True,syscall_number_low32=True),
        preserved_adapter=dict(path=str(ADAPTER.relative_to(ROOT)),sha256=ADAPTER_SHA256,body_unchanged_except_private_names=True),
        preserved_provider=dict(path=str(PROVIDER.relative_to(ROOT)),sha256=PROVIDER_SHA256),
        source_scope={'uts_mutation':False,'uname26':False,'compat_machine_override':False,'default_runtime_adoption':False,'owned_usercopy':False},
        full_linux_acceptance='HOLD')

def outputs():
    return ((OWNER_SOURCE,owner_source()),(FRAME_SOURCE,frame_source()),(ABI,(json.dumps(contract(),sort_keys=True,indent=2)+'\n').encode()))
def check():
    for path,raw in outputs(): assert path.read_bytes()==raw,str(path)
    return contract()
def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--write',action='store_true'); a=p.parse_args()
    if a.write:
        for path,raw in outputs(): path.write_bytes(raw)
    result=check(); print(json.dumps({'status':'PASS','owner_sha256':result['owner']['source_sha256'],'frame_sha256':result['frame']['source_sha256']}))
if __name__=='__main__': main()

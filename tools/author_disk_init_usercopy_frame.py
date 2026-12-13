#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author owned-buffer I/O and bounded metadata input/output HIA coordination."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
from author_disk_init_vm_frame import Text as BaseText
import author_disk_init_owned_iovec as iovec

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_usercopy_frame.hepta'
ABI=ROOT/'compatibility/disk-init-usercopy-frame-abi.json'
ADAPTER=ROOT/'src/x86_vfs_syscall_frame.hepta'
PROFILE='hepta.hia.program.userviews.v1'
EXPORT='native_disk_init_usercopy_frame'
CONTEXT_BYTES,OWNER_BYTES=iovec.CONTEXT_BYTES,65600
NAMESPACE_AT,NAMESPACE_BYTES,PACKET_AT,PACKET_BYTES=65600,96,65696,224
STAGE_AT,STAGE_BYTES=66016,4096
STATE_AT,STATE_BYTES=70112,9024
SAVED_AT,ADAPTER_AT,PROCESS_AT=79136,79264,79280
REQUEST_AT,REQUEST_BYTES=79312,136
PLAN_REQUEST_AT,PLAN_REQUEST_BYTES=79448,64
PLAN_AT,PLAN_BYTES=79512,192
PATH_REQUEST_AT,PATH_REQUEST_BYTES=79704,64
PATH_PLAN_AT,PATH_PLAN_BYTES=79768,192
PATH_BYTES=64
PATH_WINDOWS=((0x40000000,0x40008000),(0x40200000,0x40240000))
LEGACY_START,LEGACY_END=0x600000,0x601000
REQUEST_MAGIC=int.from_bytes(b'HKUCQ001','little')
U64=(1<<64)-1
PRIVATE_NAMES={'f0':'uc_frame_adapter','read_req':'uc_frame_read_req',
               'read_frame':'uc_frame_read_frame','write_word':'uc_frame_write_word'}
IMPORTS={
 'native_disk_init_vm_frame':('mutbuf,mutbuf,mutbuf','u32','privilege,read,write,trap'),
 'native_disk_init_usercopy_plan':('readbuf,readbuf,mutbuf','u64','read,write,trap'),
 'vfs_write_preflight':('readbuf,mutbuf','u64','read,trap'),
 'vfs_read_stage':('readbuf,mutbuf,mutbuf','u64','read,write,trap'),
 'native_vfs_write_commit':('mutbuf,mutbuf,mutbuf','u64','read,write,trap'),
 'vfs_read_commit':('mutbuf,mutbuf,mutbuf','u64','read,write,trap'),
 'native_vfs_fstat':('readbuf,mutbuf,readbuf','u64','read,write,trap'),
 'native_vfs_open_packet':('readbuf,readbuf,mutbuf','u32','read,write,trap'),
 'native_vfs_newfstatat':('readbuf,mutbuf,readbuf','u64','read,write,trap'),
 'vfs_open_syscalls':('readbuf,mutbuf,mutbuf','u32','read,write,trap'),
 'native_vfs_legacy_open':('mutbuf,mutbuf,mutbuf','u32','read,write,trap'),
 'vfs_fionread_syscalls':('readbuf,mutbuf,mutbuf','u32','read,write,trap'),
 'vfs_dupfd_syscalls':('readbuf,mutbuf,mutbuf','u32','read,write,trap'),
 'vfs_pio_preflight':('readbuf,mutbuf','u64','read,trap'),
 'vfs_pread_stage':('readbuf,mutbuf,mutbuf','u64','read,write,trap'),
 'vfs_pio_commit':('mutbuf,mutbuf,mutbuf','u64','read,write,trap'),
 'open_owner_rwf':('readbuf,mutbuf,mutbuf','u32','read,write,trap'),
 'ram_file_positional':('readbuf,mutbuf,mutbuf','u32','read,write,trap'),
 'native_disk_init_usercopy':('readbuf,readbuf,mutbuf','u64','privilege,read,write,trap')}
PROVIDERS={
 'vfs_write_preflight':'src/x86_vfs_write_preflight.hepta',
 'vfs_read_preflight':'src/x86_vfs_read_preflight.hepta',
 'vfs_read_stage':'src/x86_vfs_read_stage.hepta',
 'native_vfs_write_commit':'src/x86_vfs_write_commit.hepta',
 'vfs_read_commit':'src/x86_vfs_read_commit.hepta',
 'vfs_exec_io_syscalls':'src/x86_vfs_exec_io_syscalls.hepta',
 'native_vfs_fstat':'src/x86_vfs_fstat.hepta',
 'native_vfs_open_packet':'src/x86_vfs_open_packet.hepta',
 'native_vfs_newfstatat':'src/x86_vfs_newfstatat.hepta',
 'vfs_open_syscalls':'src/x86_vfs_open_syscalls.hepta',
 'native_vfs_legacy_open':'src/x86_vfs_legacy_open.hepta',
 'vfs_fionread_syscalls':'src/x86_vfs_fionread_syscalls.hepta',
 'vfs_dupfd_syscalls':'src/x86_vfs_dupfd_syscalls.hepta',
 'vfs_pio_preflight':'src/x86_vfs_pio_preflight.hepta',
 'vfs_pread_stage':'src/x86_vfs_pread_stage.hepta',
 'vfs_pio_commit':'src/x86_vfs_pio_commit.hepta',
 'vfs_exec_pio_syscalls':'src/x86_vfs_exec_pio_syscalls.hepta',
 'open_owner_rwf':'src/vfs_open_owner_rwf.hepta',
 'ram_file_positional':'src/vfs_ram_file_pwrite.hepta'}
sha=lambda raw:hashlib.sha256(raw).hexdigest()

class Text(BaseText):
 def read(self,root,offset):return self.call('u64','uc_frame_read_frame',root,self.c(offset))
 def write(self,root,offset,value):return self.call('u32','uc_frame_write_word',root,self.c(offset),value)
 def end(self,*loans):
  for loan in reversed(loans):self.endloan(loan)

def unique_block_parameters(text):
 """Keep parameter identities distinct in the compiler's function-wide SSA."""
 result=[];mapping={}
 for line in text.splitlines():
  if line.startswith(('fn ','end')):mapping={}
  if line.startswith('block '):
   match=re.fullmatch(r'block ([A-Za-z0-9_]+)\((.*)\)',line);assert match
   label,parameters=match.groups()
   mapping={} if label=='start' else {name:'ucb_'+label+'_'+name for name in re.findall(r'([A-Za-z0-9_]+):',parameters)}
   for old,new in mapping.items():parameters=re.sub(r'\b'+old+r'\b',new,parameters)
   result.append('block '+label+'('+parameters+')');continue
  if mapping:
   pattern=r'\b('+'|'.join(map(re.escape,mapping))+r')\b'
   line=re.sub(pattern,lambda match:mapping[match.group()],line)
  result.append(line)
 return '\n'.join(result)+'\n'

def adapter_body():
 header,body=ADAPTER.read_bytes().split(b'\n',1)
 assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
 assert set(re.findall(rb'^fn ([A-Za-z0-9_]+)\(',body,re.M))=={name.encode() for name in PRIVATE_NAMES}
 for old,new in PRIVATE_NAMES.items():
  body=body.replace(('fn '+old+'(').encode(),('fn '+new+'(').encode())
  body=body.replace(('"function":"'+old+'"').encode(),('"function":"'+new+'"').encode())
 return body

def wrapper_body():
 t=Text()
 t.line('fn '+EXPORT+'(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u32) effects(privilege,read,write,trap) entry(start)')
 t.line('block start(raw:mutbuf,user:mutbuf,context:mutbuf)')
 checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',root),t.c(size)) for root,size in (('raw',160),('user',4096),('context',CONTEXT_BYTES))]
 valid=t.op('bool','bool.and',t.op('bool','bool.and',checks[0],checks[1]),checks[2])
 t.line('  branch '+valid+' select(raw,user,context) invalid()')
 t.line('block select(sraw:mutbuf,suser:mutbuf,scontext:mutbuf)')
 nr=t.op('u64','bit.and',t.read('sraw',112),t.c(0xffffffff,'u64'))
 reading=t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(0,'u64')),t.op('bool','compare.eq',nr,t.c(17,'u64')))
 writing=t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(1,'u64')),t.op('bool','compare.eq',nr,t.c(18,'u64')))
 sequential=t.op('bool','bool.or',reading,writing);address=t.read('sraw',80)
 legacy=t.op('bool','bool.and',t.op('bool','compare.ge',address,t.c(LEGACY_START,'u64')),t.op('bool','compare.lt',address,t.c(LEGACY_END,'u64')))
 owned=t.op('bool','bool.and',sequential,t.op('bool','bool.not',legacy))
 at_stat=t.op('bool','compare.eq',nr,t.c(262,'u64'))
 metadata_number=t.op('bool','bool.or',t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(4,'u64')),t.op('bool','compare.eq',nr,t.c(5,'u64'))),t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(6,'u64')),at_stat))
 metadata_address=t.op('u64','select',at_stat,t.read('sraw',88),address)
 metadata_legacy=t.op('bool','bool.and',t.op('bool','compare.ge',metadata_address,t.c(LEGACY_START,'u64')),t.op('bool','compare.lt',metadata_address,t.c(LEGACY_END,'u64')))
 at_open=t.op('bool','compare.eq',nr,t.c(257,'u64'))
 open_number=t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(2,'u64')),at_open)
 at_path=t.op('bool','bool.or',at_stat,at_open)
 pathname=t.op('u64','select',at_path,address,t.read('sraw',72))
 pathname_owned=t.call('bool','uc_frame_owned_path',pathname)
 pathname_number=t.op('bool','compare.ne',nr,t.c(5,'u64'))
 pathname_route=t.op('bool','bool.and',pathname_number,pathname_owned)
 metadata=t.op('bool','bool.and',metadata_number,t.op('bool','bool.or',t.op('bool','bool.not',metadata_legacy),pathname_route))
 opening=t.op('bool','bool.and',open_number,pathname_owned)
 metadata=t.op('bool','bool.or',metadata,opening)
 sequential_vector=t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(19,'u64')),t.op('bool','compare.eq',nr,t.c(20,'u64')))
 positional_vector=t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(295,'u64')),t.op('bool','compare.eq',nr,t.c(296,'u64')))
 rwf_vector=t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(327,'u64')),t.op('bool','compare.eq',nr,t.c(328,'u64')))
 vectored=t.op('bool','bool.or',sequential_vector,t.op('bool','bool.or',positional_vector,rwf_vector))
 t.line('  branch '+vectored+' iovec_process(sraw,suser,scontext) scalar_select(sraw,suser,scontext,'+owned+','+reading+','+metadata+')')
 t.line('block scalar_select(sraw:mutbuf,suser:mutbuf,scontext:mutbuf,owned:bool,reading:bool,metadata:bool)')
 t.line('  branch owned process(sraw,scontext,reading) stat_select(sraw,suser,scontext,metadata)')
 t.line('block stat_select(stat_raw:mutbuf,stat_user:mutbuf,stat_context:mutbuf,metadata:bool)')
 t.line('  branch metadata stat_process(stat_raw,stat_user,stat_context) ioctl_select(stat_raw,stat_user,stat_context)')
 t.line('block ioctl_select(io_raw:mutbuf,io_user:mutbuf,io_context:mutbuf)')
 nr=t.op('u64','bit.and',t.read('io_raw',112),t.c(0xffffffff,'u64'))
 ioctl=t.op('bool','compare.eq',nr,t.c(16,'u64'))
 t.line('  branch '+ioctl+' ioctl_process(io_raw,io_user,io_context) legacy(io_raw,io_user,io_context)')
 t.line('block legacy(lraw:mutbuf,luser:mutbuf,lcontext:mutbuf)')
 prefix=t.borrow('mutbuf','lcontext',0,iovec.VM_CONTEXT_BYTES)
 result=t.call('u32','native_disk_init_vm_frame','lraw','luser',prefix);t.end(prefix);t.line('  ret('+result+')')
 t.line('block iovec_process(iov_raw:mutbuf,iov_user:mutbuf,iov_context:mutbuf)')
 checks=[t.op('bool','compare.eq',t.read('iov_context',PROCESS_AT+offset),t.c(0,'u64')) for offset in (0,8,16,24)]
 valid=t.op('bool','bool.and',t.op('bool','bool.and',checks[0],checks[1]),t.op('bool','bool.and',checks[2],checks[3]))
 t.line('  branch '+valid+' iovec_initialize(iov_raw,iov_user,iov_context) stopped()')
 t.line('block iovec_initialize(iov_raw:mutbuf,iov_user:mutbuf,iov_context:mutbuf)')
 zero=t.c(0,'u64');t.write('iov_context',ADAPTER_AT,zero);t.write('iov_context',ADAPTER_AT+8,zero)
 status=t.call('u32','uc_frame_adapter_apply','iov_raw','iov_context');valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
 t.line('  branch '+valid+' iovec_run(iov_raw,iov_user,iov_context) returned('+status+')')
 t.line('block iovec_run(iov_raw:mutbuf,iov_user:mutbuf,iov_context:mutbuf)')
 t.call('u32','uc_frame_snapshot','iov_context')
 result=t.call('u64','uc_iovec_run','iov_user','iov_context')
 t.line('  jump result(iov_raw,iov_context,'+result+')')
 t.line('block process(praw:mutbuf,pcontext:mutbuf,reading:bool)')
 checks=[t.op('bool','compare.eq',t.read('pcontext',PROCESS_AT+offset),t.c(0,'u64')) for offset in (0,8,16,24)]
 valid=t.op('bool','bool.and',t.op('bool','bool.and',checks[0],checks[1]),t.op('bool','bool.and',checks[2],checks[3]))
 t.line('  branch '+valid+' initialize(praw,pcontext,reading) stopped()')
 t.line('block initialize(iraw:mutbuf,icontext:mutbuf,reading:bool)')
 zero=t.c(0,'u64');t.write('icontext',ADAPTER_AT,zero);t.write('icontext',ADAPTER_AT+8,zero)
 status=t.call('u32','uc_frame_adapter_apply','iraw','icontext');valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
 t.line('  branch '+valid+' snapshot(iraw,icontext,reading) returned('+status+')')
 t.line('block snapshot(nraw:mutbuf,ncontext:mutbuf,reading:bool)')
 t.call('u32','uc_frame_snapshot','ncontext');t.line('  branch reading read_stage(nraw,ncontext) write_admit(nraw,ncontext)')
 t.line('block read_stage(rraw:mutbuf,rcontext:mutbuf)')
 nr=t.op('u64','bit.and',t.read('rcontext',REQUEST_AT),t.c(0xffffffff,'u64'))
 positional=t.op('bool','compare.eq',nr,t.c(17,'u64'))
 t.line('  branch '+positional+' pread_stage(rraw,rcontext) sequential_read_stage(rraw,rcontext)')
 t.line('block pread_stage(rraw:mutbuf,rcontext:mutbuf)')
 request=t.borrow('readbuf','rcontext',REQUEST_AT,REQUEST_BYTES);stage=t.borrow('mutbuf','rcontext',STAGE_AT,STAGE_BYTES);state=t.borrow('mutbuf','rcontext',STATE_AT,STATE_BYTES)
 admitted=t.call('u64','vfs_pread_stage',request,stage,state);t.end(request,stage,state)
 t.line('  jump admitted(rraw,rcontext,'+t.c(True,'bool')+','+admitted+')')
 t.line('block sequential_read_stage(rraw:mutbuf,rcontext:mutbuf)')
 request=t.borrow('readbuf','rcontext',REQUEST_AT,REQUEST_BYTES);stage=t.borrow('mutbuf','rcontext',STAGE_AT,STAGE_BYTES);state=t.borrow('mutbuf','rcontext',STATE_AT,STATE_BYTES)
 admitted=t.call('u64','vfs_read_stage',request,stage,state);t.end(request,stage,state)
 t.line('  jump admitted(rraw,rcontext,'+t.c(True,'bool')+','+admitted+')')
 t.line('block write_admit(wraw:mutbuf,wcontext:mutbuf)')
 nr=t.op('u64','bit.and',t.read('wcontext',REQUEST_AT),t.c(0xffffffff,'u64'))
 positional=t.op('bool','compare.eq',nr,t.c(18,'u64'))
 t.line('  branch '+positional+' pwrite_admit(wraw,wcontext) sequential_write_admit(wraw,wcontext)')
 t.line('block pwrite_admit(wraw:mutbuf,wcontext:mutbuf)')
 request=t.borrow('readbuf','wcontext',REQUEST_AT,REQUEST_BYTES);state=t.borrow('mutbuf','wcontext',STATE_AT,STATE_BYTES)
 admitted=t.call('u64','vfs_pio_preflight',request,state);t.end(request,state)
 t.line('  jump admitted(wraw,wcontext,'+t.c(False,'bool')+','+admitted+')')
 t.line('block sequential_write_admit(wraw:mutbuf,wcontext:mutbuf)')
 request=t.borrow('readbuf','wcontext',REQUEST_AT,REQUEST_BYTES);state=t.borrow('mutbuf','wcontext',STATE_AT,STATE_BYTES)
 admitted=t.call('u64','vfs_write_preflight',request,state);t.end(request,state)
 t.line('  jump admitted(wraw,wcontext,'+t.c(False,'bool')+','+admitted+')')
 t.line('block admitted(araw:mutbuf,acontext:mutbuf,reading:bool,amount:u64)')
 bounded=t.op('bool','compare.le','amount',t.c(STAGE_BYTES,'u64'))
 t.line('  branch '+bounded+' empty(araw,acontext,reading,amount) result(araw,acontext,amount)')
 t.line('block empty(eraw:mutbuf,econtext:mutbuf,reading:bool,amount:u64)')
 nonempty=t.op('bool','compare.ne','amount',t.c(0,'u64'))
 t.line('  branch '+nonempty+' plan_request(eraw,econtext,reading,amount) result(eraw,econtext,amount)')
 t.line('block plan_request(qraw:mutbuf,qcontext:mutbuf,reading:bool,amount:u64)')
 direction=t.op('u64','select','reading',t.c(1,'u64'),t.c(0,'u64'));address=t.read('qcontext',REQUEST_AT+32)
 fields=[t.c(REQUEST_MAGIC,'u64'),t.c(1,'u64'),direction,address,'amount',t.c(0,'u64'),t.c(0,'u64'),t.c(0,'u64')]
 for offset,value in enumerate(fields):t.write('qcontext',PLAN_REQUEST_AT+offset*8,value)
 t.line('  jump plan(qraw,qcontext,reading,amount)')
 t.line('block plan(plan_raw:mutbuf,plan_context:mutbuf,reading:bool,amount:u64)')
 request=t.borrow('readbuf','plan_context',PLAN_REQUEST_AT,PLAN_REQUEST_BYTES);owners=t.borrow('readbuf','plan_context',0,OWNER_BYTES);plan=t.borrow('mutbuf','plan_context',PLAN_AT,PLAN_BYTES)
 result=t.call('u64','native_disk_init_usercopy_plan',request,owners,plan);t.end(request,owners,plan)
 valid=t.op('bool','compare.eq',result,t.c(0,'u64'))
 t.line('  branch '+valid+' transfer(plan_raw,plan_context,reading,amount) plan_error(plan_raw,plan_context,'+result+')')
 t.line('block plan_error(fraw:mutbuf,fcontext:mutbuf,error:u64)')
 failures=[t.op('bool','compare.eq','error',t.c((-code)&U64,'u64')) for code in (22,5,14)]
 known=t.op('bool','bool.or',t.op('bool','bool.or',failures[0],failures[1]),failures[2])
 error=t.op('u64','select',known,'error',t.c((-5)&U64,'u64'));t.line('  jump result(fraw,fcontext,'+error+')')
 t.line('block transfer(traw:mutbuf,tcontext:mutbuf,reading:bool,amount:u64)')
 plan=t.borrow('readbuf','tcontext',PLAN_AT,PLAN_BYTES);owners=t.borrow('readbuf','tcontext',0,OWNER_BYTES);stage=t.borrow('mutbuf','tcontext',STAGE_AT,STAGE_BYTES)
 copied=t.call('u64','native_disk_init_usercopy',plan,owners,stage);t.end(plan,owners,stage)
 planned=t.read('tcontext',PLAN_AT+40)
 valid=t.op('bool','bool.and',t.op('bool','compare.eq',copied,planned),t.op('bool','compare.le',planned,'amount'))
 t.line('  branch '+valid+' prefix(traw,tcontext,reading,'+copied+') transfer_error(traw,tcontext,'+copied+')')
 t.line('block transfer_error(fraw:mutbuf,fcontext:mutbuf,error:u64)')
 failures=[t.op('bool','compare.eq','error',t.c((-code)&U64,'u64')) for code in (22,5,16)]
 known=t.op('bool','bool.or',t.op('bool','bool.or',failures[0],failures[1]),failures[2])
 error=t.op('u64','select',known,'error',t.c((-5)&U64,'u64'));t.line('  jump result(fraw,fcontext,'+error+')')
 t.line('block prefix(craw:mutbuf,ccontext:mutbuf,reading:bool,copied:u64)')
 t.write('ccontext',REQUEST_AT+128,'copied')
 nr=t.op('u64','bit.and',t.read('ccontext',REQUEST_AT),t.c(0xffffffff,'u64'))
 positional=t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(17,'u64')),t.op('bool','compare.eq',nr,t.c(18,'u64')))
 t.line('  branch '+positional+' pio_commit(craw,ccontext) sequential_commit(craw,ccontext,reading)')
 t.line('block sequential_commit(craw:mutbuf,ccontext:mutbuf,reading:bool)')
 t.line('  branch reading read_commit(craw,ccontext) write_commit(craw,ccontext)')
 for label,provider in (('read_commit','vfs_read_commit'),('write_commit','native_vfs_write_commit'),('pio_commit','vfs_pio_commit')):
  t.line('block '+label+'(craw:mutbuf,ccontext:mutbuf)')
  request=t.borrow('mutbuf','ccontext',REQUEST_AT,REQUEST_BYTES);stage=t.borrow('mutbuf','ccontext',STAGE_AT,STAGE_BYTES);state=t.borrow('mutbuf','ccontext',STATE_AT,STATE_BYTES)
  result=t.call('u64',provider,request,stage,state);t.end(request,stage,state);t.line('  jump result(craw,ccontext,'+result+')')
 t.line('block stat_process(stat_raw:mutbuf,stat_user:mutbuf,stat_context:mutbuf)')
 checks=[t.op('bool','compare.eq',t.read('stat_context',PROCESS_AT+offset),t.c(0,'u64')) for offset in (0,8,16,24)]
 valid=t.op('bool','bool.and',t.op('bool','bool.and',checks[0],checks[1]),t.op('bool','bool.and',checks[2],checks[3]))
 t.line('  branch '+valid+' stat_initialize(stat_raw,stat_user,stat_context) stopped()')
 t.line('block stat_initialize(stat_raw:mutbuf,stat_user:mutbuf,stat_context:mutbuf)')
 zero=t.c(0,'u64');t.write('stat_context',ADAPTER_AT,zero);t.write('stat_context',ADAPTER_AT+8,zero)
 status=t.call('u32','uc_frame_adapter_apply','stat_raw','stat_context');valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
 t.line('  branch '+valid+' stat_stage_select(stat_raw,stat_user,stat_context) returned('+status+')')
 t.line('block stat_stage_select(stat_raw:mutbuf,stat_user:mutbuf,stat_context:mutbuf)')
 t.call('u32','uc_frame_snapshot','stat_context')
 nr=t.op('u64','bit.and',t.read('stat_context',REQUEST_AT),t.c(0xffffffff,'u64'))
 by_fd=t.op('bool','compare.eq',nr,t.c(5,'u64'))
 t.line('  branch '+by_fd+' stat_stage(stat_raw,stat_context) path_packet(stat_raw,stat_user,stat_context)')
 t.line('block stat_stage(stat_raw:mutbuf,stat_context:mutbuf)')
 address=t.read('stat_context',REQUEST_AT+32)
 t.write('stat_context',REQUEST_AT+32,t.c(LEGACY_START,'u64'))
 request=t.borrow('readbuf','stat_context',REQUEST_AT,128);stage=t.borrow('mutbuf','stat_context',STAGE_AT,STAGE_BYTES);state=t.borrow('readbuf','stat_context',STATE_AT,STATE_BYTES)
 result=t.call('u64','native_vfs_fstat',request,stage,state);t.end(request,stage,state)
 t.write('stat_context',REQUEST_AT+32,address)
 valid=t.op('bool','compare.eq',result,t.c(0,'u64'))
 t.line('  branch '+valid+' stat_plan_request(stat_raw,stat_context,'+address+') result(stat_raw,stat_context,'+result+')')
 t.line('block path_packet(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf)')
 t.call('u32','uc_frame_copy_legacy','path_user','path_context')
 saved=t.borrow('readbuf','path_context',SAVED_AT,128);namespace=t.borrow('readbuf','path_context',NAMESPACE_AT,NAMESPACE_BYTES);packet=t.borrow('mutbuf','path_context',PACKET_AT,PACKET_BYTES)
 status=t.call('u32','native_vfs_open_packet',saved,namespace,packet);t.end(saved,namespace,packet)
 valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
 t.line('  branch '+valid+' path_input_select(path_raw,path_user,path_context) result(path_raw,path_context,'+t.c((-5)&U64,'u64')+')')
 t.line('block path_input_select(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf)')
 nr=t.op('u64','bit.and',t.read('path_context',PACKET_AT),t.c(0xffffffff,'u64'))
 at_stat=t.op('bool','compare.eq',nr,t.c(262,'u64'))
 at_open=t.op('bool','compare.eq',nr,t.c(257,'u64'))
 at_path=t.op('bool','bool.or',at_stat,at_open)
 pathname=t.op('u64','select',at_path,t.read('path_context',PACKET_AT+32),t.read('path_context',PACKET_AT+24))
 owned=t.call('bool','uc_frame_owned_path',pathname)
 t.line('  branch '+owned+' path_input_request(path_raw,path_user,path_context,'+pathname+') path_stage(path_raw,path_user,path_context,'+pathname+')')
 t.line('block path_input_request(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,pathname:u64)')
 fields=[t.c(REQUEST_MAGIC,'u64'),t.c(1,'u64'),t.c(0,'u64'),'pathname',t.c(PATH_BYTES,'u64'),t.c(0,'u64'),t.c(0,'u64'),t.c(0,'u64')]
 for offset,value in enumerate(fields):t.write('path_context',PATH_REQUEST_AT+offset*8,value)
 t.line('  jump path_input_plan(path_raw,path_user,path_context,pathname)')
 t.line('block path_input_plan(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,pathname:u64)')
 request=t.borrow('readbuf','path_context',PATH_REQUEST_AT,PATH_REQUEST_BYTES);owners=t.borrow('readbuf','path_context',0,OWNER_BYTES);plan=t.borrow('mutbuf','path_context',PATH_PLAN_AT,PATH_PLAN_BYTES)
 result=t.call('u64','native_disk_init_usercopy_plan',request,owners,plan);t.end(request,owners,plan)
 valid=t.op('bool','compare.eq',result,t.c(0,'u64'))
 t.line('  branch '+valid+' path_input_bound(path_raw,path_user,path_context,pathname) path_input_error(path_raw,path_user,path_context,pathname,'+result+')')
 t.line('block path_input_error(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,pathname:u64,error:u64)')
 fault=t.op('bool','compare.eq','error',t.c((-14)&U64,'u64'))
 t.line('  branch '+fault+' path_stage(path_raw,path_user,path_context,pathname) result(path_raw,path_context,'+t.c((-5)&U64,'u64')+')')
 t.line('block path_input_bound(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,pathname:u64)')
 bounded=t.op('bool','compare.le',t.read('path_context',PATH_PLAN_AT+40),t.c(PATH_BYTES,'u64'))
 t.line('  branch '+bounded+' path_input_transfer(path_raw,path_user,path_context,pathname) result(path_raw,path_context,'+t.c((-5)&U64,'u64')+')')
 t.line('block path_input_transfer(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,pathname:u64)')
 plan=t.borrow('readbuf','path_context',PATH_PLAN_AT,PATH_PLAN_BYTES);owners=t.borrow('readbuf','path_context',0,OWNER_BYTES);stage=t.borrow('mutbuf','path_context',STAGE_AT,STAGE_BYTES)
 copied=t.call('u64','native_disk_init_usercopy',plan,owners,stage);t.end(plan,owners,stage)
 planned=t.read('path_context',PATH_PLAN_AT+40)
 valid=t.op('bool','bool.and',t.op('bool','compare.eq',copied,planned),t.op('bool','compare.le',planned,t.c(PATH_BYTES,'u64')))
 t.line('  branch '+valid+' path_input_captured(path_raw,path_user,path_context,pathname,'+copied+') result(path_raw,path_context,'+t.c((-5)&U64,'u64')+')')
 t.line('block path_input_captured(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,pathname:u64,copied:u64)')
 complete=t.call('bool','uc_frame_path_ready','path_context','copied')
 selected=t.op('u64','select',complete,t.c(LEGACY_START,'u64'),'pathname')
 t.line('  jump path_stage(path_raw,path_user,path_context,'+selected+')')
 t.line('block path_stage(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,pathname:u64)')
 nr=t.op('u64','bit.and',t.read('path_context',PACKET_AT),t.c(0xffffffff,'u64'))
 at_open=t.op('bool','compare.eq',nr,t.c(257,'u64'))
 opening=t.op('bool','bool.or',t.op('bool','compare.eq',nr,t.c(2,'u64')),at_open)
 t.line('  branch '+opening+' path_open_select(path_raw,path_context,pathname,'+at_open+') path_metadata(path_raw,path_user,path_context,pathname)')
 t.line('block path_open_select(open_raw:mutbuf,open_context:mutbuf,pathname:u64,at_open:bool)')
 t.line('  branch at_open path_openat(open_raw,open_context,pathname) path_legacy_open(open_raw,open_context,pathname)')
 for label,provider,number,offset,kind in (
  ('path_openat','vfs_open_syscalls',257,32,'readbuf'),
  ('path_legacy_open','native_vfs_legacy_open',2,24,'mutbuf')):
  t.line('block '+label+'(open_raw:mutbuf,open_context:mutbuf,pathname:u64)')
  original_number=t.read('open_context',PACKET_AT)
  original_path=t.read('open_context',PACKET_AT+offset)
  t.write('open_context',PACKET_AT,t.c(number,'u64'))
  t.write('open_context',PACKET_AT+offset,'pathname')
  packet=t.borrow(kind,'open_context',PACKET_AT,PACKET_BYTES)
  stage=t.borrow('mutbuf','open_context',STAGE_AT,STAGE_BYTES)
  state=t.borrow('mutbuf','open_context',STATE_AT,STATE_BYTES)
  code=t.call('u32',provider,packet,stage,state);t.end(packet,stage,state)
  t.write('open_context',PACKET_AT,original_number)
  t.write('open_context',PACKET_AT+offset,original_path)
  wide=t.value('u64','int.cast('+code+') {"mode":"wrap"}')
  negative=t.op('bool','compare.ge',code,t.c(0x80000000,'u32'))
  result=t.op('u64','select',negative,t.op('u64','bit.or',wide,t.c(0xffffffff00000000,'u64')),wide)
  t.line('  jump result(open_raw,open_context,'+result+')')
 t.line('block path_metadata(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,pathname:u64)')
 original={offset:t.read('path_context',PACKET_AT+offset) for offset in (0,24,32,40,64)}
 nr=t.op('u64','bit.and',original[0],t.c(0xffffffff,'u64'))
 at_stat=t.op('bool','compare.eq',nr,t.c(262,'u64'))
 nofollow=t.op('bool','compare.eq',nr,t.c(6,'u64'))
 address=t.op('u64','select',at_stat,original[40],original[32])
 normalized={0:t.op('u64','select',at_stat,original[0],t.c(262,'u64')),
  24:t.op('u64','select',at_stat,original[24],t.c((-100)&U64,'u64')),
  32:'pathname',40:t.c(LEGACY_START,'u64'),
  64:t.op('u64','select',at_stat,original[64],t.op('u64','select',nofollow,t.c(0x100,'u64'),t.c(0,'u64')))}
 for offset,value in normalized.items():t.write('path_context',PACKET_AT+offset,value)
 packet=t.borrow('readbuf','path_context',PACKET_AT,PACKET_BYTES);stage=t.borrow('mutbuf','path_context',STAGE_AT,STAGE_BYTES);state=t.borrow('readbuf','path_context',STATE_AT,STATE_BYTES)
 result=t.call('u64','native_vfs_newfstatat',packet,stage,state);t.end(packet,stage,state)
 for offset,value in original.items():t.write('path_context',PACKET_AT+offset,value)
 valid=t.op('bool','compare.eq',result,t.c(0,'u64'))
 t.line('  branch '+valid+' path_output_select(path_raw,path_user,path_context,'+address+') result(path_raw,path_context,'+result+')')
 t.line('block path_output_select(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,address:u64)')
 legacy=t.op('bool','bool.and',t.op('bool','compare.ge','address',t.c(LEGACY_START,'u64')),t.op('bool','compare.lt','address',t.c(LEGACY_END,'u64')))
 t.line('  branch '+legacy+' path_legacy_bound(path_raw,path_user,path_context,address) stat_plan_request(path_raw,path_context,address)')
 t.line('block path_legacy_bound(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,address:u64)')
 valid=t.op('bool','bool.and',t.op('bool','compare.ge','address',t.c(LEGACY_START,'u64')),t.op('bool','compare.le','address',t.c(LEGACY_END-144,'u64')))
 t.line('  branch '+valid+' path_legacy_store(path_raw,path_user,path_context,address) result(path_raw,path_context,'+t.c((-14)&U64,'u64')+')')
 t.line('block path_legacy_store(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,address:u64)')
 t.call('u32','uc_frame_store_legacy','path_user','path_context','address')
 t.line('  jump result(path_raw,path_context,'+t.c(0,'u64')+')')
 t.line('block stat_plan_request(stat_raw:mutbuf,stat_context:mutbuf,address:u64)')
 fields=[t.c(REQUEST_MAGIC,'u64'),t.c(1,'u64'),t.c(1,'u64'),'address',t.c(144,'u64'),t.c(0,'u64'),t.c(0,'u64'),t.c(0,'u64')]
 for offset,value in enumerate(fields):t.write('stat_context',PLAN_REQUEST_AT+offset*8,value)
 t.line('  jump stat_plan(stat_raw,stat_context)')
 t.line('block stat_plan(stat_raw:mutbuf,stat_context:mutbuf)')
 request=t.borrow('readbuf','stat_context',PLAN_REQUEST_AT,PLAN_REQUEST_BYTES);owners=t.borrow('readbuf','stat_context',0,OWNER_BYTES);plan=t.borrow('mutbuf','stat_context',PLAN_AT,PLAN_BYTES)
 result=t.call('u64','native_disk_init_usercopy_plan',request,owners,plan);t.end(request,owners,plan)
 valid=t.op('bool','compare.eq',result,t.c(0,'u64'))
 t.line('  branch '+valid+' stat_transfer(stat_raw,stat_context) plan_error(stat_raw,stat_context,'+result+')')
 t.line('block stat_transfer(stat_raw:mutbuf,stat_context:mutbuf)')
 plan=t.borrow('readbuf','stat_context',PLAN_AT,PLAN_BYTES);owners=t.borrow('readbuf','stat_context',0,OWNER_BYTES);stage=t.borrow('mutbuf','stat_context',STAGE_AT,STAGE_BYTES)
 copied=t.call('u64','native_disk_init_usercopy',plan,owners,stage);t.end(plan,owners,stage)
 planned=t.read('stat_context',PLAN_AT+40)
 valid=t.op('bool','bool.and',t.op('bool','compare.eq',copied,planned),t.op('bool','compare.le',planned,t.c(144,'u64')))
 t.line('  branch '+valid+' stat_copied(stat_raw,stat_context,'+copied+') result(stat_raw,stat_context,'+t.c((-5)&U64,'u64')+')')
 t.line('block stat_copied(stat_raw:mutbuf,stat_context:mutbuf,copied:u64)')
 complete=t.op('bool','compare.eq','copied',t.c(144,'u64'))
 result=t.op('u64','select',complete,t.c(0,'u64'),t.c((-14)&U64,'u64'))
 t.line('  jump result(stat_raw,stat_context,'+result+')')
 t.line('block ioctl_process(io_raw:mutbuf,io_user:mutbuf,io_context:mutbuf)')
 checks=[t.op('bool','compare.eq',t.read('io_context',PROCESS_AT+offset),t.c(0,'u64')) for offset in (0,8,16,24)]
 valid=t.op('bool','bool.and',t.op('bool','bool.and',checks[0],checks[1]),t.op('bool','bool.and',checks[2],checks[3]))
 t.line('  branch '+valid+' ioctl_initialize(io_raw,io_user,io_context) stopped()')
 t.line('block ioctl_initialize(io_raw:mutbuf,io_user:mutbuf,io_context:mutbuf)')
 zero=t.c(0,'u64');t.write('io_context',ADAPTER_AT,zero);t.write('io_context',ADAPTER_AT+8,zero)
 status=t.call('u32','uc_frame_adapter_apply','io_raw','io_context')
 valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
 t.line('  branch '+valid+' ioctl_command(io_raw,io_user,io_context) returned('+status+')')
 t.line('block ioctl_command(io_raw:mutbuf,io_user:mutbuf,io_context:mutbuf)')
 t.call('u32','uc_frame_snapshot','io_context')
 command=t.op('u64','bit.and',t.read('io_context',REQUEST_AT+32),t.c(0xffffffff,'u64'))
 setting=t.op('bool','compare.eq',command,t.c(21585,'u64'))
 clearing=t.op('bool','compare.eq',command,t.c(21584,'u64'))
 cloexec=t.op('bool','bool.or',setting,clearing)
 t.line('  branch '+cloexec+' ioctl_cloexec(io_raw,io_context,'+setting+') ioctl_stage(io_raw,io_user,io_context)')
 t.line('block ioctl_cloexec(io_raw:mutbuf,io_context:mutbuf,setting:bool)')
 number=t.read('io_context',REQUEST_AT);command=t.read('io_context',REQUEST_AT+32);argument=t.read('io_context',REQUEST_AT+40)
 t.write('io_context',REQUEST_AT,t.c(72,'u64'));t.write('io_context',REQUEST_AT+32,t.c(2,'u64'))
 t.write('io_context',REQUEST_AT+40,t.op('u64','select','setting',t.c(1,'u64'),t.c(0,'u64')))
 request=t.borrow('readbuf','io_context',REQUEST_AT,128)
 reply=t.borrow('mutbuf','io_context',STAGE_AT,96)
 state=t.borrow('mutbuf','io_context',STATE_AT,8992)
 status=t.call('u32','vfs_dupfd_syscalls',request,reply,state);t.end(request,reply,state)
 t.write('io_context',REQUEST_AT,number);t.write('io_context',REQUEST_AT+32,command);t.write('io_context',REQUEST_AT+40,argument)
 valid=t.op('bool','compare.eq',status,t.c(0,'u32'))
 t.line('  branch '+valid+' ioctl_cloexec_reply(io_raw,io_context) result(io_raw,io_context,'+t.c((-5)&U64,'u64')+')')
 t.line('block ioctl_cloexec_reply(io_raw:mutbuf,io_context:mutbuf)')
 result=t.read('io_context',STAGE_AT)
 t.line('  jump result(io_raw,io_context,'+result+')')
 t.line('block ioctl_stage(io_raw:mutbuf,io_user:mutbuf,io_context:mutbuf)')
 number=t.read('io_context',REQUEST_AT);address=t.read('io_context',REQUEST_AT+40)
 t.write('io_context',REQUEST_AT,t.c(16,'u64'))
 t.write('io_context',REQUEST_AT+40,t.c(LEGACY_START,'u64'))
 request=t.borrow('readbuf','io_context',REQUEST_AT,128)
 stage=t.borrow('mutbuf','io_context',STAGE_AT,STAGE_BYTES)
 state=t.borrow('mutbuf','io_context',STATE_AT,8992)
 code=t.call('u32','vfs_fionread_syscalls',request,stage,state);t.end(request,stage,state)
 t.write('io_context',REQUEST_AT,number);t.write('io_context',REQUEST_AT+40,address)
 unsupported=t.op('bool','compare.eq',code,t.c((-95)&0xffffffff,'u32'))
 code=t.op('u32','select',unsupported,t.c((-25)&0xffffffff,'u32'),code)
 wide=t.value('u64','int.cast('+code+') {"mode":"wrap"}')
 negative=t.op('bool','compare.ge',code,t.c(0x80000000,'u32'))
 result=t.op('u64','select',negative,t.op('u64','bit.or',wide,t.c(0xffffffff00000000,'u64')),wide)
 valid=t.op('bool','compare.eq',code,t.c(0,'u32'))
 t.line('  branch '+valid+' ioctl_output(io_raw,io_user,io_context,'+address+') result(io_raw,io_context,'+result+')')
 t.line('block ioctl_output(io_raw:mutbuf,io_user:mutbuf,io_context:mutbuf,address:u64)')
 legacy=t.op('bool','bool.and',t.op('bool','compare.ge','address',t.c(LEGACY_START,'u64')),t.op('bool','compare.lt','address',t.c(LEGACY_END,'u64')))
 t.line('  branch '+legacy+' ioctl_legacy_bound(io_raw,io_user,io_context,address) ioctl_plan_request(io_raw,io_context,address)')
 t.line('block ioctl_legacy_bound(io_raw:mutbuf,io_user:mutbuf,io_context:mutbuf,address:u64)')
 valid=t.op('bool','compare.le','address',t.c(LEGACY_END-4,'u64'))
 t.line('  branch '+valid+' ioctl_legacy_store(io_raw,io_user,io_context,address) result(io_raw,io_context,'+t.c((-14)&U64,'u64')+')')
 t.line('block ioctl_legacy_store(io_raw:mutbuf,io_user:mutbuf,io_context:mutbuf,address:u64)')
 offset=t.op('u64','int.sub.wrap','address',t.c(LEGACY_START,'u64'))
 index=t.value('usize','int.cast('+offset+') {"mode":"wrap"}')
 for byte in range(4):
  value=t.op('u8','buffer.load','io_context',t.c(STAGE_AT+byte))
  destination=t.op('usize','int.add.wrap',index,t.c(byte))
  t.line('  _ = buffer.store(io_user,'+destination+','+value+')')
 t.line('  jump result(io_raw,io_context,'+t.c(0,'u64')+')')
 t.line('block ioctl_plan_request(io_raw:mutbuf,io_context:mutbuf,address:u64)')
 fields=[t.c(REQUEST_MAGIC,'u64'),t.c(1,'u64'),t.c(1,'u64'),'address',t.c(4,'u64'),t.c(0,'u64'),t.c(0,'u64'),t.c(0,'u64')]
 for offset,value in enumerate(fields):t.write('io_context',PLAN_REQUEST_AT+offset*8,value)
 request=t.borrow('readbuf','io_context',PLAN_REQUEST_AT,PLAN_REQUEST_BYTES)
 owners=t.borrow('readbuf','io_context',0,OWNER_BYTES)
 plan=t.borrow('mutbuf','io_context',PLAN_AT,PLAN_BYTES)
 result=t.call('u64','native_disk_init_usercopy_plan',request,owners,plan);t.end(request,owners,plan)
 valid=t.op('bool','compare.eq',result,t.c(0,'u64'))
 t.line('  branch '+valid+' ioctl_complete_plan(io_raw,io_context) plan_error(io_raw,io_context,'+result+')')
 t.line('block ioctl_complete_plan(io_raw:mutbuf,io_context:mutbuf)')
 planned=t.read('io_context',PLAN_AT+40)
 bounded=t.op('bool','compare.le',planned,t.c(4,'u64'))
 t.line('  branch '+bounded+' ioctl_admitted(io_raw,io_context,'+planned+') result(io_raw,io_context,'+t.c((-5)&U64,'u64')+')')
 t.line('block ioctl_admitted(io_raw:mutbuf,io_context:mutbuf,planned:u64)')
 complete=t.op('bool','compare.eq','planned',t.c(4,'u64'))
 t.line('  branch '+complete+' ioctl_transfer(io_raw,io_context) result(io_raw,io_context,'+t.c((-14)&U64,'u64')+')')
 t.line('block ioctl_transfer(io_raw:mutbuf,io_context:mutbuf)')
 plan=t.borrow('readbuf','io_context',PLAN_AT,PLAN_BYTES)
 owners=t.borrow('readbuf','io_context',0,OWNER_BYTES)
 stage=t.borrow('mutbuf','io_context',STAGE_AT,STAGE_BYTES)
 copied=t.call('u64','native_disk_init_usercopy',plan,owners,stage);t.end(plan,owners,stage)
 complete=t.op('bool','compare.eq',copied,t.c(4,'u64'))
 result=t.op('u64','select',complete,t.c(0,'u64'),t.c((-5)&U64,'u64'))
 t.line('  jump result(io_raw,io_context,'+result+')')
 t.line('block result(result_raw:mutbuf,result_context:mutbuf,result:u64)')
 t.write('result_context',ADAPTER_AT,t.c(1,'u64'));t.write('result_context',ADAPTER_AT+8,'result')
 status=t.call('u32','uc_frame_adapter_apply','result_raw','result_context');t.line('  ret('+status+')')
 t.line('block returned(status:u32)');t.line('  ret(status)')
 t.line('block stopped()');t.line('  ret('+t.c(17,'u32')+')')
 t.line('block invalid()');t.line('  ret('+t.c(1,'u32')+')');t.line('end')
 t.line('fn uc_frame_adapter_apply(raw:mutbuf,context:mutbuf) -> (u32) effects(read,write,trap) entry(start)')
 t.line('block start(raw:mutbuf,context:mutbuf)')
 request=t.borrow('readbuf','context',ADAPTER_AT,16);saved=t.borrow('mutbuf','context',SAVED_AT,128)
 status=t.call('u32','uc_frame_adapter',request,saved,'raw');t.end(request,saved);t.line('  ret('+status+')');t.line('end')
 t.line('fn uc_frame_snapshot(context:mutbuf) -> (u32) effects(read,write,trap) entry(start)')
 t.line('block start(context:mutbuf)')
 for offset in range(0,128,8):t.write('context',REQUEST_AT+offset,t.read('context',SAVED_AT+offset))
 t.write('context',REQUEST_AT+128,t.c(0,'u64'));t.line('  ret('+t.c(0,'u32')+')');t.line('end')
 t.line('fn uc_frame_copy_legacy(user:mutbuf,context:mutbuf) -> (u32) effects(read,write,trap) entry(start)')
 t.line('block start(user:mutbuf,context:mutbuf)')
 t.line('  jump copy(user,context,'+t.c(0)+')')
 t.line('block copy(copy_user:mutbuf,copy_context:mutbuf,index:usize)')
 more=t.op('bool','compare.lt','index',t.c(STAGE_BYTES))
 t.line('  branch '+more+' byte(copy_user,copy_context,index) done()')
 t.line('block byte(byte_user:mutbuf,byte_context:mutbuf,index:usize)')
 value=t.op('u8','buffer.load','byte_user','index');destination=t.op('usize','int.add.wrap',t.c(STAGE_AT),'index')
 t.line('  _ = buffer.store(byte_context,'+destination+','+value+')')
 following=t.op('usize','int.add.wrap','index',t.c(1));t.line('  jump copy(byte_user,byte_context,'+following+')')
 t.line('block done()');t.line('  ret('+t.c(0,'u32')+')');t.line('end')
 t.line('fn uc_frame_owned_path(address:u64) -> (bool) effects(trap) entry(start)')
 t.line('block start(address:u64)')
 windows=[]
 for start,end in PATH_WINDOWS:
  windows.append(t.op('bool','bool.and',t.op('bool','compare.ge','address',t.c(start,'u64')),t.op('bool','compare.lt','address',t.c(end,'u64'))))
 accepted=t.op('bool','bool.or',windows[0],windows[1]);t.line('  ret('+accepted+')');t.line('end')
 t.line('fn uc_frame_path_ready(context:mutbuf,copied:u64) -> (bool) effects(read,trap) entry(start)')
 t.line('block start(context:mutbuf,copied:u64)')
 full=t.op('bool','compare.eq','copied',t.c(PATH_BYTES,'u64'))
 t.line('  branch '+full+' yes() bounded(context,copied)')
 t.line('block bounded(context:mutbuf,copied:u64)')
 bounded=t.op('bool','compare.le','copied',t.c(PATH_BYTES,'u64'))
 t.line('  branch '+bounded+' scan(context,copied,'+t.c(0,'u64')+') no()')
 t.line('block scan(context:mutbuf,copied:u64,index:u64)')
 more=t.op('bool','compare.lt','index','copied')
 t.line('  branch '+more+' octet(context,copied,index) no()')
 t.line('block octet(context:mutbuf,copied:u64,index:u64)')
 index=t.value('usize','int.cast(index) {"mode":"wrap"}')
 at=t.op('usize','int.add.wrap',t.c(STAGE_AT),index)
 value=t.op('u8','buffer.load','context',at);nul=t.op('bool','compare.eq',value,t.c(0,'u8'))
 following=t.op('u64','int.add.wrap','index',t.c(1,'u64'))
 t.line('  branch '+nul+' yes() scan(context,copied,'+following+')')
 t.line('block yes()');t.line('  ret('+t.c(True,'bool')+')')
 t.line('block no()');t.line('  ret('+t.c(False,'bool')+')');t.line('end')
 t.line('fn uc_frame_store_legacy(user:mutbuf,context:mutbuf,address:u64) -> (u32) effects(read,write,trap) entry(start)')
 t.line('block start(user:mutbuf,context:mutbuf,address:u64)')
 offset=t.op('u64','int.sub.wrap','address',t.c(LEGACY_START,'u64'))
 index=t.value('usize','int.cast('+offset+') {"mode":"wrap"}')
 t.line('  jump copy(user,context,'+index+','+t.c(0)+')')
 t.line('block copy(user:mutbuf,context:mutbuf,offset:usize,index:usize)')
 more=t.op('bool','compare.lt','index',t.c(144))
 t.line('  branch '+more+' octet(user,context,offset,index) done()')
 t.line('block octet(user:mutbuf,context:mutbuf,offset:usize,index:usize)')
 source=t.op('usize','int.add.wrap',t.c(STAGE_AT),'index');value=t.op('u8','buffer.load','context',source)
 destination=t.op('usize','int.add.wrap','offset','index');t.line('  _ = buffer.store(user,'+destination+','+value+')')
 following=t.op('usize','int.add.wrap','index',t.c(1));t.line('  jump copy(user,context,offset,'+following+')')
 t.line('block done()');t.line('  ret('+t.c(0,'u32')+')');t.line('end')
 extra=iovec.body(Text,dict(stage=STAGE_AT,request=REQUEST_AT,state=STATE_AT,owners=OWNER_BYTES,
  legacy_start=LEGACY_START,legacy_end=LEGACY_END,request_magic=REQUEST_MAGIC))
 return unique_block_parameters(t.text()+extra).encode()

def compose():
 planner=json.loads((ROOT/'compatibility/disk-init-usercopy-plan-abi.json').read_bytes())
 assert [planner['initial_envelope'],planner['anonymous_window']]==[list(row) for row in PATH_WINDOWS]
 header=('hia-asm.v1 '+PROFILE+' selfhost_elf\nexports('+EXPORT+')\n').encode()
 imports=''.join('import '+name+'('+args+') -> ('+result+') effects('+effects+')\n' for name,(args,result,effects) in IMPORTS.items()).encode()
 adapter=adapter_body();wrapper=wrapper_body();source=header+imports+adapter+wrapper
 abi=dict(schema='heptakernel.disk-init-usercopy-frame-abi.v1',profile=PROFILE,
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),export=EXPORT,
  parameters=['mutbuf','mutbuf','mutbuf'],result='u32',effects=['privilege','read','write','trap'],root_bytes=[160,4096,CONTEXT_BYTES],
  regions=dict(owners=dict(offset=0,bytes=OWNER_BYTES),namespace=dict(offset=NAMESPACE_AT,bytes=NAMESPACE_BYTES),
   packet=dict(offset=PACKET_AT,bytes=PACKET_BYTES),stage=dict(offset=STAGE_AT,bytes=STAGE_BYTES),
   vfs_state=dict(offset=STATE_AT,bytes=STATE_BYTES),saved=dict(offset=SAVED_AT,bytes=128),
   adapter_request=dict(offset=ADAPTER_AT,bytes=16),process_state=dict(offset=PROCESS_AT,bytes=32),
   request=dict(offset=REQUEST_AT,bytes=REQUEST_BYTES),plan_request=dict(offset=PLAN_REQUEST_AT,bytes=PLAN_REQUEST_BYTES),plan=dict(offset=PLAN_AT,bytes=PLAN_BYTES),
   path_request=dict(offset=PATH_REQUEST_AT,bytes=PATH_REQUEST_BYTES),path_plan=dict(offset=PATH_PLAN_AT,bytes=PATH_PLAN_BYTES),**iovec.REGIONS),
  retained_adapter=dict(source=str(ADAPTER.relative_to(ROOT)),source_sha256=sha(ADAPTER.read_bytes()),
   private_function_renames=PRIVATE_NAMES,body_sha256=sha(adapter),body_unchanged_except_private_names=True),
  wrapper_sha256=sha(wrapper),providers={name:dict(source=path,source_sha256=sha((ROOT/path).read_bytes())) for name,path in PROVIDERS.items()},
  sequential_syscalls=[0,1],positional_syscalls=[17,18],vectored_syscalls=[19,20,295,296,327,328],
  owned_ioctl_syscalls=[16],
  owned_ioctl_commands=[21531,21584,21585],
  descriptor_cloexec=dict(syscall=16,commands={'FIONCLEX':21584,'FIOCLEX':21585},provider='vfs_dupfd_syscalls',
   provider_root_bytes=[128,96,8992],provider_parameters=['readbuf','mutbuf','mutbuf'],
   provider_result='u32',provider_effect_mask=14,structural_success_status=0,structural_failure_errno=-5,
   reply_result_offset=0,reply_result_bytes=8,reply_result_preserved_full_width=True,
   low32_fd_and_command=True,argument_pointer_ignored=True,planner_calls=0,transfer_calls=0,
   private_number_normalized_to=72,private_command_normalized_to=2,private_argument_by_command={'21584':0,'21585':1},
   normalized_private_offsets=[0,32,40],private_words_restored_before_result=True,
   original_saved_and_private_request_unchanged=True,selected_descriptor_flag_offset_base=264,descriptor_flag_stride=16,
   target_cloexec_only=True,alias_descriptor_flags_unchanged=True,ofd_cursor_and_flags_unchanged=True,
   file_bytes_unchanged=True,pin_tail_not_borrowed_or_validated=True,user_bytes_unchanged=True,
   reply_bytes=96,stage_tail_unchanged=True,provider_body_unchanged=True,additional_unique_runtime_objects=0),
  fionread=dict(syscall=16,command=21531,provider='vfs_fionread_syscalls',
   provider_root_bytes=[128,4096,8992],provider_parameters=['readbuf','mutbuf','mutbuf'],
   provider_result='u32',provider_effect_mask=14,output_bytes=4,direction=1,
   pointer_saved_offset=40,pointer_raw_offset=88,pointer_full_width=True,
   private_number_normalized_to=16,private_pointer_normalized_to=LEGACY_START,
   private_number_and_pointer_restored_before_output=True,original_saved_and_private_request_unchanged=True,
   full_u32_errno_sign_extension=True,owner_fd_graph_and_command_errors_before_output_admission=True,
   signed32_remaining_modulo=True,canonical_state_unchanged=True,ofd_cursor_and_flags_unchanged=True,
   no_read_mode_precondition=True,pin_tail_not_borrowed_or_validated=True,
   provider_unsupported_command_errno=-95,unsupported_command_errno=-25,linux_regular_unknown_command_errno=-25,
   unsupported_owner_result_mapped_before_sign_extension=True,other_owner_results_unchanged=True,
   legacy_full_interval=[LEGACY_START,LEGACY_END-4],legacy_partial_or_outside_no_write=True,
   incomplete_owned_plan_errno=-14,incomplete_owned_plan_skips_transfer=True,
   oversized_owned_plan_errno=-5,complete_admission_before_any_user_write=True,
   terminal_must_return=4,unexpected_transfer_result=-5,stage_tail_unchanged=True,
   provider_body_unchanged=True,additional_unique_runtime_objects=0),
  sequential_vectored_syscalls=[19,20],positional_vectored_syscalls=[295,296],rwf_vectored_syscalls=[327,328],
  syscall_number_mask=0xffffffff,legacy_address_interval=[LEGACY_START,LEGACY_END],
  vectored=dict(iov_max=1024,table_bytes=16384,import_chunk_bytes=4096,maximum_logical_count=iovec.RW_MAX,
   low32_count_and_fd=True,fd_and_mode_before_import=True,zero_count_never_reads_table=True,
   complete_import_before_payload=True,negative_lengths_before_data_range_pass=True,
   earlier_negative_length_before_later_mapping_fault=True,missing_base_before_same_entry_negative=True,
   single_length_clamped_before_range=True,multi_original_ranges_checked_before_total_cap=True,
   zero_length_data_ranges_checked=True,zero_total_before_position_plus_count_check=True,
   sequential_total_checked_against_original_shared_cursor=True,positional_total_checked_against_explicit_offset=True,
   logical_total_checked_before_scalar_bound=True,scalar_request_count_at_most=4096,
   stable_table_during_output_alias=True,one_file_commit_per_syscall=True,partial_prefix_returned=True,
   sequential_and_positional_sparse_zero_prefix_use_retained_scalar_commit=True,
   rwf_sparse_zero_prefix_publishes_only_admitted_gap=True,legacy_and_owned_tables_and_buffers=True,
   independent_scalar_request=True,original_saved_and_private_request_unchanged=True,
   copy_plan_prefix_checked_before_terminal=True,terminal_must_complete_planned_prefix=True,
   legacy_vm_prefix_bytes=iovec.VM_CONTEXT_BYTES,additional_unique_runtime_objects=0),
  positional_vectored=dict(preflight='vfs_pio_preflight',read_stage='vfs_pread_stage',commit='vfs_pio_commit',
   explicit_offset_saved_byte=64,full_width_r10_preserved=True,raw_r8_high_argument_ignored_on_x86_64=True,
   negative_offset_before_fd_mode_and_import=True,negative_offset_rejected_for_zero_count=True,
   full_logical_total_checked_against_explicit_offset=True,shared_cursor_unchanged=True,
   preadv_ignores_append=True,pwritev_append_uses_inode_size_after_offset_validation=True,
   complete_import_and_alias_rules_shared_with_sequential_vectors=True,
   original_saved_and_private_request_unchanged=True,additional_unique_runtime_objects=0),
  rwf_vectored=dict(owner='open_owner_rwf',ram='ram_file_positional',
   owner_request_bytes=48,owner_plan_bytes=4232,transaction_bytes=8408,
   ram_request_bytes=4128,ram_reply_bytes=4128,ram_work_bytes=4120,
   offset_saved_byte=64,flags_saved_byte=56,full_width_r10_preserved=True,
   raw_r8_high_argument_ignored_on_x86_64=True,flags_low32=True,
   current_position_value=U64,other_negative_offsets_before_fd_mode_and_import=True,
   zero_total_bypasses_flags=True,complete_import_and_logical_total_check_before_flags=True,
   supported_flag_mask=0x137,known_flag_mask=0x1ff,unavailable_ram_flag_mask=0xc8,
   unknown_flags_errno=-95,append_noappend_conflict_errno=-22,unavailable_ram_flags_errno=-95,
   unknown_flags_before_conflict_before_capabilities=True,
   positive_total_flags_checked_before_eof_and_capacity=True,
   per_call_append_and_noappend=True,ofd_flags_never_stored=True,
   explicit_position_preserves_shared_cursor=True,current_position_advances_successful_prefix=True,
   sparse_zero_prefix_effect_uses_admitted_effective_position=True,
   zero_prefix_fault_preserves_shared_cursor=True,one_owner_commit_for_positive_prefix=True,
   original_saved_and_private_request_unchanged=True,retained_provider_bodies_unchanged=True,
   legacy_vm_prefix_bytes=iovec.VM_CONTEXT_BYTES,additional_unique_runtime_objects=0),
  positional=dict(preflight='vfs_pio_preflight',read_stage='vfs_pread_stage',commit='vfs_pio_commit',
   explicit_offset_saved_byte=64,original_offset_preserved=True,shared_cursor_unchanged=True,
   original_full_count_admitted_before_copy=True,pread_ignores_append=True,pwrite_append_uses_inode_size=True),
  owned_metadata_syscalls=[4,5,6,262],
  pathname_metadata=dict(syscalls=[4,6,262],packet_provider='native_vfs_open_packet',
   provider='native_vfs_newfstatat',provider_parameters=['readbuf','mutbuf','readbuf'],provider_result='u64',provider_effect_mask=14,
   packet_root_bytes=[128,96,224],provider_root_bytes=[224,4096,9024],record_bytes=144,
   output_saved_offsets={'4':32,'6':32,'262':40},output_raw_offsets={'4':80,'6':80,'262':88},
   full_legacy_page_snapshot_bytes=4096,stage_prefix_offset=0,stage_tail_equals_legacy_snapshot=True,
   original_legacy_user_unchanged=False,fixed_pathname_window=[LEGACY_START,LEGACY_END],
   stat_lstat_normalization=dict(number=262,dirfd=(-100)&U64,pathname_saved_offset=24,output=LEGACY_START,
    flags={'4':0,'6':0x100}),newfstatat_only_output_value_normalized=False,
   normalized_packet_word_offsets=[0,24,32,40,64],complete_packet_restored_before_planner=True,
   original_saved_snapshot_unchanged=True,original_private_request_unchanged=True,
   packet_error_maps_to=-5,metadata_errors_precede_output_plan_and_copy=True,
   canonical_state_readonly=True,no_vfs_commit=True,owned_pathname_copy_qualified=False),
  owned_open_syscalls=[2,257],
  owned_open=dict(syscalls=[2,257],providers={'2':'native_vfs_legacy_open','257':'vfs_open_syscalls'},
   provider_parameters={'2':['mutbuf','mutbuf','mutbuf'],'257':['readbuf','mutbuf','mutbuf']},
   provider_result='u32',provider_effect_mask=14,provider_root_bytes=[224,4096,9024],
   original_provider_bodies_unchanged=True,owned_start_required=True,other_pathnames_delegate=True,
   path_saved_offsets={'2':24,'257':32},path_raw_offsets={'2':72,'257':80},
   private_number_normalized_to_low32=True,private_number_and_path_restored=True,
   complete_saved_snapshot_and_private_request_unchanged=True,full_u32_errno_sign_extension=True,
   owner_controls_descriptor_allocation_and_error_order=True,
   capture_fault_preserves_original_pathname_for_owner=True,additional_unique_runtime_objects=0),
  pathname_input=dict(syscalls=[2,4,6,257,262],direction=0,maximum_capture_bytes=PATH_BYTES,
   saved_offsets={'2':24,'4':24,'6':24,'257':32,'262':32},raw_offsets={'2':72,'4':72,'6':72,'257':80,'262':80},
   owned_start_windows=[list(row) for row in PATH_WINDOWS],full_width_start_admission=True,
   metadata_intercept_if_output_owned_or_pathname_start_owned=True,both_legacy_delegate=True,
   full_legacy_snapshot_before_packet_provider=True,capture_before_packet_normalization=True,
   independent_input_request_and_plan=True,metadata_errors_retain_prior_output_plan=True,
   planner_efault_retains_original_pathname_for_owner=True,other_planner_errors_map_to=-5,
   planned_prefix_bound_checked_before_terminal=True,terminal_must_equal_planned_prefix=True,
   unexpected_terminal_result=-5,nul_scan_only_copied_prefix=True,
   normalized_address=LEGACY_START,normalize_on_nul_in_prefix_or_full_64=True,
   incomplete_unterminated_prefix_retains_original_pathname=True,
   null_and_other_outside_pathnames_preserved=True,original_saved_and_private_request_unchanged=True,
   legacy_output_bytes=144,legacy_output_address_inclusive=[LEGACY_START,LEGACY_END-144],
   legacy_output_bounds_checked_after_metadata=True,legacy_output_no_partial_write=True,
   legacy_output_only_complete_record_copied=True,legacy_output_other_bytes_preserved=True,
   source_output_alias_captured_before_metadata=True,additional_providers=2),
  fstat=dict(provider='native_vfs_fstat',saved_bytes=128,record_bytes=144,
   provider_parameters=['readbuf','mutbuf','readbuf'],provider_result='u64',provider_effect_mask=14,
   private_address_normalized_to=LEGACY_START,private_address_offset=32,
   private_address_restored_before_planner=True,original_saved_snapshot_unchanged=True,
   original_count_ignored_and_preserved=True,canonical_state_readonly=True,
   stage_prefix_offset=0,stage_tail_unchanged=True,metadata_errors_precede_copy=True,
   direction=1,full_copy_result=0,partial_or_zero_copy_result=-14,
   transfer_not_exact_planned_prefix_result=-5,planned_prefix_must_not_exceed=144,
   private_copied_count_remains_zero=True,no_vfs_commit=True),
  legacy_and_other_syscall_provider='native_disk_init_vm_frame',original_request_register_bytes=128,copied_prefix_offset=128,
  transfer='native_disk_init_usercopy',transfer_errno=[-22,-5,-16],unexpected_transfer_result=-5,
  planner_errno=[-22,-5,-14],unexpected_planner_result=-5,
  transfer_must_complete_planned_prefix=True,
  shape_status=1,stopped_status=17,full_result_bits=64,result_frame_offset=112,
  zero_admission_skips_plan_transfer_commit=True,eof_admission_skips_plan_transfer_commit=True,
  zero_prefix_after_positive_admission_calls_commit=True,original_request_count_preserved=True,
  full_original_frame_adapter_retained=True,physically_disjoint_stable_resident_roots_required=True,
  exclusive_single_bsp_without_mapping_changes_required=True,ordinary_providers_unchanged=True,
  native_prelink_gate=False,runtime_qualified=False,full_linux_acceptance='HOLD',
  limits=['Sequential, positional and vectored read/write plus metadata output and bounded owned pathname input for open/openat/stat/lstat/newfstatat.',
   'FIONREAD retains complete four-byte output admission; only this owner\'s unsupported-command sentinel -95 maps to outer ENOTTY -25; other ioctl commands remain unimplemented.',
   'readv/writev imports up to 1024 vectors; the retained resident files have at most 4096 bytes each.',
   'Owned pathname capture is limited to 64 bytes and the retained two-file, single-component namespace.',
   'Pathname metadata snapshots the complete resident legacy page before packet construction and owned input capture.',
   'Both-legacy pathname/output requests delegate the unchanged VM frame owner.',
   'Stable resident roots and authenticated process backing are required for the entire call.',
   'A source binding and native compilation do not qualify actual privileged transfers.'])
 return source,abi

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
 source,abi=compose();encoded=(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==encoded
 else:SOURCE.write_bytes(source);ABI.write_bytes(encoded)
 print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),abi_sha256=sha(encoded))))

if __name__=='__main__':main()

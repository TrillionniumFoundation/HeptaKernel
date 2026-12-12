#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose unchanged HIA VM transactions and frame admission with one router.

This authors HIA text only. The released native VM compiler emits all machine
code. The old VFS bridge stays an ordinary external provider, and the original
frame adapter's body changes only by private function-name substitution.
"""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
COORDINATOR=ROOT/'src/disk_init_anon_coordinator.hepta'
ADAPTER=ROOT/'src/x86_vfs_syscall_frame.hepta'
SOURCE=ROOT/'src/disk_init_vm_frame.hepta'
ABI=ROOT/'compatibility/disk-init-vm-frame-abi.json'
CONTEXT_BYTES=81920
REGIONS={'vm':{'offset':0,'bytes':40960},'pool':{'offset':40960,'bytes':12288},
 'paging_header':{'offset':53248,'bytes':64},'claim':{'offset':53312,'bytes':12288},
 'vfs':{'offset':65600,'bytes':13712},'tail':{'offset':79312,'bytes':2608}}
PRIVATE_NAMES={'f0':'vf_adapter','read_req':'vf_read_req','read_frame':'vf_read_frame','write_word':'vf_write_word'}
# The frame adapter's saved order differs from the x86-64 syscall argument order.
SYSCALL_ARGUMENTS=(('rdi',24),('rsi',32),('rdx',40),('r10',64),('r8',48),('r9',56))
sha=lambda b:hashlib.sha256(b).hexdigest()

class Text:
 def __init__(self):self.lines=[];self.serial=0
 def line(self,s):self.lines.append(s)
 def value(self,kind,expression):
  self.serial+=1;n='route_v'+str(self.serial);self.line('  '+n+':'+kind+' = '+expression);return n
 def c(self,n,kind='usize'):return self.value(kind,'const() '+json.dumps({'value':n},separators=(',',':')))
 def call(self,kind,name,*args):return self.value(kind,'call('+','.join(args)+') '+json.dumps({'function':name},separators=(',',':')))
 def read(self,root,at):return self.call('u64','vf_read_frame',root,self.c(at))
 def write(self,root,at,value):return self.call('u32','vf_write_word',root,self.c(at),value)
 def op(self,kind,op,*args):return self.value(kind,op+'('+','.join(args)+')')
 def borrow(self,kind,root,at,size):return self.value(kind,'borrow.'+('read_range' if kind=='readbuf' else 'mut_range')+'('+','.join([root,self.c(at),self.c(size)])+')')
 def endloan(self,n):self.line('  _ = loan.end('+n+')')
 def text(self):return '\n'.join(self.lines)+'\n'

def wrapper_body():
 t=Text();t.line('fn native_disk_init_vm_frame(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u32) effects(privilege,read,write,trap) entry(start)')
 t.line('block start(raw:mutbuf,user:mutbuf,context:mutbuf)')
 checks=[]
 for name,n in [('raw',160),('user',4096),('context',CONTEXT_BYTES)]:checks.append(t.op('bool','compare.eq',t.op('usize','buffer.len',name),t.c(n)))
 shape=t.op('bool','bool.and',t.op('bool','bool.and',checks[0],checks[1]),checks[2]);t.line('  branch '+shape+' number(raw,user,context) invalid()')
 t.line('block number(nraw:mutbuf,nuser:mutbuf,ncontext:mutbuf)')
 nr=t.op('u64','bit.and',t.read('nraw',112),t.c(0xffffffff,'u64'));is_map=t.op('bool','compare.eq',nr,t.c(9,'u64'));is_protect=t.op('bool','compare.eq',nr,t.c(10,'u64'));is_unmap=t.op('bool','compare.eq',nr,t.c(11,'u64'));is_vm=t.op('bool','bool.or',t.op('bool','bool.or',is_map,is_protect),is_unmap)
 t.line('  branch '+is_vm+' process(nraw,ncontext) ordinary(nraw,nuser,ncontext)')
 t.line('block ordinary(oraw:mutbuf,ouser:mutbuf,ocontext:mutbuf)')
 vfs=t.borrow('mutbuf','ocontext',65600,13712);r=t.call('u32','native_vfs_frame_bridge','oraw','ouser',vfs);t.endloan(vfs);t.line('  ret('+r+')')
 t.line('block process(praw:mutbuf,pcontext:mutbuf)');checks=[]
 for at in (79280,79288,79296,79304):checks.append(t.op('bool','compare.eq',t.read('pcontext',at),t.c(0,'u64')))
 ok=t.op('bool','bool.and',t.op('bool','bool.and',checks[0],checks[1]),t.op('bool','bool.and',checks[2],checks[3]));t.line('  branch '+ok+' initialize(praw,pcontext) stopped()')
 t.line('block initialize(iraw:mutbuf,icontext:mutbuf)');z=t.c(0,'u64');t.write('icontext',79264,z);t.write('icontext',79272,z);t.line('  jump capture(iraw,icontext)')
 t.line('block capture(craw:mutbuf,ccontext:mutbuf)');s=t.call('u32','vf_adapter_apply','craw','ccontext');ok=t.op('bool','compare.eq',s,t.c(0,'u32'));t.line('  branch '+ok+' request(craw,ccontext) returned('+s+')')
 t.line('block request(qraw:mutbuf,qcontext:mutbuf)');t.write('qcontext',384,t.c(0,'u64'));number=t.op('u64','bit.and',t.read('qcontext',79136),t.c(0xffffffff,'u64'));t.write('qcontext',392,number)
 for (_,source),destination in zip(SYSCALL_ARGUMENTS,(400,408,416,424,432,440),strict=True):t.write('qcontext',destination,t.read('qcontext',79136+source))
 t.line('  jump execute(qraw,qcontext)')
 t.line('block execute(eraw:mutbuf,econtext:mutbuf)');pool=t.borrow('readbuf','econtext',40960,12288);claim=t.borrow('readbuf','econtext',53312,12288);vm=t.borrow('mutbuf','econtext',0,40960);result=t.call('u64','native_disk_init_anon_syscall',pool,claim,vm)
 for n in (vm,claim,pool):t.endloan(n)
 t.line('  jump prepare_result(eraw,econtext,'+result+')')
 t.line('block prepare_result(rraw:mutbuf,rcontext:mutbuf,result:u64)');t.write('rcontext',79264,t.c(1,'u64'));t.write('rcontext',79272,'result');published=t.call('u32','vf_adapter_apply','rraw','rcontext');t.line('  ret('+published+')')
 t.line('block returned(status:u32)');t.line('  ret(status)');t.line('block stopped()');t.line('  ret('+t.c(17,'u32')+')');t.line('block invalid()');t.line('  ret('+t.c(1,'u32')+')');t.line('end')
 t.line('fn vf_adapter_apply(raw:mutbuf,context:mutbuf) -> (u32) effects(read,write,trap) entry(start)');t.line('block start(raw:mutbuf,context:mutbuf)')
 request=t.borrow('readbuf','context',79264,16);saved=t.borrow('mutbuf','context',79136,128);status=t.call('u32','vf_adapter',request,saved,'raw');t.endloan(saved);t.endloan(request);t.line('  ret('+status+')');t.line('end')
 return t.text()

def compose():
 coordinator=COORDINATOR.read_bytes();adapter=ADAPTER.read_bytes()
 old=b'exports(native_disk_init_anon_init,native_disk_init_anon_syscall)\n'
 new=b'exports(native_disk_init_anon_init,native_disk_init_anon_syscall,native_disk_init_vm_frame)\n'
 assert coordinator.startswith(b'hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf\n'+old)
 extra=b'import native_vfs_frame_bridge(mutbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n'
 prefix=coordinator.replace(old,new+extra,1)
 header,body=adapter.split(b'\n',1);assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
 assert set(re.findall(rb'^fn ([a-zA-Z0-9_]+)\(',body,re.M))=={name.encode() for name in PRIVATE_NAMES}
 for oldname,newname in PRIVATE_NAMES.items():
  body=body.replace(('fn '+oldname+'(').encode(),('fn '+newname+'(').encode())
  body=body.replace(('"function":"'+oldname+'"').encode(),('"function":"'+newname+'"').encode())
 wrapper=wrapper_body().encode();source=prefix+body+wrapper
 binding=dict(schema='heptakernel.disk-init-vm-frame-abi.v2',profile='hepta.hia.program.vmviews.v1',source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),export='native_disk_init_vm_frame',parameters=['mutbuf','mutbuf','mutbuf'],result='u32',effects=['privilege','read','write','trap'],root_bytes=[160,4096,CONTEXT_BYTES],system_regions=REGIONS,coordinator=dict(source=str(COORDINATOR.relative_to(ROOT)),source_sha256=sha(coordinator),bodies_unchanged=True,export_header_extended_only=True),original_frame_adapter=dict(source=str(ADAPTER.relative_to(ROOT)),source_sha256=sha(adapter),private_function_renames=PRIVATE_NAMES,body_unchanged_except_private_names=True),route_body_sha256=sha(wrapper),ordinary_provider='native_vfs_frame_bridge',ordinary_provider_call_sites=1,vm_numbers=[9,10,11],syscall_number_mask=0xffffffff,saved_frame_offset=79136,adapter_request_offset=79264,process_state_offset=79280,vm_admission_request_offset=384,frame_result_byte_offset=112,process_stopped_status=17,shape_error_status=1,full_linux_acceptance='HOLD',runtime_qualified=False,assembly_frame_adapter_calls=0,coordinator_internal_same_object=True,new_privileged_imports=False,limits=['Exclusive BSP and admitted initialized VM state are required.','VFS copies still use the retained fixed 4096-byte user window.','This source binding alone does not qualify actual syscalls or guest execution.'])
 binding['mprotect_policy']=dict(protections=[0,1,2,3],all_nx=True,positive_prefix_enomem_may_commit=True,physical_owners_and_contents_retained=True)
 binding['syscall_argument_registers']=[name for name,_ in SYSCALL_ARGUMENTS]
 binding['syscall_argument_saved_offsets']=[offset for _,offset in SYSCALL_ARGUMENTS]
 return source,binding

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true');args=p.parse_args();source,binding=compose();abi=(json.dumps(binding,indent=2,sort_keys=True)+'\n').encode()
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_sha256=sha(source),source_bytes=len(source),abi_sha256=sha(abi))))
if __name__=='__main__':main()

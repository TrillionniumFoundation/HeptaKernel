#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose prepared shared VM services behind the existing public frame ABI."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared VM frame authoring requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_vm_frame as original

SOURCE=Path('src/disk_init_prepared_shared_vm_frame_v1.hepta')
ABI=Path('compatibility/disk-init-prepared-shared-vm-frame-v1-abi.json')
COORDINATOR='src/disk_init_prepared_shared_vm_coordinator_v1.hepta'
PUBLIC='native_disk_init_vm_frame'
INIT='native_disk_init_prepared_shared_anon_init_v1'
ANON='native_disk_init_prepared_shared_anon_syscall_v1'
BRK='native_disk_init_prepared_brk_syscall_v1'
PROFILE='hepta.hia.program.vmviews.v1'
EXTRA_IMPORT='import native_vfs_frame_bridge(mutbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n'
PINS={
    'src/disk_init_vm_frame.hepta':'58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774',
    'src/disk_init_anon_coordinator.hepta':'d093be67087e2a7c25a88b3669de11d2ca306ea4f597cfeb4952adbfa20c8504',
    'src/x86_vfs_syscall_frame.hepta':'4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326',
    'tools/author_disk_init_vm_frame.py':'35a21a46810d14ec2735ea1dce15a4ade87994bbd7e411557063e8f8a314c679',
    COORDINATOR:'94b884a3c6cb7b70c333a9be305636d9cebc69616d275d5a9babb213d86fd548',
    'compatibility/disk-init-shared-vm-v2.json':'da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a',
}
sha=lambda value:hashlib.sha256(value).hexdigest()

BRK_BLOCK='''block execute_brk(brk_raw:mutbuf,brk_context:mutbuf)
  prepared_brk_pool_at:usize = const() {"value":40960}
  prepared_brk_claim_at:usize = const() {"value":53312}
  prepared_brk_owner_bytes:usize = const() {"value":12288}
  prepared_brk_context_at:usize = const() {"value":0}
  prepared_brk_context_bytes:usize = const() {"value":40960}
  prepared_brk_pool:readbuf = borrow.read_range(brk_context,prepared_brk_pool_at,prepared_brk_owner_bytes)
  prepared_brk_claim:readbuf = borrow.read_range(brk_context,prepared_brk_claim_at,prepared_brk_owner_bytes)
  prepared_brk_context:mutbuf = borrow.mut_range(brk_context,prepared_brk_context_at,prepared_brk_context_bytes)
  prepared_brk_result:u64 = call(prepared_brk_pool,prepared_brk_claim,prepared_brk_context) {"function":"native_disk_init_prepared_brk_syscall_v1"}
  _ = loan.end(prepared_brk_context)
  _ = loan.end(prepared_brk_claim)
  _ = loan.end(prepared_brk_pool)
  jump prepare_result(brk_raw,brk_context,prepared_brk_result)
'''
DISPATCH_BLOCK='''block execute(dispatch_raw:mutbuf,dispatch_context:mutbuf)
  prepared_frame_number_at:usize = const() {"value":392}
  prepared_frame_request_number:u64 = call(dispatch_context,prepared_frame_number_at) {"function":"vf_read_frame"}
  prepared_frame_brk_dispatch_number:u64 = const() {"value":12}
  prepared_frame_dispatch_brk:bool = compare.eq(prepared_frame_request_number,prepared_frame_brk_dispatch_number)
  branch prepared_frame_dispatch_brk execute_brk(dispatch_raw,dispatch_context) execute_anon(dispatch_raw,dispatch_context)
block execute_anon(eraw:mutbuf,econtext:mutbuf)
'''

def wrapper():
    before=original.wrapper_body();text=before;edits=[]
    def edit(old,new):
        nonlocal text
        assert old!=new and text.count(old)==1 and new not in text
        text=text.replace(old,new);edits.append((old,new))
    number=before.split('block number(',1)[1].split('block ordinary(',1)[0]
    nr=re.findall(r'^  (\w+):u64 = bit.and\(',number,re.M);assert len(nr)==1
    branches=re.findall(r'^  branch (\w+) process\(nraw,ncontext\) ordinary\(nraw,nuser,ncontext\)$',number,re.M)
    assert len(branches)==1
    old='  branch '+branches[0]+' process(nraw,ncontext) ordinary(nraw,nuser,ncontext)'
    new=('  prepared_frame_brk_number:u64 = const() {"value":12}\n'
         '  prepared_frame_is_brk:bool = compare.eq('+nr[0]+',prepared_frame_brk_number)\n'
         '  prepared_frame_any_vm:bool = bool.or('+branches[0]+',prepared_frame_is_brk)\n'
         '  branch prepared_frame_any_vm process(nraw,ncontext) ordinary(nraw,nuser,ncontext)')
    edit(old,new)
    edit('block execute(eraw:mutbuf,econtext:mutbuf)\n',DISPATCH_BLOCK)
    edit('{"function":"native_disk_init_anon_syscall"}','{"function":"'+ANON+'"}')
    edit('block prepare_result(rraw:mutbuf,rcontext:mutbuf,result:u64)\n',
         BRK_BLOCK+'block prepare_result(rraw:mutbuf,rcontext:mutbuf,result:u64)\n')
    inverse=text
    for old,new in reversed(edits):
        assert inverse.count(new)==1;inverse=inverse.replace(new,old)
    assert inverse==before
    return text.encode(),dict(original_sha256=sha(before.encode()),prepared_sha256=sha(text.encode()),
        exact_reversible_edits=len(edits),original_wrapper_fully_restored=True,
        edits=[dict(before_sha256=sha(old.encode()),after_sha256=sha(new.encode())) for old,new in edits])

def generated(root=ROOT):
    root=Path(root)
    for name,digest in PINS.items():assert sha((root/name).read_bytes())==digest,name
    original_source,original_abi=original.compose()
    assert original_source==(root/'src/disk_init_vm_frame.hepta').read_bytes()
    assert (json.dumps(original_abi,indent=2,sort_keys=True)+'\n').encode()==(root/'compatibility/disk-init-vm-frame-abi.json').read_bytes()
    original_coordinator=(root/'src/disk_init_anon_coordinator.hepta').read_bytes()
    old_export=b'exports(native_disk_init_anon_init,native_disk_init_anon_syscall)\n'
    extended=b'exports(native_disk_init_anon_init,native_disk_init_anon_syscall,native_disk_init_vm_frame)\n'
    old_prefix=original_coordinator.replace(old_export,extended+EXTRA_IMPORT.encode(),1)
    assert original_source.startswith(old_prefix)
    retained=original_source[len(old_prefix):]
    old_wrapper=original.wrapper_body().encode();assert retained.endswith(old_wrapper)
    adapter=retained[:-len(old_wrapper)];assert re.findall(rb'^fn (\w+)\(',adapter,re.M)==[
        b'vf_adapter',b'vf_read_req',b'vf_read_frame',b'vf_write_word']
    prepared=(root/COORDINATOR).read_bytes()
    prepared_export=('exports('+','.join((INIT,ANON,BRK))+')\n').encode()
    frame_export=('exports('+','.join((INIT,ANON,BRK,PUBLIC))+')\n').encode()
    assert prepared.count(prepared_export)==1 and not prepared.count(EXTRA_IMPORT.encode())
    prefix=prepared.replace(prepared_export,frame_export+EXTRA_IMPORT.encode(),1)
    restored=prefix.replace(frame_export+EXTRA_IMPORT.encode(),prepared_export,1)
    assert restored==prepared
    routed,lineage=wrapper();source=prefix+adapter+routed
    functions=re.findall(rb'^fn (\w+)\(',source,re.M)
    assert len(functions)==len(set(functions))
    assert source.count(('"function":"'+ANON+'"').encode())==1
    assert source.count(('"function":"'+BRK+'"').encode())==1
    assert source.count(b'"function":"native_vfs_frame_bridge"')==1
    declaration=dict(schema='heptakernel.prepared-shared-vm-frame.v1',source=str(SOURCE),source_sha256=sha(source),
        profile=PROFILE,exports=[INIT,ANON,BRK,PUBLIC],public_service=PUBLIC,
        public_parameters=['mutbuf','mutbuf','mutbuf'],public_result='u32',public_register_words=6,
        public_effects=['privilege','read','write','trap'],root_bytes=[160,4096,81920],
        vm_numbers=[9,10,11,12],syscall_number_mask=0xffffffff,prepared_anonymous_numbers=[9,10,11],prepared_brk_number=12,
        coordinator=dict(source=COORDINATOR,source_sha256=sha(prepared),all_function_bodies_unchanged=True,
            only_export_header_extension_and_ordinary_import=True),
        original_frame_source_sha256=sha(original_source),original_frame_adapter_sha256=sha(adapter),
        original_adapter_bytes_unchanged=True,wrapper_lineage=lineage,
        public_service_implementation_replaced=True,legacy_frame_source_unchanged=True,
        terminal_views=dict(pool=[40960,12288],claim=[53312,12288],context=[0,40960]),
        saved_frame=[79136,128],adapter_request=[79264,16],process_state=[79280,32],
        vm_request=[384,64],syscall_argument_saved_offsets=[24,32,40,64,48,56],
        syscall_argument_registers=['rdi','rsi','rdx','r10','r8','r9'],result_frame_offset=112,
        private_status_before_return='complete u64 preserved in result adapter',
        ordinary_fallback='native_vfs_frame_bridge',ordinary_fallback_root=[65600,13712],
        metadata=dict(section='.hia.vabi',magic='HIAVMW01',contract=3,records=16,relocations=20),
        pinned=PINS,scope=dict(new_privileged_imports=False,guest_executions=0,
            default_runtime_adopted=False,full_linux_acceptance='HOLD',
            requires_same_shared_usercopy_owner_and_global_epoch=True,final_runtime_binding_required=True))
    return {SOURCE:source,ABI:(json.dumps(declaration,indent=2,sort_keys=True)+'\n').encode()}

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true')
    parser.add_argument('--check',action='store_true');args=parser.parse_args();outputs=generated()
    for path,raw in outputs.items():
        if args.write:(ROOT/path).write_bytes(raw)
        else:assert (ROOT/path).read_bytes()==raw,path
    print(json.dumps(dict(status='SOURCE_BOUND',source_bytes=len(outputs[SOURCE]),source_sha256=sha(outputs[SOURCE]),
        public_service=PUBLIC,vm_numbers=[9,10,11,12],new_privileged_imports=False)))

if __name__=='__main__':main()

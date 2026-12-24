#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real native selector and relocatable default-off callback candidate.

This test never enters the privileged lease/dispatcher on the host. The
relocatable link leaves original runtime/provider imports unresolved; it is
not a complete boot link, physical workspace activation, or CPL3 result.
"""
from __future__ import annotations
import argparse,ctypes as C,hashlib,json,struct,subprocess,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Directory route qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_directory_default_route_v1 as author
import ext2_dir_whole_call_cpl3_build as base
import ext2_dir_whole_call_dispatch_v1_build_support as dispatcher
common=base.common
SOURCE=ROOT/'src/directory_syscall_route_select_v1.hepta'
LEASE_SOURCE=ROOT/'src/directory_workspace327_lease.hepta'
SELECTOR_COMPILER='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
KERNEL_COMPILER='b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
LEASE_OBJECT='48073b6c808cff5a55f010f6bae37e57e4d4ef4d660d31a9ed30452c0459a2e2'
DISPATCH_OBJECT='ab8a0f76827e810610f563f2bba5f530d0e355c0b72cabca524837b4a5dc2150'
MASK=(1<<64)-1

def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    b=Path(path).read_bytes();return dict(bytes=len(b),sha256=sha(b))
def run(argv,**kw):return subprocess.run([str(x) for x in argv],check=True,capture_output=True,**kw).stdout

def compile_twice(source,compiler,output):
    output.mkdir(parents=True,exist_ok=False);raw=source.read_bytes();results=[]
    for i in range(2):
        p=subprocess.run([str(compiler)],input=raw,capture_output=True,cwd=output,env={'PATH':''},timeout=90)
        (output/f'compile-{i}.stdout').write_bytes(p.stdout)
        (output/f'compile-{i}.stderr').write_bytes(p.stderr)
        assert p.returncode==0 and p.stdout.startswith(b'\x7fELF')
        results.append(p.stdout)
    assert results[0]==results[1]
    obj=output/'subject.o';obj.write_bytes(results[0]);return obj

def selector_native(obj,output):
    raw=obj.read_bytes();parsed=common.elf(raw);records=common.abi_records(obj)
    assert len(records)==1
    row=records[0]
    assert (row['kind'],row['name'],row['contract'],row['parameters'],row['result'],row['effects'],row['register_words'],row['calls'])==(
        2,author.SELECTOR,1,[6,1],1,10,3,0),row
    assert not any(s['size'] for s in parsed['sections'].values() if s['type'] in (4,9))
    so=output/'selector.so'
    run(['ld','-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-o',so,obj])
    lib=C.CDLL(str(so));f=getattr(lib,author.SELECTOR)
    f.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64];f.restype=C.c_uint64
    text=parsed['sections']['.text']['data']
    address=C.cast(f,C.c_void_p).value-parsed['symbols'][author.SELECTOR]['value']
    assert C.string_at(address,len(text))==text
    count=0
    for high in (0,1<<32,0xfeed<<32,1<<63,0xffffffff00000000):
        for low in (*range(1025),0xffffffff,0x80000000):
            frame=bytearray((i*29+23)%256 for i in range(160))
            struct.pack_into('<Q',frame,112,high|low)
            before=bytes([0xa5])*32+bytes(frame)+bytes([0x5a])*32
            buf=C.create_string_buffer(before,len(before))
            ptr=C.addressof(buf)+32
            for enabled in (0,1):
                assert f(ptr,160,enabled)==int(enabled==1 and low==217)
                assert bytes(buf)==before
                count+=1
    shape_gate_calls=0
    frame=bytes(160);buf=C.create_string_buffer(frame)
    for length in (0,1,159,161,4096,1<<32,(1<<32)+160,1<<63,MASK):
        for enabled in (0,1,2,MASK):
            assert f(C.addressof(buf),length,enabled)==(-22&MASK);shape_gate_calls+=1
    for enabled in (2,1<<32,1<<63,MASK):
        assert f(C.addressof(buf),160,enabled)==(-22&MASK);shape_gate_calls+=1
    return dict(actual_native_selector_calls=count+shape_gate_calls,normal_calls=count,
        shape_and_gate_refusals=shape_gate_calls,complete_raw_and_guard_preserved=True,
        complete_loaded_text_bound=True,object=identity(obj),shared=identity(so),
        selector_contract=row)

def relocations(parsed):
    result={}
    for section in parsed['sections'].values():
        if section['type']!=4 or not section['size']:continue
        for offset,info,addend in struct.iter_unpack('<QQq',section['data']):
            result.setdefault(section['name'],[]).append((offset,parsed['records'][info>>32]['name'],info&0xffffffff,addend))
    return result

def branch_target(text,at,kind):
    if kind=='jne':
        if text[at]==0x75:return at+2+int.from_bytes(text[at+1:at+2],'little',signed=True)
        assert text[at:at+2]==b'\x0f\x85'
        return at+6+int.from_bytes(text[at+2:at+6],'little',signed=True)
    raise ValueError(kind)

def boot_transport(obj):
    p=common.elf(obj.read_bytes());sym=p['symbols'];text=p['sections']['.text.boot']['data']
    rows=relocations(p)['.rela.text.boot']
    callsites=('directory_route_select_call','directory_lease_acquire_call',
        'directory_lease_precheck_call','directory_dispatch_call','directory_lease_postcheck_call',
        'directory_lease_release_call')
    targets=(author.SELECTOR,author.LEASE,author.LEASE,author.DISPATCH,author.LEASE,author.LEASE)
    offsets=[sym[n]['value'] for n in callsites];assert offsets==sorted(offsets)
    for i,(offset,target) in enumerate(zip(offsets,targets,strict=True)):
        assert text[offset:offset+5]==b'\xe8\0\0\0\0'
        assert (offset+1,target,4,-4) in rows
        assert text[offset+5:offset+8]==b'\x48\x85\xc0'
        if i:assert branch_target(text,offset+8,'jne')==sym['fatal_status']['value']
    assert (sym['bridge_call_site']['value']+1,'native_disk_init_usercopy_frame',4,-4) in rows
    assert (sym['callback_dispatch_call_site']['value']+1,'native_disk_init_callback_dispatch',4,-4) in rows
    assert sym['directory_route_raw']['value']-sym['system_context']['value']==122880
    assert sym['directory_route_context_end']['value']-sym['system_context']['value']==123040
    assert sym['directory_route_state']['value']-sym['directory_route_config']['value']==128
    assert sym['directory_route_enable']['value']-sym['directory_route_state']['value']==256
    gate=[r for r in rows if r[1]=='directory_route_enable']
    assert len(gate)==1 and gate[0][2:]==(2,-4)
    assert text[gate[0][0]-3:gate[0][0]]==b'\x48\x8b\x15' # read only, no enable writer
    return dict(ordered_calls=list(zip(callsites,targets)),config_state_disjoint=True,
                adjacent_raw_sibling=True,default_off_no_writer=True,selected_failure_edges_to_fatal=True,
                original_bridge_and_finish_calls_preserved=True)

def main():
    parser=argparse.ArgumentParser()
    for name in ('compiler','kernel-compiler','dispatcher-object','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args();output=a.output.resolve();output.mkdir(parents=True,exist_ok=False)
    compiler,kernel,dispatch=(a.compiler.resolve(),a.kernel_compiler.resolve(),a.dispatcher_object.resolve())
    assert sha(compiler.read_bytes())==SELECTOR_COMPILER and sha(kernel.read_bytes())==KERNEL_COMPILER
    assert sha(dispatch.read_bytes())==DISPATCH_OBJECT
    assert author.derive(author.BASE.read_bytes())==author.TARGET.read_bytes()
    assert dispatcher.inspect_object(dispatch.read_bytes())['object_sha256']==DISPATCH_OBJECT
    selector=compile_twice(SOURCE,compiler,output/'selector')
    selector_result=selector_native(selector,output)
    lease=compile_twice(LEASE_SOURCE,kernel,output/'lease')
    assert sha(lease.read_bytes())==LEASE_OBJECT
    renamed=output/'lease-named.o';run(['objcopy','--redefine-sym','f0='+author.LEASE,lease,renamed])
    lease_before,lease_after=(common.elf(p.read_bytes()) for p in (lease,renamed))
    assert lease_before['sections']['.text']['data']==lease_after['sections']['.text']['data']
    assert lease_after['symbols'][author.LEASE]['value']==lease_before['symbols']['f0']['value']
    assert not run(['nm','-u',renamed]).strip()
    boot=output/'boot.o';run(['as','--64','-o',boot,author.TARGET])
    transport=boot_transport(boot)
    # Link the actual three new providers with the actual candidate callback.
    # The unmodified runtime's remaining imports are deliberately unresolved here.
    partial=output/'partial.o';run(['ld','-r','-o',partial,boot,selector,renamed,dispatch])
    p=common.elf(partial.read_bytes())
    for name in (author.SELECTOR,author.LEASE,author.DISPATCH):
        assert p['symbols'][name]['section']!=0
    undefined=run(['nm','-u',partial]).decode()
    assert not any(name in undefined for name in (author.SELECTOR,author.LEASE,author.DISPATCH))
    assert 'native_disk_init_usercopy_frame' in undefined
    result=dict(status='PASS',selector=selector_result,transport=transport,
        original_boot_sha256=author.BASE_SHA,lease=identity(lease),lease_renamed=identity(renamed),
        dispatcher=identity(dispatch),partial_link=identity(partial),actual_selector_compiles=2,
        actual_lease_compiles=2,actual_privileged_calls=0,actual_guest_executions=0,
        full_default_image_linked=False,physical_workspace_activation_qualified=False,
        directory_route_enabled=False,default_runtime_integrated=False,full_linux_acceptance='HOLD')
    (output/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('status','actual_selector_compiles','actual_lease_compiles','actual_guest_executions','full_default_image_linked')}|{'actual_selector_calls':selector_result['actual_native_selector_calls']}))

if __name__=='__main__':main()

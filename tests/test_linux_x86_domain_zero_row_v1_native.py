#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native domain proposal row projection, unchanged arena zero, real QEMU page readback.

The row projector handles validated proposal bytes, never authenticates a held
physical lease. The guest is a separate single-vCPU qualification fixture, not
production admission or a live owner commit. Re-run the original v2 gate first.
"""
from __future__ import annotations
import argparse,ctypes as C,hashlib,json,os,pathlib,struct,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_linux_x86_anon_owner_mmap_v2_native as v
import default_task_domain_vm_state_cases as state
import default_task_domain_vm_transition_cases as cases
import default_task_domain_vm_transition_oracle as model
import test_x86_ext2_dir_emit as qemu_support
from test_pmm_multi_arena import text_bytes
from test_pmm_multi_arena_qemu import symbol
from tools.bootstrap_hia_kernel import validate_compiler
SRC=ROOT/'src/linux_x86_domain_zero_row_v1.hepta'
ARENA=ROOT/'src/disk_init_arena_anon_zero.hepta'
FIX=ROOT/'tests/fixtures/linux_x86_domain_zero_row_guest.S'
LINK=ROOT/'tests/fixtures/x86_apic_self_ipi.ld'
SYMBOL='native_linux_x86_domain_zero_row_project_v1'
KERNEL='b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
ARENA_SOURCE='c7b800acb3d6c2d7272868778cb3c58096d25b1047b13021b523f3486e054e56'
ARENA_OBJECT='bff99063d7c621bbb1140dfdca03d876d2a340b6c051e5adf26ac0ed583dd92f'
V2_LIBRARY='94e466bbefb6374dd9e3a9c32bb133bc6e7723895d8a74ffd6b4aa5030e23cf1'
MASK=(1<<64)-1; EINVAL=MASK-21; EIO=MASK-4
P=524288; CUR=122880; ROWS=251136; STRIDE=4224; INITIAL=123488
sha=v.sha; word=v.word; setword=v.setword; run=v.run

def packet(current,proposal,index):
    row=ROWS+index*STRIDE
    before=INITIAL if not index else row-STRIDE+128
    after=row+128
    record=proposal[row:row+64]; pa=word(record,40); arena=word(record,48)
    assert proposal[row+64:row+128]==struct.pack('<8Q',1,pa,arena,word(current,288),word(current,112),word(current,120),index,1)
    assert model.allocation_transition(proposal[before:before+4096],proposal[after:after+4096],record)
    return struct.pack('<9Q',index,int.from_bytes(b'HKVMZ001','little'),1,pa,arena,word(current,288),0xc01000,0x4000000,0),before,after,pa

def native_call(fn,cur,prop,index,alignment,lengths=None):
    output=struct.pack('<Q',index)+bytes([0xcc])*64
    return v.invoke_three(fn,cur,prop,output,alignment,lengths)

def guest(out,args,objects,cur,prop,index,slot,kind,wanted_project,wanted_zero,expected_packet,before,after,pa):
    directory=out/f'guest-slot{slot}-row{index}-{kind}';directory.mkdir()
    (directory/'current.bin').write_bytes(cur);(directory/'proposal.bin').write_bytes(prop)
    root=0x409000 if slot==0 else 0x410000
    macros=[f'-DROOT_ADDR={root}',f'-DTARGET_PA={pa}',f'-DROW_INDEX={index}',f'-DBEFORE_OFF={before}',f'-DAFTER_OFF={after}']
    if kind in ['metadata','stale','no_wp','busy','shape']:macros+=['-DMODE_'+kind.upper()]
    observer=directory/'observer.o';guest=directory/'guest.elf';image=directory/'guest32.elf'
    run(['cc','-m64','-c','-nostdlib','-fno-pie',*macros,FIX,'-o',observer],cwd=directory)
    run(['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',LINK,'-o',guest,observer,*objects])
    run(['objcopy','-O','elf32-i386',guest,image])
    sections=run(['objdump','-h',guest]).decode().splitlines()
    base=int(next(r.split()[3] for r in sections if len(r.split())>=6 and r.split()[1]=='.text'),16)
    for obj,name in zip(objects,[SYMBOL,'hia_arena_zero']):
        raw=text_bytes(obj);offset=symbol(guest,name)-base-symbol(obj,name)
        assert text_bytes(guest)[offset:offset+len(raw)]==raw
    assert text_bytes(image)==text_bytes(guest)
    rows=[]
    for board in ['pc','q35']:
        command=[str(args.qemu),'-machine',board,'-cpu','max','-smp','1','-m','96M','-accel','tcg','-display','none','-serial','none','-monitor','none','-no-reboot','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-debugcon','stdio','-global','isa-debugcon.iobase=0xe9','-kernel',str(image)]
        process=subprocess.run(command,capture_output=True,timeout=25)
        raw=process.stdout;(directory/(board+'.raw')).write_bytes(raw);(directory/(board+'.stderr')).write_bytes(process.stderr)
        assert process.returncode==33 and not process.stderr,(kind,board,process.returncode,process.stderr)
        assert len(raw)==12440 and raw[:8]==b'HKDZERO1'
        projected,zero,flags,cr0,cr3,cr4,after_cr3,current_same,proposal_same=struct.unpack_from('<9Q',raw,8)
        assert (projected,zero)==(wanted_project,wanted_zero),(slot,index,kind,board,projected,zero)
        assert (current_same,proposal_same)==(1,1)
        out_packet=raw[80:152];assert out_packet==expected_packet
        if projected==0:
            assert cr3==after_cr3==root and cr4==0x20
            assert bool(flags&512)==(kind=='busy') and bool(cr0&65536)==(kind!='no_wp')
        else:assert (flags,cr0,cr3,cr4,after_cr3)==(0,0,0,0,0)
        left,target,right=(raw[152+i*4096:152+(i+1)*4096] for i in range(3))
        assert left==struct.pack('<I',0x37bce951)*1024 and right==struct.pack('<I',0xe7b6a531)*1024
        assert target==(bytes(4096) if zero==0 else struct.pack('<I',0x9e18d427)*1024)
        rows.append(dict(slot=slot,row=index,kind=kind,board=board,project_status=projected,terminal_status=zero,actual_cr3=cr3,after_cr3=after_cr3,actual_flags=flags,actual_cr0=cr0,actual_cr4=cr4,selected_physical_page=pa,complete_context_and_proposal_bytes_unchanged=True,complete_guard_pages_unchanged=True,physical_zero_bytes=4096 if zero==0 else 0,physical_target_unchanged_on_refusal=zero!=0,raw_sha256=sha(raw),kernel_image_sha256=sha(image.read_bytes()),packet_sha256=sha(out_packet),current_sha256=sha(cur),proposal_sha256=sha(prop)))
    return rows

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ['core-compiler','disjoint-dir','kernel-dir','owner-v2-library','qemu','qemu-binary','output']:ap.add_argument('--'+n,type=pathlib.Path,required=True)
    a=ap.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    disjoint=a.disjoint_dir.resolve()/'compiler-rebuilt-2';kernel=a.kernel_dir.resolve()/'compiler-rebuilt-2'
    assert sha(disjoint.read_bytes())==v.COMPILER and sha(kernel.read_bytes())==KERNEL and sha(a.core_compiler.read_bytes())==v.CORE
    assert sha(ARENA.read_bytes())==ARENA_SOURCE and sha(a.owner_v2_library.read_bytes())==V2_LIBRARY
    v.locked();qual=validate_compiler(a.kernel_dir.resolve());qq=qemu_support.qemu_qualification(a.qemu,a.qemu_binary)
    row=v.compile_obj(disjoint,SRC.read_bytes(),out,'row-a');row2=v.compile_obj(disjoint,SRC.read_bytes(),out,'row-b');assert row.read_bytes()==row2.read_bytes()
    arena=v.compile_obj(kernel,ARENA.read_bytes(),out,'arena-a');arena2=v.compile_obj(kernel,ARENA.read_bytes(),out,'arena-b');assert arena.read_bytes()==arena2.read_bytes() and sha(arena.read_bytes())==ARENA_OBJECT
    arena_link=out/'arena-link.o';run(['objcopy','--redefine-sym=f0=hia_arena_zero',arena,arena_link]);assert text_bytes(arena)==text_bytes(arena_link)
    for file in [row,arena]:assert not run(['nm','-u',file]).strip() and b'There are no relocations' in run(['readelf','-Wr',file])
    native=v.baseline.native
    gate_dir=out/'row-gate';gate_dir.mkdir()
    with native.unified.sealed_objects([row],[sha(row.read_bytes())]) as snap:
        _,gate,_=native.unified.load_unified_gate(gate_dir,a.core_compiler)
        code,answer,_=native.unified.gate_call(gate,native.unified.bundle(snap['payloads']))
        assert code==0 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(1,1,0)
        lib=out/'row.so';run(['ld','-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-o',lib,*snap['paths']],pass_fds=snap['descriptors'])
    stack=v.stack_analysis(native,lib,[SYMBOL]);assert stack[SYMBOL]['policy_passed']
    f=v.bind_three(C.CDLL(str(lib)),SYMBOL)
    owner=C.CDLL(str(a.owner_v2_library.resolve()));init=v.bind_three(owner,'native_default_task_domain_vm_state_init');prepare=v.bind_three(owner,v.NEW[0]);validate=v.bind_three(owner,v.NEW[1])
    accepted=0;rejected=0;metadata_rejected=0;distinct=set();chosen={};digest=hashlib.sha256()
    for fi,fix in enumerate(state._fixtures(cases.DEFAULT_SEED)):
        code,cur=v.invoke_three(init,fix['config'],fix['paging'],fix['initial'],fi%8);assert code==0 and cur==fix['ready']
        for pages in [1,2,8,64]:
            env=cases.envelope(fix['config'],length=pages*4096);code,proposal=v.invoke_three(prepare,env,cur,bytes([0x66])*P,fi%8);assert code==0
            mcode,mroots,_=model.predict('prepare',(env,cur,bytes([0x66])*P));assert mcode==0 and mroots[2]==proposal
            code,bundle=v.invoke_three(validate,env,cur,proposal+bytes([0xaa])*P,fi%8);assert code==0 and bundle[:P]==proposal
            cases._assert_ready(proposal,env,cur);distinct.add(sha(proposal))
            total=word(proposal,128)
            if total==0:
                cs,output=native_call(f,cur,proposal,0,fi%8);assert cs==EIO and output==struct.pack('<Q',0)+bytes([0xcc])*64;rejected+=1;continue
            for index in range(total):
                expected,before,after,pa=packet(cur,proposal,index)
                cs,output=native_call(f,cur,proposal,index,(index+fi)%8);assert cs==0 and output==expected
                accepted+=1;digest.update(hashlib.sha256(output).digest())
                if fix['slot'] not in chosen and total>=2:chosen[fix['slot']]=(cur,proposal,0,expected,before,after,pa)
                if (fix['slot'],1) not in chosen and index==1:chosen[(fix['slot'],1)]=(cur,proposal,index,expected,before,after,pa)
            # Independently reject nested row/obligation and metadata tampering before any packet write.
            index=total-1;expected,before,after,pa=packet(cur,proposal,index);at=ROWS+index*STRIDE
            mutations=[('header',off) for off in [0,8,16,32,48,56,64,72,80,88,112,120,128,136,144,152,160,216,224,232,240,248]]
            mutations += [('row',at+off) for off in range(0,128,8)]
            mutations += [('metadata',after+x) for x in [0,16,23,100,1023,2048,4095]]
            mutations += [('metadata-before',before+x) for x in [0,4095]]
            mutations += [('frame',128128+9312+index*8),('embedded-current',512+121000)]
            for tag,offset in mutations:
                bad=bytearray(proposal);bad[offset]^=1
                rc,output=native_call(f,cur,bytes(bad),index,offset%8)
                assert rc==EIO and output==struct.pack('<Q',index)+bytes([0xcc])*64,(fi,pages,index,tag,offset,rc)
                rejected+=1;metadata_rejected+=int(tag.startswith('metadata'))
            for bad_index in [total,64,MASK]:
                rc,output=native_call(f,cur,proposal,bad_index,0);assert rc==EIO and output==struct.pack('<Q',bad_index)+bytes([0xcc])*64;rejected+=1
            bad=bytearray(cur);bad[272]^=1
            rc,output=native_call(f,bytes(bad),proposal,index,0);assert rc==EIO and output==struct.pack('<Q',index)+bytes([0xcc])*64;rejected+=1
    assert set(chosen)=={0,1,(0,1),(1,1)}
    cur,prop,index,expected,before,after,pa=chosen[0]
    shape_cases=0
    for part,size in enumerate([CUR,P,72]):
        for n in [0,1,size-1,size+1]:
            # One extra byte is backed by the guarded allocation, but the declared extent must still refuse.
            lengths=[CUR,P,72];lengths[part]=n
            rc,outp=native_call(f,cur,prop,index,0,lengths);assert rc==EINVAL and outp==struct.pack('<Q',index)+bytes([0xcc])*64;shape_cases+=1
    guest_rows=[]
    for label in [0,1,(0,1),(1,1)]:
        c,p,i,packet_bytes,b,aoff,pa=chosen[label];slot=label if isinstance(label,int) else label[0]
        guest_rows+=guest(out,a,[row,arena_link],c,p,i,slot,'good',0,0,packet_bytes,b,aoff,pa)
    c,p,i,packet_bytes,b,aoff,pa=chosen[0]
    for kind,zero in [('busy',16),('shape',6),('metadata',10),('stale',9),('no_wp',6)]:
        guest_rows+=guest(out,a,[row,arena_link],c,p,i,0,kind,0,zero,packet_bytes,b,aoff,pa)
    bad=bytearray(p);bad[ROWS+72]^=1
    guest_rows+=guest(out,a,[row,arena_link],c,bytes(bad),i,0,'bad-row',EIO,MASK,struct.pack('<Q',i)+bytes([0xcc])*64,b,aoff,pa)
    assert len(guest_rows)==20 and sum(r['physical_zero_bytes'] for r in guest_rows)==8*4096
    receipt=dict(schema='heptakernel.linux-x86-domain-zero-row-v1',status='PASS',scope='actual isolated privileged zero only; no live physical lease, publication, rollback or CPL3 owner acceptance; projection is conditional on external native proposal validation under a held owner lifecycle',source_sha256=sha(SRC.read_bytes()),native_object_sha256=sha(row.read_bytes()),native_object_bytes=row.stat().st_size,original_arena_source_sha256=ARENA_SOURCE,original_arena_object_sha256=ARENA_OBJECT,original_arena_source_unchanged=True,original_kernel_compiler_sha256=KERNEL,disjoint_compiler_sha256=v.COMPILER,compiled_each_twice_identical=True,native_gate_status=0,stack=stack,owner_v2_library_sha256=V2_LIBRARY,qualified_qemu_binary_sha256=qq['binary']['sha256'],qualified_qemu_members=len(qq['complete_file_inventory']),actual_source_proposals=len(distinct),native_projection_successes=accepted,native_projection_refusals=rejected,native_metadata_relation_refusals=metadata_rejected,shape_refusals=shape_cases,comparison_digest=digest.hexdigest(),guest_runs=guest_rows,physical_zero_successes=8,physical_refusals=12,full_page_readback_bytes=20*3*4096)
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n');print(json.dumps({k:val for k,val in receipt.items() if k!='guest_runs'},sort_keys=True),flush=True)
if __name__=='__main__':main()

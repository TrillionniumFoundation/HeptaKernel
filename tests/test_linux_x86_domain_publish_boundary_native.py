#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prove the original arena publisher's two-step partial-effect boundary.

The control is an independently booted guest, not a live held lease. If
provided, two exact original QMP snapshots are replayed as immutable data;
this is not a resumed VM or a physical authority transfer.
"""
from __future__ import annotations
import argparse,ctypes as C,hashlib,json,pathlib,struct,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_linux_x86_domain_zero_row_v1_native as z
import test_linux_x86_anon_owner_mmap_v2_native as v
import default_task_domain_vm_state_cases as state
import default_task_domain_vm_transition_cases as cases
import default_task_domain_vm_transition_oracle as model
import default_task_domain_paging_oracle as paging
import default_task_domain_usercopy_plan_v1_reference as usercopy
import test_x86_ext2_dir_emit as qemu_support
from test_pmm_multi_arena import text_bytes
from test_pmm_multi_arena_qemu import symbol
from tools.bootstrap_hia_kernel import validate_compiler
MASK=(1<<64)-1; FIX=ROOT/'tests/fixtures/linux_x86_domain_publish_boundary_guest.S'
SRC=ROOT/'src/disk_init_arena_anon_publish.hepta'
SRC_SHA='8a9ee4bb19cd1e2adb6b5b937e38de016038d77020859d9e51361dd0eb4b0e6a'
OBJ_SHA='5d714c6162be9acbed6a3d13f6f6de1890fe9c4f83d78a20b8eaf6d3b4ff384d'
ROW_SHA='42bec91aa8ac9a9db435494b596f68f6ad7455d66a142758100f70eccfdba7b1'
ACTUAL=[('955daff303b3f7b75df06f047d38632fda15b404405dce048c5999eef2088ae4','00a0e21e196b7b1fb573b04b2475f9b02c362dca5fd714ab1ccc5066b73d6ae1'),('7f46b422c4f0a6667035a7f25b7f853861b739ec928c828a7930ae557b9ec5b1','3957d74d7e4864b946541f9ae3b2a6ecd0196fb76e1ccc2b77c8ef39338b0c82')]
sha=v.sha;word=v.word;run=v.run

def compare_root(observed,expected,desired):
    """Only real selected PDE and hardware A/D changes to nonzero entries."""
    assert len(observed)==len(expected)==24576
    a=struct.unpack('<3072Q',observed);b=struct.unpack('<3072Q',expected)
    for i,(x,y) in enumerate(zip(a,b)):
        if i==2049: y=desired
        assert x==0 if y==0 else (x&~0x60)==(y&~0x60),(i,hex(x),hex(y))

def test_guest(out,a,objects,subject,slot,c,r,p,kind):
    d=out/f'{subject}-slot{slot}-{kind}';d.mkdir()
    root=word(c,32);ctx=word(c,64);current=word(c,80);candidate=word(c,88)
    (_,_,_,pa0),(_,_,_,pa1)=(z.packet(c,p,i) for i in range(2));assert pa1==pa0+4096
    publish=struct.pack('<16Q',int.from_bytes(b'HKVMP001','little'),1,0,root,root+4096,root+8192,root+16384,current,candidate,word(c,16),word(c,24),0x40200000,64,0xc01000,0x4000000,0)
    for name,data in [('current.bin',c),('root.bin',r),('proposal.bin',p),('publish.bin',publish)]: (d/name).write_bytes(data)
    observer=d/'observer.o';guest=d/'guest.elf';image=d/'guest32.elf'
    macros=[f'-DROOT_ADDR={root}',f'-DCONTEXT_ADDR={ctx}',f'-DCURRENT_BANK={current}',f'-DCANDIDATE_BANK={candidate}',f'-DTARGET0={pa0}',f'-DTARGET1={pa1}','-DMODE_'+kind.upper()]
    run(['cc','-m64','-c','-nostdlib','-fno-pie',*macros,FIX,'-o',observer],cwd=d)
    run(['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',z.LINK,'-o',guest,observer,*objects]);run(['objcopy','-O','elf32-i386',guest,image])
    sections=run(['objdump','-h',guest]).decode().splitlines();base=int(next(s.split()[3] for s in sections if len(s.split())>=6 and s.split()[1]=='.text'),16)
    for obj,name in zip(objects,[z.SYMBOL,'hia_arena_zero','hia_arena_publish']):
        native=text_bytes(obj);off=symbol(guest,name)-base-symbol(obj,name);assert text_bytes(guest)[off:off+len(native)]==native
    assert text_bytes(image)==text_bytes(guest)
    # The observer's loaded sections must end strictly before the actual context.
    ph=run(['readelf','-Wl',guest]).decode().splitlines()
    for line in ph:
        fields=line.split()
        if fields and fields[0]=='LOAD':assert int(fields[3],16)+int(fields[5],16)<=ctx
    result=[]
    for board in ['pc','q35']:
        command=[str(a.qemu),'-machine',board,'-cpu','max','-smp','1','-m','96M','-accel','tcg','-display','none','-serial','none','-monitor','none','-no-reboot','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-debugcon','stdio','-global','isa-debugcon.iobase=0xe9','-kernel',str(image)]
        proc=subprocess.run(command,capture_output=True,timeout=25);raw=proc.stdout;(d/(board+'.raw')).write_bytes(raw);(d/(board+'.stderr')).write_bytes(proc.stderr)
        assert proc.returncode==33 and not proc.stderr,(subject,slot,kind,board,proc.returncode,proc.stderr)
        assert raw[:8]==b'HKDPUB01' and len(raw)==106616
        a0,b0,a1,b1,first,second,third,pde_first,pde_final,cr3,generation,prefix,suffix,proposal=struct.unpack_from('<14Q',raw,8)
        assert (a0,b0,a1,b1)==(0,0,0,0) and (cr3,generation,prefix,suffix,proposal)==(root,1,1,1,1)
        expected={'direct':(10,9,MASK,0,0),'partial':(0,10,9,current|7,current|7),'success':(0,0,MASK,current|7,candidate|7)}[kind]
        assert (first,second,third,pde_first,pde_final&~0x60)==expected,(subject,slot,kind,board,first,second,third,hex(pde_first),hex(pde_final))
        rb=raw[120:24696];rf=raw[24696:49272];ra=raw[49272:73848]
        compare_root(rb,r,0);compare_root(rf,rb,pde_first);compare_root(ra,rb,pde_final&~0x60)
        cb=raw[73848:77944];nb=raw[77944:82040]
        assert cb==bytes(4096)
        wanted=p[128128+36864:128128+40960]
        if kind=='partial':wanted=wanted[:8]+wanted[:8]+wanted[16:]
        for x,y in zip(struct.unpack('<512Q',nb),struct.unpack('<512Q',wanted)):
            assert x==0 if y==0 else (x&~0x60)==(y&~0x60)
        assert raw[82040:86136]==struct.pack('<I',0x32ab4e19)*1024
        assert raw[86136:94328]==bytes(8192)
        assert raw[94328:98424]==struct.pack('<I',0xf7319984)*1024
        assert raw[98424:]==(bytes(8192) if kind=='success' else bytes([0xcc])*8192)
        result.append(dict(snapshot_subject=subject,domain_slot=slot,board=board,case=kind,current_sha256=sha(c),original_root_sha256=sha(r),native_validated_proposal_sha256=sha(p),actual_root=cr3,logical_generation_after=generation,project_results=[a0,a1],zero_results=[b0,b1],old_publish_results=[first,second,third],first_pde=pde_first,final_pde=pde_final,original_absent_pde_preserved=kind=='direct',old_attach_partial_effect_retained=kind=='partial',actual_virtual_read_bytes=8192 if kind=='success' else 0,actual_zeroed_bytes=8192,complete_root_word_observation=3072*3,complete_owner_bytes_outside_test_stage_unchanged=True,full_active_bank_unchanged=True,complete_candidate_bank_readback=True,full_proposal_unchanged=True,physical_guard_pages_unchanged=True,raw_sha256=sha(raw),guest_sha256=sha(image.read_bytes())))
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ['disjoint-dir','kernel-dir','owner-v2-library','qemu','qemu-binary','output']:ap.add_argument('--'+name,type=pathlib.Path,required=True)
    for name in ['actual-context0','actual-root0','actual-context1','actual-root1']:ap.add_argument('--'+name,type=pathlib.Path)
    a=ap.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    k=a.kernel_dir.resolve()/'compiler-rebuilt-2';d=a.disjoint_dir.resolve()/'compiler-rebuilt-2'
    assert sha(k.read_bytes())==z.KERNEL and sha(d.read_bytes())==v.COMPILER and sha(SRC.read_bytes())==SRC_SHA and sha(z.ARENA.read_bytes())==z.ARENA_SOURCE and sha(a.owner_v2_library.read_bytes())==z.V2_LIBRARY
    validate_compiler(a.kernel_dir.resolve());qq=qemu_support.qemu_qualification(a.qemu,a.qemu_binary);v.locked()
    objects=[]
    for name,compiler,source,expected,alias in [('row',d,z.SRC,ROW_SHA,None),('zero',k,z.ARENA,z.ARENA_OBJECT,'hia_arena_zero'),('publish',k,SRC,OBJ_SHA,'hia_arena_publish')]:
        o=v.compile_obj(compiler,source.read_bytes(),out,name+'-a');o2=v.compile_obj(compiler,source.read_bytes(),out,name+'-b');assert o.read_bytes()==o2.read_bytes() and sha(o.read_bytes())==expected
        assert not run(['nm','-u',o]).strip() and b'There are no relocations' in run(['readelf','-Wr',o])
        if alias:
            linked=out/(name+'-link.o');run(['objcopy','--redefine-sym=f0='+alias,o,linked]);assert text_bytes(o)==text_bytes(linked);o=linked
        objects.append(o)
    owner=C.CDLL(str(a.owner_v2_library.resolve()));init=v.bind_three(owner,'native_default_task_domain_vm_state_init');prepare=v.bind_three(owner,v.NEW[0]);validate=v.bind_three(owner,v.NEW[1])
    fixtures=state._fixtures(cases.DEFAULT_SEED);subjects=[]
    for slot in [0,1]:
        fix=fixtures[slot];cfg=usercopy.configuration(slot);img=paging.canonical_image(cfg,fix['initial']);rc,c=v.invoke_three(init,cfg,img,fix['initial'],slot);assert rc==0
        subjects.append(('synthetic-layout',slot,c,img[:24576]))
    actual=[a.actual_context0,a.actual_root0,a.actual_context1,a.actual_root1]
    assert all(actual) or not any(actual)
    if all(actual):
        for slot in [0,1]:
            c=actual[slot*2].read_bytes()[:122880];r=actual[slot*2+1].read_bytes();assert (sha(c),sha(r))==ACTUAL[slot]
            subjects.append(('exact-qmp-snapshot-replay',slot,c,r))
    results=[]
    for subject,slot,c,r in subjects:
        cfg=usercopy.configuration(slot);assert word(c,272)==1 and word(c,280)==0 and word(r,2049*8)==0 and len(c)==122880 and len(r)==24576
        assert (word(c,32),word(c,64),word(c,192),word(c,200))==tuple(word(cfg,o) for o in [24,48,32,40])
        envelope=cases.envelope(cfg,length=8192);code,p=v.invoke_three(prepare,envelope,c,bytes([0x66])*v.P,slot);assert code==0 and word(p,128)==2
        mc,mroots,_=model.predict('prepare',(envelope,c,bytes([0x66])*v.P));assert mc==0 and mroots[2]==p
        code,bundle=v.invoke_three(validate,envelope,c,p+bytes([0xcc])*v.P,slot);assert code==0 and bundle[:v.P]==p;cases._assert_ready(p,envelope,c)
        for kind in ['direct','partial','success']:results+=test_guest(out,a,objects,subject,slot,c,r,p,kind)
    assert len(results)==len(subjects)*6
    report=dict(schema='heptakernel.linux-x86-domain-publish-boundary-v1',status='PASS',scope='old terminal qualification and observed non-atomic partial-effect counterexample, not live lease or logical owner commit, no new release/rollback mechanism',original_publish_source_sha256=SRC_SHA,original_publish_object_sha256=OBJ_SHA,original_zero_object_sha256=z.ARENA_OBJECT,projection_object_sha256=ROW_SHA,owner_v2_library_sha256=z.V2_LIBRARY,all_three_objects_double_compiled_equal=True,original_kernel_compiler_sha256=z.KERNEL,qualified_qemu_binary_sha256=qq['binary']['sha256'],qualified_qemu_members=len(qq['complete_file_inventory']),actual_guest_runs=len(results),native_projection_and_zero_successes=len(results)*2,direct_absent_to_candidate_refusal_runs=sum(x['case']=='direct' for x in results),two_step_partial_effect_counterexample_runs=sum(x['case']=='partial' for x in results),two_step_success_runs=sum(x['case']=='success' for x in results),actual_virtual_zero_readback_bytes=sum(x['actual_virtual_read_bytes'] for x in results),full_root_observed_bytes=len(results)*24576*3,exact_original_qmp_snapshot_replay=bool(all(actual)),actual_qmp_snapshot_hashes=[{'context_sha256':c,'root_sha256':r} for c,r in ACTUAL] if all(actual) else [],results=results)
    (out/'receipt.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='results'},sort_keys=True),flush=True)
if __name__=='__main__':main()

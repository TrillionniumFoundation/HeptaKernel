#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Dedicated tail verification after first ordinary supplied-array choice."""
import argparse,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_supplied_closest_index_lp64_v1_native import ROOT,LOCK as ORIGINAL_LOCK,extract,public_rows,domain,model,native,I32_MIN,I32_MAX,U32
from test_linux_sched_supplied_closest_index_profiles_v2_native import ilp_model,make_c,getfn
LOCK=ROOT/'compatibility/native-linux-sched-supplied-closest-index-profiles-v4-lock.json';SRC=ROOT/'src/linux_sched_supplied_closest_index_profiles_v4.hepta';OLD=ROOT/'src/linux_sched_supplied_closest_index_profiles_v3.hepta';OLD_RECEIPT=ROOT/'validation/native-linux-sched-supplied-closest-index-profiles-v3-20261224/receipt.json'
NEW_NAMES=('native_linux_sched_supplied_closest_index_lp64_v4','native_linux_sched_supplied_closest_index_ilp32_v3')
OLD_NAMES=('native_linux_sched_supplied_closest_index_lp64_v3','native_linux_sched_supplied_closest_index_ilp32_v2')
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());prior=lock['prior_v3'];ol=json.loads(ORIGINAL_LOCK.read_bytes())
    assert sha(OLD.read_bytes())==prior['source_sha256'] and blob(OLD.read_bytes())==prior['source_blob'] and sha(OLD_RECEIPT.read_bytes())==prior['receipt_sha256'] and blob(OLD_RECEIPT.read_bytes())==prior['receipt_blob'] and json.loads(OLD_RECEIPT.read_text())['native_object_sha256']==prior['object_sha256']
    assert all(not v['deployment'] for v in (lock,ol)) and sha(a.compiler.read_bytes())==ol['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==ol['qemu_i386_sha256']
    root=a.original.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for path,id in ol['paths'].items():
        d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    macros,test=extract((root/'include/linux/util_macros.h').read_text(),(root/'lib/tests/util_macros_kunit.c').read_text())
    public=public_rows(test);rows=[]
    for m,arr,x,want in public:assert model(arr,x,m)==ilp_model(arr,x,m)==want;rows.append((m,arr,x,want,want))
    candidates=[(0,(0,2,4),-1),(1,(4,2,0),-1),(2,(0,U32),0),(3,(U32,0),0),(0,(0,1),I32_MIN),(1,(1,0),I32_MIN)]
    rng=random.Random(0xc105e3)
    for n in range(1,257):
        m=0 if n%2 else 2;arr=tuple(sorted(rng.randrange(-1000000000,1000000000) if m==0 else rng.randrange(1<<32) for _ in range(n)))
        for x in (I32_MIN,I32_MAX,0,min(I32_MAX,max(I32_MIN,arr[n//2])),rng.randrange(I32_MIN,I32_MAX+1)):candidates.extend(((m,arr,x),(m+1,arr[::-1],x)))
    for m,arr,x in candidates:
        assert domain(arr,x,m);lp=model(arr,x,m);il=ilp_model(arr,x,m);assert lp!=ERR;rows.append((m,arr,x,il,lp))
    cp=b/'original-profiles.c';cp.write_text(make_c(macros,test,rows));outputs={};refs={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            out=b/f'orig-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),out] if w==32 else [out]);vals=struct.unpack('<'+'I'*(len(rows)+1),raw);assert vals[-1]==w
            if w in outputs:assert outputs[w]==vals
            else:outputs[w]=vals
            refs[f'{w}-{label}']=dict(elf_sha256=sha(out.read_bytes()),output_sha256=sha(raw),original_defined_rows=len(rows) if w==64 else sum(r[3]!=ERR for r in rows))
    source=SRC.read_bytes();objs=[objbuild(a.compiler.resolve(),source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes();assert not run(['nm','-u',objs[0]]).strip();libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    oldobj=objbuild(a.compiler.resolve(),OLD.read_bytes(),b,'old-v3');assert sha(oldobj.read_bytes())==prior['object_sha256'];old=linked([oldobj],b,'old-v3')
    oldfs=[getfn(old,n) for n in OLD_NAMES];newfs=[[getfn(l,n) for l in libs] for n in NEW_NAMES]
    digest=hashlib.sha256();invalid=diff=0;lengths=set();old_model_reads=new_model_reads=0
    for i,(m,arr,x,il,lp) in enumerate(rows):
        assert outputs[64][i]==lp and all(native(f,arr,x,m,i%8)==lp for f in newfs[0]+[oldfs[0]])
        assert outputs[32][i]==(U32 if il==ERR else il) and all(native(f,arr,x,m,i%8)==il for f in newfs[1]+[oldfs[1]])
        invalid+=il==ERR;diff+=il!=ERR and il!=lp;lengths.add(len(arr))
        canonical=arr[::-1] if m&1 else arr;visited=len(arr)
        for j,(l,r) in enumerate(zip(canonical,canonical[1:])):
            z=l+r;mid=(z&U32)//2 if m&2 else (z//2 if z>=0 else -((-z)//2))
            if x<=mid:visited=j+2;break
        old_model_reads+=len(arr);new_model_reads+=len(arr)
        digest.update(struct.pack('<BHiQQ',m,len(arr),x,il,lp)+struct.pack('<'+'I'*len(arr),*(v&U32 for v in arr)))
    assert invalid and diff and len(lengths)==256 and old_model_reads==new_model_reads
    # The selected early index never masks a later invalid tail.
    guards=[(0,(0,1,0),-100,None),(1,(0,1,0),-100,None),(2,(0,1,0),-100,None),
        (0,(0,1,I32_MAX,I32_MAX),-100,None),(1,(I32_MAX,I32_MAX,1,0),-100,None),(0,(),0,None),(4,(0,),0,None),(0,(0,),I32_MIN-1,None),
        (0,(0,),I32_MAX+1,None),(0,tuple(range(257)),0,None),(0,(1,),0,3)]
    for m,arr,x,shape in guards:assert all(native(f,arr,x,m,shape=shape)==ERR for fs in newfs for f in fs) and all(native(f,arr,x,m,shape=shape)==ERR for f in oldfs)
    muts={'replace_first_choice_in_tail':(b'branch valid_r tail(ri,rl,rn,rv,rd,rs,rc) invalid()',b'branch valid_r tail(ri,rl,rn,rv,rd,rs,rn) invalid()', (0,(0,1,2),-1),0),
       'skip_tail_sort_guard':(b'valid_r:bool = bool.and(order,safe_r)',b'valid_r:bool = bool.or(order,safe_r)',(0,(0,1,0),-100),0),
       'skip_tail_sum_guard':(b'valid_r:bool = bool.and(order,safe_r)',b'valid_r:bool = bool.or(order,safe_r)',(0,(0,1,I32_MAX,I32_MAX),-100),0),
       'unsigned_widen':(b'jump distances(dl_w,dr_w)',b'jump distances(ul,ur)',(2,(0,U32),0),1)}
    for label,(oldb,newb,(m,arr,x),profile) in muts.items():
        assert source.count(oldb)==1;mo=objbuild(a.compiler.resolve(),source.replace(oldb,newb),b,'mut-'+label);f=getfn(linked([mo],b,'mut-'+label),NEW_NAMES[profile]);want=model(arr,x,m) if profile==0 else ilp_model(arr,x,m)
        assert native(f,arr,x,m)!=want
    report=dict(status='PASS',scope='single-pass copied bounded ordinary array scan with dedicated validating tail after first choice',
       comparison_cases=len(rows),complete_public_arrays=len(public),original_lp64_cases=len(rows),original_ilp32_defined_cases=len(rows)-invalid,ilp32_signed_difference_ub_refusals=invalid,lp64_ilp32_defined_value_differences=diff,all_lengths_1_through_256=len(lengths)==256,
       actual_original_profiles=refs,guard_cases=len(guards),early_decision_late_invalid_guards=5,compiled_mutants=list(muts),old_v3_all_profile_rows_compared=len(rows),algorithmic_value_reads_v3_lp64=old_model_reads,algorithmic_value_reads_v4_lp64=new_model_reads,modeled_read_count_is_not_measured_performance=True,
       source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),prior_native_object_sha256=sha(oldobj.read_bytes()),native_cold_objects_identical=True,linked_shared_cold_identical=True,source_lock_sha256=sha(LOCK.read_bytes()),original_wrapper_sha256=sha(cp.read_bytes()),compiler_sha256=PIN,qemu_i386_sha256=ol['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),
       full_upstream_verified=True,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

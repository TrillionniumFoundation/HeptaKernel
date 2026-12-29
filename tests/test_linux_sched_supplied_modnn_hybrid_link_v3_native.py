#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Proof-equivalent hybrid ordinary integer fold/remainder."""
import argparse,ctypes as C,hashlib,json,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_modnn_fold_values_v1_native import ROOT,LOCK as ORIGINAL_LOCK,SRC as OLD,MIN,MAX,U32,ERR,edges,signed,fold,code,get as oldget
LOCK=ROOT/'compatibility/native-linux-sched-supplied-modnn-hybrid-link-v3-lock.json';SRC=ROOT/'src/linux_sched_supplied_modnn_hybrid_link_v3.hepta';OLD_RECEIPT=ROOT/'validation/native-linux-sched-supplied-modnn-fold-values-v1-20261224/receipt.json'
SYMBOL='native_linux_div_u64_remainder_scalar_v1'
V2=ROOT/'src/linux_sched_supplied_modnn_remainder_link_v2.hepta';V2_RECEIPT=ROOT/'validation/native-linux-sched-supplied-modnn-remainder-link-v2-20261224/receipt.json'
def get(lib):
    f=lib.native_linux_sched_supplied_modnn_hybrid_link_v3;f.argtypes=[C.c_int64,C.c_uint64,C.c_uint64];f.restype=C.c_int64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());ol=json.loads(ORIGINAL_LOCK.read_bytes());prev=lock['prior_fold'];pr=lock['provider'];assert not lock['deployment'] and sha(a.compiler.read_bytes())==ol['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==ol['qemu_i386_sha256']
    old=OLD.read_bytes();assert sha(old)==prev['source_sha256'] and blob(old)==prev['source_blob'];assert sha(OLD_RECEIPT.read_bytes())==prev['receipt_sha256'] and blob(OLD_RECEIPT.read_bytes())==prev['receipt_blob']
    root=a.original.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for path,id in ol['paths'].items():
        d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    provider=(a.provider_root/pr['path']).read_bytes();assert sha(provider)==pr['sha256'] and blob(provider)==pr['blob']
    v2=lock['prior_remainder'];assert sha(V2.read_bytes())==v2['source_sha256'] and blob(V2.read_bytes())==v2['source_blob'] and sha(V2_RECEIPT.read_bytes())==v2['receipt_sha256'] and blob(V2_RECEIPT.read_bytes())==v2['receipt_blob']
    h=(root/'include/linux/rslib.h').read_text();start=h.index('static inline int rs_modnn(');end=h.index('\n}',start)+2;body=h[start:end];start=h.index('struct rs_codec {');end=h.index('\n\tuint16_t',start);fields=h[start:end]+'\n};'
    cp=b/'original-copy.c';cp.write_text(code(body,fields));profiles={};orig=[];count=4096*30+sum(len(edges((1<<m)-1)) for m in range(1,31))+30*1024
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            out=b/f'orig-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-DLIMIT=4096',*flags,cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),out] if w==32 else [out]);assert struct.unpack('<4Q',raw)==(32,4096,count,0)
            profiles[f'{w}-{label}']=dict(elf_sha256=sha(out.read_bytes()),output_sha256=sha(raw),actual_numeric_rows=count)
            if w==64:
                so=b/f'orig-{label}.so';run(['gcc','-m64','-shared','-fPIC','-'+opt,*flags,cp,'-o',so]);f=C.CDLL(str(so)).original_fold;f.argtypes=[C.c_int32,C.c_int32,C.c_int32];f.restype=C.c_int32;orig.append(f)
    oldobj=objbuild(a.compiler.resolve(),old,b,'fold');assert sha(oldobj.read_bytes())==prev['native_object_sha256'];of=oldget(linked([oldobj],b,'fold'))
    source=SRC.read_bytes();objs=[];libs=[]
    for tag in ('a','b'):
        caller=compile_hia(a.compiler.resolve(),source,b,'caller-'+tag,{SYMBOL:1});prov=objbuild(a.compiler.resolve(),provider,b,'provider-'+tag)
        assert sha(prov.read_bytes())==pr['native_object_sha256'];undefined=run(['nm','-u',caller]).decode().split();assert undefined==['U',SYMBOL];rel=run(['readelf','-Wr',caller]).decode();assert rel.count('R_X86_64_PLT32')==1 and SYMBOL in rel
        objs.append((caller,prov));libs.append(linked([caller,prov],b,'linked-'+tag))
    assert all(x.read_bytes()==y.read_bytes() for x,y in zip(*objs)) and (b/'linked-a.so').read_bytes()==(b/'linked-b.so').read_bytes()
    rev=linked(list(reversed(objs[0])),b,'reverse');fs=[get(l) for l in libs+[rev]]
    old2obj=compile_hia(a.compiler.resolve(),V2.read_bytes(),b,'prior-link',{SYMBOL:1});assert sha(old2obj.read_bytes())==v2['native_object_sha256'];old2lib=linked([old2obj,objs[0][1]],b,'prior-link');old2=old2lib.native_linux_sched_supplied_modnn_remainder_link_v2;old2.argtypes=[C.c_int64,C.c_uint64,C.c_uint64];old2.restype=C.c_int64
    seed=0x61c88647;digest=hashlib.sha256();rows=called=passthrough=negative=one_fold=mod_one=0
    for m in range(1,31):
        n=(1<<m)-1;inputs=list(range(4096))+edges(n)
        for _ in range(1024):seed=(1664525*seed+1013904223)&U32;inputs.append(signed(seed))
        for x in inputs:
            want,_=fold(x,m,n);assert of(x,m,n)==old2(x,m,n)==want and all(f(x,m,n)==want for f in orig+fs)
            rows+=1;passthrough+=0<=x<n;negative+=x<0
            if x>=n:
                if n==1:mod_one+=1
                else:
                    y=x-n;z=(y>>m)+(y&n)
                    if z<n:one_fold+=1
                    else:called+=1
            digest.update(struct.pack('<iIIi',x,m,n,want))
    assert rows==count and called+passthrough+negative+one_fold+mod_one==rows
    bad=[(0,0,0),(0,31,(1<<31)-1),(0,64,0),(0,1,0),(0,1,2),(0,30,1),(MIN-1,1,1),(MAX+1,1,1)]
    for x,m,n in bad:assert of(x,m,n)==old2(x,m,n)==ERR and all(f(x,m,n)==ERR for f in fs)
    miss=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(objs[0][0])],capture_output=True);assert miss.returncode and SYMBOL in miss.stderr.decode()
    wrong=provider.replace(b'r:u64 = int.sub.wrap(dividend,product)',b'r:u64 = int.add.wrap(dividend,product)',1);assert wrong!=provider
    wo=objbuild(a.compiler.resolve(),wrong,b,'wrong-provider');wrongf=get(linked([objs[0][0],wo],b,'wrong-provider'));assert wrongf(13,2,3)!=1 and wrongf(8,2,3)==2 and wrongf(-1,2,3)==-1 and wrongf(MAX,1,1)==0
    mismatch=source.replace(b'call(rx,divisor)',b'call(rx,rn)');assert mismatch!=source
    badgraph=subprocess.run([str(a.compiler.resolve())],input=mismatch,capture_output=True,env={'PATH':''});assert badgraph.returncode!=0 and not badgraph.stdout
    result=dict(status='PASS',scope='proof-equivalent ordinary hybrid first fold then exact typed remainder, no actual codec or system state',
      comparison_cases=rows,actual_original_c_profiles=profiles,mathematical_rows_requiring_remainder=called,negative_identity_rows=negative,nonnegative_already_reduced_rows=passthrough,existing_fold_same_rows=rows,existing_direct_remainder_same_rows=rows,single_fold_rows=one_fold,mod_one_rows=mod_one,wrong_provider_direct_paths_unchanged=True,
      adapter_refusals=len(bad),actual_typed_relocations=1,missing_provider_link_refused=True,compiled_wrong_provider_detected=True,typed_argument_mismatch_refused=True,reverse_link_semantics_match=True,
      source_sha256=sha(source),native_object_sha256=sha(objs[0][0].read_bytes()),provider_identities={'div_remainder':{'source_sha256':sha(provider),'object_sha256':sha(objs[0][1].read_bytes())}},prior_fold_object_sha256=sha(oldobj.read_bytes()),prior_direct_remainder_object_sha256=sha(old2obj.read_bytes()),
      native_cold_objects_identical=True,linked_shared_cold_identical=True,source_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,qemu_i386_sha256=ol['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),full_upstream_verified=True,actual_codec_operations=0,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()

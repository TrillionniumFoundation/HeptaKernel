#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Single same-ABI fixed-output ordinary numerical Adler32 alternative."""
import argparse,ctypes as C,json,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_adler32_v1_native import ROOT,N,LOCK,PROVIDER_LOCK,DIV,UA,IMP,M32,cases,data,model,ccode,call,native
from test_linux_sched_supplied_adler32_stack_v1 import HOST,PRIOR,ENTRY,check_guard
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
ALT=ROOT/'src/linux_sched_supplied_adler32_stack_alt_v1.hepta'
OLDSTACK=ROOT/'validation/native-linux-sched-supplied-adler32-stack-v1-20261224/receipt.json'
ALT_IMP={'native_linux_div_u64_remainder_scalar_v1':2}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--provider-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();pr=a.provider_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());pl=json.loads(PROVIDER_LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    prior=PRIOR.read_bytes();stack=OLDSTACK.read_bytes();assert sha(prior)=='02ebe20f871ead2269bd7adbb352a78dfd3ee26a77a4e6b8ae132ef4d58c1af1' and sha(stack)=='f97c11b0b14899396217433193c04092499c150e5dbf91d66bbc18695b449168'
    r=json.loads(prior);st=json.loads(stack)
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    old=(ROOT/'src'/(N+'.hepta')).read_bytes();alt=ALT.read_bytes();div=(pr/DIV).read_bytes();ua=(pr/UA).read_bytes()
    assert sha(old)==r['source_sha256'] and all((sha(x),blob(x))==(pl['paths'][n]['sha256'],pl['paths'][n]['blob']) for x,n in ((div,DIV),(ua,UA)))
    pairs=[[compile_hia(co,x,b,tag+'-'+k,im) for k in ('a','b')] for x,tag,im in [(old,'old',IMP),(alt,'alt',ALT_IMP),(div,'div',{}),(ua,'unaligned',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(pairs[i][0].read_bytes()) for i in (0,2,3)]==[r['native_object_sha256'],r['providers'][DIV],r['providers'][UA]]
    libs=[linked([pairs[0][0],pairs[2][0],pairs[3][0]],b,'old'),linked([pairs[1][0],pairs[2][0]],b,'alt-0'),linked([pairs[2][1],pairs[1][1]],b,'alt-1')];fs=[native(l) for l in libs]
    rr=cases();expected=[];split=0
    for j,(n,o,m,seed,mode) in enumerate(rr):
        d=b'' if mode else data(n,m,seed);v=model(d,seed,mode);expected.append(v)
        assert all(call(f,d,seed,mode,n,o)==v for f in fs)
        if not mode and j%17==0:
            k=n//2
            for f in fs[1:]:assert call(f,d[k:],call(f,d[:k],seed,0,k,o),0,n-k,o)==v;split+=1
    for f in fs[1:]:
        assert call(f,b'Wikipedia',1,0,9,3)==0x11e60398
        for seed in (0,M32,MAX):
            y=C.create_string_buffer(4);assert f(None,0,seed,0,C.addressof(y),4)==0 and struct.unpack('<I',y.raw[:4])[0]==seed&M32
    transcript=struct.pack('<'+'I'*len(expected),*expected);assert sha(transcript)==r['transcript_sha256']
    cp=b/'original.c';cp.write_text(ccode(root,rr));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad=0
    for f in fs[1:]:
        y=C.create_string_buffer(b'\x91'*24);oldy=bytes(y)
        for n,m,ol in ((16385,0,4),(MAX,0,4),(M32+1,1,4),(MAX,1,4),(0,2,4),(0,MAX,4),(0,0,3),(0,1,5)):
            assert f(None,n,MAX,m,C.addressof(y)+8,ol)==ERR and bytes(y)==oldy;bad+=1
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[1][0])],capture_output=True);assert neg.returncode and b'native_linux_div_u64_remainder_scalar_v1' in neg.stderr
    muts=[]
    for tag,ms,d,seed,mode,n in [('wrong-base',alt.replace(b'base:u32 = const() {"value":65521}',b'base:u32 = const() {"value":65519}'),b'\xff'*5552,M32,0,5552),('wrong-null',alt.replace(b'one_i:u64 = const() {"value":1}',b'one_i:u64 = const() {"value":0}'),b'',0,1,16384),('wrong-output',alt.replace(b'value_b:u8 = int.cast(part) {"mode":"wrap"}',b'value_b:u8 = const() {"value":0}'),b'Wikipedia',1,0,9)]:
        assert ms!=alt;mo=compile_hia(co,ms,b,tag,ALT_IMP);f=native(linked([mo,pairs[2][0]],b,tag));assert call(f,d,seed,mode,n)!=model(d,seed,mode);muts.append(tag)
    names,count=names_count([alt,div]);results=[]
    for k in (0,1):
        so=b/f'alt-{k}.so';assert b'There are no relocations' in run(['readelf','-Wr',so]);static=analyze(so,count,names);g,eh=check_guard(b,so,k)
        results.append(dict(order=k,static=static,guard=g,library_sha256=sha(so.read_bytes()),consumer_sha256=eh))
    guarded=all(t['guard']['status']=='PASS' for t in results);gate=all(t['static']['entries'][ENTRY]['old_16KiB_engineering_bound_pass'] for t in results)
    out=dict(status='PASS' if guarded and gate else 'HOLD',scope='same mutually exclusive anonymous supplied Adler32 numerical ABI, fixed output only, no actual compression/kernel/security',historical_rows=len(rr),old_native_calls=len(rr),new_native_calls=2*len(rr),new_split_checks=split,original_C_profiles=profiles,transcript_sha256=sha(transcript),prior_value_receipt_sha256=sha(prior),prior_stack_receipt_sha256=sha(stack),old_entries=[t['static']['entries'][ENTRY] for t in st['results']],source_sha256=sha(alt),native_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=2,invalid_no_write_calls=bad,compiled_mutants=muts,missing_remainder_provider_refused=True,results=results,guarded_host_pass=guarded,old_engineering_gate_pass=gate,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'rows':len(rr),'guards':[t['guard'] for t in results],'entries':[t['static']['entries'][ENTRY] for t in results]},sort_keys=True))
if __name__=='__main__':main()

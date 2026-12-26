#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One same-ABI structural stack attempt; retain unchanged conservative gate."""
import argparse,json,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_xxh64_v1_native import ROOT,N,LOCK,ROT,UA,IMP,model,cases,data,ccode,native,call
from test_linux_sched_supplied_xxh64_stack_v1 import HOST,PRIOR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
ASTACK=ROOT/'src/linux_sched_supplied_xxh64_stack_alt_v1.hepta'
OLDSTACK=ROOT/'validation/native-linux-sched-supplied-xxh64-stack-v1-20261224/receipt.json'
ALT_IMP={'native_linux_put_unaligned_le64_v1':1}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());root=a.source_bundle.resolve();co=a.compiler.resolve();q=a.qemu_i386.resolve()
    lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    prior=PRIOR.read_bytes();stack=OLDSTACK.read_bytes();assert sha(prior)=='e787631b5b1d11ea1f595978b9ace1cc52ee0a84245a4d150bc07c52d8acffd4' and sha(stack)=='6b99603c42167f5cecb4dc1f3f266b2e8f20d43ae6e1a2600805e23fe156485a'
    r=json.loads(prior);st=json.loads(stack)
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    old=(ROOT/'src'/(N+'.hepta')).read_bytes();alt=ASTACK.read_bytes();rot=(root/ROT).read_bytes();ua=(root/UA).read_bytes()
    assert sha(old)==r['source_sha256']
    raw=[(old,'old',IMP),(alt,'alt',ALT_IMP),(rot,'rotate',{}),(ua,'unaligned',{})]
    pairs=[[compile_hia(co,x,b,tag+'-'+k,imp) for k in ('a','b')] for x,tag,imp in raw]
    assert all(a.read_bytes()==b.read_bytes() for a,b in pairs)
    assert [sha(pairs[i][0].read_bytes()) for i in (0,2,3)]==[r['native_object_sha256'],r['providers'][ROT],r['providers'][UA]]
    oldlib=linked([pairs[0][0],pairs[2][0],pairs[3][0]],b,'old');oldf=native(oldlib)
    altlibs=[linked([pairs[1][0],pairs[3][0]],b,'alt-0'),linked([pairs[3][1],pairs[1][1]],b,'alt-1')];fs=[native(l) for l in altlibs]
    rr=cases();want=[]
    for n,o,m,seed in rr:
        d=data(n,m,seed);v=model(d,seed);want.append(v);assert all(call(f,d,seed,o)==v for f in [oldf,*fs])
    transcript=struct.pack('<'+'Q'*len(want),*want);assert sha(transcript)==r['transcript_sha256']
    known=((b'',0xef46db3751d8e999),(b'a',0xd24ec4f1a98c6e5b),(b'abc',0x44bc2cf5ad770999))
    for d,v in known:assert all(call(f,d,0,3)==v for f in fs)
    cp=b/'original.c';cp.write_text(ccode(root,rr));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'output_sha256':sha(out),'elf_sha256':sha(elf.read_bytes()),'rows':len(rr)}
    import ctypes as C
    bad=0
    for f in fs:
        y=C.create_string_buffer(b'\x57'*32);before=bytes(y)
        for il,ol in ((4097,8),(MAX,8),(0,0),(0,7),(0,9),(1,7),(1,9),(4097,7)):
            assert f(None,il,0,C.addressof(y)+8,ol)==ERR and bytes(y)==before;bad+=1
        assert f(None,0,0,C.addressof(y)+8,8)==0 and struct.unpack_from('<Q',bytes(y),8)[0]==known[0][1]
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[1][0])],capture_output=True);assert neg.returncode and b'native_linux_put_unaligned_le64_v1' in neg.stderr
    muts=[]
    for name,ms,d in [('round-rotate',alt.replace(b'rback:u64 = const() {"value":33}',b'rback:u64 = const() {"value":34}'),bytes(range(32))),('avalanche',alt.replace(b'r33:u64 = const() {"value":33}',b'r33:u64 = const() {"value":34}',1),bytes(range(32))),('tail4',alt.replace(b'back4:u64 = const() {"value":41}',b'back4:u64 = const() {"value":42}'),b'abcd')]:
        assert ms!=alt;mo=compile_hia(co,ms,b,name,ALT_IMP);f=native(linked([mo,pairs[3][0]],b,name));assert call(f,d,0,3)!=model(d,0);muts.append(name)
    names=set();nfn=0
    for raw in (alt,ua):
        names.update(re.search(rb'^exports\((.*)\)$',raw,re.M)[1].decode().split(','));nfn+=len(re.findall(rb'^fn ',raw,re.M))
    results=[]
    for k in (0,1):
        lib=b/f'alt-{k}.so';assert b'There are no relocations' in run(['readelf','-Wr',lib])
        static=analyze(lib,nfn,names)
        exe=b/f'guard-{k}';run(['gcc','-O2','-pthread','-Wall','-Wextra',HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name,'-o',exe]);assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
        proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
        if proc.returncode:guard={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr_sha256':sha(proc.stderr)}
        else:
            guard=json.loads(proc.stdout);assert guard=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':33,'guard_faults':2}
        results.append({'order':k,'static':static,'guard':guard,'library_sha256':sha(lib.read_bytes())})
    entry='native_'+N;pass_gate=all(x['static']['entries'][entry]['old_16KiB_engineering_bound_pass'] and x['guard']['status']=='PASS' for x in results)
    out=dict(status='PASS' if pass_gate else 'HOLD',scope='same mutually exclusive ordinary supplied one-shot numerical xxh64 export; no actual kernel/system/cryptography',historical_repeated_rows=len(rr),new_native_calls=2*len(rr),old_native_calls=len(rr),new_original_C_calls=12*len(rr),profiles=profiles,transcript_sha256=sha(transcript),prior_value_receipt_sha256=sha(prior),old_stack_receipt_sha256=sha(stack),old_stack_entries=[x['static']['entries'][entry] for x in st['results']],source_sha256=sha(alt),native_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=1,compiled_mutants=muts,invalid_no_write_calls=bad,null_empty_calls=2,missing_provider_refused=True,results=results,old_engineering_gate_pass=pass_gate,production_promoted=False,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'rows':len(rr),'new_entries':[x['static']['entries'][entry] for x in results],'guards':[x['guard'] for x in results]},sort_keys=True))
if __name__=='__main__':main()

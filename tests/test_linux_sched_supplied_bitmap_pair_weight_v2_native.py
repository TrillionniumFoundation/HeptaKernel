#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Grouped alternative for anonymous supplied pair bit population only."""
import argparse,ctypes as C,json,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_supplied_memweight_v1_native import LOCK,PROVIDER
from test_linux_sched_supplied_bitmap_pair_weight_v1_native import N as OLD,IMPORTS as OLD_IMP,rows,val,models,call,refcode
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_bitmap_pair_weight_v2'
IMP={'native_linux_hweight8_value_v1':2,'native_linux_hweight64_value_v1':2}
def native(lib,name):
    f=getattr(lib,'native_'+name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    lock=json.loads(LOCK.read_text());co=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    prior=(ROOT/'validation/native-linux-sched-supplied-bitmap-pair-weight-v1-20261224/receipt.json').read_bytes()
    assert sha(prior)=='e4a465d6a8aee461eb149cff8b7a5f56481ee1211823b32add8f012e27924777';r=json.loads(prior)
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();old=(ROOT/'src'/(OLD+'.hepta')).read_bytes();h=(root/PROVIDER).read_bytes()
    pairs=[[compile_hia(co,x,b,name+'-'+k,i) for k in ('a','b')] for name,x,i in [('new',s,IMP),('old',old,OLD_IMP),('hweight',h,{})]]
    assert all(a.read_bytes()==b.read_bytes() for a,b in pairs) and sha(pairs[1][0].read_bytes())==r['native_object_sha256'] and sha(pairs[2][0].read_bytes())==lock['provider_object_sha256']
    libs=[linked([pairs[0][0],pairs[1][0],pairs[2][0]],b,'a'),linked([pairs[2][1],pairs[1][1],pairs[0][1]],b,'b')]
    fs=[native(l,n) for l in libs for n in (N,OLD)]
    rs=rows();expected=[];calls1=calls2=0;groups=0
    for k,(n,m,seed) in enumerate(rs):
        ln=(n+7)//8;a0=bytes(val(i,m,seed,0) for i in range(ln));b0=bytes(val(i,m,seed,1) for i in range(ln))
        w0,w1=models(a0,b0,n);expected += [w0,w1];packed=w0|(w1<<32)
        assert all(call(f,a0,b0,n,k%8)==packed for f in fs)
        groups+=n//64;calls1+=2*ln;calls2+=2*(n//64+((n%64+7)//8))
    transcript=struct.pack('<'+'I'*len(expected),*expected);assert sha(transcript)==r['transcript_sha256']
    cp=b/'original.c';cp.write_text(refcode(root,rs));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        elf=b/f'original-{w}.elf';run(['gcc',*target,'-O2','-fno-strict-aliasing',cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
        raw=run([q,elf] if w==32 else [elf]);assert raw==transcript;profiles[str(w)]={'rows':len(rs),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(raw)}
    bad=0
    for f in fs:
        assert f(None,0,None,0,0)==0
        for al,bl,n in ((0,0,1),(1,0,1),(0,1,1),(2,1,1),(1,2,1),(0,0,32769),(0,0,MAX),(1,1,0)):
            assert f(None,al,None,bl,n)==MAX;bad+=1
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True)
    assert neg.returncode and all(k.encode() in neg.stderr for k in IMP)
    muts=[]
    for name,ms,a0,b0,n in [('group-wrong-andnot',s.replace(b'wan:u64 = bit.and(worda,negb)',b'wan:u64 = bit.and(worda,wordb)'),b'\xff'*8,b'\0'*8,64),('group-high-byte-loss',s.replace(b'a7:u64 = int.add.wrap(a6,w7)',b'a7:u64 = int.add.wrap(a6,a6)'),b'\0'*7+b'\xff',b'\xff'*8,64),('tail-mask',s.replace(b'low:u64 = int.sub.wrap(up,one)',b'low:u64 = const() {"value":255}'),b'\xff'*9,b'\xff'*9,65)]:
        assert ms!=s;mo=compile_hia(co,ms,b,name,IMP);f=native(linked([mo,pairs[2][0]],b,name),N);v=models(a0,b0,n);assert call(f,a0,b0,n)!=(v[0]|(v[1]<<32));muts.append(name)
    rec=dict(status='PASS',scope='ordinary anonymous supplied two-view numeric population only',historical_repeated_rows=len(rs),native_calls=4*len(rs),new_candidate_calls=2*len(rs),old_candidate_calls=2*len(rs),actual_original_C_function_calls=8*len(rs),original_profiles=profiles,group_iterations_derived=groups,old_provider_calls_derived=calls1,new_provider_calls_derived=calls2,performance_measured=False,typed_relocations=4,invalid_no_access_calls=bad,compiled_mutants=muts,missing_provider_refused=True,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),old_object_sha256=sha(pairs[1][0].read_bytes()),provider_object_sha256=sha(pairs[2][0].read_bytes()),prior_receipt_sha256=sha(prior),transcript_sha256=sha(transcript),deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()

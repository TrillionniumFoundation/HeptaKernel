#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary supplied numeric timestamp and conditional statistical projection chain."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import ROOT,check,oracle,cref,model
from test_linux_sched_pelt_accumulate_values_lp64_v1_native import model as accum_model
from test_linux_sched_pelt_average_lp64_v1_native import model as avg_model
from test_linux_sched_pelt_accumulate_values_lp64_v2_native import NAME as A,D,S,caller as acc_caller
from test_linux_sched_pelt_average_lp64_v2_native import NAME as V,PROVIDER as DIV,caller as avg_caller
from test_linux_sched_pelt_segments_scalar_v1_native import caller as seg_caller
from test_linux_sched_pelt_update_clock_values_lp64_v2_native import N as T
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,run
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
N='linux_sched_pelt_timestamp_statistical_v1';M32=(1<<32)-1
def native(f,row,il=72,sl=144,ol=80,skew=0):
    off=17+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<9Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*176+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*112+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+144:]==w0[off+144:] and z[:off]==o0[:off] and z[off+80:]==o0[off+80:]
    if n:assert n==ERR and x==w0 and z==o0;return n,None,None
    return 0,struct.unpack('<10Q',z[off:off+80]),x[off:off+144]
def expectation(row):
    rc,z=model(*row)
    if rc:return rc,None,None
    flag,last,l,r,u,p=z;now,last0,p0,l0,r0,u0,w,r0run,run=row;raw=(now-last0)&MAX;ticks=raw>>10
    if raw>>63 or not ticks:scratch=b'\xa5'*104
    else:
        request=(ticks,p0,l0,r0,u0,w,r0run if w else 0,run if w else 0);rc,result=accum_model(*request);assert rc==0;scratch=struct.pack('<13Q',*request,*result)
    if flag:
        ai=(w,l,r,u,p);rc,out=avg_model(*ai);assert rc==0;scratch+=struct.pack('<5Q',*ai)
    else:out=(0xf1,0xf2,0xf3,0xf4);scratch+=b'\xa5'*40
    return 0,z+out,scratch
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--pelt-original',type=Path,required=True);p.add_argument('--fair-original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.pelt_original,a.fair_original)
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,T,V,A,D,S,DIV)}
    builders={N:lambda c,z,b,l:compile_hia(c,z,b,l,{'native_'+T:1,'native_'+V:1}),T:lambda c,z,b,l:compile_hia(c,z,b,l,{'native_'+A:1}),V:avg_caller,A:acc_caller,D:objbuild,S:seg_caller,DIV:objbuild}
    expected={T:'pelt-clock-values-v2',V:'pelt-average-v2',A:'pelt-accumulate-v2',D:'pelt-decay-scalar-v1',S:'pelt-segments-scalar-v1'}
    ids={};objs={}
    for n,z in src.items():
        pair=[builders[n](co,z,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in expected:
            r=json.loads((ROOT/'validation'/('native-linux-sched-'+expected[n]+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    assert ids[DIV]=={'source':'726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3','object':'a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l) for l in libs];cs=[oracle(b,o) for o in ('O0','O2')];ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub]);uf=C.CDLL(str(ub)).oracle;uf.argtypes=cs[0].argtypes;uf.restype=None;cs.append(uf)
    rng=random.Random(0x6ab3);digest=hashlib.sha256();cases=bad=updated=untouched=wrapped=0
    rows=[]
    for p0 in (0,1,511,1023):
        for raw in (0,1,1023,1024,(1024-p0)*1024,((1<<32)*1024-p0)*1024,((1<<32)*1024-p0-1)*1024,2017*1024*1024,1<<63,MAX):
            for l,r,n in ((0,1,1),(1,1,1),(MAX,MAX,0)):
                last=MAX-3;rows.append(((last+raw)&MAX,last,p0,MAX,MAX-1,M32,l,r,n))
    rows += [(rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(2)) for _ in range(1024)]
    for j,row in enumerate(rows):
        rc,z,scratch=expectation(row);assert rc==0 and all(cref(c,row)==z for c in cs) and all(native(f,row,skew=j%8)==(0,z,scratch) for f in fs)
        if z[0]:updated+=1
        else:
            untouched+=1
            raw=(row[0]-row[1])&MAX;ticks=raw>>10
            if raw<1<<63 and ticks and (ticks+row[2])//1024:wrapped+=1
        cases+=1;digest.update(struct.pack('<19Q',*row,*z)+scratch)
    assert wrapped>0
    row=(0,0,0,0,0,0,0,0,0)
    for il,sl,ol in ((71,144,80),(73,144,80),(72,143,80),(72,145,80),(72,144,79),(72,144,81)):
        assert all(native(f,row,il,sl,ol)==(ERR,None,None) for f in fs);bad+=1
    for row in ((0,0,1024,0,0,0,0,0,0),(0,0,0,0,0,M32+1,0,0,0),(0,0,0,0,0,0,0,0,2)):
        assert all(native(f,row)==(ERR,None,None) for f in fs);bad+=1
    for missing in (T,V):
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and missing in z.stderr.decode()
    s=src[N];m=s.replace(b'has:bool = compare.ne(got,fz)',b'has:bool = compare.eq(got,fz)',1);assert m!=s;mo=builders[N](co,m,b,'wrong-branch');mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'wrong-branch'));row=(0,0,0,1,2,3,1,1,1);assert native(mf,row)!=expectation(row)
    report=dict(status='PASS',scope='ordinary supplied timestamp-difference and conditional copied numeric projection chain, no actual clock/CPU/scheduler/state',comparison_cases=cases,average_called_cases=updated,average_not_called_cases=untouched,period_low32_wrapped_false_cases=wrapped,domain_shape_refusals=bad,missing_provider_link_refusals=2,compiled_conditional_gate_mutant_detected=True,typed_relocations=2,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

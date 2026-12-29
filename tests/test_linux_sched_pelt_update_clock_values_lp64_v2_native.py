#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied timestamp-difference numeric adapter using canonical typed accumulate."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import ROOT,SRC as OLD_PATH,check,oracle,cref,model
from test_linux_sched_pelt_accumulate_values_lp64_v1_native import model as amodel
from test_linux_sched_pelt_accumulate_values_lp64_v2_native import NAME as A,D,S,caller as acc_caller
from test_linux_sched_pelt_segments_scalar_v1_native import caller as seg_caller
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,run
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
N='linux_sched_pelt_update_clock_values_lp64_v2';OLD=OLD_PATH.stem;M32=(1<<32)-1
def native(f,row,il=72,sl=104,ol=48,skew=0):
    off=17+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<9Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*136+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*80+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+104:]==w0[off+104:] and z[:off]==o0[:off] and z[off+48:]==o0[off+48:]
    if n:assert n==ERR and x==w0 and z==o0;return n,None,None
    return 0,struct.unpack('<6Q',z[off:off+48]),x[off:off+104]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--pelt-original',type=Path,required=True);p.add_argument('--fair-original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.pelt_original,a.fair_original)
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,OLD,A,D,S)};builders={N:lambda c,z,b,l:compile_hia(c,z,b,l,{'native_'+A:1}),OLD:objbuild,A:acc_caller,D:objbuild,S:seg_caller}
    expected={OLD:'pelt-clock-values-v1',A:'pelt-accumulate-v2',D:'pelt-decay-scalar-v1',S:'pelt-segments-scalar-v1'}
    ids={};objs={}
    for n,z in src.items():
        pair=[builders[n](co,z,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in expected:
            r=json.loads((ROOT/'validation'/('native-linux-sched-'+expected[n]+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[(get(l),export(l,OLD)) for l in libs];cs=[oracle(b,o) for o in ('O0','O2')]
    ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub]);uf=C.CDLL(str(ub)).oracle;uf.argtypes=cs[0].argtypes;uf.restype=None;cs.append(uf)
    rng=random.Random(0x4426);digest=hashlib.sha256();cases=bad=early=called=wrappedlow=0
    rows=[]
    for p0 in (0,1,511,1023):
        for raw in (0,1,1023,1024,((1<<32)*1024-p0)*1024,((1<<32)*1024-p0-1)*1024,2017*1024*1024,1<<63,MAX):
            for l,r,n in ((0,1,1),(1,1,1),(MAX,MAX,0)):
                last=MAX-3;rows.append(((last+raw)&MAX,last,p0,MAX,MAX-1,M32,l,r,n))
    rows += [(rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(2)) for _ in range(1024)]
    for j,row in enumerate(rows):
        rc,z=model(*row);assert rc==0 and all(cref(c,row)[:6]==z for c in cs)
        now,last,p0,l,r,u,w,rr,rrun=row;raw=(now-last)&MAX;ticks=raw>>10
        if raw>>63 or not ticks:
            scratch=b'\xa5'*104;early+=1
        else:
            ai=(ticks,p0,l,r,u,w,rr if w else 0,rrun if w else 0);rc,ao=amodel(*ai);assert rc==0;scratch=struct.pack('<13Q',*ai,*ao);called+=1
            if not ao[0] and (ticks+p0)//1024:wrappedlow+=1
        for f,g in fs:assert call(g,row,6)==(0,z) and native(f,row,skew=j%8)==(0,z,scratch)
        cases+=1;digest.update(struct.pack('<15Q',*row,*z)+scratch)
    assert wrappedlow>0
    row=(0,0,0,0,0,0,0,0,0)
    for il,sl,ol in ((71,104,48),(73,104,48),(72,103,48),(72,105,48),(72,104,47),(72,104,49)):
        assert all(native(f,row,il,sl,ol)==(ERR,None,None) for f,_ in fs);bad+=1
    for z in ((0,0,1024,0,0,0,0,0,0),(0,0,0,0,0,M32+1,0,0,0),(0,0,0,0,0,0,0,0,2)):
        assert all(native(f,z)==(ERR,None,None) for f,_ in fs);bad+=1
    z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=A]],capture_output=True);assert z.returncode and A in z.stderr.decode()
    s=src[N];m=s.replace(b'aten:u64 = const() {"value":10}',b'aten:u64 = const() {"value":9}',1);assert m!=s;mo=builders[N](co,m,b,'mut');mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'))
    row=(2048,0,0,1,1,1,1,1,1);rc,z=model(*row);assert rc==0 and native(mf,row)[1]!=z
    report=dict(status='PASS',scope='ordinary supplied numeric timestamp-difference update, canonical accumulation, no actual clock or scheduler state',comparison_cases=cases,early_no_accumulate_cases=early,called_accumulate_cases=called,wrapped_return_low32_zero_cases=wrappedlow,domain_shape_refusals=bad,missing_provider_link_refusals=1,compiled_timestamp_scale_mutant_detected=True,typed_relocations=1,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

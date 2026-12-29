#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual typed ordinary supplied numerical sum-to-average composition."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_pelt_statistical_chain_v2_native import ROOT,A,V,D,S,DIV,EXT,data,receipt,model,chain,oracle,cref,checked,check as avg_check,accum_caller,avg_caller,seg_caller
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
N='linux_sched_pelt_statistical_values_v3';M32=(1<<32)-1
def native(f,row,il=72,sl=40,ol=72,skew=0):
    off=21+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<9Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*80+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*104+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+40:]==w0[off+40:] and z[:off]==o0[:off] and z[off+72:]==o0[off+72:]
    if n:assert n==ERR and x==w0 and z==o0;return n,None,None
    return 0,struct.unpack('<9Q',z[off:off+72]),struct.unpack('<5Q',x[off:off+40])
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--pelt-original',type=Path,required=True);p.add_argument('--fair-original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;checked(a.pelt_original,a.fair_original);avg_check(a.pelt_original,a.fair_original)
    ext=json.loads(EXT.read_text())['external_div_provider'];div=data(DIV);assert sha(div)==ext['source_sha256'] and blob(div)==ext['source_blob'] and blob((ROOT/ext['receipt_path']).read_bytes())==ext['receipt_blob']
    src={n:data(n) for n in (N,A,V,D,S,DIV)};build={A:accum_caller,V:avg_caller,D:objbuild,S:seg_caller,DIV:objbuild,N:lambda c,z,b,l:compile_hia(c,z,b,l,{'native_'+A:1,'native_'+V:1})}
    expected={A:'pelt-accumulate-v2',V:'pelt-average-v2',D:'pelt-decay-scalar-v1',S:'pelt-segments-scalar-v1'}
    ids={};objs={}
    for n,z in src.items():
        pair=[build[n](co,z,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in expected:
            r=json.loads(receipt(expected[n]).read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    assert ids[DIV]['object']==ext['object_sha256']
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[(get(l),export(l,A),export(l,V)) for l in libs];cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x6a5);digest=hashlib.sha256();cases=bad=0
    rows=[(d,p,MAX,MAX-1,M32,l,r,run,w) for p in (0,1,511,1023) for d in (0,1,1023-p,1024-p,2017*1024-p,MAX) for l,r,run,w in ((0,0,0,MAX),(1,1,1,1024))]
    rows+=[(rng.randrange(1<<64),rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1,1<<64),rng.randrange(1<<64),rng.randrange(2),rng.randrange(1<<64)) for _ in range(1024)]
    for j,row in enumerate(rows):
        rc,z=model(row);assert rc==0 and all(cref(c,row)==z for c in cs);scratch=(row[8],*z[1:5])
        for n,f,g in fs:assert chain(f,g,row)==(0,z) and native(n,row,skew=j%8)==(0,z,scratch)
        digest.update(struct.pack('<23Q',*row,*z,*scratch));cases+=1
    for row in ((1,1024,0,0,0,0,0,0,0),(1,0,0,0,M32+1,0,0,0,0),(1,0,0,0,0,0,0,2,0),(1,0,0,0,0,0,1,0,0)):
        assert model(row)==(ERR,None) and all(native(n,row)==(ERR,None,None) for n,_,_ in fs);bad+=1
    for il,sl,ol in ((71,40,72),(73,40,72),(72,39,72),(72,41,72),(72,40,71),(72,40,73)):
        assert all(native(n,rows[0],il,sl,ol)==(ERR,None,None) for n,_,_ in fs);bad+=1
    for missing in (A,V):
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and missing in z.stderr.decode()
    s=src[N];mut=s.replace(b'wp:u64 = const() {"value":64}',b'wp:u64 = const() {"value":56}',1);assert mut!=s;mo=build[N](co,mut,b,'mut');mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'))
    row=(1024,0,100,200,300,1,1,1,999);rc,z=model(row);assert rc==0 and native(mf,row)!=(0,z,(row[8],*z[1:5]))
    report=dict(status='PASS',scope='actual native ordinary copied numerical accumulate→average chain, disjoint supplied scratch views, no real PELT/scheduler/state',comparison_cases=cases,domain_shape_no_write_refusals=bad,missing_provider_link_refusals=2,compiled_wrong_weight_source_mutant_detected=True,typed_relocations=2,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

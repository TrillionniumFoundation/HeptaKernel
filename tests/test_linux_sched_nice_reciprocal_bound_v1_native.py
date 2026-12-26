#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pinned ordinary weight-table reciprocal residual and supplied multiply bounds."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import ROOT,SRC,NAME,WEIGHT,WMULT,PIN,MAX,sha,blob,run,checked_source,oracle,model,call as nice_call
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_decay_v1_native import verify as pelt_check,FIX as PELT_FIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
Q=1<<32;P='linux_wide_product_scalar_v1';M='linux_wide_mul_shift_scalar_v1';F='linux_sched_nice_values_v1'
LOCK=ROOT/'compatibility/native-linux-sched-nice-reciprocal-bound-v1-provider-lock.json'
def product_oracle(b,o,san):
    p=b/('mul-'+o+'.c');so=b/('mul-'+o+'.so')
    p.write_bytes(b'#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n#undef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n'+(PELT_FIX/'mul.c').read_bytes()+b'\nu64 calc(u64 a,u32 m){return mul_u64_u32_shr(a,m,32);}\n')
    run(['gcc','-Wall','-Wextra','-Werror','-'+o,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so])
    f=C.CDLL(str(so)).calc;f.argtypes=[C.c_uint64,C.c_uint32];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--nice-original',type=Path,required=True);p.add_argument('--pelt-original',type=Path,required=True);p.add_argument('--math-provider-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;tables=checked_source(a.nice_original);pelt_check(a.pelt_original)
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock'):
        q=lock[k];assert blob((a.math_provider_root/q['path']).read_bytes())==q['blob']
    src={F:SRC.read_bytes()};sym={F:{}}
    for n,e in lock['providers'].items():
        z=(a.math_provider_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n!=F:assert ids[n]['object']==lock['providers'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-nice-v1-20261224/receipt.json').read_text());assert ids[F]=={'source':r['native_source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    nf=[];mf=[]
    for l in libs:
        f=getattr(l,NAME);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;nf.append(f)
        f=l.native_linux_mul_u64_u32_shr_scalar_v1;f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];f.restype=C.c_uint64;mf.append(f)
    cs=[oracle(b,tables,o) for o in ('O0','O2')];ps=[product_oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();over=under=exact=cases=lookups=near_diff=0;maxres=0;notnearest=[]
    rng=random.Random(0x7ab1);assert all(WEIGHT[i]>WEIGHT[i+1] and WMULT[i]<WMULT[i+1] for i in range(39))
    for i,(w,m) in enumerate(zip(WEIGHT,WMULT)):
        e=w*m-Q;assert abs(e)<w;maxres=max(maxres,abs(e))
        if e>0:over+=1
        elif e<0:under+=1
        else:exact+=1
        if 2*abs(e)>w:notnearest.append(i-20)
        nice=i-20
        for mode,value in ((0,nice&MAX),(1,i+100),(2,40-i)):
            expected=model(mode,value)[1]
            for f in nf:assert nice_call(f,mode,value)==(0,expected)
            for c in cs:
                o=(C.c_uint64*5)();assert c(mode,value,o)==0 and tuple(o)==expected
            assert expected[-2:]==(w,m);lookups+=1
        xs=[0,1,w-1,w,w+1,Q-1,Q,Q+1,MAX-1,MAX]
        xs+= [rng.randrange(Q+1) for _ in range(64)]+[rng.randrange(1<<64) for _ in range(64)]
        for x in xs:
            approx=x*m//Q;ide=x//w;diff=approx-ide
            bound=(x*abs(e)+w*Q-1)//(w*Q)
            assert abs(diff)<=bound and (diff>=0 if e>=0 else diff<=0)
            if x<=Q:assert abs(diff)<=1;near_diff+=int(diff!=0)
            assert all(f(x,m,32)==approx for f in mf) and all(f(x,m)==approx for f in ps)
            digest.update(struct.pack('<5Q',w,m,x,approx,ide));cases+=1
    assert (over,under,exact,maxres,notnearest)==(13,26,1,40,[13,14,16,17])
    report=dict(status='PASS',scope='ordinary supplied integer table reciprocal residual and wide multiply bounds; no actual scheduling or policy',comparison_cases=cases,original_lookup_comparisons_separate=lookups,table_over=over,table_under=under,table_exact=exact,max_abs_reciprocal_residual=maxres,not_nearest_nice_indices=notnearest,small_x_floor_difference_rows=near_diff,provider_identities=ids,provider_remote_commit=lock['remote_commit'],provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

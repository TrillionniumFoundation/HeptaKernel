#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary supplied one/accelerated horizon numerical pathways to native decimal."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_loadavg_three_horizon_lp64_v1_native import NAME as A,PROVIDER as CLOAD,verified_sources as verify_a,oracle as c_oracle,cref as c_ref
from test_linux_sched_loadavg_n_three_horizon_lp64_v1_native import NAME as B,P2 as CLOADN,verified_sources as verify_b,oracle as n_oracle,cref as n_ref,model as n_model
from test_linux_sched_loadavg_values_lp64_v1_native import average
from test_linux_sched_fixed_decimal_raw_views_v1_native import N as RAW,LRAW,URAW,PRAW
from test_linux_sched_loadavg_decimal_values_v1_native import ROOT,F,D,T,NUM_SRC,NUM_BLOB,PIN,MAX,ERR,sha,blob,compile_hia,expected,check,oracle as field_oracle,cref as field_cref,model as field_model,cformat,cfmt
from test_linux_sched_decimal_pair_chain_v1_native import P,L,V
from test_linux_sched_proc_uptime_fields_lp64_v1_native import NAME as U
from test_linux_sched_psi_decimal_values_v1_native import N as PSI,F as PF
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_loadavg_horizon_decimal_v1';ONE='linux_sched_loadavg_one_horizon_decimal_v1';MANY='linux_sched_loadavg_n_horizon_decimal_v1';M32=(1<<32)-1
def native(f,row,isz,il=None,sl=72,ol=72):
    off=21;i=C.create_string_buffer(b'\x81'*off+struct.pack('<'+'Q'*len(row),*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*104+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*104+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,isz if il is None else il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+72:]==w0[off+72:] and z[:off]==o0[:off]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=72 and z[off+n:]==o0[off+n:];return n,z[off:off+n],x[off:off+72]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;verify_a(a.original);verify_b(a.original);check(a.original)
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();assert (sha(num),blob(num))==(NUM_SRC,NUM_BLOB) and blob((a.decimal_root/'validation/native-linux-num-to-str-v1-20261224/report.json').read_bytes())=='fe29b0d26d739fcb43aedf686360635a487c2eb3'
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,A,B,CLOAD,CLOADN,RAW,F,L,U,V,PF,PSI,P,D)};src[T]=num
    dec='native_linux_num_to_str_at_v1';sym={N:{'native_'+A:1,'native_'+B:1,'native_'+LRAW:2},A:{'native_'+CLOAD:3},B:{'native_'+CLOADN:3},CLOAD:{},CLOADN:{'native_'+CLOAD:1},RAW:{'native_'+n:1 for n in (F,L,U,V,PF,PSI)},F:{},L:{'native_'+P:3},U:{'native_'+D:3,'native_linux_div_u64_remainder_scalar_v1':1},V:{'native_'+P:2},PF:{'native_'+D:1},PSI:{'native_'+P:3,dec:1},P:{dec:2},D:{},T:{'native_'+D:2}}
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
    r=json.loads((ROOT/'validation/native-linux-sched-fixed-decimal-raw-views-v1-20261224/receipt.json').read_text());assert all(ids[n]==v for n,v in r['provider_identities'].items())
    for n,folder in [(A,'loadavg-three-horizon-v1'),(B,'loadavg-n-three-horizon-v1'),(CLOAD,'calc-load-scalar-v1'),(CLOADN,'calc-load-n-scalar-v1')]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l,n):
        f=getattr(l,'native_'+n);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[(get(l,ONE),get(l,MANY)) for l in libs]
    refs=[]
    for label,build in [('once',c_oracle),('many',n_oracle),('fields',field_oracle)]:
        q=b/label;q.mkdir();refs.append([build(q,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]])
    q=b/'format';q.mkdir();fmt=[cformat(q,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x5392);digest=hashlib.sha256();counts=[0,0];bad=0
    for k in (0,1):
        rows=[(0,2048,MAX,v) for v in (0,1,2048,MAX)]+[tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(512)]
        for row in rows:
            if k==0:
                vals=tuple(average(row[j],e,row[3]) for j,e in enumerate((1884,2014,2037)));assert all(c_ref(c,row+(0,0))[:3]==vals for c in refs[k]);isz=32
            else:
                row=row+(rng.randrange(M32+1),);rc,vals=n_model(row);assert rc==0 and all(n_ref(c,row)==vals for c in refs[k]);isz=40
            w=field_model(vals);want=expected(w);scratch=struct.pack('<9Q',*vals,*w)
            assert all(field_cref(c,vals)==w for c in refs[2]) and all(cfmt(c,w)==want for c in fmt)
            assert all(native(f[k],row,isz)==(len(want),want,scratch) for f in fs)
            counts[k]+=1;digest.update(scratch+want)
        row=(0,0,0,0) if k==0 else (0,0,0,0,0);isz=32 if k==0 else 40
        for il,sl,ol in ((isz-1,72,72),(isz+1,72,72),(isz,71,72),(isz,73,72),(isz,72,71),(isz,72,73)):
            assert all(native(f[k],row,isz,il,sl,ol)==(ERR,None,None) for f in fs);bad+=1
    assert all(native(f[1],(0,0,0,0,M32+1),40)==(ERR,None,None) for f in fs);bad+=1
    for missing,symbol in [(A,'native_'+A),(B,'native_'+B),(RAW,'native_'+LRAW)]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    s=src[N];mut=s.replace(b'{"function":"native_linux_sched_loadavg_three_horizon_lp64_v1"}',b'{"function":"native_linux_sched_loadavg_n_three_horizon_lp64_v1"}',1)
    mut=mut.replace(b'import native_linux_sched_loadavg_three_horizon_lp64_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n',b'',1);sm=dict(sym[N]);del sm['native_'+A];sm['native_'+B]=2
    mo=compile_hia(co,mut,b,'mut',sm);mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'),ONE);assert native(mf,(0,0,0,0),32)==(ERR,None,None)
    report=dict(status='PASS',scope='ordinary supplied three-horizon numerical one/accelerated arithmetic fully typed to decimal views, no actual load/scheduler/proc or clock',comparison_cases=sum(counts),one_step_cases=counts[0],accelerated_cases=counts[1],invalid_domain_or_shape_refusals=bad,missing_provider_link_refusals=3,compiled_wrong_horizon_provider_detected=True,typed_relocations=4,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

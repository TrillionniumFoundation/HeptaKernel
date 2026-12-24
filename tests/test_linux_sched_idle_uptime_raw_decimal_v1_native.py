#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete actual ordinary supplied idle numeric sum→uptime decimal chain."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_proc_idle_uptime_chain_v1_native import ROOT,S as SUM,U,D,sum_check,sum_oracle,sum_cref,up_check,up_oracle,up_cref,model,pack
from test_linux_sched_fixed_decimal_raw_views_v1_native import N as RAW,LRAW,URAW,PRAW
from test_linux_sched_loadavg_decimal_values_v1_native import F,T,NUM_SRC,NUM_BLOB,PIN,MAX,ERR,sha,blob,compile_hia
from test_linux_sched_decimal_pair_chain_v1_native import P,L,V,prefix,format_uptime,uf
from test_linux_sched_psi_decimal_values_v1_native import N as PSI,F as PF
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_idle_uptime_raw_decimal_v1'
def native(f,row,il=344,sl=136,ol=48,skew=0):
    off=21+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<43Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*168+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*80+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+136:]==w0[off+136:] and z[:off]==o0[:off]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=48 and z[off+n:]==o0[off+n:];return n,z[off:off+n],x[off:off+136]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;sum_check(a.proc_original);up_check(a)
    assert b'"%lu.%02lu %lu.%02lu\\n"' in (a.proc_original/'uptime.c').read_bytes()
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();assert (sha(num),blob(num))==(NUM_SRC,NUM_BLOB) and blob((a.decimal_root/'validation/native-linux-num-to-str-v1-20261224/report.json').read_bytes())=='fe29b0d26d739fcb43aedf686360635a487c2eb3'
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,SUM,RAW,F,L,U,V,PF,PSI,P,D)};src[T]=num
    dec='native_linux_num_to_str_at_v1';sym={N:{'native_'+SUM:1,'native_'+URAW:1},SUM:{},RAW:{'native_'+n:1 for n in (F,L,U,V,PF,PSI)},F:{},L:{'native_'+P:3},U:{'native_'+D:3,'native_linux_div_u64_remainder_scalar_v1':1},V:{'native_'+P:2},PF:{'native_'+D:1},PSI:{'native_'+P:3,dec:1},P:{dec:2},D:{},T:{'native_'+D:2}}
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
    r=json.loads((ROOT/'validation/native-linux-sched-fixed-decimal-raw-views-v1-20261224/receipt.json').read_text());assert all(ids[n]==v for n,v in r['provider_identities'].items())
    r=json.loads((ROOT/'validation/native-linux-sched-proc-stat-sum-v1-20261224/receipt.json').read_text());assert ids[SUM]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l) for l in libs]
    cs=[sum_oracle(b,o,c,s) for c in (False,True) for o,s in [('O0',False),('O2',False),('O1',True)]];ub=b/'up';ub.mkdir();us=[up_oracle(ub,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]];fmt=[format_uptime(ub,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x3381);digest=hashlib.sha256();cases=bad=wrap=0
    rows=[pack([tuple(values)]*n)+(sec,ns) for values in ([0]*10,[MAX]*10,list(range(10))) for n in range(5) for sec,ns in ((0,0),(1,999999999),(MAX,9999999))]
    rows += [pack([tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(rng.randrange(5))])+(rng.randrange(1<<64),rng.randrange(1000000000)) for _ in range(512)]
    for j,row in enumerate(rows):
        rc,z=model(row);assert rc==0;s,w=z[:10],z[10:];urow=row[41:]+(s[3],);want=prefix(w);scratch=struct.pack('<17Q',*s,*urow,*w)
        assert all(sum_cref(c,row[:41])==s for c in cs) and all(up_cref(c,urow)==w for c in us) and all(uf(c,w)==want for c in fmt)
        assert all(native(f,row,skew=j%8)==(len(want),want,scratch) for f in fs)
        wrap+=int(sum(row[1+10*i+5] for i in range(row[0]))>MAX);cases+=1;digest.update(scratch+want)
    for row in (pack([],5)+(0,0),pack([],MAX)+(0,0),pack([])+(0,1000000000),pack([])+(1,MAX)):
        assert all(native(f,row)==(ERR,None,None) for f in fs);bad+=1
    for il,sl,ol in ((343,136,48),(345,136,48),(344,135,48),(344,137,48),(344,136,47),(344,136,49)):
        assert all(native(f,pack([])+(0,0),il,sl,ol)==(ERR,None,None) for f in fs);bad+=1
    for missing,symbol in [(SUM,'native_'+SUM),(RAW,'native_'+URAW)]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    m=src[N].replace(b'ia:usize = const() {"value":24}',b'ia:usize = const() {"value":16}',1);assert m!=src[N];mo=compile_hia(co,m,b,'wrong-idle',sym[N]);mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'wrong-idle'))
    row=pack([(0,0,0,0,0,1000000000,0,0,0,0)])+(0,0);rc,z=model(row);assert rc==0;s,w=z[:10],z[10:];want=prefix(w);scratch=struct.pack('<17Q',*s,*row[41:],s[3],*w)
    assert native(mf,row)!=(len(want),want,scratch)
    report=dict(status='PASS',scope='complete actual native supplied idle numeric sum→uptime fields→decimal, no actual CPU or clock',comparison_cases=cases,wrapped_idle_sum_rows=wrap,invalid_domain_shape_refusals=bad,missing_provider_link_refusals=2,compiled_wrong_source_lane_mutant_detected=True,typed_relocations=2,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

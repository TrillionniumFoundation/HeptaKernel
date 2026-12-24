#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual complete typed supplied weighted numeric chain through decimal presentation."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_psi_statistical_chain_v2_native import ROOT,W,A,F,P1,P2,P3,P4,V2_LOCK,data,receipt,model,oracle,cref,weighted_check,avgs_check,fields_check,pack
from test_linux_sched_psi_decimal_values_v1_native import N as RENDER,expected,fmt_c,cf
from test_linux_sched_decimal_pair_chain_v1_native import P
from test_linux_sched_loadavg_decimal_values_v1_native import T,NUM_SRC,NUM_BLOB,compile_hia
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_psi_weighted_raw_decimal_v1';M32=(1<<32)-1
def native(f,row,il=184,sl=184,ol=128,skew=0):
    off=21+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<23Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*216+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*160+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+184:]==w0[off+184:] and z[:off]==o0[:off]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=128 and z[off+n:]==o0[off+n:];return n,z[off:off+n],x[off:off+184]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    for n in ('psi','minmax','math','time','loadavg'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext=weighted_check(a);assert avgs_check(a)==ext and fields_check(a)==ext
    lock=json.loads(V2_LOCK.read_text());samp=lock['sample'];assert blob(data(P4))==samp['source_blob'] and blob((ROOT/samp['source_lock_path']).read_bytes())==samp['source_lock_blob']
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();assert (sha(num),blob(num))==(NUM_SRC,NUM_BLOB) and blob((a.decimal_root/'validation/native-linux-num-to-str-v1-20261224/report.json').read_bytes())=='fe29b0d26d739fcb43aedf686360635a487c2eb3'
    src={n:data(n) for n in (N,W,A,F,P1,P2,P3,P4,RENDER,P)};src[T]=num
    dec='native_linux_num_to_str_at_v1';sym={N:{'native_'+n:1 for n in (W,A,F,RENDER)},W:{'native_'+P3:1},A:{'native_'+P1:3,'native_'+P2:3,'native_'+P4:1},F:{'native_'+P3:1},P1:{},P2:{'native_'+P1:1},P3:{},P4:{'native_'+P3:1},RENDER:{'native_'+P:3,dec:1},P:{dec:2},T:{'native_'+P3:2}}
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
    r=json.loads((ROOT/'validation/native-linux-sched-psi-weighted-percentage-bound-v1-20261224/receipt.json').read_text());assert all(ids[n]==r['provider_identities'][n] for n in (W,A,F,P1,P2,P3,P4))
    r=json.loads((ROOT/'validation/native-linux-sched-psi-decimal-values-v1-20261224/receipt.json').read_text());assert all(ids[n]==r['provider_identities'][n] for n in (RENDER,P,T))
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l) for l in libs];cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]];fmt=[fmt_c(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x6718);digest=hashlib.sha256();cases=bad=0
    rows=[pack(p)+(0,2048,MAX,n,d,MAX) for p in ([],[(1,0)],[(M32,M32)]*8,[(1,M32),(1,2)],[(1,M32),(1,1)]) for n in (0,1,31,M32) for d in (1,100,M32,(1<<32)+1,1<<32)]
    rows += [pack([(rng.randrange(1<<32),rng.randrange(1<<32)) for _ in range(rng.randrange(9))])+tuple(rng.randrange(1<<64) for _ in range(3))+(rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64)) for _ in range(512)]
    for j,row in enumerate(rows):
        rc,z=model(row)
        if rc:
            assert all(native(f,row,skew=j%8)==(ERR,None,None) for f in fs);bad+=1;continue
        assert all(cref(c,row)==z for c in cs);w,avg,fields=z[:3],z[3:6],z[6:];want=expected(fields)
        assert all(cf(f,fields)==want for f in fmt)
        scratch=struct.pack('<23Q',*w,*row[17:21],w[2],row[21],*avg,*avg,row[22],*fields);assert len(scratch)==184
        assert all(native(f,row,skew=j%8)==(len(want),want,scratch) for f in fs);cases+=1;digest.update(scratch+want)
    for row in (pack([],9)+(0,0,0,0,1,0),pack([(M32+1,1)])+(0,0,0,0,1,0),pack([])+(0,0,0,M32+1,1,0),pack([])+(0,0,0,0,0,0)):
        assert all(native(f,row)==(ERR,None,None) for f in fs);bad+=1
    for il,sl,ol in ((183,184,128),(185,184,128),(184,183,128),(184,185,128),(184,184,127),(184,184,129)):
        assert all(native(f,pack([])+(0,0,0,0,1,0),il,sl,ol)==(ERR,None,None) for f in fs);bad+=1
    for missing in (W,A,F,RENDER):
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and missing in z.stderr.decode()
    s=src[N];mut=s.replace(b'ra4:usize = const() {"value":16}',b'ra4:usize = const() {"value":8}',1);assert mut!=s
    mo=compile_hia(co,mut,b,'mut-weighted',sym[N]);mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut-weighted'));row=pack([(50,2)])+(0,0,0,0,100,0);rc,z=model(row);assert not rc;w,avg,fields=z[:3],z[3:6],z[6:];want=expected(fields);scratch=struct.pack('<23Q',*w,*row[17:21],w[2],row[21],*avg,*avg,row[22],*fields)
    assert native(mf,row)!=(len(want),want,scratch)
    report=dict(status='PASS',scope='actual complete native ordinary supplied weighted numerical sample→EMA→display fields→decimal suffix, no actual PSI/control/state',comparison_cases=cases,guarded_domain_or_shape_refusals=bad,missing_provider_link_refusals=4,compiled_wrong_weighted_source_mutant_detected=True,typed_relocations=4,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

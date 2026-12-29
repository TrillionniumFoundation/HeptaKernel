#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied numeric PSI-format suffix only; excludes labels chosen by live PSI."""
import argparse,ctypes as C,hashlib,json,random,subprocess
from pathlib import Path
from test_linux_sched_loadavg_decimal_values_v1_native import (ROOT,D,T,NUM_SRC,NUM_OBJ,NUM_BLOB,DIV_SRC,DIV_OBJ,
    PIN,MAX,ERR,sha,blob,run,compile_hia)
from test_linux_sched_decimal_pair_chain_v1_native import P,render
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
from test_linux_sched_psi_fields_lp64_v1_native import NAME as F,check,oracle,cref,model
N='linux_sched_psi_decimal_values_v1'
FMT=b'avg10=%lu.%02lu avg60=%lu.%02lu avg300=%lu.%02lu total=%llu\\n'
def fmt_c(b,o,san):
    p=b/('fmt-'+o+'.c');so=b/('fmt-'+o+'.so')
    p.write_bytes(b'#include <stdio.h>\n_Static_assert(sizeof(long)==8,"LP64");\nint fmt(const unsigned long *v,char *out){return snprintf(out,129,"'+FMT+b'",v[0],v[1],v[2],v[3],v[4],v[5],(unsigned long long)v[6]);}\n')
    run(['gcc','-Wall','-Wextra','-Werror','-'+o,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so])
    f=C.CDLL(str(so)).fmt;f.argtypes=[C.POINTER(C.c_ulong),C.c_void_p];f.restype=C.c_int;return f
def cf(f,w):
    out=C.create_string_buffer(129);n=f((C.c_ulong*7)(*w),out);assert n<129;return out.raw[:n]
def expected(w):return f'avg10={w[0]}.{w[1]:02d} avg60={w[2]}.{w[3]:02d} avg300={w[4]}.{w[5]:02d} total={w[6]}\n'.encode()
def native(f,w,il=56,ol=128):
    # 128-byte view with full byte guards and exact untouched suffix.
    import struct
    off=21;i=C.create_string_buffer(b'\x81'*off+struct.pack('<7Q',*w)+b'\x61'*80);o=C.create_string_buffer(b'\xa5'*(off+160));a,b=bytes(i),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);z=bytes(o)
    assert a==bytes(i) and z[:off]==b[:off]
    if n==ERR:assert z==b;return n,None
    assert n<=ol and z[off+n:]==b[off+n:];return n,z[off:off+n]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    for n in ('psi','time','math','loadavg'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    check(a);assert b'"%s '+FMT+b'"' in (a.psi_original/'psi.c').read_bytes()
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();assert sha(num)==NUM_SRC and blob(num)==NUM_BLOB
    assert blob((a.decimal_root/'validation/native-linux-num-to-str-v1-20261224/report.json').read_bytes())=='fe29b0d26d739fcb43aedf686360635a487c2eb3'
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,F,P,D)};src[T]=num;assert sha(src[D])==DIV_SRC
    dec='native_linux_num_to_str_at_v1';syms={N:{'native_'+P:3,dec:1},F:{'native_'+D:1},P:{dec:2},D:{},T:{'native_'+D:2}}
    ids={};objs={}
    for n,s in src.items():
        pair=[compile_hia(co,s,b,n+'-'+v,syms[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
    assert ids[T]['object']==NUM_OBJ and ids[D]['object']==DIV_OBJ
    r=json.loads((ROOT/'validation/native-linux-sched-decimal-pair-chain-v1-20261224/receipt.json').read_text());assert ids[P]==r['provider_identities'][P]
    r=json.loads((ROOT/'validation/native-linux-sched-psi-fields-v1-20261224/receipt.json').read_text());assert ids[F]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[export(l,F) for l in libs];ns=[export(l,N) for l in libs];cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]];fmt=[fmt_c(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();direct=chain=bad=0;rng=random.Random(0x9103)
    for i in range(1024):
        if i<100:w=(MAX,i,MAX,(i+99)%100,MAX,(i+1)%100,MAX)
        else:w=tuple(rng.randrange(100 if j in (1,3,5) else 1<<64) for j in range(7))
        want=expected(w);assert all(cf(f,w)==want for f in fmt) and all(native(f,w)==(len(want),want) for f in ns);direct+=1;digest.update(want)
    rows=[(v,2048+v,MAX-2047+v,1000*v+999) for v in range(2048)]+[tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(1024)]
    for x in rows:
        w=model(x);want=expected(w);assert all(cref(f,x)==w for f in cs) and all(cf(f,w)==want for f in fmt)
        for f,n in zip(fs,ns):assert call(f,x,7)==(0,w) and native(n,w)==(len(want),want)
        chain+=1;digest.update(want)
    for j in (1,3,5):
        for k in (100,MAX):
            w=[0]*7;w[j]=k;assert native(ns[0],w)==(ERR,None);bad+=1
    for il,ol in [(55,128),(57,128),(56,127),(56,129),(0,0)]:
        assert native(ns[0],[0]*7,il,ol)==(ERR,None);bad+=1
    for missing,symbol in [(P,'native_'+P),(T,dec),(D,'native_'+D)]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    ms=src[N].replace(b'byte0_3:u8 = const() {"value":49}',b'byte0_3:u8 = const() {"value":50}',1);assert ms!=src[N];mo=compile_hia(co,ms,b,'mut',syms[N]);mf=export(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'),N);w=(0,)*7
    assert native(mf,w)!=(len(expected(w)),expected(w))
    report=dict(status='PASS',scope='copied PSI numerical label suffix only, excludes some/full and actual PSI/state/files',comparison_cases=direct+chain,direct_field_cases=direct,raw_projection_chain_cases=chain,domain_shape_refusals=bad,provider_identities=ids,typed_relocations=4,transitive_relocations={'pair_to_decimal':2,'decimal_to_div':2,'field_projection_to_div':1},missing_providers_rejected=[P,T,D],compiled_label_mutant_detected=True,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

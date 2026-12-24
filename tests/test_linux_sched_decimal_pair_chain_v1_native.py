#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Shared copied unsigned pair rendering, no actual proc or clock access."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_loadavg_decimal_values_v1_native import (ROOT,N,F,D,T,NUM_SRC,NUM_OBJ,NUM_BLOB,DIV_SRC,DIV_OBJ,
    PIN,MAX,ERR,sha,blob,run,compile_hia,cformat,cfmt,expected,check,oracle,cref,model,native)
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
from test_linux_sched_proc_uptime_fields_lp64_v1_native import (NAME as U,check as up_check,oracle as up_oracle,cref as up_cref,model as up_model)
P='linux_sched_decimal_pair_at_v1';L='linux_sched_loadavg_decimal_values_v2';V='linux_sched_uptime_decimal_values_v1'
def format_uptime(b,o,san):
    p=b/('fmt-u-'+o+'.c');so=b/('fmt-u-'+o+'.so')
    p.write_text('#include <stdio.h>\n_Static_assert(sizeof(long)==8,"LP64");\nint fmt(const unsigned long *v,char *out){return snprintf(out,49,"%lu.%02lu %lu.%02lu\\n",v[0],v[1],v[2],v[3]);}\n')
    run(['gcc','-Wall','-Wextra','-Werror','-'+o,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so])
    f=C.CDLL(str(so)).fmt;f.argtypes=[C.POINTER(C.c_ulong),C.c_void_p];f.restype=C.c_int;return f
def uf(f,w):
    out=C.create_string_buffer(49);n=f((C.c_ulong*4)(*w),out);assert n<=48;return out.raw[:n]
def prefix(w):return (f'{w[0]}.{w[1]:02d} {w[2]}.{w[3]:02d}\n').encode()
def pair_export(lib):
    f=getattr(lib,'native_'+P);f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def pair_call(f,whole,frac,size,offset):
    off=17;b=C.create_string_buffer(b'\xa5'*(off+max(0,size)+20));old=bytes(b)
    r=f(C.addressof(b)+off,size,offset,whole,frac);new=bytes(b)
    if r==ERR:assert old==new;return r,None
    assert r<=23 and new[:off+offset]==old[:off+offset] and new[off+offset+r:]==old[off+offset+r:];return r,new[off+offset:off+offset+r]
def render(f,w,ol,il=None):
    off=21;raw=struct.pack('<'+'Q'*len(w),*w)
    i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*80);o=C.create_string_buffer(b'\xa5'*(off+100));b0,o0=bytes(i),bytes(o)
    n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==b0 and new[:off]==o0[:off]
    if n==ERR:assert new==o0;return n,None
    assert n<=ol and new[off+n:]==o0[off+n:];return n,new[off:off+n]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--loadavg-original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    check(a.loadavg_original);up_check(a)
    assert b'"%lu.%02lu %lu.%02lu\\n"' in (a.proc_original/'uptime.c').read_bytes()
    assert b'"%lu.%02lu %lu.%02lu %lu.%02lu %u/%d %d\\n"' in (a.loadavg_original/'proc-loadavg.c').read_bytes()
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();assert sha(num)==NUM_SRC and blob(num)==NUM_BLOB
    assert blob((a.decimal_root/'validation/native-linux-num-to-str-v1-20261224/report.json').read_bytes())=='fe29b0d26d739fcb43aedf686360635a487c2eb3'
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (P,L,V,N,F,U,D)};src[T]=num;assert sha(src[D])==DIV_SRC
    symbols={P:{'native_'+T.replace('_v1','_at_v1'):2},L:{'native_'+P:3},V:{'native_'+P:2},N:{'native_'+T.replace('_v1','_at_v1'):6},F:{},U:{'native_'+D:3,'native_linux_div_u64_remainder_scalar_v1':1},D:{},T:{'native_'+D:2}}
    ids={};objs={}
    for n,s in src.items():
        pair=[compile_hia(co,s,b,n+'-'+v,symbols[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
    assert ids[T]['object']==NUM_OBJ and ids[D]['object']==DIV_OBJ
    for n,folder in [(N,'loadavg-decimal-values-v1'),(F,'loadavg-fields-v1'),(U,'proc-uptime-fields-v1')]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    pairs=[pair_export(v) for v in libs];fl=[export(l,L) for l in libs];fo=[export(l,N) for l in libs];fu=[export(l,V) for l in libs];fs=[export(l,F) for l in libs];us=[export(l,U) for l in libs]
    cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]];fmt=[cformat(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    ub=b/'up';ub.mkdir();ucs=[up_oracle(ub,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]];ufmt=[format_uptime(ub,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x134b);digest=hashlib.sha256();pc=lc=uc=bad=0
    for n in (0,1,9,10,99,100,10**19,MAX):
        for f in range(100):
            want=f'{n}.{f:02d}'.encode()
            for offset in (0,1,11):
                assert all(pair_call(z,n,f,offset+23,offset)==(len(want),want) for z in pairs);pc+=1;digest.update(want+b'\n')
    for z in pairs:
        for size,offset,frac in [(22,0,0),(23,1,0),(24,MAX,0),(23,0,100),(24,0,MAX),(65537,0,0)]:
            assert pair_call(z,MAX,frac,size,offset)==(ERR,None);bad+=1
    for i in range(2048):
        raw=(i,2048+i,MAX-2047+i);w=model(raw);want=expected(w)
        assert all(cref(f,raw)==w for f in cs) and all(cfmt(f,w)==want for f in fmt)
        for z,g,old in zip(fs,fl,fo):assert call(z,raw,6)==(0,w) and render(g,w,72)==render(old,w,72)==(len(want),want)
        lc+=1;digest.update(want+b'\n')
        u=(rng.randrange(1<<64),rng.randrange(1000000000),rng.randrange(1<<64));rc,w=up_model(u);assert not rc
        want=prefix(w);assert all(up_cref(f,u)==w for f in ucs) and all(uf(f,w)==want for f in ufmt)
        for z,g in zip(us,fu):assert call(z,u,4)==(0,w) and render(g,w,48)==(len(want),want)
        uc+=1;digest.update(want)
    for f,n,out in [(fl[0],6,72),(fu[0],4,48)]:
        for k in range(1,n,2):
            w=[0]*n;w[k]=100;assert render(f,w,out)==(ERR,None);bad+=1
        for il,ol in [(n*8-1,out),(n*8,out-1),(n*8+1,out),(n*8,out+1)]:
            assert render(f,[0]*n,ol,il)==(ERR,None);bad+=1
    # Missing shared pair provider is a genuine unresolved reference.
    z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=P]],capture_output=True);assert z.returncode and P in z.stderr.decode()
    ms=src[P].replace(b'{"value":48}',b'{"value":49}',1);assert ms!=src[P];mo=compile_hia(co,ms,b,'wrong-pair',symbols[P]);ml=linked([mo,*[objs[n][0] for n in src if n!=P]],b,'wrong-pair')
    assert render(export(ml,V),(0,0,0,0),48)!=(len(prefix((0,0,0,0))),prefix((0,0,0,0)))
    assert render(export(ml,L),(0,0,0,0,0,0),72)!=(len(expected((0,0,0,0,0,0))),expected((0,0,0,0,0,0)))
    report=dict(status='PASS',scope='shared ordinary supplied unsigned decimal pair provider, copied two/three numeric renderer, no actual state or files',comparison_cases=pc+lc+uc,standalone_pair_cases=pc,loadavg_v2_cases=lc,uptime_cases=uc,domain_shape_refusals=bad,provider_identities=ids,typed_relocations={'pair_to_decimal':2,'loadavg_to_pair':3,'uptime_to_pair':2},transitive_relocations={'decimal_to_div':2,'uptime_fields_to_div_rem':4},missing_pair_provider_rejected=True,same_name_mutant_detected_both_renderers=True,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

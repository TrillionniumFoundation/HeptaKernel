#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied numeric prefix only; no actual proc/file/process/state access."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_fields_lp64_v1_native import check,oracle,cref,model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
N='linux_sched_loadavg_decimal_values_v1';F='linux_sched_loadavg_fields_lp64_v1';D='linux_div_u64_scalar_v1';T='linux_num_to_str_v1'
NUM_SRC='ef059a36565e1cef45beb5c5a92c53ea8fcaa0bce0234a0fd8ffad93f085e0c6'
NUM_OBJ='750a3d128f664fab4d6a7986f0f212cdff6f8d79612c5be3a815e4dd843c09ab'
NUM_BLOB='6c6797bc127f6058b7909d7396f21229a148c184'
DIV_SRC='726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3'
DIV_OBJ='a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'
FMT=b'%lu.%02lu %lu.%02lu %lu.%02lu'
def compile_hia(c,s,b,n,imports):
    p=b/(n+'.o')
    with p.open('wb') as out:subprocess.run(['env','-i','PATH=',str(c)],input=s,stdout=out,check=True)
    got=run(['nm','-u',p]).decode().split()
    assert set(got[1::2])==set(imports)
    rel=run(['readelf','-Wr',p]).decode();assert rel.count('R_X86_64_PLT32')==sum(imports.values())
    return p
def cformat(b,opt,san):
    p=b/('fmt-'+opt+'.c');so=b/('fmt-'+opt+'.so')
    p.write_bytes(b'#include <stdio.h>\n#include <stdint.h>\n_Static_assert(sizeof(long)==8,"LP64");\nint render(const unsigned long *v,char *out) {return snprintf(out,73,"'+FMT+b'",v[0],v[1],v[2],v[3],v[4],v[5]);}\n')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so])
    f=C.CDLL(str(so)).render;f.argtypes=[C.POINTER(C.c_ulong),C.c_void_p];f.restype=C.c_int;return f
def cfmt(f,w):
    o=C.create_string_buffer(73);n=f((C.c_ulong*6)(*w),o);assert n<73;return o.raw[:n]
def native(f,w,il=48,ol=72,skew=0):
    off=19+skew;raw=struct.pack('<6Q',*w)
    i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*80);o=C.create_string_buffer(b'\xa5'*(off+96))
    i0,o0=bytes(i),bytes(o);n=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off]
    if n==ERR:assert new==o0;return n,None
    assert n<=71 and new[off+n:]==o0[off+n:];return n,new[off:off+n]
def expected(w):
    return ' '.join(f'{w[i]}.{w[i+1]:02d}' for i in (0,2,4)).encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    src=(a.original/'proc-loadavg.c').read_bytes();assert b'"'+FMT+b' %u/%d %d\\n"' in src
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();div=(ROOT/'src'/(D+'.hepta')).read_bytes()
    rr=(a.decimal_root/'validation/native-linux-num-to-str-v1-20261224/report.json').read_bytes();assert blob(rr)=='fe29b0d26d739fcb43aedf686360635a487c2eb3'
    assert (sha(num),blob(num))==(NUM_SRC,NUM_BLOB) and sha(div)==DIV_SRC
    sr=(ROOT/'src'/(N+'.hepta')).read_bytes();fr=(ROOT/'src'/(F+'.hepta')).read_bytes()
    objs={};ids={}
    for name,s,imp in [(N,sr,{'native_linux_num_to_str_at_v1':6}),(T,num,{'native_linux_div_u64_scalar_v1':2}),(D,div,{}),(F,fr,{})]:
        pair=[compile_hia(co,s,b,name+'-'+v,imp) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[name]=pair
        ids[name]={'source':sha(s),'object':sha(pair[0].read_bytes())}
    assert ids[T]['object']==NUM_OBJ and ids[D]['object']==DIV_OBJ
    rf=json.loads((ROOT/'validation/native-linux-sched-loadavg-fields-v1-20261224/receipt.json').read_text());assert (ids[F]['source'],ids[F]['object'])==(rf['source_sha256'],rf['native_object_sha256'])
    libs=[linked([objs[n][i] for n in (N,T,D,F)],b,'link-'+str(i)) for i in range(2)]
    assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[export(l,N) for l in libs];fields=[export(l,F) for l in libs]
    cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]];fmt=[cformat(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x2910);rows=[(v, f, MAX-v, (f+7)%100, 10**18, (f+99)%100) for v in (0,9,10,99,100,10**19,MAX) for f in range(100)]
    rows += [tuple(rng.randrange(100 if i%2 else 1<<64) for i in range(6)) for _ in range(2048)]
    digest=hashlib.sha256();count=0
    for i,w in enumerate(rows):
        want=expected(w);assert all(cfmt(f,w)==want for f in fmt)
        assert all(native(f,w,skew=i%8)==(len(want),want) for f in fs);digest.update(want+b'\n');count+=1
    raw=[(v,2048+v,MAX-2047+v) for v in range(2048)]
    for i,x in enumerate(raw):
        w=model(x);assert all(cref(f,x)==w for f in cs);want=expected(w);assert all(cfmt(f,w)==want for f in fmt)
        for f,g in zip(fields,fs):assert call(f,x,6)==(0,w) and native(g,w,skew=i%8)==(len(want),want)
        digest.update(want+b'\n')
    bad=0
    for i in (1,3,5):
        for v in (100,MAX):
            w=[0]*6;w[i]=v;assert all(native(f,w)==(ERR,None) for f in fs);bad+=1
    for il in (0,47,48,49):
        for ol in (0,71,72,73):
            if (il,ol)!=(48,72):assert native(fs[0],rows[0],il,ol)==(ERR,None);bad+=1
    for missing in (T,D):
        c=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in (N,T,D,F) if n!=missing]],capture_output=True)
        assert c.returncode and (("native_linux_num_to_str_at_v1" if missing==T else "native_linux_div_u64_scalar_v1") in c.stderr.decode())
    # Mutate only the prefix punctuation in the ordinary candidate; decimal provider unchanged.
    ms=sr.replace(b'dot:u8 = const() {"value":46}',b'dot:u8 = const() {"value":44}',1);assert ms!=sr
    mo=compile_hia(co,ms,b,'mut',{'native_linux_num_to_str_at_v1':6});mf=export(linked([mo,objs[T][0],objs[D][0],objs[F][0]],b,'mut'),N)
    assert native(mf,rows[0])!=(len(expected(rows[0])),expected(rows[0]))
    report=dict(status='PASS',scope='ordinary copied six unsigned numeric prefix rendering, actual native decimal provider, no actual proc/process/file/state',comparison_cases=count+len(raw),direct_field_cases=count,raw_projection_chain_cases=len(raw),domain_and_shape_refusals=bad,source_sha256=sha(sr),native_object_sha256=ids[N]['object'],provider_identities=ids,decimal_remote_commit='ceabe522b5a9f67a48a9f058b311b6b51b27c08f',decimal_remote_blob=NUM_BLOB,decimal_remote_receipt_blob=blob(rr),typed_relocations=6,transitive_typed_relocations=2,compiled_mutants_detected=['first_decimal_point'],missing_provider_refusals=[T,D],compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

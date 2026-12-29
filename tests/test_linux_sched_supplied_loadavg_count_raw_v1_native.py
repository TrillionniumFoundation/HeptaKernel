#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary unsigned/signed numeric arguments only; original prefix format without process identity."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import ROOT,compile_hia,F,expected,check,oracle,cref,model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
from test_linux_sched_stat_tick_line_v1_native import LOCK
N='linux_sched_supplied_loadavg_count_raw_v1';COUNT='linux_sched_supplied_loadavg_count_prefix_v1';P='linux_sched_loadavg_decimal_values_v2';PAIR='linux_sched_decimal_pair_at_v1'
FMT=b'%lu.%02lu %lu.%02lu %lu.%02lu %u/%d'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    check(a.original);raw=(a.original/'proc-loadavg.c').read_bytes();assert raw.count(b'"'+FMT+b' %d\\n"')==1
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,COUNT,P,PAIR,F)};sym={N:{'native_'+F:1,'native_'+COUNT:1},COUNT:{'native_'+P:1,'native_linux_seq_put_decimal_ull_v1':1,'native_linux_seq_put_decimal_ll_v1':1},P:{'native_'+PAIR:3},PAIR:{'native_linux_num_to_str_at_v1':2},F:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-decimal-pair-chain-v1-20261224/receipt.json').read_text())
    for n in (P,PAIR,F):assert ids[n]==r['provider_identities'][n]
    r2=json.loads((ROOT/'validation/native-linux-sched-supplied-loadavg-count-prefix-v1-20261224/receipt.json').read_text());assert ids[COUNT]=={'source':r2['source_sha256'],'object':r2['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fields=[export(l,F) for l in libs]
    def get(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l) for l in libs]
    def native(f,x,u,s,il=32,sl=60,ol=95,skew=0):
        off=19+skew;raw=struct.pack('<3QIi',*x,u,s);i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*100+b'\x61'*20);o=C.create_string_buffer(b'\xa5'*(off+120));i0,w0,o0=bytes(i),bytes(w),bytes(o);n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);z,xo=bytes(w),bytes(o)
        assert bytes(i)==i0 and z[:off]==w0[:off] and z[off+60:]==w0[off+60:] and xo[:off]==o0[:off]
        if n==ERR:assert z==w0 and xo==o0;return n,None,None
        assert n<=94 and xo[off+n:]==o0[off+n:];return n,xo[off:off+n],z[off:off+60]
    cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    fmt=[]
    for o,san in [('O0',False),('O2',False),('O1',True)]:
        p=b/('fmt-'+o+'.c');so=b/('fmt-'+o+'.so');p.write_bytes(b'#include <stdio.h>\n#include <stdint.h>\n_Static_assert(sizeof(long)==8,"LP64");\nint render(const unsigned long*v,unsigned int u,int s,char*out){return snprintf(out,96,"'+FMT+b'",v[0],v[1],v[2],v[3],v[4],v[5],u,s);}\n')
        run(['gcc','-Wall','-Wextra','-Werror','-'+o,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so]);f=C.CDLL(str(so)).render;f.argtypes=[C.POINTER(C.c_ulong),C.c_uint,C.c_int,C.c_void_p];f.restype=C.c_int;fmt.append(f)
    def original(f,w,u,s):
        out=C.create_string_buffer(96);n=f((C.c_ulong*6)(*w),u,s,out);assert n<=94;return out.raw[:n]
    def want(w,u,s):return expected(w)+f' {u}/{s}'.encode()
    rng=random.Random(0x3295);digest=hashlib.sha256();cases=bad=negative=wrap=0
    rows=[(v,v,v) for v in (0,1,9,10,2047,2048,MAX-10,MAX-9,MAX-1,MAX)]+[(j,2048+j,MAX-2047+j) for j in range(2048)]+[tuple(rng.randrange(1<<64) for _ in range(3)) for j in range(256)]
    for j,x in enumerate(rows):
        w=model(x);assert all(cref(f,x)==w for f in cs)
        u=(2**32-1) if j%3==0 else rng.randrange(2**32);s=-(2**31) if j%5==0 else rng.randrange(-(2**31),2**31);v=want(w,u,s);scratch=struct.pack('<6QIi',*w,u,s)+b' \0/\0'
        assert all(original(f,w,u,s)==v for f in fmt) and all(call(f,x,6)==(0,w) and native(g,x,u,s,skew=j%8)==(len(v),v,scratch) for f,g in zip(fields,fs));cases+=1;negative+=int(s<0);wrap+=sum(k>MAX-10 for k in x);digest.update(scratch+v+b'\n')
    for il,sl,ol in ((31,60,95),(33,60,95),(32,59,95),(32,61,95),(32,60,94),(32,60,96)):
        assert all(native(f,(0,)*3,0,0,il,sl,ol)==(ERR,None,None) for f in fs);bad+=1
    for n,symbol in ((F,'native_'+F),(COUNT,'native_'+COUNT)):
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[k][0]) for k in src if k!=n]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    # A concrete wrong supplied lane within original input view, not an out-of-bounds mutation.
    mut=src[N].replace(b'a24:u64 = const() {"value":24}',b'a24:u64 = const() {"value":16}',1);assert mut!=src[N];mo=compile_hia(co,mut,b,'mut-lane',sym[N]);mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'));x=(0,0,0);w=model(x);v=want(w,1,-1);assert native(mf,x,1,-1)!=(len(v),v,struct.pack('<6QIi',*w,1,-1)+b' \0/\0')
    report=dict(status='PASS',scope='actual native ordinary independent numerical raw fixed-point projection and unsigned/signed display prefix, omitting identity and actual state',comparison_cases=cases,negative_signed_format_cases=negative,wrapped_input_lanes=wrap,domain_shape_refusals=bad,compiled_wrong_numeric_lane_mutant_detected=True,missing_provider_refusals=2,typed_relocations=2,compiler_sha256=PIN,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,source_format_sha256=sha(FMT),native_cold_objects_identical=True,linked_shared_cold_identical=True,full_upstream_verified=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

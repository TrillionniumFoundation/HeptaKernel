#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary unsigned/signed numeric arguments only; original prefix format without process identity."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import ROOT,compile_hia,F,expected,check,oracle,cref,model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
from test_linux_sched_stat_tick_line_v1_native import LOCK
N='linux_sched_supplied_loadavg_count_prefix_v1';P='linux_sched_loadavg_decimal_values_v2';PAIR='linux_sched_decimal_pair_at_v1'
FMT=b'%lu.%02lu %lu.%02lu %lu.%02lu %u/%d'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    check(a.original);raw=(a.original/'proc-loadavg.c').read_bytes();assert raw.count(b'"'+FMT+b' %d\\n"')==1
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,P,PAIR,F)};sym={N:{'native_'+P:1,'native_linux_seq_put_decimal_ull_v1':1,'native_linux_seq_put_decimal_ll_v1':1},P:{'native_'+PAIR:3},PAIR:{'native_linux_num_to_str_at_v1':2},F:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-decimal-pair-chain-v1-20261224/receipt.json').read_text())
    for n in (P,PAIR,F):assert ids[n]==r['provider_identities'][n]
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[export(l,N) for l in libs];fields=[export(l,F) for l in libs]
    def native(f,w,u,s,lit=b' \0/\0',il=60,ol=95,skew=0):
        off=19+skew;raw=struct.pack('<6QIi',*w,u,s)+lit;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);o=C.create_string_buffer(b'\xa5'*(off+120));i0,o0=bytes(i),bytes(o);n=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);z=bytes(o);assert bytes(i)==i0 and z[:off]==o0[:off]
        if n==ERR:assert z==o0;return n,None
        assert n<=94 and z[off+n:]==o0[off+n:];return n,z[off:off+n]
    cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    fmt=[]
    for o,san in [('O0',False),('O2',False),('O1',True)]:
        p=b/('fmt-'+o+'.c');so=b/('fmt-'+o+'.so');p.write_bytes(b'#include <stdio.h>\n#include <stdint.h>\n_Static_assert(sizeof(long)==8,"LP64");\nint render(const unsigned long*v,unsigned int u,int s,char*out){return snprintf(out,96,"'+FMT+b'",v[0],v[1],v[2],v[3],v[4],v[5],u,s);}\n')
        run(['gcc','-Wall','-Wextra','-Werror','-'+o,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so]);f=C.CDLL(str(so)).render;f.argtypes=[C.POINTER(C.c_ulong),C.c_uint,C.c_int,C.c_void_p];f.restype=C.c_int;fmt.append(f)
    def original(f,w,u,s):
        out=C.create_string_buffer(96);n=f((C.c_ulong*6)(*w),u,s,out);assert n<=94;return out.raw[:n]
    def want(w,u,s):return expected(w)+f' {u}/{s}'.encode()
    rng=random.Random(0x3294);digest=hashlib.sha256();cases=rawcases=bad=negative=maxcases=0
    rows=[((MAX,99,MAX,99,MAX,99),u,s) for u in (0,1,9,10,2**31,2**32-1) for s in (-(2**31),-10,-1,0,1,9,10,2**31-1)]
    rows += [(tuple(rng.randrange(100 if i%2 else 1<<64) for i in range(6)),rng.randrange(2**32),rng.randrange(-(2**31),2**31)) for _ in range(512)]
    for j,(w,u,s) in enumerate(rows):
        v=want(w,u,s);assert all(original(f,w,u,s)==v for f in fmt) and all(native(f,w,u,s,skew=j%8)==(len(v),v) for f in fs);cases+=1;negative+=int(s<0);maxcases+=int(len(v)==94);digest.update(v+b'\n')
    for j in range(512):
        x=(j,2048+j,MAX-511+j);w=model(x);assert all(cref(f,x)==w for f in cs)
        u=rng.randrange(2**32);s=rng.randrange(-(2**31),2**31);v=want(w,u,s);assert all(original(f,w,u,s)==v for f in fmt) and all(call(f,x,6)==(0,w) and native(g,w,u,s,skew=j%8)==(len(v),v) for f,g in zip(fields,fs));rawcases+=1;negative+=int(s<0);digest.update(v+b'\n')
    for i in (1,3,5):
        for v in (100,MAX):
            w=[0]*6;w[i]=v;assert all(native(f,w,0,0)==(ERR,None) for f in fs);bad+=1
    for j in range(4):
        z=bytearray(b' \0/\0');z[j]^=1;assert all(native(f,(0,)*6,0,0,lit=bytes(z))==(ERR,None) for f in fs);bad+=1
    for il,ol in ((59,95),(61,95),(60,94),(60,96)):
        assert all(native(f,(0,)*6,0,0,il=il,ol=ol)==(ERR,None) for f in fs);bad+=1
    for n,symbol in ((P,'native_'+P),('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ll_v1')):
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[k][0]) for k in src if k!=n]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    mut=src[N].replace(b'second:u64 = select(negative,extended,raw_signed)',b'second:u64 = select(negative,raw_signed,raw_signed)',1);assert mut!=src[N];mo=compile_hia(co,mut,b,'mut-sign',sym[N]);mf=export(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'),N);v=want((0,)*6,2**32-1,-1);assert native(mf,(0,)*6,2**32-1,-1)!=(len(v),v)
    report=dict(status='PASS',scope='actual native ordinary supplied fixed-point and unsigned/signed count numeric prefix, omitting identity and actual state',comparison_cases=cases+rawcases,direct_format_cases=cases,original_numeric_plus_libc_format_cases=rawcases,negative_signed_format_cases=negative,max_94_byte_cases=maxcases,domain_shape_literal_refusals=bad,compiled_sign_extension_mutant_detected=True,missing_provider_refusals=2,typed_relocations=3,compiler_sha256=PIN,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,source_format_sha256=sha(FMT),native_cold_objects_identical=True,linked_shared_cold_identical=True,full_upstream_verified=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

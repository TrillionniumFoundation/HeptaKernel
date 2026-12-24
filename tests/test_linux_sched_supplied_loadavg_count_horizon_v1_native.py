#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary unsigned/signed numeric arguments only; original prefix format without process identity."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import ROOT,compile_hia,F,expected,check,oracle,cref,model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_loadavg_horizon_decimal_v1_native import A,B,CLOAD,CLOADN,verify_a,verify_b,c_oracle,c_ref,n_oracle,n_ref,n_model,average,M32
N='linux_sched_supplied_loadavg_count_horizon_v1';RAW='linux_sched_supplied_loadavg_count_raw_v1';COUNT='linux_sched_supplied_loadavg_count_prefix_v1';P='linux_sched_loadavg_decimal_values_v2';PAIR='linux_sched_decimal_pair_at_v1'
FMT=b'%lu.%02lu %lu.%02lu %lu.%02lu %u/%d'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    verify_a(a.original);verify_b(a.original);check(a.original);raw=(a.original/'proc-loadavg.c').read_bytes();assert raw.count(b'"'+FMT+b' %d\\n"')==1
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,RAW,COUNT,P,PAIR,F,A,B,CLOAD,CLOADN)};sym={N:{'native_'+A:1,'native_'+B:1,'native_'+RAW:1},RAW:{'native_'+F:1,'native_'+COUNT:1},A:{'native_'+CLOAD:3},B:{'native_'+CLOADN:3},CLOAD:{},CLOADN:{'native_'+CLOAD:1},COUNT:{'native_'+P:1,'native_linux_seq_put_decimal_ull_v1':1,'native_linux_seq_put_decimal_ll_v1':1},P:{'native_'+PAIR:3},PAIR:{'native_linux_num_to_str_at_v1':2},F:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-decimal-pair-chain-v1-20261224/receipt.json').read_text())
    for n in (P,PAIR,F):assert ids[n]==r['provider_identities'][n]
    r2=json.loads((ROOT/'validation/native-linux-sched-supplied-loadavg-count-prefix-v1-20261224/receipt.json').read_text());assert ids[COUNT]=={'source':r2['source_sha256'],'object':r2['native_object_sha256']}
    for n,folder in ((RAW,'supplied-loadavg-count-raw-v1'),(A,'loadavg-three-horizon-v1'),(B,'loadavg-n-three-horizon-v1'),(CLOAD,'calc-load-scalar-v1'),(CLOADN,'calc-load-n-scalar-v1')):
        rr=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':rr['source_sha256'],'object':rr['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fields=[export(l,F) for l in libs]
    def get(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l) for l in libs]
    def native(f,x,u,s,il=None,sl=92,ol=95,skew=0):
        off=19+skew;raw=struct.pack('<'+'Q'*len(x)+'Ii',*x,u,s);i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*100+b'\x61'*20);o=C.create_string_buffer(b'\xa5'*(off+120));i0,w0,o0=bytes(i),bytes(w),bytes(o);n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);z,xo=bytes(w),bytes(o)
        assert bytes(i)==i0 and z[:off]==w0[:off] and z[off+92:]==w0[off+92:] and xo[:off]==o0[:off]
        if n==ERR:assert z==w0 and xo==o0;return n,None,None
        assert n<=94 and xo[off+n:]==o0[off+n:];return n,xo[off:off+n],z[off:off+92]
    cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    fmt=[]
    for o,san in [('O0',False),('O2',False),('O1',True)]:
        p=b/('fmt-'+o+'.c');so=b/('fmt-'+o+'.so');p.write_bytes(b'#include <stdio.h>\n#include <stdint.h>\n_Static_assert(sizeof(long)==8,"LP64");\nint render(const unsigned long*v,unsigned int u,int s,char*out){return snprintf(out,96,"'+FMT+b'",v[0],v[1],v[2],v[3],v[4],v[5],u,s);}\n')
        run(['gcc','-Wall','-Wextra','-Werror','-'+o,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so]);f=C.CDLL(str(so)).render;f.argtypes=[C.POINTER(C.c_ulong),C.c_uint,C.c_int,C.c_void_p];f.restype=C.c_int;fmt.append(f)
    def original(f,w,u,s):
        out=C.create_string_buffer(96);n=f((C.c_ulong*6)(*w),u,s,out);assert n<=94;return out.raw[:n]
    def want(w,u,s):return expected(w)+f' {u}/{s}'.encode()
    refs=[]
    for label,build in [('once',c_oracle),('many',n_oracle)]:
        q=b/label;q.mkdir();refs.append([build(q,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]])
    rng=random.Random(0x3296);digest=hashlib.sha256();cases=[0,0];bad=negative=0
    for k in (0,1):
        rows=[(0,2048,MAX,v) for v in (0,1,2048,MAX)]+[tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(512)]
        for j,x in enumerate(rows):
            if k==0:
                vals=tuple(average(x[i],e,x[3]) for i,e in enumerate((1884,2014,2037)));assert all(c_ref(c,x+(0,0))[:3]==vals for c in refs[k])
            else:
                x=x+(rng.randrange(M32+1),);rc,vals=n_model(x);assert rc==0 and all(n_ref(c,x)==vals for c in refs[k])
            w=model(vals);assert all(cref(f,vals)==w for f in cs)
            u=(2**32-1) if j%3==0 else rng.randrange(2**32);s=-(2**31) if j%5==0 else rng.randrange(-(2**31),2**31);v=want(w,u,s);scratch=struct.pack('<3QIi',*vals,u,s)+struct.pack('<6QIi',*w,u,s)+b' \0/\0'
            assert all(original(f,w,u,s)==v for f in fmt) and all(call(f,vals,6)==(0,w) and native(g,x,u,s,skew=j%8)==(len(v),v,scratch) for f,g in zip(fields,fs));cases[k]+=1;negative+=int(s<0);digest.update(scratch+v+b'\n')
        x=(0,)* (4+k);isz=40+8*k
        for il,sl,ol in ((isz-1,92,95),(isz+1,92,95),(isz,91,95),(isz,93,95),(isz,92,94),(isz,92,96)):
            assert all(native(f,x,0,0,il,sl,ol)==(ERR,None,None) for f in fs);bad+=1
    assert all(native(f,(0,0,0,0,M32+1),0,0)==(ERR,None,None) for f in fs);bad+=1
    for n,symbol in ((A,'native_'+A),(B,'native_'+B),(RAW,'native_'+RAW)):
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[k][0]) for k in src if k!=n]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    mut=src[N].replace(b'counts0:u64 = const() {"value":32}',b'counts0:u64 = const() {"value":24}',1);assert mut!=src[N];mo=compile_hia(co,mut,b,'mut-lane',sym[N]);mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'));x=(0,0,0,0);w=model(x[:3]);v=want(w,1,-1);scratch=struct.pack('<3QIi',*x[:3],1,-1)+struct.pack('<6QIi',*w,1,-1)+b' \0/\0';assert native(mf,x,1,-1)!=(len(v),v,scratch)
    report=dict(status='PASS',scope='actual native ordinary supplied one or accelerated fixed-point numerical horizon and unsigned/signed display prefix, omitting identity and actual state',comparison_cases=sum(cases),one_step_cases=cases[0],accelerated_cases=cases[1],negative_signed_format_cases=negative,domain_shape_refusals=bad,compiled_wrong_numeric_lane_mutant_detected=True,missing_provider_refusals=3,typed_relocations=3,compiler_sha256=PIN,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,source_format_sha256=sha(FMT),native_cold_objects_identical=True,linked_shared_cold_identical=True,full_upstream_verified=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

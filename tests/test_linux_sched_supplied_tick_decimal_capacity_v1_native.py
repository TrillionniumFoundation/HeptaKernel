#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derived ordinary capacity formula vs exact original decimal append implementations."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct,sys
from pathlib import Path
from test_linux_sched_nice_values_v1_native import ROOT,PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_supplied_cputime_tick_quad_v1_native import independent_line,TICK
NAME='linux_sched_supplied_tick_decimal_capacity_v1'
def model(vals):
    d=list(map(lambda x:len(str(x)),vals));total=len(vals)+sum(d)
    return total,total+max(0,(2 if len(vals)==2 else 3)-d[-1]),max(total+1,total+max(0,(2 if len(vals)==2 else 3)-d[-1]))
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        r=lock[k];assert blob((a.decimal_root/r['path']).read_bytes())==r['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src=(ROOT/'src'/(NAME+'.hepta')).read_bytes();objs=[compile_hia(co,src,b,NAME+'-'+s,{}) for s in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes()
    libs=[linked([o],b,'cap-'+str(i)) for i,o in enumerate(objs)];assert (b/'cap-0.so').read_bytes()==(b/'cap-1.so').read_bytes()
    fs=[getattr(l,'native_'+NAME) for l in libs]
    for f in fs:f.argtypes=[C.c_void_p,C.c_size_t]*2;f.restype=C.c_uint64
    cb=b/'orig';cb.mkdir();sd.cbuild(cb);base=(cb/'original.c').read_bytes()
    s=cb/'display.c';s.write_bytes(base+b'''
void fields(struct seq_file*m,const unsigned long long*v,unsigned int n){
    seq_put_decimal_ull(m," ",v[0]);
    seq_put_decimal_ull(m," ",v[1]);
    if(n==4){
        seq_put_decimal_ll(m," ",v[2]);
        seq_put_decimal_ll(m," ",v[3]);
    }
}
''')
    refs=[]
    for o,san in [('O0',False),('O2',False),('O1',True)]:
        z=cb/('fields-'+o+'.so');run(['gcc','-shared','-fPIC','-fwrapv','-fno-builtin','-fno-strict-aliasing','-'+o,*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),s,'-o',z]);f=C.CDLL(str(z)).fields;f.argtypes=[C.POINTER(sd.State),C.POINTER(C.c_uint64),C.c_uint];f.restype=None;refs.append(f)
    def native(f,raw,il=None,ol=24,skew=0):
        off=19+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*40+b'\x61'*20);i0,o0=bytes(i),bytes(o);n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(o)+off,ol);z=bytes(o)
        assert bytes(i)==i0 and z[:off]==o0[:off] and z[off+24:]==o0[off+24:]
        if n==ERR:assert z==o0;return n,None
        assert n==0;return n,struct.unpack('<3Q',z[off:off+24])
    def original(f,vals,cap):
        off=17;v=(C.c_uint64*len(vals))(*vals);buf=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(buf);state=sd.State(C.addressof(buf)+off,cap,0,0);f(C.byref(state),v,len(vals));z=bytes(buf);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:];return state.count,z[off:off+cap]
    # All 13^2 and 13^4 digit-length combinations, plus boundary values and random cases.
    powers=tuple(10**i for i in range(13));assert powers[-1]<=MAX//TICK
    rng=random.Random(0x7433)
    cases=origcases=guards=exact_equals_cap=extra_signed=0;digest=hashlib.sha256()
    rows=itertools.chain(itertools.product(powers,repeat=2),itertools.product(powers,repeat=4),[(0,0),(MAX//TICK,MAX//TICK),(0,0,0,0),(MAX//TICK,)*4],(tuple(rng.randrange(MAX//TICK+1) for _ in range(2+(j%2)*2)) for j in range(512)))
    for j,vals in enumerate(rows):
        raw=struct.pack('<'+'Q'*len(vals),*vals)+b' \0';want=model(vals);total,exact,non=want;assert all(native(f,raw,skew=j%8)==(0,want) for f in fs);cases+=1
        full=(''.join(' '+str(v) for v in vals)).encode();assert len(full)==total
        for cap in sorted({exact-1,exact,non-1,non}):
            out=[original(f,vals,cap) for f in refs];assert out[0]==out[1]==out[2];count,data=out[0]
            expected=independent_line(vals,cap);assert out[0]==expected
            assert (count==total and data[:total]==full)==(cap>=exact)
            assert (count==total and count<cap and data[:total]==full)==(cap>=non)
            origcases+=1
        exact_equals_cap+=int(exact==total);extra_signed+=int(len(vals)==4 and exact>total)
        digest.update(raw+struct.pack('<3Q',*want))
    for vals in ((0,0),(0,0,0,0)):
        raw=struct.pack('<'+'Q'*len(vals),*vals)+b' \0'
        for r,il,ol in ((raw,None,23),(raw,None,25),(raw,len(raw)-1,24),(raw[:-1]+b'x',None,24),(raw[:-2]+b'x\0',None,24)):
            assert all(native(f,r,il,ol)==(ERR,None) for f in fs);guards+=1
        for j in range(len(vals)):
            v=list(vals);v[j]=MAX//TICK+1;r=struct.pack('<'+'Q'*len(v),*v)+b' \0';assert all(native(f,r)==(ERR,None) for f in fs);guards+=1
    m=src.replace(b'signed_minlast:u64 = const() {"value":3}',b'signed_minlast:u64 = const() {"value":2}',1);assert m!=src;mo=compile_hia(co,m,b,'mut-signed-bound',{});mf=getattr(linked([mo],b,'mut'),'native_'+NAME);mf.argtypes=[C.c_void_p,C.c_size_t]*2;mf.restype=C.c_uint64;raw=struct.pack('<4Q',0,0,0,0)+b' \0';assert native(mf,raw)!=(0,model((0,0,0,0)))
    report=dict(status='PASS',scope='derived ordinary supplied numeric display capacity formula vs exact original seq decimal functions, no actual runtime or process',comparison_cases=cases,original_c_capacity_comparisons=origcases,all_digit_length_combinations=13**2+13**4,exact_capacity_equals_length_cases=exact_equals_cap,signed_extra_capacity_cases=extra_signed,guarded_domain_shape_refusals=guards,compiled_signed_bound_mutant_detected=True,compiler_sha256=PIN,source_sha256=sha(src),native_object_sha256=sha(objs[0].read_bytes()),native_cold_objects_identical=True,linked_shared_cold_identical=True,full_upstream_verified=False,locked_original_decimal_source=True,original_provider_lock_sha256=sha(LOCK.read_bytes()),transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

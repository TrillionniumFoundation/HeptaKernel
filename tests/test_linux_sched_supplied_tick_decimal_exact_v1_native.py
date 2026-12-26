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
from test_linux_sched_supplied_cputime_tick_quad_v1_native import ADJ,TICKS,SRC,source_check,check
from test_linux_sched_supplied_tick_decimal_capacity_v1_native import model
NAME='linux_sched_supplied_tick_decimal_exact_v1';CAP='linux_sched_supplied_tick_decimal_capacity_v1';VIEW='linux_sched_supplied_cputime_tick_views_v2'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);p.add_argument('--times-provider-root',type=Path,required=True)
    for n in ('cputime','pelt','fair','proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        r=lock[k];assert blob((a.decimal_root/r['path']).read_bytes())==r['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    check(a.cputime_original,a.pelt_original,a.fair_original);ext,ts=source_check(a)
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (NAME,CAP,VIEW,ADJ)};src['linux_times_values_v1']=ts
    syms={NAME:{'native_'+CAP:1,'native_linux_sched_supplied_tick_decimal_fields_v1':1},CAP:{},VIEW:{'native_'+ADJ:2,'native_'+TICKS:6,'native_linux_seq_put_decimal_ull_v1':2,'native_linux_seq_put_decimal_ll_v1':2},ADJ:{},'linux_times_values_v1':{}}
    for n,r in lock['modules'].items():
        v=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(v),blob(v))==(r['source_sha256'],r['source_blob']);src[n]=v;syms[n]=r['relocs']
    ids={};objs={}
    for n,v in src.items():
        pair=[compile_hia(co,v,b,n+'-'+t,syms[n]) for t in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(v),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    for n,path in ((CAP,'supplied-tick-decimal-capacity-v1'),(VIEW,'supplied-cputime-tick-views-v2'),(ADJ,'cputime-values-v1')):
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+path+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    assert ids['linux_times_values_v1']['object']==ext['object_sha256']
    libs=[linked([objs[n][i] for n in src],b,'cap-'+str(i)) for i in range(2)];assert (b/'cap-0.so').read_bytes()==(b/'cap-1.so').read_bytes()
    def get(l):
        f=getattr(l,'native_'+NAME);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l) for l in libs]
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
    def native(f,raw,cap,il=None,ol=24,skew=0):
        off=19+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*20);r=C.create_string_buffer(b'\x71'*off+b'\xa5'*40+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,r0,o0=bytes(i),bytes(r),bytes(o)
        n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(r)+off,ol,C.addressof(o)+off,cap);z,x=bytes(r),bytes(o)
        assert bytes(i)==i0 and z[:off]==r0[:off] and z[off+24:]==r0[off+24:] and x[:off]==o0[:off] and x[off+cap:]==o0[off+cap:]
        if n==ERR:assert z==r0 and x==o0;return n,None,None
        assert n in (0,1);return n,struct.unpack('<3Q',z[off:off+24]),x[off:off+cap]
    def original(f,vals,cap):
        off=17;v=(C.c_uint64*len(vals))(*vals);buf=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(buf);state=sd.State(C.addressof(buf)+off,cap,0,0);f(C.byref(state),v,len(vals));z=bytes(buf);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:];return state.count,z[off:off+cap]
    # All 13^2 and 13^4 digit-length combinations, plus boundary values and random cases.
    powers=tuple(10**i for i in range(13));assert powers[-1]<=MAX//TICK
    rng=random.Random(0x7433)
    cases=origcases=guards=exact_equals_cap=extra_signed=insufficient=0;digest=hashlib.sha256()
    rows=itertools.chain(itertools.product(powers,repeat=2),((a,b,b,c) for a,b,c in itertools.product(powers,repeat=3)),[(0,0),(MAX//TICK,MAX//TICK),(0,0,0,0),(MAX//TICK,)*4],(tuple(rng.randrange(MAX//TICK+1) for _ in range(2+(j%2)*2)) for j in range(512)))
    for j,vals in enumerate(rows):
        raw=struct.pack('<'+'Q'*len(vals),*vals)+b' \0';want=model(vals);total,exact,non=want;cases+=1
        full=(''.join(' '+str(v) for v in vals)).encode();assert len(full)==total
        for cap in sorted({exact-1,exact,non-1,non}):
            out=[original(f,vals,cap) for f in refs];assert out[0]==out[1]==out[2];count,data=out[0]
            expected=independent_line(vals,cap);assert out[0]==expected
            assert (count==total and data[:total]==full)==(cap>=exact)
            assert (count==total and count<cap and data[:total]==full)==(cap>=non)
            expect=(0,want,full+b'\x91'*(cap-total)) if cap>=exact else (1,want,b'\x91'*cap)
            assert all(native(f,raw,cap,skew=j%8)==expect for f in fs);insufficient+=int(cap<exact)
            origcases+=1
        exact_equals_cap+=int(exact==total);extra_signed+=int(len(vals)==4 and exact>total)
        digest.update(raw+struct.pack('<3Q',*want))
    for vals in ((0,0),(0,0,0,0)):
        raw=struct.pack('<'+'Q'*len(vals),*vals)+b' \0'
        for r,il,ol in ((raw,None,23),(raw,None,25),(raw,len(raw)-1,24),(raw[:-1]+b'x',None,24),(raw[:-2]+b'x\0',None,24)):
            assert all(native(f,r,88,il,ol)==(ERR,None,None) for f in fs);guards+=1
        for j in range(len(vals)):
            v=list(vals);v[j]=MAX//TICK+1;r=struct.pack('<'+'Q'*len(v),*v)+b' \0';assert all(native(f,r,88)==(ERR,None,None) for f in fs);guards+=1
    for n in (CAP,VIEW):
        import subprocess
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[k][0]) for k in src if k!=n]],capture_output=True);assert z.returncode
    assert all(native(f,struct.pack('<2Q',0,0)+b' \0',65537)==(ERR,None,None) for f in fs);guards+=1
    m2=src[NAME].replace(b'enough:bool = compare.le(exact,cap64)',b'enough:bool = compare.lt(exact,cap64)',1);assert m2!=src[NAME]
    mo2=compile_hia(co,m2,b,'mut-strict',syms[NAME]);mf2=get(linked([mo2,*[objs[n][0] for n in src if n!=NAME]],b,'mut2'))
    raw=struct.pack('<4Q',0,0,0,0)+b' \0';want=model((0,0,0,0));assert native(mf2,raw,want[1])==(1,want,b'\x91'*want[1])
    report=dict(status='PASS',scope='derived ordinary supplied numeric all-or-nothing text convenience adapter, original partial semantics unchanged',comparison_profile_rows=cases,comparison_cases=origcases,insufficient_no_output_write_cases=insufficient,exact_capacity_equals_length_cases=exact_equals_cap,signed_extra_capacity_cases=extra_signed,guarded_domain_shape_refusals=guards,compiled_strict_bound_mutant_detected=True,missing_provider_link_refusals=2,typed_relocations=2,compiler_sha256=PIN,source_sha256=sha(src[NAME]),native_object_sha256=ids[NAME]['object'],provider_identities=ids,native_cold_objects_identical=True,linked_shared_cold_identical=True,full_upstream_verified=False,locked_original_decimal_source=True,original_provider_lock_sha256=sha(LOCK.read_bytes()),transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

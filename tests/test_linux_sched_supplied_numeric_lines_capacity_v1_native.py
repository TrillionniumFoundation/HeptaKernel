#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derived ordinary fixed-width capacity bound, exact original C and linked native renderer."""
import argparse,ctypes as C,hashlib,json,random,struct,sys
from pathlib import Path
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_meminfo_category_summary_v2_native import ROOT,LABELS,LABELS4,LABELS5,LITERALS,LITERALS4,LITERALS5,SUFFIX,check,line_model,line4,line5
N='linux_sched_supplied_numeric_lines_capacity_v1';LINE='linux_sched_meminfo_decimal_lines_v4'
def model(vals):
    n=sum(20+max(8,len(str(v))) for v in vals);return n,n+1
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    check(a);raw=(a.original/'meminfo.c').read_bytes()
    for label in set(LABELS+LABELS4+LABELS5):assert raw.count(b'show_val_kb(m, "'+label+b'"')==1
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,LINE)};syms={N:{},LINE:{'native_linux_seq_put_decimal_ull_width_v1':1,'native_linux_seq_write_values_v1':1}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;syms[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,syms[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-meminfo-category-summary-v2-20261224/receipt.json').read_text());assert ids[LINE]==r['provider_identities'][LINE]
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l,name):
        f=getattr(l,'native_'+name);f.argtypes=[C.c_void_p,C.c_size_t]*2;f.restype=C.c_uint64;return f
    fs=[get(l,N) for l in libs];gs=[get(l,LINE) for l in libs]
    cb=b/'original';cb.mkdir();sd.cbuild(cb);refs=[]
    for i in range(3):
        lib=C.CDLL(str(cb/f'seq{i}.so'));f=lib.seq_put_decimal_ull_width;f.argtypes=[C.POINTER(sd.State),C.c_void_p,C.c_uint64,C.c_uint32];f.restype=None
        g=lib.seq_write;g.argtypes=[C.POINTER(sd.State),C.c_char_p,C.c_size_t];g.restype=C.c_int;refs.append((f,g))
    def orig(f,g,labels,z,cap):
        off=19;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);st=sd.State(C.addressof(b)+off,cap,0,0)
        for label,v in zip(labels,z):
            d=C.create_string_buffer(label+b'\0');f(C.byref(st),C.addressof(d),v,8);g(C.byref(st),SUFFIX,len(SUFFIX))
        x=bytes(b);assert x[:off]==old[:off] and x[off+cap:]==old[off+cap:];return st.count,x[off:off+cap]
    def cap_native(f,raw,il=None,ol=16,skew=0):
        off=19+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*40+b'\x61'*20);i0,o0=bytes(i),bytes(o)
        n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(o)+off,ol);x=bytes(o);assert bytes(i)==i0 and x[:off]==o0[:off] and x[off+16:]==o0[off+16:]
        if n==ERR:assert x==o0;return n,None
        assert n==0;return n,struct.unpack('<2Q',x[off:off+16])
    def render(f,raw,cap):
        off=19;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,o0=bytes(i),bytes(o)
        n=f(C.addressof(i)+off,len(raw),C.addressof(o)+off,cap);x=bytes(o);assert bytes(i)==i0 and x[:off]==o0[:off] and x[off+cap:]==o0[off+cap:];return n,x[off:off+cap]
    rng=random.Random(0x7322);profiles=tests=bad=0;digest=hashlib.sha256();width_slots=set()
    boundary=sorted({0,1,MAX,*[10**i for i in range(1,20)],*[10**i-1 for i in range(1,20)]})
    for labels,literal,reference in ((LABELS4,LITERALS4,line4),(LABELS5,LITERALS5,line5),(LABELS,LITERALS,line_model)):
        n=len(labels);rows=[(0,)*n,(MAX,)*n]+[tuple(v if i==j else 0 for i in range(n)) for j in range(n) for v in boundary]+[tuple(rng.randrange(1<<64) for _ in labels) for _ in range(128)]
        for j,z in enumerate(rows):
            raw=struct.pack('<'+'Q'*n,*z);pair=model(z);assert all(cap_native(f,raw,skew=j%8)==(0,pair) for f in fs);L,M=pair;full=b''.join(l+b' '*max(0,8-len(str(v)))+str(v).encode()+SUFFIX for l,v in zip(labels,z));assert len(full)==L and 28*n<=L<=40*n
            for i,v in enumerate(z):width_slots.add((n,i,max(8,len(str(v)))))
            for cap in (L-1,L,M,M+1):
                want=reference(z,cap);assert all(orig(f,g,labels,z,cap)==want for f,g in refs) and all(render(g,raw+literal,cap)==want for g in gs)
                assert (want[0]==L and want[0]<cap and want[1][:L]==full)==(cap>=M)
                assert (want[0]==L and want[1][:L]==full)==(cap>=M);tests+=1;digest.update(want[1])
            profiles+=1;digest.update(raw+struct.pack('<2Q',*pair))
        raw=struct.pack('<'+'Q'*n,*([0]*n))
        for il,ol in ((len(raw)-1,16),(len(raw)+1,16),(len(raw),15),(len(raw),17)):
            assert all(cap_native(f,raw,il,ol)==(ERR,None) for f in fs);bad+=1
    assert len(width_slots)==13*(4+5+6)
    mut=src[N].replace(b'cap:u64 = int.add.wrap(ot,one)',b'cap:u64 = int.add.wrap(ot,zero)',1);assert mut!=src[N]
    mo=compile_hia(co,mut,b,'mut',{});mf=get(linked([mo],b,'mut'),N);assert cap_native(mf,struct.pack('<4Q',*([0]*4)))!=(0,model((0,)*4))
    report=dict(status='PASS',scope='derived ordinary numeric line capacity bound, original decimal append and exact V4 native renderer, no actual state',comparison_profile_rows=profiles,comparison_cases=tests,all_width_slot_classes=len(width_slots),guarded_domain_shape_refusals=bad,compiled_exact_fill_mutant_detected=True,compiler_sha256=PIN,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,native_cold_objects_identical=True,linked_shared_cold_identical=True,full_upstream_verified=True,original_provider_lock_sha256=sha(LOCK.read_bytes()),transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

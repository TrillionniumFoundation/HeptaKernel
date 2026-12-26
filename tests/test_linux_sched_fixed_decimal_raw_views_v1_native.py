#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three complete actual native supplied numerical fields→render compositions."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_loadavg_decimal_values_v1_native import ROOT,F,D,T,NUM_SRC,NUM_BLOB,DIV_SRC,PIN,MAX,ERR,sha,blob,compile_hia,expected,check as load_check,oracle as load_c,cref as load_cref,model as load_model,cformat,cfmt
from test_linux_sched_decimal_pair_chain_v1_native import P,L,V,prefix,format_uptime,uf
from test_linux_sched_proc_uptime_fields_lp64_v1_native import NAME as U,check as up_check,oracle as up_c,cref as up_cref,model as up_model
from test_linux_sched_psi_decimal_values_v1_native import N as PSI,F as PF,expected as psi_expected,fmt_c,cf
from test_linux_sched_psi_fields_lp64_v1_native import check as psi_check,oracle as psi_c,cref as psi_cref,model as psi_model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_fixed_decimal_raw_views_v1';LRAW='linux_sched_loadavg_raw_decimal_v1';URAW='linux_sched_uptime_raw_decimal_v1';PRAW='linux_sched_psi_raw_decimal_v1'
def native(f,row,isz,ssz,osz,il=None,sl=None,ol=None):
    off=21;raw=struct.pack('<'+'Q'*len(row),*row)
    i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*(ssz+32)+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*(osz+32)+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,isz if il is None else il,C.addressof(w)+off,ssz if sl is None else sl,C.addressof(o)+off,osz if ol is None else ol);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+ssz:]==w0[off+ssz:] and z[:off]==o0[:off]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=osz and z[off+n:]==o0[off+n:];return n,z[off:off+n],x[off:off+ssz]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    for n in ('loadavg','proc','psi','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    load_check(a.loadavg_original);up_check(a);psi_check(a)
    assert b'"%lu.%02lu %lu.%02lu %lu.%02lu %u/%d %d\\n"' in (a.loadavg_original/'proc-loadavg.c').read_bytes()
    assert b'"%lu.%02lu %lu.%02lu\\n"' in (a.proc_original/'uptime.c').read_bytes()
    assert b'"%s avg10=%lu.%02lu avg60=%lu.%02lu avg300=%lu.%02lu total=%llu\\n"' in (a.psi_original/'psi.c').read_bytes()
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();assert (sha(num),blob(num))==(NUM_SRC,NUM_BLOB)
    assert blob((a.decimal_root/'validation/native-linux-num-to-str-v1-20261224/report.json').read_bytes())=='fe29b0d26d739fcb43aedf686360635a487c2eb3'
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,F,L,U,V,PF,PSI,P,D)};src[T]=num;assert sha(src[D])==DIV_SRC
    dec='native_linux_num_to_str_at_v1';sym={N:{'native_'+n:1 for n in (F,L,U,V,PF,PSI)},F:{},L:{'native_'+P:3},U:{'native_'+D:3,'native_linux_div_u64_remainder_scalar_v1':1},V:{'native_'+P:2},PF:{'native_'+D:1},PSI:{'native_'+P:3,dec:1},P:{dec:2},D:{},T:{'native_'+D:2}}
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
    for folder,ns in [('decimal-pair-chain-v1',(F,L,U,V,P,D,T)),('psi-decimal-values-v1',(PF,PSI,P,D,T))]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert all(ids[n]==r['provider_identities'][n] for n in ns)
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l,n):
        f=getattr(l,'native_'+n);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[tuple(get(l,n) for n in (LRAW,URAW,PRAW)) for l in libs]
    refs=[]
    for name,cbuild,fbuild in [('load',load_c,cformat),('up',up_c,format_uptime),('psi',psi_c,fmt_c)]:
        q=b/name;q.mkdir();refs.append(([cbuild(q,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]],[fbuild(q,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]))
    rng=random.Random(0x2955);digest=hashlib.sha256();counts=[0,0,0];bad=0
    rows=[[(v,2048+v,MAX-2047+v) for v in range(2048)],
          [(s,n,v) for s in (0,1,MAX) for n in (0,1,9999999,10000000,999999999) for v in (0,1,999999999,1000000000,MAX)],
          [(0,1,MAX,t) for t in (0,1,999,1000,MAX)]]
    rows[1]+=[(rng.randrange(1<<64),rng.randrange(1000000000),rng.randrange(1<<64)) for _ in range(512)]
    rows[2]+=[tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(512)]
    specs=[(24,48,72,load_model,load_cref,expected,cfmt),(24,32,48,lambda x:up_model(x)[1],up_cref,prefix,uf),(32,56,128,psi_model,psi_cref,psi_expected,cf)]
    for j,(isz,ssz,osz,model,cref,fmt_model,fmt) in enumerate(specs):
        for row in rows[j]:
            w=model(row);want=fmt_model(w);scratch=struct.pack('<'+'Q'*len(w),*w)
            cs,formats=refs[j];assert all(cref(c,row)==w for c in cs) and all(fmt(c,w)==want for c in formats)
            assert all(native(f[j],row,isz,ssz,osz)==(len(want),want,scratch) for f in fs)
            counts[j]+=1;digest.update(scratch+want)
        for il,sl,ol in [(isz-1,ssz,osz),(isz+1,ssz,osz),(isz,ssz-1,osz),(isz,ssz+1,osz),(isz,ssz,osz-1),(isz,ssz,osz+1)]:
            assert all(native(f[j],rows[j][0],isz,ssz,osz,il,sl,ol)==(ERR,None,None) for f in fs);bad+=1
    for invalid in (1000000000,MAX):
        assert all(native(f[1],(0,invalid,0),24,32,48)==(ERR,None,None) for f in fs);bad+=1
    for missing in (F,L,U,V,PF,PSI):
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and missing in z.stderr.decode()
    s=src[N];mut=s.replace(b'{"function":"native_linux_sched_loadavg_fields_lp64_v1"}',b'{"function":"native_linux_sched_proc_uptime_fields_lp64_v1"}',1);assert mut!=s
    mut=mut.replace(b'import native_linux_sched_loadavg_fields_lp64_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n',b'',1)
    symm=dict(sym[N]);del symm['native_'+F];symm['native_'+U]=2
    mo=compile_hia(co,mut,b,'mut-field',symm);ml=linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut-field')
    # Same-size ABI but wrong field-provider scratch contract must be detected before output.
    assert native(get(ml,LRAW),(0,0,0),24,48,72)==(ERR,None,None)
    report=dict(status='PASS',scope='three complete actual native ordinary supplied raw numeric field→decimal paths, no actual proc/clock/PSI or state',comparison_cases=sum(counts),case_counts=dict(zip(('loadavg','uptime','psi'),counts)),invalid_shape_or_domain_refusals=bad,missing_provider_link_refusals=6,compiled_wrong_field_provider_detected=True,typed_relocations=6,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

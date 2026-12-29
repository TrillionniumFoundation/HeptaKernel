#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual complete supplied raw aggregate→tick→decimal line HIA chain in disjoint ordinary views."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_proc_stat_ticks_chain_v1_native import ROOT,NAME as SUM,PROVIDER as TICKS,source_check,stat_oracle,stat_cref,pack,model,tick_oracle,PIN,MAX,ERR,sha,blob
from test_linux_sched_proc_stat_decimal_chain_v1_native import line_model,original_line
from test_linux_sched_stat_tick_line_v1_native import LOCK,LABEL
from test_linux_sched_numeric_line_values_v2_native import N as LINE,TICK_FN
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_stat_raw_line_v1'
def native(f,row,cap,il=328,sl=168,skew=0):
    off=19+skew;ri=struct.pack('<41Q',*row)
    i=C.create_string_buffer(b'\x81'*off+ri+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*200+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,cap);a,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and a[:off]==w0[:off] and a[off+168:]==w0[off+168:] and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert a==w0 and z==o0;return n,None,None
    assert n<=cap;return n,z[off:off+cap],a[off:off+168]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--times-provider-root',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,ts=source_check(a);lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    raw=(a.proc_original/'stat.c').read_bytes();start=raw.index(b'\tseq_put_decimal_ull(p, "cpu  "');end=raw.index(b"\tseq_putc(p, '\\n');",start)+len(b"\tseq_putc(p, '\\n');")
    assert raw[start:end].splitlines()==[f'\tseq_put_decimal_ull(p, "{"cpu  " if i==0 else " "}", nsec_to_clock_t({n}));'.encode() for i,n in enumerate(('user','nice','system','idle','iowait','irq','softirq','steal','guest','guest_nice'))]+[b"\tseq_putc(p, '\\n');"]
    for key in ('receipt','source_lock','oracle_test','append_receipt'):
        e=lock[key];assert blob((a.decimal_root/e['path']).read_bytes())==e['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,SUM,LINE)};src['linux_times_values_v1']=ts
    sym={N:{'native_'+SUM:1,'native_'+TICKS:10,'native_'+TICK_FN:1},SUM:{},LINE:{'native_linux_seq_put_decimal_ull_v1':2,'native_linux_seq_putc_values_v1':1},'linux_times_values_v1':{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    for n,folder in [(SUM,'proc-stat-sum-v1'),(LINE,'numeric-line-values-v2')]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    assert ids['linux_times_values_v1']['object']==ext['object_sha256']
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def fn(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[fn(l) for l in libs]
    cs=[stat_oracle(b,o,c,s) for c in (False,True) for o,s in [('O0',False),('O2',False),('O1',True)]];tcs=[tick_oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    cb=b/'seq-c';cb.mkdir();refs,_,_=sd.cbuild(cb);putcs=[]
    for i in range(3):
        f=C.CDLL(str(cb/f'seq{i}.so')).seq_putc;f.argtypes=[C.POINTER(sd.State),C.c_char];f.restype=None;putcs.append(f)
    rng=random.Random(0x0915);digest=hashlib.sha256();cases=bad=sat=0
    rows=[pack([]),pack([(MAX,)*10]*4),pack([(9999999,)*10]*4),pack([tuple(range(10))])]
    rows += [pack([tuple(rng.randrange(1<<64) for _ in range(10)) for j in range(rng.randrange(5))]) for _ in range(512)]
    for j,row in enumerate(rows):
        rc,v=model(row);assert rc==0;raw,ticks=v[:10],v[10:]
        assert all(stat_cref(c,row)==raw for c in cs) and all(tuple(t(n) for n in raw)==ticks for t in tcs)
        scratch=struct.pack('<20Q',*raw,*ticks)+LABEL;assert len(scratch)==168
        for cap in ((0,1,2,5,7,8,20,40,100,215,216) if j<4 else (216,j%217)):
            want=line_model(ticks,cap);assert all(original_line(cf['ull'],pc,sd.State,ticks,cap)==want for cf,pc in zip(refs,putcs))
            assert all(native(f,row,cap,skew=j%8)==(*want,scratch) for f in fs);cases+=1;sat+=int(want[0]==cap);digest.update(scratch+want[1])
    for row,il,sl,cap in [(pack([],5),328,168,216),(pack([],MAX),328,168,216),(pack([]),327,168,216),(pack([]),329,168,216),(pack([]),328,167,216),(pack([]),328,169,216),(pack([]),328,168,65537)]:
        assert all(native(f,row,cap,il,sl)==(ERR,None,None) for f in fs);bad+=1
    for missing,symbol in [(SUM,'native_'+SUM),('linux_times_values_v1','native_'+TICKS),(LINE,'native_'+TICK_FN)]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    s=src[N];mut=s.replace(b'ta1:usize = const() {"value":88}',b'ta1:usize = const() {"value":96}',1);assert mut!=s
    mo=compile_hia(co,mut,b,'mut-lane',sym[N]);mf=fn(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut-lane'));row=pack([(10000000,)*10]);rc,v=model(row);scratch=struct.pack('<20Q',*v)+LABEL;want=line_model(v[10:],216)
    assert native(mf,row,216)!=(*want,scratch)
    report=dict(status='PASS',scope='actual native ordinary supplied raw numeric sum→unit conversion→decimal line, disjoint checked scratch subviews, no live state',comparison_cases=cases,raw_rows=len(rows),capacity_count_rows=sat,invalid_shape_or_domain_no_write_refusals=bad,missing_provider_link_refusals=3,compiled_wrong_tick_lane_mutant_detected=True,typed_relocations=12,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,decimal_provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

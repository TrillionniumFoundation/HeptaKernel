#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual typed supplied aggregate tick line using checked read-only label subviews."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_proc_stat_ticks_chain_v1_native import ROOT,NAME as SUM,PROVIDER as TICKS,source_check,stat_oracle,stat_cref,pack,model,tick_oracle,PIN,MAX,ERR,sha,blob
from test_linux_sched_proc_stat_decimal_chain_v1_native import line_model,original_line
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
N='linux_sched_stat_tick_line_v1';LOCK=ROOT/'compatibility/native-linux-sched-stat-tick-line-v1-provider-lock.json'
LABEL=b'cpu  \0 \0'
def native(f,values,cap,labels=LABEL,il=88,skew=0):
    off=17+skew;raw=struct.pack('<10Q',*values)+labels
    i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,o0=bytes(i),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(o)+off,cap);z=bytes(o)
    assert bytes(i)==i0 and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert z==o0;return n,None
    assert n<=cap;return n,z[off:off+cap]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--times-provider-root',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,ts=source_check(a);lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    raw=(a.proc_original/'stat.c').read_bytes();start=raw.index(b'\tseq_put_decimal_ull(p, "cpu  "');end=raw.index(b"\tseq_putc(p, '\\n');",start)+len(b"\tseq_putc(p, '\\n');")
    assert raw[start:end].splitlines()==[f'\tseq_put_decimal_ull(p, "{"cpu  " if i==0 else " "}", nsec_to_clock_t({n}));'.encode() for i,n in enumerate(('user','nice','system','idle','iowait','irq','softirq','steal','guest','guest_nice'))]+[b"\tseq_putc(p, '\\n');"]
    for key in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[key];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={N:(ROOT/'src'/(N+'.hepta')).read_bytes(),SUM:(ROOT/'src'/(SUM+'.hepta')).read_bytes(),'linux_times_values_v1':ts}
    sym={N:{'native_linux_seq_put_decimal_ull_v1':2,'native_linux_seq_putc_values_v1':1},SUM:{},'linux_times_values_v1':{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-proc-stat-sum-v1-20261224/receipt.json').read_text());assert ids[SUM]=={'source':r['source_sha256'],'object':r['native_object_sha256']} and ids['linux_times_values_v1']['object']==ext['object_sha256']
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[(export(l,SUM),export(l,TICKS),export(l,N)) for l in libs]
    cs=[stat_oracle(b,o,c,s) for c in (False,True) for o,s in [('O0',False),('O2',False),('O1',True)]];tcs=[tick_oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    cb=b/'seq-c';cb.mkdir();refs,_,_=sd.cbuild(cb);putcs=[]
    for i in range(3):
        f=C.CDLL(str(cb/f'seq{i}.so')).seq_putc;f.argtypes=[C.POINTER(sd.State),C.c_char];f.restype=None;putcs.append(f)
    rng=random.Random(0x745f);digest=hashlib.sha256();direct=chain=saturated=bad=0
    rows=[(MAX,)*10,(0,)*10,tuple(range(10)),tuple(10**i for i in range(10))]
    rows += [tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(64)]
    for j,z in enumerate(rows):
        for cap in (0,1,2,3,4,5,6,7,8,20,40,100,214,215,216):
            want=line_model(z,cap)
            assert all(native(f[2],z,cap,skew=j%8)==want for f in fs)
            assert all(original_line(cf['ull'],pc,sd.State,z,cap)==want for cf,pc in zip(refs,putcs))
            direct+=1;saturated+=int(want[0]==cap);digest.update(want[1])
    for j in range(512):
        raw=pack([tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(rng.randrange(5))]);rc,v=model(raw);assert rc==0;s,ticks=v[:10],v[10:]
        assert all(stat_cref(c,raw)==s for c in cs) and all(tuple(t(n) for n in s)==ticks for t in tcs)
        cap=216 if j%2 else j%217;want=line_model(ticks,cap)
        for f,g,h in fs:
            assert call(f,raw,10)==(0,s) and tuple(call(g,(n,),1)[1][0] for n in s)==ticks and native(h,ticks,cap,skew=j%8)==want
        assert all(original_line(cf['ull'],pc,sd.State,ticks,cap)==want for cf,pc in zip(refs,putcs));chain+=1;saturated+=int(want[0]==cap);digest.update(want[1])
    for i in range(8):
        z=bytearray(LABEL);z[i]^=1
        assert all(native(f[2],(0,)*10,216,bytes(z))==(ERR,None) for f in fs);bad+=1
    for il,cap in ((0,216),(87,216),(89,216),(88,65537)):
        assert all(native(f[2],(0,)*10,cap,il=il)==(ERR,None) for f in fs);bad+=1
    for missing,symbol in [('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ull_v1'),('linux_seq_append_values_v1','native_linux_seq_putc_values_v1')]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    # The final byte is a real typed native shared append call, not an implementation in the host.
    s=src[N];mut=s.replace(b'newline:u64 = const() {"value":10}',b'newline:u64 = const() {"value":11}',1);assert mut!=s
    mo=compile_hia(co,mut,b,'mut',sym[N]);mf=export(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'),N);assert native(mf,(0,)*10,216)!=line_model((0,)*10,216)
    report=dict(status='PASS',scope='actual native typed ordinary supplied aggregate tick line, checked read-only delimiter subviews, no actual proc or CPU',comparison_cases=direct+chain,direct_tick_buffer_cases=direct,raw_projection_chain_cases=chain,capacity_count_rows=saturated,invalid_shape_or_label_refusals=bad,missing_provider_link_refusals=2,compiled_final_char_mutant_detected=True,typed_relocations=3,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,provider_remote_commit=lock['remote_commit'],provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

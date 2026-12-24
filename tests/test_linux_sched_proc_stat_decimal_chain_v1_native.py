#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host-composed copied counters→ticks→ordinary bounded decimal bytes, no live CPU/proc/seq."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_proc_stat_ticks_chain_v1_native import (ROOT,NAME as SUM,PROVIDER as TICKS,source_check,
    stat_oracle,stat_cref,stat_model,pack,model,tick_oracle,PIN,MAX,ERR,sha,blob,run)
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
LOCK=ROOT/'compatibility/native-linux-sched-proc-stat-decimal-chain-v1-provider-lock.json'
SEQ='linux_seq_decimal_values_v1'
def line_model(ticks,cap):
    # Independent bounded original preflight/overflow semantics with pure supplied delimiters.
    b=bytearray(b'\x91'*cap);count=0
    for j,num in enumerate(ticks):
        delimiter=b'cpu  ' if j==0 else b' '
        if count+2>=cap:count=cap;continue
        if count+len(delimiter)>=cap:count=cap;continue
        b[count:count+len(delimiter)]=delimiter;count+=len(delimiter)
        if count+1>=cap:count=cap;continue
        v=str(num).encode()
        if count+len(v)>cap:count=cap;continue
        b[count:count+len(v)]=v;count+=len(v)
    if count<cap:b[count]=10;count+=1
    return count,bytes(b)
def seq_export(lib):
    f=lib.native_linux_seq_put_decimal_ull_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def hline(f,ticks,cap):
    off=19;a=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(a);count=0
    for j,num in enumerate(ticks):
        raw=b'cpu  \0' if j==0 else b' \0';d=C.create_string_buffer(raw);d0=bytes(d)
        count=f(C.addressof(a)+off,cap,C.addressof(d),len(raw),num,count)
        assert count<=cap and bytes(d)==d0
    # The final copied byte is a host sequence operation, not a native seq_putc replacement.
    if count<cap:a[off+count]=b'\n';count+=1
    z=bytes(a);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:]
    return count,z[off:off+cap]
def cline(f,state_type,ticks,cap):
    off=17;a=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(a);s=state_type(C.addressof(a)+off,cap,0,0)
    for j,n in enumerate(ticks):
        d=C.create_string_buffer(b'cpu  \0' if j==0 else b' \0');f(C.byref(s),C.addressof(d),n)
    # exact original C seq_putc is obtained from the same DLL, not reimplemented in the C oracle.
    return a,old,s,off
def original_line(f,putc,state,ticks,cap):
    a,old,s,off=cline(f,state,ticks,cap);putc(C.byref(s),b'\n')
    z=bytes(a);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:]
    return s.count,z[off:off+cap]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--times-provider-root',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,ts=source_check(a);lock=json.loads(LOCK.read_text())
    sr=(a.proc_original/'stat.c').read_bytes()
    # Match the original aggregate call roster and exact separators including two spaces.
    start=sr.index(b'\tseq_put_decimal_ull(p, "cpu  "');end=sr.index(b"\tseq_putc(p, '\\n');",start)+len(b"\tseq_putc(p, '\\n');")
    lines=sr[start:end].splitlines();names=('user','nice','system','idle','iowait','irq','softirq','steal','guest','guest_nice')
    assert lines==[f'\tseq_put_decimal_ull(p, "{"cpu  " if i==0 else " "}", nsec_to_clock_t({n}));'.encode() for i,n in enumerate(names)]+[b"\tseq_putc(p, '\\n');"]
    assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for key in ('receipt','oracle_test','source_lock'):
        r=lock[key];assert blob((a.decimal_root/r['path']).read_bytes())==r['blob']
    # External exact original C extractor and graph provider, pinned by blob before import.
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    sources={SUM:(ROOT/'src'/(SUM+'.hepta')).read_bytes(),'linux_times_values_v1':ts};ids={};objs={}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);sources[n]=z
    for n,s in sources.items():
        syms=lock['modules'].get(n,{}).get('relocs',{})
        pair=[compile_hia(co,s,b,n+'-'+v,syms) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    assert ids['linux_times_values_v1']['object']==ext['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-proc-stat-sum-v1-20261224/receipt.json').read_text());assert ids[SUM]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in sources],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[(export(l,SUM),export(l,TICKS),seq_export(l)) for l in libs]
    cs=[stat_oracle(b,o,c,s) for c in (False,True) for o,s in [('O0',False),('O2',False),('O1',True)]];tcs=[tick_oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    cb=b/'seq-c';cb.mkdir();refs,_,_=sd.cbuild(cb);putcs=[]
    for i in range(3):
        f=C.CDLL(str(cb/f'seq{i}.so')).seq_putc;f.argtypes=[C.POINTER(sd.State),C.c_char];f.restype=None;putcs.append(f)
    rng=random.Random(0x3996);digest=hashlib.sha256();direct=chain=overflow=0
    vectors=[(MAX,)*10,(0,)*10,tuple(range(10)),tuple(10**i for i in range(10))]
    vectors += [tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(128)]
    for z in vectors:
        for cap in (0,1,2,3,4,5,6,7,8,20,40,100,214,215,216):
            want=line_model(z,cap);assert all(hline(f[2],z,cap)==want for f in fs)
            assert all(original_line(cf['ull'],pc,sd.State,z,cap)==want for cf,pc in zip(refs,putcs))
            direct+=1;overflow+=int(want[0]==cap);digest.update(want[1])
    rows=[pack([]),pack([(MAX,)*10]*4)]+[pack([tuple(rng.randrange(1<<64) for _ in range(10)) for j in range(rng.randrange(5))]) for _ in range(1024)]
    for j,row in enumerate(rows):
        rc,v=model(row);assert rc==0;s=v[:10];ticks=v[10:]
        assert all(stat_cref(c,row)==s for c in cs) and all(tuple(t(n) for n in s)==ticks for t in tcs)
        cap=216 if j%2 else j%217;want=line_model(ticks,cap)
        for f,g,h in fs:
            assert call(f,row,10)==(0,s)
            assert tuple(call(g,(n,),1)[1][0] for n in s)==ticks
            assert hline(h,ticks,cap)==want
        assert all(original_line(cf['ull'],pc,sd.State,ticks,cap)==want for cf,pc in zip(refs,putcs));chain+=1;overflow+=int(want[0]==cap);digest.update(want[1])
    for missing,symbol in [('linux_num_to_str_v1','native_linux_num_to_str_at_v1'),('linux_string_cstr_v1','native_linux_strlen_v1'),('linux_div_u64_scalar_v1','native_linux_div_u64_scalar_v1')]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in sources if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    dname='linux_num_to_str_v1';mut=sources[dname].replace(b'b_ascii:u64 = const() {"value":48}',b'b_ascii:u64 = const() {"value":49}',1);assert mut!=sources[dname]
    mo=compile_hia(co,mut,b,'mut-decimal',lock['modules'][dname]['relocs']);mf=seq_export(linked([mo,*[objs[n][0] for n in sources if n!=dname]],b,'mut-decimal'))
    assert hline(mf,(0,)*10,216)!=line_model((0,)*10,216)
    assert hline(fs[0][2],tuple(range(10)),216)!=line_model(tuple(reversed(range(10))),216)
    report=dict(status='PASS',scope='host composition of copied numerical aggregate, ticks, ordinary decimal append sequence only, no actual proc/CPU/seq state',comparison_cases=direct+chain,missing_provider_link_refusals=3,compiled_same_name_decimal_mutant_detected=True,order_negative_detected=True,direct_tick_buffer_cases=direct,raw_sum_tick_buffer_chain_cases=chain,saturated_count_cases=overflow,provider_identities=ids,provider_lock_sha256=sha(LOCK.read_bytes()),decimal_remote_commit=lock['remote_commit'],compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

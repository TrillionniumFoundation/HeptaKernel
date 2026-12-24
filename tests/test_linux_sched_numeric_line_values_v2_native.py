#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native shared supplied numeric line loop; original static labels are data only."""
import argparse,ctypes as C,hashlib,json,random,struct,sys,subprocess
from pathlib import Path
from test_linux_sched_stat_tick_line_v1_native import ROOT,N as OLD,LOCK,native as tick_native
from test_linux_sched_proc_stat_decimal_chain_v1_native import line_model,original_line
from test_linux_sched_supplied_count_decimal_chain_v1_native import line as count_line
from test_linux_sched_proc_softirq_sum_lp64_v1_native import NAME as COUNT,check,model,pack,FIX
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
N='linux_sched_numeric_line_values_v2';TICK_FN='linux_sched_stat_tick_line_v2';COUNT_FN='linux_sched_supplied_count_line_v1'
def count_native(f,values,cap,labels=b'softirq \0 \0',il=99,skew=0):
    off=17+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<11Q',*values)+labels+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,o0=bytes(i),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(o)+off,cap);z=bytes(o);assert bytes(i)==i0 and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert z==o0;return n,None
    assert n<=cap;return n,z[off:off+cap]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    s=(a.original/'stat.c').read_bytes();start=s.index(b'\tseq_put_decimal_ull(p, "softirq "');end=s.index(b"\tseq_putc(p, '\\n');",start)+len(b"\tseq_putc(p, '\\n');");fragment=s[start:end]
    assert fragment==b'\tseq_put_decimal_ull(p, "softirq ", (unsigned long long)sum_softirq);\n\n\tfor (i = 0; i < NR_SOFTIRQS; i++)\n\t\tseq_put_decimal_ull(p, " ", per_softirq_sums[i]);\n\tseq_putc(p, \'\\n\');'
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,OLD,COUNT)}
    sym={N:{'native_linux_seq_put_decimal_ull_v1':2,'native_linux_seq_putc_values_v1':1},OLD:{'native_linux_seq_put_decimal_ull_v1':2,'native_linux_seq_putc_values_v1':1},COUNT:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    for n,folder in [(OLD,'stat-tick-line-v1'),(COUNT,'proc-softirq-sum-v1')]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[tuple(export(l,n) for n in (OLD,TICK_FN,COUNT,COUNT_FN)) for l in libs]
    cb=b/'seq-c';cb.mkdir();refs,_,_=sd.cbuild(cb);putcs=[]
    for i in range(3):
        f=C.CDLL(str(cb/f'seq{i}.so')).seq_putc;f.argtypes=[C.POINTER(sd.State),C.c_char];f.restype=None;putcs.append(f)
    base=(cb/'original.c').read_bytes();source=cb/'count.c';source.write_bytes(base+b'\n'+(FIX/'softirq-enum.h').read_bytes()+b'''
void copied(struct seq_file*p,const uint64_t*in,uint64_t*out) {
 u64 sum_softirq=0;unsigned int per_softirq_sums[NR_SOFTIRQS]={0};unsigned int i;
 for(i=0;i<in[0];i++)for(int j=0;j<NR_SOFTIRQS;j++){
  unsigned int softirq_stat=(unsigned int)in[1+i*NR_SOFTIRQS+j];
'''+(FIX/'accumulate-statements.c').read_bytes()+b'''
 } out[0]=sum_softirq;for(i=0;i<NR_SOFTIRQS;i++)out[1+i]=per_softirq_sums[i];
'''+fragment+b'\n}\n')
    cs=[]
    for o,san in [('O0',False),('O2',False),('O1',True)]:
        so=cb/f'count-{o}.so';run(['gcc','-shared','-fPIC','-fwrapv','-fno-builtin','-fno-strict-aliasing','-'+o,*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),source,'-o',so])
        f=C.CDLL(str(so)).copied;f.argtypes=[C.POINTER(sd.State),C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;cs.append(f)
    def original(f,row,cap):
        off=17;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);state=sd.State(C.addressof(b)+off,cap,0,0);out=(C.c_uint64*11)()
        f(C.byref(state),(C.c_uint64*41)(*row),out);z=bytes(b);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:]
        return tuple(out),(state.count,z[off:off+cap])
    rng=random.Random(0x2015);digest=hashlib.sha256();tc=cc=sat=bad=0
    vals=[(MAX,)*10,(0,)*10,tuple(range(10))]+[tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(64)]
    for i,z in enumerate(vals):
        for cap in (0,1,2,5,7,8,20,40,100,215,216):
            want=line_model(z,cap);assert all(tick_native(f[0],z,cap,skew=i%8)==tick_native(f[1],z,cap,skew=i%8)==want for f in fs)
            assert all(original_line(cf['ull'],pc,sd.State,z,cap)==want for cf,pc in zip(refs,putcs));tc+=1;sat+=int(want[0]==cap);digest.update(want[1])
    rows=[pack([]),pack([((1<<32)-1,)*10]*4),pack([((1<<32)-1,)*10,(1,)*10])]+[pack([tuple(rng.randrange(1<<32) for _ in range(10)) for _ in range(rng.randrange(5))]) for _ in range(256)]
    for j,row in enumerate(rows):
        rc,z=model(row);assert rc==0
        for cap in ((0,1,2,7,8,9,16,64,128,132,140) if j<3 else (j%141,140)):
            want=count_line(z,cap);assert all(original(f,row,cap)==(z,want) for f in cs)
            for _,_,f,g in fs:assert call(f,row,11)==(0,z) and count_native(g,z,cap,skew=j%8)==want
            cc+=1;sat+=int(want[0]==cap);digest.update(want[1])
    for i in range(11):
        l=bytearray(b'softirq \0 \0');l[i]^=1
        assert all(count_native(f[3],(0,)*11,140,bytes(l))==(ERR,None) for f in fs);bad+=1
    for il,cap in ((98,140),(100,140),(99,65537)):
        assert all(count_native(f[3],(0,)*11,cap,il=il)==(ERR,None) for f in fs);bad+=1
    for i in range(8):
        l=bytearray(b'cpu  \0 \0');l[i]^=1;assert all(tick_native(f[1],(0,)*10,216,bytes(l))==(ERR,None) for f in fs);bad+=1
    for missing,symbol in [('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ull_v1'),('linux_seq_append_values_v1','native_linux_seq_putc_values_v1')]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    old=src[N];mut=old.replace(b'newline:u64 = const() {"value":10}',b'newline:u64 = const() {"value":11}',1);assert mut!=old
    mo=compile_hia(co,mut,b,'mut-common',sym[N]);ml=linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut-common')
    assert tick_native(export(ml,TICK_FN),(0,)*10,216)!=line_model((0,)*10,216)
    assert count_native(export(ml,COUNT_FN),(0,)*11,140)!=count_line((0,)*11,140)
    report=dict(status='PASS',scope='shared native ordinary supplied numeric line loop with two validated static label profiles, no actual proc/interrupts/CPU/state',comparison_cases=tc+cc,tick_v1_v2_original_cases=tc,copied_count_original_cases=cc,capacity_count_rows=sat,invalid_literal_or_shape_refusals=bad,shared_loop_typed_relocations=3,compiled_shared_final_char_mutant_detected_both=True,missing_provider_link_refusals=2,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,decimal_provider_remote_commit=lock['remote_commit'],decimal_provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

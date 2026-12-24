#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied ten-category numeric count display, no interrupt or CPU access."""
import argparse,ctypes as C,hashlib,json,random,sys
from pathlib import Path
from test_linux_sched_proc_softirq_sum_lp64_v1_native import ROOT,NAME,check,model,pack,PIN,MAX,M32,sha,blob,run,FIX
from test_linux_sched_proc_stat_decimal_chain_v1_native import LOCK as SEQ_LOCK,seq_export
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
Q=1<<32
def line(values,cap):
    b=bytearray(b'\x91'*cap);count=0
    for j,num in enumerate(values):
        delim=b'softirq ' if j==0 else b' '
        if count+2>=cap:count=cap;continue
        if count+len(delim)>=cap:count=cap;continue
        b[count:count+len(delim)]=delim;count+=len(delim)
        if count+1>=cap:count=cap;continue
        v=str(num).encode()
        if count+len(v)>cap:count=cap;continue
        b[count:count+len(v)]=v;count+=len(v)
    if count<cap:b[count]=10;count+=1
    return count,bytes(b)
def native_line(f,values,cap):
    off=17;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);count=0
    for j,num in enumerate(values):
        d=C.create_string_buffer(b'softirq \0' if j==0 else b' \0');d0=bytes(d);count=f(C.addressof(b)+off,cap,C.addressof(d),len(d0)-1,num,count)
        assert count<=cap and bytes(d)==d0
    if count<cap:b[off+count]=b'\n';count+=1
    z=bytes(b);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:]
    return count,z[off:off+cap]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    s=(a.original/'stat.c').read_bytes();start=s.index(b'\tseq_put_decimal_ull(p, "softirq "');end=s.index(b"\tseq_putc(p, '\\n');",start)+len(b"\tseq_putc(p, '\\n');")
    fragment=s[start:end];assert fragment==b'\tseq_put_decimal_ull(p, "softirq ", (unsigned long long)sum_softirq);\n\n\tfor (i = 0; i < NR_SOFTIRQS; i++)\n\t\tseq_put_decimal_ull(p, " ", per_softirq_sums[i]);\n\tseq_putc(p, \'\\n\');'
    lock=json.loads(SEQ_LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','oracle_test','source_lock'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={NAME:(ROOT/'src'/(NAME+'.hepta')).read_bytes()};symbols={NAME:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;symbols[n]=e['relocs']
    ids={};objs={}
    for n,s in src.items():
        pair=[compile_hia(co,s,b,n+'-'+v,symbols[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-proc-softirq-sum-v1-20261224/receipt.json').read_text());assert ids[NAME]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[(export(l,NAME),seq_export(l)) for l in libs]
    cb=b/'original';cb.mkdir();sd.cbuild(cb);base=(cb/'original.c').read_bytes()
    source=cb/'count.c';source.write_bytes(base+b'\n'+(FIX/'softirq-enum.h').read_bytes()+b'''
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
    rng=random.Random(0x75c3);digest=hashlib.sha256();cases=wraprows=saturated=0;maxwraps=0
    rows=[pack([]),pack([(M32,)*10]*4),pack([(M32,)*10,(1,)*10]),pack([(1,)*10]*4)]
    rows += [pack([tuple(rng.randrange(1<<32) for _ in range(10)) for _ in range(rng.randrange(5))]) for _ in range(512)]
    for i,row in enumerate(rows):
        n=row[0];raw=[sum(row[1+j*10+k] for j in range(n)) for k in range(10)];wraps=sum(v//Q for v in raw)
        rc,z=model(row);assert not rc and z[0]-sum(z[1:])==Q*wraps and 0<=wraps<=10*max(0,n-1);maxwraps=max(maxwraps,wraps)
        caps=(0,1,2,7,8,9,16,64,128,132,140) if i<4 else (i%141,140)
        for cap in caps:
            want=line(z,cap);assert all(original(f,row,cap)==(z,want) for f in cs)
            for f,g in fs:assert call(f,row,11)==(0,z) and native_line(g,z,cap)==want
            cases+=1;wraprows+=int(wraps>0);saturated+=int(want[0]==cap);digest.update(want[1])
    assert maxwraps==30
    report=dict(status='PASS',scope='ordinary supplied ten-category copied numeric count and original decimal line; no real interrupts, CPU, files or state',comparison_cases=cases,raw_rows=len(rows),wrapped_count_identity_comparison_rows=wraprows,max_observed_lane_wrap_count=maxwraps,count_at_capacity_rows=saturated,provider_identities=ids,decimal_remote_commit=lock['remote_commit'],compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete native ordinary supplied count table to decimal line, no live IRQ or CPU."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_proc_softirq_sum_lp64_v1_native import ROOT,NAME,check,model,pack,FIX,M32
from test_linux_sched_numeric_line_values_v2_native import N as LINE
from test_linux_sched_supplied_count_decimal_chain_v1_native import line as count_line
from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_supplied_count_raw_line_v1';LABEL=b'softirq \0 \0'
def native(f,row,cap,il=328,sl=99,skew=0):
    off=17+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<41Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*128+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,cap);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+99:]==w0[off+99:] and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=cap;return n,z[off:off+cap],x[off:off+99]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    s=(a.original/'stat.c').read_bytes();start=s.index(b'\tseq_put_decimal_ull(p, "softirq "');end=s.index(b"\tseq_putc(p, '\\n');",start)+len(b"\tseq_putc(p, '\\n');");fragment=s[start:end]
    assert fragment==b'\tseq_put_decimal_ull(p, "softirq ", (unsigned long long)sum_softirq);\n\n\tfor (i = 0; i < NR_SOFTIRQS; i++)\n\t\tseq_put_decimal_ull(p, " ", per_softirq_sums[i]);\n\tseq_putc(p, \'\\n\');'
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,NAME,LINE)}
    sym={N:{'native_'+NAME:1,'native_linux_sched_supplied_count_line_v1':1},NAME:{},LINE:{'native_linux_seq_put_decimal_ull_v1':2,'native_linux_seq_putc_values_v1':1}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    for n,folder in [(NAME,'proc-softirq-sum-v1'),(LINE,'numeric-line-values-v2')]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def fn(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[fn(l) for l in libs]
    cb=b/'seq-c';cb.mkdir();sd.cbuild(cb);base=(cb/'original.c').read_bytes();source=cb/'count.c'
    source.write_bytes(base+b'\n'+(FIX/'softirq-enum.h').read_bytes()+b'''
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
    rng=random.Random(0x7315);digest=hashlib.sha256();cases=sat=bad=0
    rows=[pack([]),pack([(M32,)*10]*4),pack([(M32,)*10,(1,)*10])]+[pack([tuple(rng.randrange(1<<32) for _ in range(10)) for _ in range(rng.randrange(5))]) for _ in range(256)]
    for j,row in enumerate(rows):
        rc,z=model(row);assert rc==0;scratch=struct.pack('<11Q',*z)+LABEL
        for cap in ((0,1,2,7,8,9,16,64,128,132,140) if j<3 else (j%141,140)):
            want=count_line(z,cap);assert all(original(f,row,cap)==(z,want) for f in cs) and all(native(f,row,cap,skew=j%8)==(*want,scratch) for f in fs)
            cases+=1;sat+=int(want[0]==cap);digest.update(scratch+want[1])
    for row,il,sl,cap in [(pack([],5),328,99,140),(pack([],MAX),328,99,140),(pack([(M32+1,)*10]),328,99,140),(pack([]),327,99,140),(pack([]),329,99,140),(pack([]),328,98,140),(pack([]),328,100,140),(pack([]),328,99,65537)]:
        assert all(native(f,row,cap,il,sl)==(ERR,None,None) for f in fs);bad+=1
    for missing,symbol in [(NAME,'native_'+NAME),(LINE,'native_linux_sched_supplied_count_line_v1')]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    s=src[N];m=s.replace(b'ch115:u8 = const() {"value":115}',b'ch115:u8 = const() {"value":114}',1);assert m!=s;mo=compile_hia(co,m,b,'mut',sym[N]);mf=fn(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'))
    i=C.create_string_buffer(struct.pack('<41Q',*pack([])));w=C.create_string_buffer(99);o=C.create_string_buffer(b'\x91'*140);o0=bytes(o)
    assert mf(C.addressof(i),328,C.addressof(w),99,C.addressof(o),140)==ERR and bytes(o)==o0
    report=dict(status='PASS',scope='complete native ordinary supplied count table to decimal string, disjoint scratch, no actual IRQ/CPU/state',comparison_cases=cases,raw_rows=len(rows),capacity_count_rows=sat,invalid_shape_or_domain_refusals=bad,missing_provider_link_refusals=2,compiled_static_label_mutant_rejected_before_output=True,typed_relocations=2,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,decimal_provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

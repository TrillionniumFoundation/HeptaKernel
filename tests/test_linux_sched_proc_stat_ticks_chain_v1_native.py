#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied proc-stat raw sum→canonical #441 USER_HZ unit numeric ABI chain."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_proc_stat_sum_lp64_v1_native import check as stat_check,oracle as stat_oracle,cref as stat_cref,model as stat_model,pack,ORDER
from test_linux_sched_psi_avgs_lp64_v1_native import FIX as AVG_FIX,LOCK as AVG_LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_proc_stat_sum_lp64_v1';PROVIDER='linux_times_nsec_to_clock_t_v1'
SRC=ROOT/'src'/(NAME+'.hepta');LOCK=ROOT/'compatibility/native-linux-sched-proc-stat-ticks-chain-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_proc_stat_ticks_locked'
R=ROOT/'validation/native-linux-sched-proc-stat-sum-v1-20261224/receipt.json'
TICK=10000000
def model(row):
    rc,s=stat_model(row)
    if rc:return rc,None
    return 0,s+tuple(v//TICK for v in s)
def chain(f,g,row):
    rc,s=call(f,row,10)
    if rc:return rc,None
    v=[]
    for x in s:
        rc,z=call(g,(x,),1);assert rc==0;v.append(z[0])
    return 0,s+tuple(v)
def source_check(a):
    stat_check(a.proc_original)
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        d=p.read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    avg=json.loads(AVG_LOCK.read_text())
    for e in avg['fixtures']:ident(ROOT/e['path'],e)
    if a.time_original:
        files={n:(a.time_original/n).read_bytes() for n in l['originals']}
        for n in files:ident(a.time_original/n,l['originals'][n])
        assert re.search(rb'u64 nsec_to_clock_t\(u64 x\)[\s\S]*?\n\}',files['kernel/time/time.c']).group(0)+b'\n'==(FIX/'nsec-to-clock.c').read_bytes()
        assert b'\n'.join([re.search(rb'#define __USER_HZ[^\n]*',files['include/uapi/asm-generic/param.h']).group(0),
                   re.search(rb'# define USER_HZ[^\n]*',files['include/asm-generic/param.h']).group(0),
                   re.search(rb'#define NSEC_PER_SEC[^\n]*',files['include/vdso/time64.h']).group(0)])+b'\n'==(FIX/'user-hz.h').read_bytes()
        ident(a.math_original/'math64.h',avg['originals']['include/linux/math64.h'])
    ext=l['external_times_provider'];src=(a.times_provider_root/ext['source_path']).read_bytes()
    rec=(a.times_provider_root/ext['receipt_path']).read_bytes();slock=(a.times_provider_root/ext['source_lock_path']).read_bytes()
    assert sha(src)==ext['source_sha256'] and blob(src)==ext['source_blob'] and blob(rec)==ext['receipt_blob'] and blob(slock)==ext['source_lock_blob']
    rr=json.loads(rec);assert rr['status']=='PASS' and rr['native_object']['sha256']==ext['object_sha256'] and rr['compiler_sha256']==PIN
    return ext,src
def tick_oracle(b,opt,san=False):
    label='tick-'+opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;typedef uint32_t u32;
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(FIX/'user-hz.h').read_bytes()+(AVG_FIX/'div-u64.c').read_bytes()+(FIX/'nsec-to-clock.c').read_bytes())
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).nsec_to_clock_t;f.argtypes=[C.c_uint64];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--times-provider-root',type=Path,required=True,help='existing exact #441 checkout with canonical source, receipt and lock')
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();vs=[getattr(a,n+'_original') for n in ('proc','time','math')];assert all(vs) or not any(vs)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;ext,pb=source_check(a)
    src=SRC.read_bytes();r=json.loads(R.read_text());assert r['status']=='PASS' and r['source_sha256']==sha(src)
    ps=[objbuild(compiler,pb,b,'times-'+v) for v in ('a','b')];xs=[objbuild(compiler,src,b,'sum-'+v) for v in ('a','b')]
    assert ps[0].read_bytes()==ps[1].read_bytes() and xs[0].read_bytes()==xs[1].read_bytes()
    assert sha(ps[0].read_bytes())==ext['object_sha256'] and sha(xs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([xs[i],ps[i]],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    missing=linked([xs[0]],b,'missing-times')
    try:getattr(missing,'native_'+PROVIDER);raise AssertionError('missing export accepted')
    except AttributeError:pass
    fs=[(export(l,NAME),export(l,PROVIDER)) for l in libs]
    cs=[stat_oracle(b,opt,core,san) for core in (False,True) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    ts=[tick_oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0xc10c)
    rows=[pack([]),pack([(TICK//2,)*10]*2),pack([(TICK-1,)*10]*4),pack([(MAX,)*10]*4),
          pack([(TICK-1,TICK,TICK+1,MAX-1,MAX,0,1,2,9,10)])]
    rows.extend(pack([tuple((i+1)*TICK-1 for i in range(10))]*n) for n in range(5))
    rows.extend(pack([tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(rng.randrange(5))]) for _ in range(2048))
    rows.extend([pack([],5),pack([],MAX)])
    digest=hashlib.sha256();valid=invalid=order_witness=0
    for row in rows:
        want=model(row)
        if want[0]==0:
            valid+=1;s=want[1][:10];assert all(stat_cref(c,row)==s for c in cs)
            assert all(tuple(t(v) for v in s)==want[1][10:] for t in ts)
            before=tuple(sum(row[1+j*10+k]//TICK for j in range(row[0])) for k in ORDER)
            order_witness+=int(before!=want[1][10:])
        else:invalid+=1
        assert all(chain(f,g,row)==want for f,g in fs)
        # digest raw samples and output separately, preserving invalid case tags
        digest.update(struct.pack('<62Q',*row,want[0],*(want[1] or (0,)*20)))
    corrupt=pb.replace(b'denom0:u64 = const() {"value":10000000}',b'denom0:u64 = const() {"value":9999999}',1)
    mo=objbuild(compiler,corrupt,b,'wrong-times');assert sha(corrupt)!=ext['source_sha256'] and sha(mo.read_bytes())!=ext['object_sha256']
    ml=linked([xs[0],mo],b,'wrong-identity');row=pack([(TICK-1,)*10])
    assert chain(export(ml,NAME),export(ml,PROVIDER),row)!=model(row)
    assert order_witness>0
    report={'status':'PASS','scope':'supplied proc-stat raw numeric sums then canonical #441 USER_HZ 100 scalar buffer unit conversion; host ABI chain only, no actual CPU/clock/process',
      'comparison_cases':len(rows),'valid_original_c_cases':valid,'domain_refusals':invalid,'sum_before_conversion_witness_rows':order_witness,
      'compiled_mutants_detected':['same_name_times_conversion_provider'],'provider_refusals':['missing_times_export','wrong_provider_identity'],
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'provider_identities':{'sum':{'source':sha(src),'object':sha(xs[0].read_bytes())},'times':{'source':sha(pb),'object':sha(ps[0].read_bytes()),'remote_commit':ext['remote_commit'],'remote_blob':ext['source_blob']}},
      'source_lock_sha256':sha(LOCK.read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),'compiler_sha256':PIN,
      'full_upstream_verified':bool(a.proc_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

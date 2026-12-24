#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied statistical sum→average chain with canonical typed math inside V2 objects."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_accumulate_values_lp64_v1_native import checked,model as sum_model,FIX
from test_linux_sched_pelt_average_lp64_v1_native import check,model as avg_model
from test_linux_sched_pelt_accumulate_values_lp64_v2_native import caller as accum_caller,identify
from test_linux_sched_pelt_average_lp64_v2_native import caller as avg_caller
from test_linux_sched_pelt_segments_scalar_v1_native import caller as seg_caller
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
M32=(1<<32)-1
A='linux_sched_pelt_accumulate_values_lp64_v2';V='linux_sched_pelt_average_lp64_v2'
AO='linux_sched_pelt_accumulate_values_lp64_v1';VO='linux_sched_pelt_average_lp64_v1'
D='linux_sched_pelt_decay_scalar_v1';S='linux_sched_pelt_segments_scalar_v1';DIV='linux_div_u64_scalar_v1'
EXT=ROOT/'compatibility/native-linux-sched-psi-avgs-v1-source-lock.json'
def data(name):return (ROOT/'src'/(name+'.hepta')).read_bytes()
def receipt(folder):return ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json'
def model(row):
    rc,s=sum_model(*row[:8])
    if rc:return rc,None
    rc,v=avg_model(row[8],s[1],s[2],s[3],s[4]);assert rc==0
    return 0,s+v
def chain(f,g,row):
    rc,s=call(f,row[:8],5)
    if rc:return rc,None
    rc,v=call(g,(row[8],s[1],s[2],s[3],s[4]),4);assert rc==0
    return 0,s+v
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    h=(FIX/'sched-pelt.h').read_bytes()
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define unlikely(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+h.replace(b'#include <linux/types.h>',b'')+(ROOT/'tests/linux_reference/sched_fair_locked/include-sched-types.h').read_bytes()+
    (FIX/'capacity-shift.h').read_bytes()+(FIX/'sched-avg.h').read_bytes()+(FIX/'mul.c').read_bytes()+(FIX/'decay.c').read_bytes()+
    (FIX/'segments.c').read_bytes()+(FIX/'accumulate.c').read_bytes()+(FIX/'divider.h').read_bytes()+
    (FIX/'div-u64.c').read_bytes()+(FIX/'average.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
 struct sched_avg sa={.period_contrib=(u32)in[1],.load_sum=in[2],.runnable_sum=in[3],.util_sum=(u32)in[4]};
 out[0]=accumulate_sum(in[0],&sa,in[5],in[6],(int)in[7]);
 out[1]=sa.load_sum;out[2]=sa.runnable_sum;out[3]=sa.util_sum;out[4]=sa.period_contrib;
 ___update_load_avg(&sa,in[8]);out[5]=get_pelt_divider(&sa);out[6]=sa.load_avg;out[7]=sa.runnable_avg;out[8]=sa.util_avg;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*9)(*row);o=(C.c_uint64*9)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--pelt-original',type=Path);p.add_argument('--fair-original',type=Path);a=p.parse_args()
    assert bool(a.pelt_original)==bool(a.fair_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.pelt_original,a.fair_original);check(a.pelt_original,a.fair_original)
    ext=json.loads(EXT.read_text())['external_div_provider'];div=data(DIV);dr=(ROOT/ext['receipt_path']).read_bytes()
    assert sha(div)==ext['source_sha256'] and blob(div)==ext['source_blob'] and blob(dr)==ext['receipt_blob']
    sources={x:data(x) for x in (A,V,AO,VO,D,S,DIV)}
    build={A:accum_caller,V:avg_caller,AO:objbuild,VO:objbuild,D:objbuild,S:seg_caller,DIV:objbuild}
    expected={A:'pelt-accumulate-v2',V:'pelt-average-v2',AO:'pelt-accumulate-v1',VO:'pelt-average-v1',D:'pelt-decay-scalar-v1',S:'pelt-segments-scalar-v1'}
    objs={};ids={}
    for n in sources:
        pair=[build[n](compiler,sources[n],b,n+'-'+v) for v in ('a','b')]
        assert pair[0].read_bytes()==pair[1].read_bytes()
        objs[n]=pair
        if n==DIV:
            assert sha(pair[0].read_bytes())==ext['object_sha256']
            ids[n]={'source':sha(div),'object':sha(pair[0].read_bytes()),'remote_commit':ext['commit'],'remote_blob':ext['source_blob']}
        else:ids[n]=identify(sources[n],pair[0],receipt(expected[n]))
    order=(A,V,S,D,DIV,AO,VO)
    libs=[linked([objs[n][i] for n in order],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[(export(v,A),export(v,V)) for v in libs];olds=[(export(v,AO),export(v,VO)) for v in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x6c3)
    rows=[]
    for p in range(1024):
        for delta in (1023-p,1024-p,2017*1024-p,MAX):
            rows.append((delta,p,MAX,MAX-1,M32,1,1,1,(p*1024)&MAX))
            rows.append((delta,p,MAX,MAX-1,M32,0,0,0,MAX))
    rows.extend((rng.randrange(1<<64),rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),
                 rng.randrange(1<<64) or 1,rng.randrange(1<<64),rng.randrange(2),rng.randrange(1<<64)) for _ in range(4096))
    rows.extend([(1,1024,0,0,0,0,0,0,0),(1,0,0,0,M32+1,0,0,0,0),(1,0,0,0,0,0,0,2,0),(1,0,0,0,0,0,1,0,0)])
    digest=hashlib.sha256();valid=invalid=0
    for row in rows:
        want=model(row)
        if want[0]==0:valid+=1;assert all(cref(c,row)==want[1] for c in cs)
        else:invalid+=1
        assert all(chain(f,g,row)==want for f,g in fs+olds)
        digest.update(struct.pack('<19Q',*row,want[0],*(want[1] or (0,)*9)))
    refusals=[]
    for missing in (S,D,DIV):
        objs1=[objs[n][0] for n in order if n!=missing]
        proc=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/('missing-'+missing+'.so')),*map(str,objs1)],capture_output=True)
        assert proc.returncode and missing in proc.stderr.decode();refusals.append('missing_'+missing)
    corrupt=sources[DIV].replace(b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)',1)
    mo=objbuild(compiler,corrupt,b,'wrong-div')
    assert sha(corrupt)!=ext['source_sha256'] and sha(mo.read_bytes())!=ext['object_sha256']
    lib=linked([mo if n==DIV else objs[n][0] for n in order],b,'mutated-chain');rr=(1024,0,0,0,0,1,1,1,1)
    assert chain(export(lib,A),export(lib,V),rr)!=model(rr)
    report={'status':'PASS','scope':'ordinary supplied PELT arithmetic statistical sum→average V2 ABI host chain, actual typed provider links inside candidates; no clock or state',
      'comparison_cases':len(rows),'valid_original_c_cases':valid,'domain_refusals':invalid,'historical_overlap_explicit':True,
      'provider_identities':ids,'provider_refusals':refusals+['wrong_div_provider_identity'],
      'compiled_mutants_detected':['same_name_div_provider'],'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.pelt_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

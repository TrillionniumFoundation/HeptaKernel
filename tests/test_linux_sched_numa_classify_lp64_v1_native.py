#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied numeric NUMA classification only, no CPU or topology access."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_numa_classify_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-numa-classify-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_numa_classify_locked/functions.c'
M32=(1<<32)-1
def model(nr,weight,capacity,util,runnable,pct):
    if nr>M32 or weight>M32 or pct>M32:return ERR,None
    cap100=capacity*100&MAX;up=util*pct&MAX;cp=capacity*pct&MAX;rp=runnable*100&MAX
    if nr>weight and (cap100<up or cp<rp):return 0,(2,)
    if nr<weight or (cap100>up and cp>rp):return 0,(0,)
    return 0,(1,)
def check(orig):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def identity(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    identity(FIX,l['fixture'])
    if orig:
        p=orig/'fair.c';identity(p,l['originals']['kernel/sched/fair.c']);d=p.read_bytes()
        assert re.search(rb'enum numa_type \{[\s\S]*?\n\};',d).group(0)+b'\n\n'+re.search(rb'static inline enum\nnuma_type numa_classify[\s\S]*?\n\}',d).group(0)+b'\n'==FIX.read_bytes()
        fields=re.search(rb'struct numa_stats \{[\s\S]*?\n\};',d).group(0)
        for x in (b'runnable',b'util',b'compute_capacity'):assert re.search(rb'unsigned long\s+'+x+rb';',fields)
        for x in (b'nr_running',b'weight'):assert re.search(rb'unsigned int\s+'+x+rb';',fields)
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
_Static_assert(sizeof(long)==8 && sizeof(int)==4,"LP64 only");
struct numa_stats {unsigned long runnable,util,compute_capacity;unsigned int nr_running,weight;};
'''+FIX.read_bytes()+b'''
unsigned long oracle(const uint64_t *in){
 struct numa_stats ns={.nr_running=(unsigned int)in[0],.weight=(unsigned int)in[1],
    .compute_capacity=in[2],.util=in[3],.runnable=in[4]};
 return numa_classify((unsigned int)in[5],&ns);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64)];f.restype=C.c_uint64;return f
def cref(f,row):return (f((C.c_uint64*6)(*row)),)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'classify'),NAME);rng=random.Random(0x4ca)
    edge=[0,1,100,1024,MAX//100,MAX//100+1,1<<63,MAX]
    rows=[(n,w,cap,u,r,pct) for n,w in [(0,0),(0,1),(1,0),(1,1),(M32,M32)]
          for cap,u,r in [(v,v,v) for v in edge]+[(v,0,MAX) for v in edge]+[(v,MAX,0) for v in edge]
          for pct in (0,1,99,100,101,M32)]
    rows.extend((rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32)) for _ in range(8192))
    counts=[0,0,0];digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs)
        assert call(f,row,1,skew=i%8)==want;counts[want[1][0]]+=1
        digest.update(struct.pack('<7Q',*row,*want[1]))
    assert all(counts)
    bad=[]
    for n in (0,1,5):
        for v in (M32+1,MAX):
            r=[0,0,1,1,1,100];r[n]=v;bad.append(tuple(r))
    for row in bad:assert call(f,row,1)==(ERR,None)
    shapes=0
    for il in (0,1,47,48,49,80):
        for ol in (0,1,7,8,9,24):
            if (il,ol)!=(48,8):assert call(f,rows[0],1,il,ol)==(ERR,None);shapes+=1
    muts={
       'over_or':(b'over_cond:bool = bool.or(cap_low,run_high)',b'over_cond:bool = bool.and(cap_low,run_high)',(1,0,1,2,0,100)),
       'over_strict':(b'crowd:bool = compare.gt(cn,cw)',b'crowd:bool = compare.le(cw,cn)',(0,0,1,2,0,100)),
       'spare_both':(b'both:bool = bool.and(cap_high,run_low)',b'both:bool = bool.or(cap_high,run_low)',(0,0,1,0,2,100)),
       'capacity_percent':(b'cap_pct:u64 = int.mul.wrap(compute,cp)',b'cap_pct:u64 = int.mul.wrap(compute,hundred)',(1,0,1,0,1,1)),
       'width_guard':(b'a:bool = compare.le(nr,max32)',b'a:bool = compare.lt(nr,max32)',(M32,0,0,0,0,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,1)!=model(*row),label;detected.append(label)
    report={'status':'PASS','scope':'pure supplied numeric NUMA classification only, no actual topology or scheduling',
      'comparison_cases':len(rows),'class_counts':counts,'domain_refusals':len(bad),'shape_refusals':shapes,
      'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

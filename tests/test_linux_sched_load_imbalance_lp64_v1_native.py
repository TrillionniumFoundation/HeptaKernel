#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied signed load-imbalance arithmetic only, rejects original C UB."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_load_imbalance_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-load-imbalance-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_load_imbalance_locked';S=1<<63
def signed(x):return x if x<S else x-(1<<64)
def reason(row):
    a,b,oa,ob,sc,dc=map(signed,row)
    x,y,ox,oy=b*sc,a*dc,ob*sc,oa*dc
    if any(not -S<=v<S for v in (x,y,ox,oy)):return 'product',None
    d,od=x-y,ox-oy
    if any(not -S<=v<S for v in (d,od)):return 'difference',None
    if d==-S or od==-S:return 'absolute',None
    return 'valid',(int(abs(d)>abs(od)),)
def model(row):
    detail,out=reason(row);return (0,out) if detail=='valid' else (ERR,None)
def check(a):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    if a.fair_original:
        p=a.fair_original/'fair.c';m=a.math_original/'math.h';ident(p,l['originals']['kernel/sched/fair.c']);ident(m,l['originals']['include/linux/math.h'])
        d=p.read_bytes()
        assert re.search(rb'static bool load_too_imbalanced[\s\S]*?\n\}',d).group(0)+b'\n'==(FIX/'load.c').read_bytes()
        assert re.search(rb'#define abs\(x\)[\s\S]*?\n#define __abs_choose_expr[\s\S]*?\n(?=\n)',m.read_bytes()).group(0)+b'\n'==(FIX/'abs.h').read_bytes()
        fields=re.search(rb'struct numa_stats \{[\s\S]*?\n\};',d).group(0)
        for n in (b'load',b'compute_capacity'):assert re.search(rb'unsigned long\s+'+n+rb';',fields)
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
_Static_assert(sizeof(long)==8,"LP64 only");
struct numa_stats {unsigned long load,compute_capacity;};
struct task_numa_env {struct numa_stats src_stats,dst_stats;};
'''+(FIX/'abs.h').read_bytes()+(FIX/'load.c').read_bytes()+b'''
unsigned long oracle(const uint64_t *in){
 struct task_numa_env env={.src_stats={.load=in[2],.compute_capacity=in[4]},.dst_stats={.load=in[3],.compute_capacity=in[5]}};
 long src,dst;memcpy(&src,&in[0],8);memcpy(&dst,&in[1],8);
 return load_too_imbalanced(src,dst,&env);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64)];f.restype=C.c_uint64;return f
def cref(f,row):return (f((C.c_uint64*6)(*row)),)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--math-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.math_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'imbalance'),NAME);rng=random.Random(0x1ba)
    edge=[0,1,2,S-1,S,S+1,MAX-1,MAX]
    rows=[(a,b,oa,ob,sc,dc) for a,b in [(0,1),(1,0),(S,0),(0,S),(MAX,1),(S-1,MAX)]
       for oa,ob in [(0,0),(1,0),(0,1),(S,1),(MAX,S-1)] for sc in edge for dc in edge]
    rows.extend(tuple(rng.randrange(-1000000000,1000000000)&MAX for _ in range(6)) for _ in range(4096))
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(6)) for _ in range(4096))
    counts={'valid':0,'product':0,'difference':0,'absolute':0};classes=[0,0];digest=hashlib.sha256()
    for i,row in enumerate(rows):
        why,out=reason(row);want=model(row);counts[why]+=1
        if why=='valid':
            assert all(cref(c,row)==out for c in cs);classes[out[0]]+=1
        assert call(f,row,1,skew=i%8)==want,(row,want,call(f,row,1))
        digest.update(struct.pack('<8Q',*row,want[0],0 if out is None else out[0]))
    assert all(counts.values()) and all(classes)
    shapes=0
    for il in (0,1,47,48,49,80):
        for ol in (0,1,7,8,9,24):
            if (il,ol)!=(48,8):assert call(f,rows[0],1,il,ol)==(ERR,None);shapes+=1
    muts={
       'strict':(b'worse:bool = compare.gt(mag,oldmag)',b'worse:bool = compare.le(oldmag,mag)',(0,1,0,1,1,1)),
       'product_guard':(b'branch valid calc(do,src,dst,oldsrc,olddst,srccap,dstcap) invalid()',b'branch valid calc(do,src,dst,oldsrc,olddst,srccap,dstcap) calc(do,src,dst,oldsrc,olddst,srccap,dstcap)',(0,S-1,0,0,2,0)),
       'diff_guard':(b'subfit:bool = compare.lt(relevant,sign)',b'subfit:bool = compare.eq(sign,sign)',(MAX-1,1,0,0,S-1,1)),
       'abs_guard':(b'absfit:bool = compare.ne(r,sign)',b'absfit:bool = compare.eq(sign,sign)',(0,S,0,0,1,0)),
       'old_magnitude':(b'oldmag:u64 = call(od)',b'oldmag:u64 = call(d)',(0,2,0,1,1,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,1)!=model(row),label;detected.append(label)
    report={'status':'PASS','scope':'pure copied signed load-imbalance arithmetic, no topology query/movement or scheduling',
      'comparison_cases':len(rows),'defined_c_cases':counts['valid'],'domain_partition':counts,'result_counts':classes,'shape_refusals':shapes,
      'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

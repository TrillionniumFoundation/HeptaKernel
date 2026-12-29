#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied count-table arithmetic, no actual interrupt or CPU state."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_proc_stat_sum_lp64_v1_native import pack
ROOT=Path(__file__).resolve().parents[1];M32=(1<<32)-1
NAME='linux_sched_proc_softirq_sum_lp64_v1';SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-proc-softirq-sum-v1-source-lock.json';FIX=ROOT/'tests/linux_reference/sched_proc_softirq_sum_locked'
def model(row):
    n=row[0]
    if n>4:return ERR,None
    vals=row[1:1+n*10]
    if any(v>M32 for v in vals):return ERR,None
    return 0,(sum(vals),)+tuple(sum(vals[j*10+i] for j in range(n))&M32 for i in range(10))
def check(orig):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        d=p.read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    if orig:
        p=orig/'stat.c';h=orig/'interrupt.h';ident(p,l['originals']['fs/proc/stat.c']);ident(h,l['originals']['include/linux/interrupt.h'])
        d=p.read_bytes()
        assert re.search(rb'\t\t\tper_softirq_sums\[j\] \+= softirq_stat;\n\t\t\tsum_softirq \+= softirq_stat;',d).group(0)+b'\n'==(FIX/'accumulate-statements.c').read_bytes()
        assert re.search(rb'enum\n\{\n\tHI_SOFTIRQ=0,[\s\S]*?\n\};',h.read_bytes()).group(0)+b'\n'==(FIX/'softirq-enum.h').read_bytes()
        assert re.search(rb'u64 sum_softirq = 0;',d) and re.search(rb'unsigned int per_softirq_sums\[NR_SOFTIRQS\]',d)
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
_Static_assert(sizeof(int)==4,"u32 only");
'''+(FIX/'softirq-enum.h').read_bytes()+b'''
_Static_assert(NR_SOFTIRQS==10,"exact original lane count");
void oracle(const u64 *in,u64 *out){
 u64 sum_softirq=0;unsigned int per_softirq_sums[NR_SOFTIRQS]={0};
 for(u64 i=0;i<in[0];i++)for(int j=0;j<NR_SOFTIRQS;j++){
  unsigned int softirq_stat=(unsigned int)in[1+i*NR_SOFTIRQS+j];
'''+(FIX/'accumulate-statements.c').read_bytes()+b'''
 }
 out[0]=sum_softirq;for(int j=0;j<NR_SOFTIRQS;j++)out[1+j]=per_softirq_sums[j];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*41)(*row);o=(C.c_uint64*11)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    libs=[linked([z],b,'linked-'+str(i)) for i,z in enumerate((x,y))]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[export(v,NAME) for v in libs]
    rows=[pack([]),pack([(M32,)*10]*4),pack([(1,)*10]*4),pack([(M32,)*10,(1,)*10])]
    rows.extend(pack([tuple(1 if i==j else 0 for i in range(10))]*n) for j in range(10) for n in range(5))
    rng=random.Random(0x50f);rows.extend(pack([tuple(rng.randrange(1<<32) for _ in range(10)) for _ in range(rng.randrange(5))]) for _ in range(4096))
    rows.extend([pack([(MAX,)*10]*4,0),pack([(1,)*10,(MAX,)*10],1)])
    bad=[pack([],5),pack([],MAX)]
    for j in (0,1,9,10,19,39):
        vs=[0]*40;vs[j]=M32+1;bad.append(pack([tuple(vs[i:i+10]) for i in range(0,40,10)]))
    digest=hashlib.sha256();wrapped=0
    for i,row in enumerate(rows):
        want=model(row);assert all(cref(c,row)==want[1] for c in cs)
        assert all(call(f,row,11,skew=i%8)==want for f in fs)
        wrapped+=int(any(sum(row[1+j*10+k] for j in range(row[0]))>M32 for k in range(10)))
        digest.update(struct.pack('<52Q',*row,*want[1]))
    for row in bad:assert all(call(f,row,11)==(ERR,None) for f in fs)
    shapes=0
    for il in (0,1,327,328,329,512):
        for ol in (0,1,87,88,89,128):
            if (il,ol)!=(328,88):assert call(fs[0],rows[0],11,il,ol)==(ERR,None);shapes+=1
    muts={
       'u64_total':(b'total:u64 = int.add.wrap(wt,word)',b'total:u64 = int.sub.wrap(wt,word)',pack([(1,)*10])),
       'u32_wrap':(b'narrowed:u64 = bit.and(sum,mask)',b'narrowed:u64 = bit.or(sum,mask)',pack([(0,)*10])),
       'width':(b'width:bool = compare.le(word,max32)',b'width:bool = compare.lt(word,max32)',pack([(M32,)*10])),
       'count':(b'n_ok:bool = compare.le(count,cap)',b'n_ok:bool = compare.lt(count,cap)',pack([(0,)*10]*4))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,11)!=model(row),label;detected.append(label)
    report={'status':'PASS','scope':'ordinary supplied ten-category count statistics only, no actual interrupt, CPU, proc or kernel access',
      'comparison_cases':len(rows),'wrapped_per_lane_rows':wrapped,'domain_refusals':len(bad),'shape_refusals':shapes,
      'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

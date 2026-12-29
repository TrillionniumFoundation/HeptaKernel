#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ten original proc-stat raw numeric sums from supplied rows only."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_proc_stat_sum_lp64_v1';SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-proc-stat-sum-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_proc_stat_sum_locked'
ORDER=(0,1,2,5,6,4,3,7,8,9);FIELDS=('user','nice','system','idle','iowait','irq','softirq','steal','guest','guest_nice')
def model(row):
    n=row[0]
    if n>4:return ERR,None
    return 0,tuple(sum(row[1+j*10+i] for j in range(n))&MAX for i in ORDER)
def pack(rows,n=None):
    rows=list(rows);assert len(rows)<=4 and all(len(r)==10 for r in rows)
    return ((len(rows) if n is None else n),)+tuple(v for r in rows+[(0,)*10]*(4-len(rows)) for v in r)
def check(orig):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    if orig:
        p=orig/'stat.c';h=orig/'kernel_stat.h';ident(p,l['originals']['fs/proc/stat.c']);ident(h,l['originals']['include/linux/kernel_stat.h'])
        d=p.read_bytes()
        assert re.search(rb'\t\tuser\s*\+= cpustat\[CPUTIME_USER\];[\s\S]*?\t\tguest_nice\s*\+= cpustat\[CPUTIME_GUEST_NICE\];',d).group(0)+b'\n'==(FIX/'accumulate-statements.c').read_bytes()
        assert re.search(rb'enum cpu_usage_stat \{[\s\S]*?\n\};',h.read_bytes()).group(0)+b'\n'==(FIX/'stat-enum.h').read_bytes()
        assert tuple(re.findall(rb'nsec_to_clock_t\((\w+)\)',d)[:10])==tuple(n.encode() for n in FIELDS)
def oracle(b,opt,core,san=False):
    label=opt+('-core' if core else '-base')+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(FIX/'stat-enum.h').read_bytes()+b'''
void oracle(const u64*in,u64*out){
 u64 user=0,nice=0,system=0,idle=0,iowait=0,irq=0,softirq=0,steal=0,guest=0,guest_nice=0;
 for(u64 i=0;i<in[0];i++){
    const u64 *cpustat=in+1+i*10;
'''+(FIX/'accumulate-statements.c').read_bytes()+b'''
 }
 u64 raw_fields[]={user,nice,system,idle,iowait,irq,softirq,steal,guest,guest_nice};
 for(int i=0;i<10;i++)out[i]=raw_fields[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    if core:flags.append('-DCONFIG_SCHED_CORE')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*41)(*row);o=(C.c_uint64*10)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,opt,core,san) for core in (False,True) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    libs=[linked([z],b,'linked-'+str(i)) for i,z in enumerate((x,y))]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[export(v,NAME) for v in libs]
    rows=[pack([]),pack([(MAX,)*10]*4),pack([(1,)*10]*4)]
    rows.extend(pack([tuple(1 if i==j else 0 for i in range(10))]*n) for j in range(10) for n in range(5))
    rows.extend(pack([tuple((i+1)*1024 for i in range(10))]*n) for n in range(5))
    rng=random.Random(0x57a);rows.extend(pack([tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(rng.randrange(5))]) for _ in range(4096))
    rows.extend([pack([(MAX,)*10]*4,0),pack([(1,)*10,(MAX,)*10],1)])
    digest=hashlib.sha256();wrapped=0
    for i,row in enumerate(rows):
        want=model(row);assert all(cref(c,row)==want[1] for c in cs) and all(call(f,row,10,skew=i%8)==want for f in fs)
        wrapped+=int(any(sum(row[1+j*10+k] for j in range(row[0]))>MAX for k in range(10)))
        digest.update(struct.pack('<51Q',*row,*want[1]))
    bad=[pack([],5),pack([],MAX)]
    for row in bad:assert all(call(f,row,10)==(ERR,None) for f in fs)
    shapes=0
    for il in (0,1,327,328,329,512):
        for ol in (0,1,79,80,81,128):
            if (il,ol)!=(328,80):assert call(fs[0],rows[0],10,il,ol)==(ERR,None);shapes+=1
    muts={
      'idle_index':(b'five_v:u64 = const() {"value":5}',b'five_v:u64 = const() {"value":3}',pack([(0,0,0,1,0,0,0,0,0,0)])),
      'softirq_index':(b'three_v:u64 = const() {"value":3}',b'three_v:u64 = const() {"value":6}',pack([(0,0,0,0,0,0,1,0,0,0)])),
      'sum':(b'sum:u64 = int.add.wrap(cs,value)',b'sum:u64 = int.sub.wrap(cs,value)',pack([(1,)*10])),
      'count_guard':(b'valid:bool = compare.le(n,cap)',b'valid:bool = compare.lt(n,cap)',pack([(0,)*10]*4))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,10)!=model(row),label;detected.append(label)
    report={'status':'PASS','scope':'ordinary supplied ten raw proc-stat numeric sums only, no CPU, proc, process, IRQ or kernel state access',
      'comparison_cases':len(rows),'wrapped_sum_rows':wrapped,'domain_refusals':len(bad),'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'c_enum_profiles':['CONFIG_SCHED_CORE off','CONFIG_SCHED_CORE on'],'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

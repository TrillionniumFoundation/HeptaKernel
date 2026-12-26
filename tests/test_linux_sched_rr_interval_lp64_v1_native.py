#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied Linux fair/RT interval arithmetic; no actual task/scheduler query."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_rr_interval_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-rr-interval-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_rr_interval_locked'
M32=(1<<32)-1
HZ=(100,250,300,1000)
def model(slice,weight,policy,quantum,hz):
    if policy>M32 or quantum>M32 or hz not in HZ:return ERR,None
    return 0,((slice//(1000000000//hz))&M32 if weight else 0,quantum if policy==2 else 0)
def check(a):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def identity(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:identity(ROOT/e['path'],e)
    if not a.fair_original:return
    sources={'kernel/sched/fair.c':a.fair_original/'fair.c','kernel/sched/sched.h':a.fair_original/'sched.h',
      'include/linux/sched.h':a.fair_original/'include-sched.h','kernel/sched/rt.c':a.rt_original/'rt.c',
      'include/uapi/linux/sched.h':a.priority_original/'uapi-sched.h','kernel/Kconfig.hz':a.priority_original/'Kconfig.hz',
      'include/vdso/time64.h':a.lag_original/'vdso-time64.h'}
    for n,p in sources.items():identity(p,l['originals'][n])
    def extract(src,pat):return re.search(pat,sources[src].read_bytes()).group(0)
    f=extract('kernel/sched/fair.c',rb'static unsigned int get_rr_interval_fair[\s\S]*?\n\}')+b'\n\n'+extract('kernel/sched/rt.c',rb'static unsigned int get_rr_interval_rt[\s\S]*?\n\}')+b'\n'
    h=b'\n'.join([extract('include/vdso/time64.h',rb'#define NSEC_PER_SEC[^\n]*'),extract('include/uapi/linux/sched.h',rb'#define SCHED_RR[^\n]*'),extract('kernel/sched/sched.h',rb'#define NS_TO_JIFFIES[^\n]*')])+b'\n'
    assert f==(FIX/'functions.c').read_bytes() and h==(FIX/'macros.h').read_bytes()
    for n in HZ:assert ('config HZ_'+str(n)).encode() in sources['kernel/Kconfig.hz'].read_bytes()
    typ=sources['include/linux/sched.h'].read_bytes()
    assert re.search(rb'u64\s+slice;',typ) and re.search(rb'unsigned int\s+policy;',typ) and re.search(rb'unsigned long\s+weight;',typ)
    assert re.search(rb'int sched_rr_timeslice\s*=\s*RR_TIMESLICE;',sources['kernel/sched/rt.c'].read_bytes())
def oracle(b,hz,opt,san=False):
    label=f'{hz}-{opt}'+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
_Static_assert(sizeof(long)==8 && sizeof(int)==4,"LP64 only");
struct sched_entity {u64 slice;};struct task_struct {struct sched_entity se;unsigned int policy;};
struct rq {struct {struct {unsigned long weight;} load;} cfs;};
static int sched_rr_timeslice;
'''+(FIX/'macros.h').read_bytes()+(FIX/'functions.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
 struct task_struct p={.se={.slice=in[0]},.policy=(unsigned int)in[2]};
 struct rq rq={.cfs={.load={.weight=in[1]}}};
 uint32_t raw=(uint32_t)in[3];memcpy(&sched_rr_timeslice,&raw,4);
 out[0]=get_rr_interval_fair(&rq,&p);out[1]=get_rr_interval_rt(&rq,&p);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-'+opt,f'-DHZ={hz}','-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*5)(*row);o=(C.c_uint64*2)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('fair','rt','priority','lag'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();v=[getattr(a,n+'_original') for n in ('fair','rt','priority','lag')];assert all(v) or not any(v)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a)
    cs={h:[oracle(b,h,'O0'),oracle(b,h,'O2'),oracle(b,h,'O1',True)] for h in HZ}
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'interval'),NAME);rng=random.Random(0x531)
    rows=[]
    for h in HZ:
        tick=1000000000//h
        edge=[0,1,tick-1,tick,tick+1,2*tick-1,2*tick,MAX,MAX-1,M32*tick,(M32+1)*tick,(M32+1)*tick+1]
        rows.extend((s,w,p,q,h) for s in edge for w in (0,1,MAX) for p in (0,1,2,3,M32) for q in (0,1,1<<31,M32))
        rows.extend((rng.randrange(1<<64),rng.choice((0,1,MAX)),rng.choice((0,2,M32)),rng.randrange(1<<32),h) for _ in range(1024))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs[row[4]])
        assert call(f,row,2,skew=i%8)==want,(row,want,call(f,row,2))
        digest.update(struct.pack('<7Q',*row,*want[1]))
    bad=[(0,0,0,0,h) for h in (0,1,99,101,249,251,299,301,999,1001,MAX)]+[(0,0,M32+1,0,100),(0,0,0,M32+1,100)]
    for row in bad:assert call(f,row,2)==(ERR,None)
    shapes=0
    for il in (0,1,39,40,41,80):
        for ol in (0,1,15,16,17,32):
            if (il,ol)!=(40,16):assert call(f,rows[0],2,il,ol)==(ERR,None);shapes+=1
    muts={
      'idle':(b'idle:bool = compare.eq(weight,zero)',b'idle:bool = compare.le(zero,weight)',(10000000,1,0,0,100)),
      'rr_policy':(b'rr:bool = compare.eq(rp,two)',b'rr:bool = compare.le(rp,two)',(0,0,1,1,100)),
      'u32_fair':(b'fair_result:u64 = bit.and(ticks,mask)',b'fair_result:u64 = bit.or(ticks,mask)',(10000000,1,0,0,100)),
      'tick_floor':(b'nano:u64 = const() {"value":1000000000}',b'nano:u64 = const() {"value":1000000200}',(3333333,1,0,0,300)),
      'policy_width':(b'pok:bool = compare.le(policy,max32)',b'pok:bool = compare.lt(policy,max32)',(0,0,M32,0,100))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,2)!=model(*row);detected.append(label)
    receipt={'status':'PASS','scope':'pure copied fair and RT interval integer conversion, four HZ profiles',
      'comparison_cases':len(rows),'hz_profiles':list(HZ),'domain_refusals':len(bad),'shape_refusals':shapes,
      'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
      'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
      'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

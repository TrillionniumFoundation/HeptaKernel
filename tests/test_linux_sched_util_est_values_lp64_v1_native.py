#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure per-task utilization estimate and independent root accounting projections."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_vruntime_average_values_lp64_v1_native import verify
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
PFIX=ROOT/'tests/linux_reference/sched_pelt_locked'
SRC=ROOT/'src/linux_sched_util_est_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-util-est-v1-source-lock.json'
M32=(1<<32)-1
FLAG=1<<31

def model(feature,est,util,runnable,root):
    if feature>1 or max(est,root)>M32:return ERR,None
    raw=est&(FLAG-1);maxutil=max(raw,util)
    out_est=est;enq=root;deq=root
    if feature:
        enq=(root+raw)&M32;deq=root-min(root,raw)
        if not est&FLAG:
            sample=util&M32
            if est<=sample:out_est=sample
            elif est-sample>=10 and sample+10>=runnable:
                out_est=(((est<<2)-(est-sample))&M32)>>2
            out_est|=FLAG
    return 0,(out_est,raw,maxutil,enq,deq)

def checked(forig,porig):
    verify(forig,porig)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if forig:
        f=(forig/'fair.c').read_bytes();h=(forig/'include-sched.h').read_bytes()
        sigs=[b'static inline unsigned long task_util(',b'static inline unsigned long _task_util_est(',b'static inline unsigned long task_util_est(',b'static inline void util_est_enqueue(',b'static inline void util_est_dequeue(',b'static inline void util_est_update(']
        fs=[f[f.index(sig):f.index(b'\n}',f.index(sig))+2] for sig in sigs]
        body=b'\n\n'.join(fs[:5])+b'\n\n'+re.search(rb'#define UTIL_EST_MARGIN[^\n]*',f).group(0)+b'\n\n'+fs[5]+b'\n'
        assert body==(FIX/'util-est.c').read_bytes()
        macros=b'\n'.join(re.search(expr,h).group(0) for expr in [rb'# define SCHED_CAPACITY_SCALE[^\n]*',rb'#define UTIL_EST_WEIGHT_SHIFT[^\n]*',rb'#define UTIL_AVG_UNCHANGED[^\n]*'])+b'\n'
        assert macros==(FIX/'util-est-macros.h').read_bytes()

def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '')
    path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define max(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a>__b?__a:__b; })
#define min_t(t,a,b) ({t __a=(a);t __b=(b);__a<__b?__a:__b;})
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define sched_feat(x) (enabled)
#define trace_sched_util_est_cfs_tp(x) ((void)(x))
#define trace_sched_util_est_se_tp(x) ((void)(x))
static bool enabled;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+(FIX/'include-sched-types.h').read_bytes()+(PFIX/'capacity-shift.h').read_bytes()+
       (PFIX/'sched-avg.h').read_bytes()+(FIX/'util-est-macros.h').read_bytes()+b'''
struct sched_entity {struct sched_avg avg;};
struct task_struct {struct sched_entity se;};
struct cfs_rq {struct sched_avg avg;};
'''+(FIX/'util-est.c').read_bytes()+b'''
void oracle(u64 feature,u32 est,u64 util,u64 runnable,u32 root,u64 *out) {
    enabled=feature;
    struct task_struct p={.se.avg={.util_est=est,.util_avg=util,.runnable_avg=runnable}};
    struct cfs_rq a={.avg.util_est=root},b={.avg.util_est=root};
    out[1]=_task_util_est(&p);out[2]=task_util_est(&p);
    util_est_enqueue(&a,&p);util_est_dequeue(&b,&p);
    out[3]=a.avg.util_est;out[4]=b.avg.util_est;
    util_est_update(&p.se);out[0]=p.se.avg.util_est;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-sign-compare','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint64,C.c_uint32,C.POINTER(C.c_uint64)]
    f.restype=None;return f

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    f=C.CDLL(str(lib)).native_linux_sched_util_est_values_lp64_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,obj

def cref(f,row):
    out=(C.c_uint64*5)();f(*row,out);return tuple(out)
def call(f,row,il=40,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+96))
    i0,o0=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off] and new[off+40:]==o0[off+40:]
    if rc:assert new==o0;return rc,None
    return rc,struct.unpack('<5Q',new[off:off+40])

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.fair_original,a.pelt_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();f,obj=native(compiler,src,b,'cold-a');_,obj2=native(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    edge=[0,1,9,10,11,1023,1024,1025,FLAG-1,FLAG,FLAG+1,M32-1,M32]
    wide=edge+[M32+1,1<<63,MAX]
    rows=[(feat,est,util,runv,root) for feat in (0,1) for est in edge for util in wide for runv in (0,util,min(util+10,MAX),MAX) for root in edge]
    for est in range(1025):
        for diff in (0,1,9,10,11,100):
            sample=max(0,est-diff)
            for runv in (sample,sample+10,sample+11):
                rows.append((1,est,sample,runv,M32))
    rng=random.Random(0xe57)
    for _ in range(4096):
        rows.append((rng.randrange(2),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32)))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs),(row,want,[cref(c,row) for c in cs])
        assert call(f,row,skew=i%8)==want
        digest.update(struct.pack('<10Q',*row,*want[1]))
    invalid=0
    for feat in (0,1,2,MAX):
        for est in (0,M32,M32+1,MAX):
            for root in (0,M32,M32+1,MAX):
                row=(feat,est,0,0,root)
                if model(*row)[0]:
                    assert call(f,row,skew=invalid%8)==(ERR,None);invalid+=1
    shapes=0
    for row in [(0,0,0,0,0),(1,M32,MAX,MAX,M32)]:
        for il in (0,1,39,40,41,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(40,40):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
       'unchanged_flag':(b'flagmask:u64 = const() {"value":2147483647}',b'flagmask:u64 = const() {"value":2147483646}',(1,1,0,0,0)),
       'ewma_margin':(b'near:bool = compare.lt(diff,margin)',b'near:bool = compare.le(diff,margin)',(1,100,90,90,0)),
       'starvation_margin':(b'starved:bool = compare.lt(with_margin,gr)',b'starved:bool = compare.le(with_margin,gr)',(1,100,50,60,0)),
       'u32_ewma_wrap':(b'wrapped:u64 = bit.and(loss,mask_e)',b'wrapped:u64 = bit.or(loss,mask_e)',(1,100,20,20,0)),
       'dequeue_saturate':(b'take:u64 = call(smaller,uroot,uraw)',b'take:u64 = call(smaller,uraw,uroot)',(1,10,0,0,1)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1
        mut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(mut,row)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 util_est copied task and root scalar accounting',
       'comparison_cases':len(rows),'invalid_domain_refusals':invalid,'shape_refusals':shapes,
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(obj.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

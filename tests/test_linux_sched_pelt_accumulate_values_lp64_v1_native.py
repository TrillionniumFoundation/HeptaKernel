#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure PELT accumulate_sum copy-in/copy-out; exact unsigned widths."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_decay_v1_native import model as decay
from test_linux_sched_pelt_average_lp64_v1_native import check
from test_linux_sched_pelt_segments_v1_native import predict as segment

ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_pelt_locked'
SRC=ROOT/'src/linux_sched_pelt_accumulate_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-accumulate-v1-source-lock.json'
M32=(1<<32)-1

def model(delta,period,oldl,oldr,oldu,load,runnable,running):
    if period>1023 or oldu>M32 or running>1 or (not load and (runnable or running)):
        return ERR,None
    total=(delta+period)&MAX
    periods,remainder=divmod(total,1024)
    contribution=delta&M32
    if periods:
        oldl,oldr,oldu=(decay(x,periods) for x in (oldl,oldr,oldu))
        if load:
            contribution=segment(periods,1024-period,remainder)[1]
    newl=(oldl+load*contribution)&MAX
    newr=(oldr+runnable*contribution*1024)&MAX
    newu=(oldu+running*contribution*1024)&M32
    return 0,(periods&M32,newl,newr,newu,remainder)

def checked(poriginal,foriginal):
    check(poriginal,foriginal)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        b=(ROOT/e['path']).read_bytes();assert (len(b),sha(b),blob(b))==(e['bytes'],e['sha256'],e['blob'])
    if poriginal:
        p=(poriginal/'pelt.c').read_bytes()
        for expr,path in [(rb'static __always_inline u32\naccumulate_sum[\s\S]*?\n\}','accumulate.c'),
                         (rb'static u32 __accumulate_pelt_segments[\s\S]*?\n\}','segments.c')]:
            assert re.search(expr,p).group(0)+b'\n'==(FIX/path).read_bytes()
    if foriginal:
        h=(foriginal/'include-sched.h').read_bytes()
        assert re.search(rb'# define SCHED_CAPACITY_SHIFT\s+SCHED_FIXEDPOINT_SHIFT',h).group(0)+b'\n'==(FIX/'capacity-shift.h').read_bytes()

def oracle(b,opt):
    source=b/(opt+'.c');h=(FIX/'sched-pelt.h').read_bytes()
    source.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define unlikely(x) (x)
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+h.replace(b'#include <linux/types.h>',b'')+
    (ROOT/'tests/linux_reference/sched_fair_locked/include-sched-types.h').read_bytes()+
    (FIX/'capacity-shift.h').read_bytes()+(FIX/'sched-avg.h').read_bytes()+
    (FIX/'mul.c').read_bytes()+(FIX/'decay.c').read_bytes()+(FIX/'segments.c').read_bytes()+(FIX/'accumulate.c').read_bytes()+b'''
void oracle(u64 delta,u32 period,u64 oldl,u64 oldr,u32 oldu,unsigned long load,unsigned long runnable,int running,u64 *out){
    struct sched_avg sa={.period_contrib=period,.load_sum=oldl,.runnable_sum=oldr,.util_sum=oldu};
    out[0]=accumulate_sum(delta,&sa,load,runnable,running);
    out[1]=sa.load_sum;out[2]=sa.runnable_sum;out[3]=sa.util_sum;out[4]=sa.period_contrib;
}
''')
    lib=b/(opt+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',source,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint64,C.c_int,C.POINTER(C.c_uint64)];f.restype=None
    return f

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    f=C.CDLL(str(lib)).native_linux_sched_pelt_accumulate_values_lp64_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj

def cref(f,row):
    out=(C.c_uint64*5)();f(*row,out);return tuple(out)
def call(f,row,il=64,ol=40,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<8Q',*row)+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+96))
    i0,o0=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off] and new[off+40:]==o0[off+40:]
    if rc:assert new==o0;return rc,None
    return rc,struct.unpack('<5Q',new[off:off+40])

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--pelt-original',type=Path);p.add_argument('--fair-original',type=Path)
    a=p.parse_args();assert bool(a.pelt_original)==bool(a.fair_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.pelt_original,a.fair_original)
    cs=[oracle(b,opt) for opt in ('O0','O2')]
    src=SRC.read_bytes();f,obj=native(compiler,src,b,'cold-a');_,obj2=native(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    prev=(ROOT/'src/linux_sched_pelt_segments_v1.hepta').read_bytes()
    assert src[src.index(b'fn segment_decay'):]==prev[prev.index(b'fn segment_decay'):]
    rows=[]
    for period in range(1024):
        ds=(0,1,1023-period,1024-period,1025-period,2016*1024-period,2017*1024-period,
            (((1<<32)*1024)-period)&MAX,(-period)&MAX,MAX)
        for delta in ds:
            for load,runnable,running in [(0,0,0),(1,1,1),(1,0,1),(MAX,MAX,0)]:
                rows.append((delta,period,MAX,MAX-1,M32,load,runnable,running))
    rng=random.Random(0xacc)
    for k in range(8192):
        load=rng.randrange(1<<64) if k%3 else 0
        r=rng.randrange(1<<64) if load else 0;runflag=rng.randrange(2) if load else 0
        rows.append((rng.randrange(1<<64) if k%2 else rng.randrange(1024*2048),
            rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),load,r,runflag))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert want[0]==0
        assert all(cref(c,row)==want[1] for c in cs),(row,want,[cref(c,row) for c in cs])
        assert call(f,row,skew=i%8)==want,(row,want)
        digest.update(struct.pack('<13Q',*row,*want[1]))
    refusals=0
    for period in [0,1023,1024,MAX]:
        for util in [0,M32,M32+1,MAX]:
            for running in [0,1,2,MAX]:
                for load,r in [(0,0),(0,1),(1,0),(1,1)]:
                    row=(1,period,MAX,MAX,util,load,r,running)
                    if model(*row)[0]:
                        assert call(f,row,skew=refusals%8)==(ERR,None);refusals+=1
    shapes=0
    for row in [(0,0,0,0,0,0,0,0),(MAX,1023,MAX,MAX,M32,1,1,1)]:
        for il in [0,1,63,64,65,80]:
            for ol in [0,1,39,40,41,80]:
                if (il,ol)!=(64,40):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
        'period_remainder':(b'mask_period:u64 = const() {"value":1023}',b'mask_period:u64 = const() {"value":1022}',(1,0,0,0,0,1,1,1)),
        'load_decay':(b'dec_l:u64 = call(old_l,bperiods)',b'dec_l:u64 = call(old_r,bperiods)',(1024,0,999,0,0,0,0,0)),
        'run_scale':(b'run_inc:u64 = int.shl.checked(run_product,ten_a)',b'run_inc:u64 = int.add.wrap(run_product,ten_a)',(1,0,0,0,0,1,1,1)),
        'util_wrap':(b'new_util:u64 = bit.and(utilwide,mask_a)',b'new_util:u64 = bit.or(utilwide,mask_a)',(1,0,0,0,M32,1,1,1)),
        'return_period_width':(b'ret_periods:u64 = bit.and(ap,mask_a)',b'ret_periods:u64 = bit.or(ap,mask_a)',(1<<42,0,0,0,0,1,1,1)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1
        mut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(mut,row)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure copied PELT accumulate_sum scalar values (LP64)',
       'comparison_cases':len(rows),'domain_refusals':refusals,'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(obj.read_bytes()),
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.pelt_original),
       'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

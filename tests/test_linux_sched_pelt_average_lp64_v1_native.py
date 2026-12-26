#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure PELT average calculation under explicit reachable divider bounds."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_decay_v1_native import verify
from test_linux_sched_fair_delta_lp64_v1_native import check_source

ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_pelt_locked'
SRC=ROOT/'src/linux_sched_pelt_average_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-average-v1-source-lock.json'
M32=(1<<32)-1
MIN=47742-1024

def model(w,l,r,u,p):
    if u>M32 or p>1023:return ERR,None
    d=MIN+p
    return 0,(d,((w*l)&MAX)//d,r//d,u//d)

def check(poriginal,foriginal):
    verify(poriginal);check_source(foriginal)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if poriginal:
        n=(poriginal/'pelt.h').read_bytes();e=lock['pelt_h']
        assert (len(n),sha(n),blob(n))==(e['bytes'],e['sha256'],e['blob'])
        assert re.search(rb'#define PELT_MIN_DIVIDER[^\n]*\n\nstatic inline u32 get_pelt_divider[\s\S]*?\n\}',n).group(0)+b'\n'==(FIX/'divider.h').read_bytes()
        p=(poriginal/'pelt.c').read_bytes();m=(poriginal/'math64.h').read_bytes()
        assert re.search(rb'static __always_inline void\n___update_load_avg[\s\S]*?\n\}',p).group(0)+b'\n'==(FIX/'average.c').read_bytes()
        d=re.search(rb'static inline u64 div_u64_rem[\s\S]*?\n\}',m).group(0)+b'\n\n'+re.search(rb'static inline u64 div_u64\(u64 dividend[\s\S]*?\n\}',m).group(0)+b'\n'
        assert d==(FIX/'div-u64.c').read_bytes()
    if foriginal:
        t=(foriginal/'include-sched.h').read_bytes()
        assert re.search(rb'struct sched_avg \{[\s\S]*?\} ____cacheline_aligned;',t).group(0)+b'\n'==(FIX/'sched-avg.h').read_bytes()

def oracle(b,opt):
    path=b/(opt+'.c')
    h=(FIX/'sched-pelt.h').read_bytes()
    path.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define WRITE_ONCE(x,v) ((x)=(v))
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+h.replace(b'#include <linux/types.h>',b'')+(FIX/'sched-avg.h').read_bytes()+(FIX/'divider.h').read_bytes()
       +(FIX/'div-u64.c').read_bytes()+(FIX/'average.c').read_bytes()+b'''
void oracle(u64 weight,u64 load,u64 runnable,u32 util,u32 period,u64 *out) {
    struct sched_avg sa={.load_sum=load,.runnable_sum=runnable,.util_sum=util,.period_contrib=period};
    ___update_load_avg(&sa,weight);
    out[0]=get_pelt_divider(&sa);out[1]=sa.load_avg;out[2]=sa.runnable_avg;out[3]=sa.util_avg;
}
''')
    lib=b/(opt+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None
    return f

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    fn=C.CDLL(str(lib)).native_linux_sched_pelt_average_lp64_v1
    fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64
    return fn,obj

def cref(f,row):
    out=(C.c_uint64*4)();f(*row,out);return tuple(out)
def call(f,row,il=40,ol=32,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+96));i0,o0=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off] and new[off+32:]==o0[off+32:]
    if rc:assert new==o0;return rc,None
    return rc,struct.unpack('<4Q',new[off:off+32])

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--pelt-original',type=Path);p.add_argument('--fair-original',type=Path)
    a=p.parse_args();assert bool(a.pelt_original)==bool(a.fair_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original)
    cs=[oracle(b,opt) for opt in ('O0','O2')]
    src=SRC.read_bytes();f,obj=native(compiler,src,b,'cold-a');_,obj2=native(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    prev=(ROOT/'src/linux_sched_fair_delta_lp64_v1.hepta').read_bytes()
    assert src[src.index(b'fn delta_quotient'):]==prev[prev.index(b'fn delta_quotient'):]
    rows=[]
    for period in range(1024):
        d=MIN+period
        rows.extend((w,l,r,u,period) for w,l,r,u in [(0,0,0,0),(1,d-1,d,d+1),(1,d,d+1,d-1),
            (1,d+1,MAX,M32),(MAX,MAX,0,0),(1<<63,2,d-1,d+1),(1,d*1024,d*2048,d*1024),(1024,MAX,MAX,M32)])
    rng=random.Random(0x9a7)
    rows.extend((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1024)) for _ in range(8192))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs)
        assert call(f,row,skew=i%8)==want;digest.update(struct.pack('<9Q',*row,*want[1]))
    widths=0
    for u in [0,M32,M32+1,MAX]:
        for p in [0,1023,1024,M32,MAX]:
            if u>M32 or p>1023:
                assert call(f,(MAX,MAX,MAX,u,p),skew=widths%8)==(ERR,None);widths+=1
    shapes=0
    for row in [(0,0,0,0,0),(MAX,MAX,MAX,M32,1023)]:
        for il in [0,1,39,40,41,64]:
            for ol in [0,1,31,32,33,64]:
                if (il,ol)!=(40,32):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    mutations={
        'divider_min':(b'minimum:u64 = const() {"value":46718}',b'minimum:u64 = const() {"value":46717}',(1,1,1,1,0)),
        'load_wrap':(b'product:u64 = int.mul.wrap(cw,cl)',b'product:u64 = int.add.wrap(cw,cl)',(MAX,MAX,0,0,0)),
        'runnable_source':(b'runavg:u64 = call(cr,divider)',b'runavg:u64 = call(cl,divider)',(0,0,MIN,0,0)),
        'util_source':(b'utilavg:u64 = call(cu,divider)',b'utilavg:u64 = call(cr,divider)',(0,0,0,MIN,0)),
        'period_limit':(b'period_limit:u64 = const() {"value":1023}',b'period_limit:u64 = const() {"value":1022}',(0,0,0,0,1023)),
    }
    detected=[]
    for label,(old,new,row) in mutations.items():
        assert src.count(old)==1
        mut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(mut,row)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 PELT divider and average value calculation',
       'comparison_cases':len(rows),'width_refusals':widths,'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(obj.read_bytes()),
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.pelt_original),
       'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

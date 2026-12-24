#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""LP64 __calc_delta and calc_delta_fair; exact wrap then divide."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR

ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_fair_delta_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-fair-delta-v1-source-lock.json'
NICE=1048576

def model(mode,delta,w,d):
    if not d or mode>1 or (mode==1 and w):
        return ERR,None
    if mode==1:
        if d==NICE:return 0,delta
        w=NICE
    return 0,((delta*w)&MAX)//d

def check_source(original):
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes()
        assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if original:
        for n,e in lock['original'].items():
            d=(original/n).read_bytes()
            assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        fair=(original/'fair.c').read_bytes()
        f=re.search(rb'#else\n(static u64 __calc_delta[\s\S]*?\n\})\n#endif',fair).group(1)+b'\n\n'+re.search(rb'static inline u64 calc_delta_fair[\s\S]*?\n\}',fair).group(0)+b'\n'
        assert f==(FIX/'fair-functions.c').read_bytes()
        sh=(original/'sched.h').read_bytes()
        h=re.search(rb'# define NICE_0_LOAD_SHIFT\s+\(SCHED_FIXEDPOINT_SHIFT \+ SCHED_FIXEDPOINT_SHIFT\)',sh).group(0)+b'\n'+re.search(rb'#define NICE_0_LOAD\s+\(1L << NICE_0_LOAD_SHIFT\)',sh).group(0)+b'\n'
        assert h==(FIX/'sched-macros.h').read_bytes()
        ih=(original/'include-sched.h').read_bytes()
        t=re.search(rb'# define SCHED_FIXEDPOINT_SHIFT\s+10',ih).group(0)+b'\n'+re.search(rb'struct load_weight\s*\{[\s\S]*?\n\};',ih).group(0)+b'\n'
        assert t==(FIX/'include-sched-types.h').read_bytes()

def oracle(b,opt):
    path=b/(opt+'.c')
    path.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+(FIX/'include-sched-types.h').read_bytes()+(FIX/'sched-macros.h').read_bytes()
        +b'struct sched_entity {struct load_weight h_load;};\n'+(FIX/'fair-functions.c').read_bytes()+b'''
uint64_t oracle(uint64_t mode, uint64_t delta, uint64_t weight, uint64_t denom) {
    struct sched_entity se = {.h_load={.weight=denom,.inv_weight=0}};
    return mode ? calc_delta_fair(delta,&se) : __calc_delta(delta,weight,&se.h_load);
}
''')
    lib=b/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64]*4;f.restype=C.c_uint64
    return f

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    f=C.CDLL(str(lib)).native_linux_sched_fair_delta_lp64_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj

def call(f,row,il=32,ol=8,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x4d'*off+struct.pack('<4Q',*row)+b'\x67'*64)
    o=C.create_string_buffer(b'\xaa'*(off+80));i0,o0=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off] and new[off+8:]==o0[off+8:]
    if rc:assert new==o0;return rc,None
    return rc,struct.unpack('<Q',new[off:off+8])[0]

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check_source(a.original)
    c=[oracle(b,opt) for opt in ('O0','O2')]
    src=SRC.read_bytes();f,obj=native(compiler,src,b,'cold-a');_,obj2=native(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    edges=(0,1,2,3,1023,1024,NICE-1,NICE,NICE+1,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<63)-1,1<<63,MAX-1,MAX)
    rows=[(0,delta,w,d) for delta in edges for w in edges for d in edges]
    rows.extend((1,delta,0,d) for delta in edges for d in edges)
    rows.extend((1,delta,w,d) for delta in (0,1,MAX) for w in edges[1:] for d in edges)
    for shift in range(64):
        q=1<<shift
        rows.extend((0,v,1,d) for v in [q-1,q,min(q+1,MAX)] for d in [1,q,MAX])
    rng=random.Random(0xfa17)
    for i in range(8192):
        mode=i%2
        delta=rng.randrange(1<<64);w=rng.randrange(1<<64) if mode==0 else 0
        d=rng.randrange(1<<64) if i%4 else edges[i%len(edges)]
        rows.append((mode,delta,w,d))
    rows.extend((mode,MAX,0,1) for mode in [2,3,1<<63,MAX])
    good=bad=0;digest=hashlib.sha256()
    for k,row in enumerate(rows):
        want=model(*row)
        if want[0]==0:
            good+=1;assert all(g(*row)==want[1] for g in c)
        else:bad+=1
        assert call(f,row,skew=k%8)==want,(row,want)
        digest.update(struct.pack('<5Q',*row,want[0]))
        if want[0]==0:digest.update(struct.pack('<Q',want[1]))
    shapes=0
    for row in [(0,MAX,MAX,1),(1,MAX,0,NICE),(1,0,0,0)]:
        for il in [0,1,31,32,33,64]:
            for ol in [0,1,7,8,9,64]:
                if (il,ol)!=(32,8):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    mutations={
       'wrapped_product':(b'product:u64 = int.mul.wrap(cd,cw)',b'product:u64 = int.add.wrap(cd,cw)',(0,MAX,MAX,1)),
       'quotient_high':(b'top:u64 = const() {"value":63}',b'top:u64 = const() {"value":62}',(0,MAX,1,1)),
       'strict_divisor':(b'fits:bool = compare.le(divisor,upper)',b'fits:bool = compare.lt(divisor,upper)',(0,42,1,42)),
       'normal_bypass':(b'normal:u64 = const() {"value":1048576}',b'normal:u64 = const() {"value":1048575}',(1,MAX,0,NICE)),
    }
    detected=[]
    for label,(old,new,row) in mutations.items():
        assert src.count(old)==1
        fmut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(fmut,row)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'CONFIG_64BIT LP64 user-mode scheduler fair arithmetic',
        'comparison_cases':len(rows),'valid_triple_comparisons':good,'invalid_adapter_refusals':bad,
        'shape_refusals':shapes,'compiled_mutants_detected':detected,'native_cold_objects_identical':True,
        'source_sha256':sha(src),'native_object_sha256':sha(obj.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),
        'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

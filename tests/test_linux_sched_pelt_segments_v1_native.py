#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure PELT segment result; exact original C u32 modulo arithmetic."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_decay_v1_native import verify,model

ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_pelt_locked'
SRC=ROOT/'src/linux_sched_pelt_segments_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-segments-v1-source-lock.json'
M32=(1<<32)-1

def predict(n,a,b):
    if max(a,b)>M32: return ERR,None
    return 0,(model(a,n)+47742-model(47742,n)-1024+b)%2**32

def oracle(b,opt):
    path=b/(opt+'.c')
    h=(FIX/'sched-pelt.h').read_bytes()
    path.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define unlikely(x) (x)
'''+h.replace(b'#include <linux/types.h>',b'')+(FIX/'mul.c').read_bytes()+(FIX/'decay.c').read_bytes()
       +(FIX/'segments.c').read_bytes()+b'\nu32 oracle(u64 n,u32 a,u32 b){return __accumulate_pelt_segments(n,a,b);}\n')
    lib=b/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];f.restype=C.c_uint32
    return f

def native(compiler,source,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    f=C.CDLL(str(lib)).native_linux_sched_pelt_segments_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj

def call(f,n,a,b,il=24,ol=8,skew=0):
    off=16+skew
    inp=C.create_string_buffer(b'\x91'*off+struct.pack('<3Q',n,a,b)+b'\x61'*64)
    out=C.create_string_buffer(b'\xaa'*(off+96));i0,o0=bytes(inp),bytes(out)
    rc=f(C.addressof(inp)+off,il,C.addressof(out)+off,ol)
    o=bytes(out)
    assert bytes(inp)==i0 and o[:off]==o0[:off] and o[off+8:]==o0[off+8:]
    if rc:
        assert o==o0;return rc,None
    return rc,struct.unpack('<Q',o[off:off+8])[0]

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path)
    a=p.parse_args(); b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    verify(a.original)
    lock=json.loads(LOCK.read_text())
    raw=(FIX/'segments.c').read_bytes()
    assert (len(raw),sha(raw),blob(raw))==(lock['bytes'],lock['sha256'],lock['blob'])
    if a.original:
        assert re.search(rb'static u32 __accumulate_pelt_segments[\s\S]*?\n\}',(a.original/'pelt.c').read_bytes()).group(0)+b'\n'==raw
    c=[oracle(b,x) for x in ['O0','O2']]
    src=SRC.read_bytes();f,obj=native(compiler,src,b,'cold-a')
    _,obj2=native(compiler,src,b,'cold-b');assert obj.read_bytes()==obj2.read_bytes()
    # The first and second 32-bit product/shift implementation remains identical
    # to the separately accepted decay candidate apart from block parameter names.
    prev=(ROOT/'src/linux_sched_pelt_decay_v1.hepta').read_bytes()
    assert src[src.index(b'fn decay_factor'):]==prev[prev.index(b'fn decay_factor'):]
    scope=[0,1,2,1023,1024,1025,47742,0x7fffffff,0x80000000,M32-1,M32]
    alln=list(range(2020))+[1<<32,1<<63,MAX]
    rows=[(n,d1,d3) for n in alln for d1 in scope for d3 in (0,1,1023,1024,M32)]
    rng=random.Random(0x5e6c);rows.extend((rng.choice(alln),rng.randrange(1<<32),rng.randrange(1<<32)) for _ in range(4096))
    digest=hashlib.sha256()
    for i,(n,d1,d3) in enumerate(rows):
        want=predict(n,d1,d3);assert want[0]==0
        assert all(g(n,d1,d3)==want[1] for g in c)
        assert call(f,n,d1,d3,skew=i%8)==want
        digest.update(struct.pack('<4Q',n,d1,d3,want[1]))
    widths=0
    for n in (0,1,2016,2017,MAX):
        for x in (M32+1,1<<63,MAX):
            for y in (0,1,M32,x):
                for d1,d3 in [(x,y),(y,x)]:
                    assert call(f,n,d1,d3,skew=widths%8)==(ERR,None)
                    widths+=1
    shapes=0
    for row in [(0,0,0),(32,M32,M32),(MAX,1,1)]:
        for il in (0,1,23,24,25,64):
            for ol in (0,1,7,8,9,64):
                if (il,ol)!=(24,8):
                    assert call(f,*row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    mutations={
       'unit':(b'unit:u64 = const() {"value":1024}',b'unit:u64 = const() {"value":1023}',(0,0,0)),
       'final_u32':(b'result:u64 = bit.and(total,mask32)',b'result:u64 = bit.or(total,mask32)',(1,M32,M32)),
       'first_decay':(b'first:u64 = call(c1,cp)',b'first:u64 = call(maximum,cp)',(0,0,0)),
       'max_decay':(b'max_decay:u64 = call(maximum,cp)',b'max_decay:u64 = call(c1,cp)',(0,0,0)),
    }
    detected=[]
    for label,(old,new,row) in mutations.items():
        assert src.count(old)==1
        mut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(mut,*row)!=predict(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure userspace PELT segment modulo u32 result','comparison_cases':len(rows),
       'shape_refusals':shapes,'width_refusals':widths,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'compiler_sha256':PIN,'native_object_sha256':sha(obj.read_bytes()),
       'source_sha256':sha(src),'source_lock_sha256':sha(LOCK.read_bytes()),'full_upstream_verified':bool(a.original),
       'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

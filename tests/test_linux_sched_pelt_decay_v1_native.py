#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux PELT decay, native userspace vs original C and arbitrary precision model."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha, blob, run, PIN, MAX, ERR

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_pelt_decay_v1.hepta'
FIX=ROOT/'tests/linux_reference/sched_pelt_locked'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-v1-source-lock.json'
COEFF=(0xffffffff,0xfa83b2da,0xf5257d14,0xefe4b99a,0xeac0c6e6,0xe5b906e6,
       0xe0ccdeeb,0xdbfbb796,0xd744fcc9,0xd2a81d91,0xce248c14,0xc9b9bd85,
       0xc5672a10,0xc12c4cc9,0xbd08a39e,0xb8fbaf46,0xb504f333,0xb123f581,
       0xad583ee9,0xa9a15ab4,0xa5fed6a9,0xa2704302,0x9ef5325f,0x9b8d39b9,
       0x9837f050,0x94f4efa8,0x91c3d373,0x8ea4398a,0x8b95c1e3,0x88980e80,
       0x85aac367,0x82cd8698)

def model(v,n):
    if n>2016: return 0
    q,r=divmod(n,32)
    return ((v//(2**q))*COEFF[r])//(2**32)

def verify(original):
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for entry in lock['fixtures']:
        data=(ROOT/entry['path']).read_bytes()
        assert (len(data),sha(data),blob(data))==(entry['bytes'],entry['sha256'],entry['blob'])
    if original:
        for name, entry in lock['original'].items():
            data=(original/name).read_bytes()
            assert (len(data),sha(data),blob(data))==(entry['bytes'],entry['sha256'],entry['blob'])
        for full,expr,excerpt in [('pelt.c',rb'static u64 decay_load[\s\S]*?\n\}', 'decay.c'),
            ('math64.h',rb'static __always_inline u64 mul_u64_u32_shr[\s\S]*?\n\}', 'mul.c')]:
            assert re.search(expr,(original/full).read_bytes()).group(0)+b'\n'==(FIX/excerpt).read_bytes()
        assert (original/'sched-pelt.h').read_bytes()==(FIX/'sched-pelt.h').read_bytes()

def oracle(build,opt):
    source=build/(opt+'.c')
    h=(FIX/'sched-pelt.h').read_bytes()
    assert h.count(b'#include <linux/types.h>')==1
    source.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#define __always_inline inline __attribute__((always_inline))
#define unlikely(x) (x)
'''.replace(b'#define __always_inline',b'#undef __always_inline\n#define __always_inline')
    +h.replace(b'#include <linux/types.h>',b'')+(FIX/'mul.c').read_bytes()+(FIX/'decay.c').read_bytes()
    +b'\nu64 oracle(u64 v,u64 n){return decay_load(v,n);}\n')
    lib=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',source,'-o',lib])
    fn=C.CDLL(str(lib)).oracle
    fn.argtypes=[C.c_uint64,C.c_uint64];fn.restype=C.c_uint64
    return fn

def native(compiler,source,b,label):
    obj=b/(label+'.o')
    obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    header=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in header and 'Advanced Micro Devices X86-64' in header
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    fn=C.CDLL(str(lib)).native_linux_sched_pelt_decay_v1
    fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64
    return fn,obj

def call(fn,v,n,ilen=16,olen=8,skew=0):
    off=32+skew
    i=C.create_string_buffer(b'\x91'*off+struct.pack('<2Q',v,n)+b'\x65'*48)
    o=C.create_string_buffer(b'\xa5'*(off+64))
    i0,o0=bytes(i),bytes(o)
    rc=fn(C.addressof(i)+off,ilen,C.addressof(o)+off,olen)
    changed=bytes(o)
    assert bytes(i)==i0 and changed[:off]==o0[:off] and changed[off+8:]==o0[off+8:]
    if rc:
        assert changed==o0
        return rc,None
    return rc,struct.unpack('<Q',changed[off:off+8])[0]

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True)
    p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    a=p.parse_args(); b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    verify(a.original)
    c=[oracle(b,opt) for opt in ['O0','O2']]
    source=SRC.read_bytes(); f,obj=native(compiler,source,b,'cold-a')
    _,o2=native(compiler,source,b,'cold-b'); assert obj.read_bytes()==o2.read_bytes()
    values=[0,1,2,47742,0xffff,0xfffffffe,0xffffffff,0x100000000,0x100000001,
            0x7fffffffffffffff,0x8000000000000000,MAX-1,MAX]
    rows=[(v,n) for n in range(2020) for v in values]
    rows.extend((v,n) for v in values for n in [1<<32,1<<63,MAX])
    r=random.Random(0x9e117); rows.extend((r.randrange(1<<64),r.randrange(2048) if j%2 else r.randrange(1<<64)) for j in range(4096))
    d=hashlib.sha256()
    for i,(v,n) in enumerate(rows):
        expected=model(v,n)
        assert all(g(v,n)==expected for g in c),(v,n,expected)
        assert call(f,v,n,skew=i%8)==(0,expected)
        d.update(struct.pack('<3Q',v,n,expected))
    shapes=0
    for v,n in [(MAX,0),(1,2016),(1,2017)]:
        for il in [0,1,15,16,17,64]:
            for ol in [0,1,7,8,9,64]:
                if (il,ol)!=(16,8):
                    assert call(f,v,n,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    mutants={
       'coefficient':(b'v0:u64 = const() {"value":4294967295}',b'v0:u64 = const() {"value":4294967294}',(MAX,0)),
       'period':(b'five:u64 = const() {"value":5}',b'five:u64 = const() {"value":4}',(MAX,32)),
       'high_word':(b'prod_hi:u64 = int.mul.wrap(hi,factor)',b'prod_hi:u64 = int.mul.wrap(lo,factor)',(MAX-0xffffffff,0)),
       'cutoff':(b'limit:u64 = const() {"value":2016}',b'limit:u64 = const() {"value":31}',(MAX,32)),
    }
    detected=[]
    for label,(old,new,row) in mutants.items():
        assert source.count(old)==1
        mut,_=native(compiler,source.replace(old,new),b,'mut-'+label)
        assert call(mut,*row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure userspace PELT decay scalar','comparison_cases':len(rows),
       'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'compiler_sha256':PIN,'native_object_sha256':sha(obj.read_bytes()),
       'source_sha256':sha(source),'source_lock_sha256':sha(LOCK.read_bytes()),
       'full_upstream_verified':bool(a.original),'transcript_sha256':d.hexdigest(),
       'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':
    main()

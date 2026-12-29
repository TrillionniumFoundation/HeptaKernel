#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""CONFIG_64BIT load scaling and pure load_weight snapshot transformations."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_fair_delta_lp64_v1_native import check_source

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_load_values_lp64_v1.hepta'
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
LOCK=ROOT/'compatibility/native-linux-sched-load-values-v1-source-lock.json'
M32=(1<<32)-1

def scale(w):
    return ((w*1024)&MAX, max(2,w//1024) if w else 0)
def update(mode,old,inv,operand):
    if mode>2 or inv>M32:return ERR,None
    w=old+operand if mode==0 else old-operand if mode==1 else operand
    return 0,(w&MAX,0)

def checked(original):
    check_source(original)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes()
        assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if original:
        hdr=(original/'sched.h').read_bytes()
        block=re.search(rb'#ifdef CONFIG_64BIT\n# define NICE_0_LOAD_SHIFT[\s\S]*?#else',hdr).group(0)
        assert block.removeprefix(b'#ifdef CONFIG_64BIT\n').removesuffix(b'#else')==(FIX/'scale-macros.h').read_bytes()
        fair=(original/'fair.c').read_bytes()
        funcs=b'\n\n'.join(re.search(rb'static inline void update_load_'+name+rb'[\s\S]*?\n\}',fair).group(0) for name in (b'add',b'sub',b'set'))+b'\n'
        assert funcs==(FIX/'load-update.c').read_bytes()

def oracle(b,opt):
    path=b/(opt+'.c')
    path.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
#define max(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a>__b?__a:__b; })
'''+(FIX/'include-sched-types.h').read_bytes()+(FIX/'scale-macros.h').read_bytes()
        +(FIX/'load-update.c').read_bytes()+b'''
void original_scale(unsigned long w, u64 *out){
    out[0]=scale_load(w);out[1]=scale_load_down(w);
}
void original_update(u64 mode,unsigned long old,u32 inv,unsigned long operand,u64 *out) {
    struct load_weight lw={.weight=old,.inv_weight=inv};
    if(mode==0)update_load_add(&lw,operand);
    else if(mode==1)update_load_sub(&lw,operand);
    else update_load_set(&lw,operand);
    out[0]=lw.weight;out[1]=lw.inv_weight;
}
''')
    lib=b/(opt+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',path,'-o',lib])
    lib=C.CDLL(str(lib));scale_c=lib.original_scale;update_c=lib.original_update
    scale_c.argtypes=[C.c_uint64,C.POINTER(C.c_uint64)];scale_c.restype=None
    update_c.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint64,C.POINTER(C.c_uint64)];update_c.restype=None
    return scale_c,update_c

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    lib=C.CDLL(str(lib));s=lib.native_linux_sched_load_scale_lp64_v1;u=lib.native_linux_sched_load_update_values_lp64_v1
    for f in (s,u):
        f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return (s,u),obj

def call(f,row,il=None,ol=16,skew=0):
    raw=struct.pack('<'+'Q'*len(row),*row)
    if il is None:il=len(raw)
    off=24+skew
    i=C.create_string_buffer(b'\x95'*off+raw+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+96));i0,o0=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off] and new[off+16:]==o0[off+16:]
    if rc:assert new==o0;return rc,None
    return rc,struct.unpack('<2Q',new[off:off+16])

def cref(f,row):
    out=(C.c_uint64*2)();f(*row,out);return tuple(out)

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.original)
    cs=[oracle(b,opt) for opt in ('O0','O2')]
    src=SRC.read_bytes();(s,u),obj=native(compiler,src,b,'cold-a');_,obj2=native(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    rng=random.Random(0x10ad)
    edges=[0,1,2,1023,1024,1025,2047,2048,2049,3071,3072, M32,1<<32,(1<<54)-1,1<<54,(1<<63)-1,1<<63,MAX-1,MAX]
    scale_rows=list(range(4098))+edges+[rng.randrange(1<<64) for _ in range(4096)]
    update_rows=[(mode,old,inv,v) for mode in range(3) for old in edges for inv in [0,1,M32] for v in edges]
    update_rows.extend((i%3,rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64)) for i in range(4096))
    failures=[(mode,old,inv,op) for mode in [0,1,2,3,MAX] for old in (0,MAX) for inv in (0,M32+1,MAX) for op in (0,MAX) if mode>2 or inv>M32]
    digest=hashlib.sha256()
    for i,w in enumerate(scale_rows):
        want=scale(w);assert all(cref(c[0],(w,))==want for c in cs)
        assert call(s,(w,),skew=i%8)==(0,want);digest.update(struct.pack('<3Q',w,*want))
    assert call(s,(1024,))==(0,(1048576,2))
    assert call(s,(1048576,))[1][1]==1024
    for k,row in enumerate(update_rows):
        want=update(*row);assert all(cref(c[1],row)==want[1] for c in cs)
        assert call(u,row,skew=k%8)==want;digest.update(struct.pack('<6Q',*row,*want[1]))
    for k,row in enumerate(failures):assert call(u,row,skew=k%8)==(ERR,None)
    shapes=0
    for f,row in [(s,(0,)),(s,(MAX,)),(u,(0,MAX,1,1)),(u,(1,0,M32,1))]:
        span=len(row)*8
        for il in [0,1,span-1,span,span+1,64]:
            for ol in [0,1,15,16,17,64]:
                if (il,ol)!=(span,16):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
        'scale_shift':(b'ten:u64 = const() {"value":10}',b'ten:u64 = const() {"value":9}',0,(1024,)),
        'scale_minimum':(b'minimum:u64 = const() {"value":2}',b'minimum:u64 = const() {"value":1}',0,(1,)),
        'load_add':(b'plus:u64 = int.add.wrap(ad_w,ad_v)',b'plus:u64 = int.sub.wrap(ad_w,ad_v)',1,(0,MAX,1,1)),
        'load_sub':(b'minus:u64 = int.sub.wrap(su_w,su_v)',b'minus:u64 = int.add.wrap(su_w,su_v)',1,(1,0,1,1)),
        'clear_inverse':(b'call(po,inv_pos,zero_p)',b'call(po,inv_pos,pw)',1,(2,0,1,1)),
    }
    detected=[]
    for label,(old,new,m,row) in muts.items():
        assert src.count(old)==1
        fs,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        want=(0,scale(*row)) if not m else update(*row)
        assert call(fs[m],row)!=want,label;detected.append(label)
    receipt={'status':'PASS','scope':'CONFIG_64BIT load scaling and snapshot value transforms',
       'scale_cases':len(scale_rows),'update_cases':len(update_rows),'invalid_adapter_refusals':len(failures),
       'shape_refusals':shapes,'compiled_mutants_detected':detected,'native_cold_objects_identical':True,
       'source_sha256':sha(src),'native_object_sha256':sha(obj.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
       'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),
       'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

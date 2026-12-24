#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure Linux modular vruntime compare/min/max/deadline/key arithmetic."""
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
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_vruntime_values_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-vruntime-values-v1-source-lock.json'

def model(a,b):
    raw=(a-b)&MAX; signed=raw if raw<1<<63 else raw-(1<<64)
    return raw,int(signed<0),int(signed<=0),int(signed>0),int(signed>=0),a if signed>0 else b,a if signed<0 else b,int(signed<0),raw

def verify(original):
    check_source(original)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if original:
        raw=(original/'fair.c').read_bytes()
        macros=raw[raw.index(b'extern void __BUILD_BUG_vruntime_cmp'):raw.index(b'static inline __maybe_unused u64 max_vruntime')].rstrip()+b'\n'
        assert macros==(FIX/'vruntime-macros.h').read_bytes()
        funcs=[]
        for sig in [b'static inline __maybe_unused u64 max_vruntime',b'static inline __maybe_unused u64 min_vruntime',b'static inline bool entity_before',b'static inline s64 entity_key']:
            start=raw.index(sig);end=raw.index(b'\n}',start)+2;funcs.append(raw[start:end])
        assert b'\n\n'.join(funcs)+b'\n'==(FIX/'vruntime-functions.c').read_bytes()

def oracle(b,opt):
    path=b/(opt+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef int64_t s64;
#define __maybe_unused __attribute__((unused))
struct sched_entity { u64 deadline,vruntime; };
struct cfs_rq { u64 zero_vruntime; };
'''+(FIX/'vruntime-macros.h').read_bytes()+(FIX/'vruntime-functions.c').read_bytes()+b'''
void oracle(u64 a,u64 b,u64 *out) {
    struct sched_entity ea={.deadline=a,.vruntime=a},eb={.deadline=b,.vruntime=b};
    struct cfs_rq rq={.zero_vruntime=b};
    out[0]=(u64)vruntime_op(a,"-",b);
    out[1]=vruntime_cmp(a,"<",b);out[2]=vruntime_cmp(a,"<=",b);
    out[3]=vruntime_cmp(a,">",b);out[4]=vruntime_cmp(a,">=",b);
    out[5]=max_vruntime(b,a);out[6]=min_vruntime(b,a);
    out[7]=entity_before(&ea,&eb);out[8]=(u64)entity_key(&rq,&ea);
}
''')
    lib=b/(opt+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64)];f.restype=None
    return f

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    f=C.CDLL(str(lib)).native_linux_sched_vruntime_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj

def cref(f,row):
    out=(C.c_uint64*9)();f(*row,out);return tuple(out)
def call(f,row,il=16,ol=72,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<2Q',*row)+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+128))
    i0,o0=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off] and new[off+72:]==o0[off+72:]
    if rc:assert new==o0;return rc,None
    return rc,struct.unpack('<9Q',new[off:off+72])

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.original)
    cs=[oracle(b,opt) for opt in ('O0','O2')]
    src=SRC.read_bytes();f,obj=native(compiler,src,b,'cold-a');_,obj2=native(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    edge=[0,1,2,0xffffffff,1<<32,(1<<63)-2,(1<<63)-1,1<<63,(1<<63)+1,(1<<63)+2,MAX-1,MAX]
    rows=[(a,b) for a in edge for b in edge]
    rng=random.Random(0xfeef)
    for k in range(4096):
        va=rng.randrange(1<<64);vb=rng.randrange(1<<64)
        rows.extend([(va,vb),(vb,va),(va,va)])
        diff=rng.choice(edge);rows.extend([(va,(va+diff)&MAX),((va+diff)&MAX,va)])
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want for c in cs)
        assert call(f,row,skew=i%8)==(0,want)
        digest.update(struct.pack('<11Q',*row,*want))
    # Modular comparator is not falsely treated as a globally ordered relation.
    assert model(0,1<<63)[1]==1 and model(1<<63,0)[1]==1
    assert call(f,(0,1<<63))[1][1]==1 and call(f,(1<<63,0))[1][1]==1
    shapes=0
    for row in [(0,0),(MAX,0),(0,1<<63)]:
        for il in (0,1,15,16,17,64):
            for ol in (0,1,71,72,73,96):
                if (il,ol)!=(16,72):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
        'diff_order':(b'diff:u64 = int.sub.wrap(a,b)',b'diff:u64 = int.sub.wrap(b,a)',(1,0)),
        'signed_boundary':(b'neg:bool = compare.le(signed_high,diff)',b'neg:bool = compare.lt(signed_high,diff)',(0,1<<63)),
        'equal_le':(b'le:bool = bool.or(neg,equal)',b'le:bool = bool.and(neg,equal)',(0,0)),
        'max_pick':(b'max:u64 = call(gt,a,b)',b'max:u64 = call(neg,a,b)',(1,0)),
        'min_pick':(b'min:u64 = call(neg,a,b)',b'min:u64 = call(gt,a,b)',(1,0)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1
        mut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure modular vruntime scalar values (no global order assertion)',
       'comparison_cases':len(rows),'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(obj.read_bytes()),
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
       'transcript_sha256':digest.hexdigest(),'exact_half_wrap_both_directions_negative':True,
       'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

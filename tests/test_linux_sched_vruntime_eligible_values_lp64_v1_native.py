#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original LP64 vruntime eligibility comparing signed avg vs exact wide product."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_vruntime_values_v1_native import verify
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_vruntime_eligible_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-vruntime-eligible-v1-source-lock.json'
SMAX=(1<<63)-1
def signed(v):return v if v<1<<63 else v-(1<<64)
def model(avg,load,zero,candidate,flag,cv,cw,shift):
    if load>SMAX or flag>2 or shift>10:return ERR,None
    key=(candidate-zero)&MAX
    if flag==2:
        weight=max(2,cw>>shift) if shift else cw
        if load+weight>SMAX:return ERR,None
        avg=(avg+signed((cv-zero)&MAX)*weight)&MAX
        load+=weight
    return 0,(avg,load,key,int(signed(avg)>=signed(key)*load))

def checked(original):
    verify(original)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if original:
        p=(original/'fair.c').read_bytes()
        w=re.search(rb'static inline unsigned long avg_vruntime_weight[\s\S]*?\n\}',p).group(0)+b'\n'
        assert w==(FIX/'avg-weight.c').read_bytes()
        e=re.search(rb'static int vruntime_eligible[\s\S]*?\n\}',p).group(0)+b'\n\n'+re.search(rb'int entity_eligible\(struct cfs_rq[\s\S]*?\n\}',p).group(0)+b'\n'
        assert e==(FIX/'eligible.c').read_bytes()
        hdr=(original/'sched.h').read_bytes()
        assert re.search(rb's64\s+sum_w_vruntime;',hdr) and re.search(rb'u64\s+sum_weight;',hdr) and re.search(rb'u64\s+zero_vruntime;',hdr)
        assert re.search(rb'unsigned int\s+sum_shift;',hdr)

def oracle(b,opt,wide):
    label=opt+('-wide' if wide else '-fallback')
    path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#define CONFIG_64BIT 1
#define max(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a>__b?__a:__b; })
#define check_mul_overflow(a,b,p) __builtin_mul_overflow(a,b,p)
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(b'#define CONFIG_ARCH_SUPPORTS_INT128 1\n' if wide else b'')+
       (FIX/'include-sched-types.h').read_bytes()+b'''
struct sched_entity { u64 deadline,vruntime; unsigned char on_rq; struct load_weight h_load; };
struct cfs_rq { s64 sum_w_vruntime; u64 sum_weight,zero_vruntime; unsigned int sum_shift; struct sched_entity *curr; };
'''+(FIX/'vruntime-macros.h').read_bytes()+(FIX/'vruntime-functions.c').read_bytes()+
       (FIX/'avg-weight.c').read_bytes()+(FIX/'eligible.c').read_bytes()+b'''
void oracle(u64 avg,u64 load,u64 zero,u64 candidate,u64 flag,u64 cv,u64 cw,u64 shift,u64 *out) {
    struct sched_entity curr={.vruntime=cv,.on_rq=(flag==2),.h_load={.weight=cw}};
    struct sched_entity entity={.vruntime=candidate};
    struct cfs_rq rq={.sum_weight=load,.zero_vruntime=zero,.sum_shift=shift,.curr=flag?&curr:0};
    memcpy(&rq.sum_w_vruntime,&avg,8);
    out[3]=entity_eligible(&rq,&entity);
    out[0]=(u64)rq.sum_w_vruntime;out[1]=load;out[2]=(u64)vruntime_op(candidate,"-",zero);
    if (curr.on_rq && rq.curr) {
        unsigned long w=avg_vruntime_weight(&rq,cw);
        out[0]+=entity_key(&rq,&curr)*w;out[1]+=w;
    }
}
''')
    lib=b/(label+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64]*8+[C.POINTER(C.c_uint64)];f.restype=None;return f

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    f=C.CDLL(str(lib)).native_linux_sched_vruntime_eligible_values_lp64_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,obj

def cref(f,row):
    out=(C.c_uint64*4)();f(*row,out);return tuple(out)
def call(f,row,il=64,ol=32,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<8Q',*row)+b'\x61'*64);o=C.create_string_buffer(b'\xaa'*(off+96))
    i0,o0=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off] and new[off+32:]==o0[off+32:]
    if rc:assert new==o0;return rc,None
    return rc,struct.unpack('<4Q',new[off:off+32])

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.original)
    cs=[oracle(b,opt,wide) for opt in ('O0','O2') for wide in (True,False)]
    src=SRC.read_bytes();f,obj=native(compiler,src,b,'cold-a');_,obj2=native(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    prev=(ROOT/'src/linux_sched_fair_delta_lp64_v1.hepta').read_bytes()
    assert src[src.index(b'fn delta_quotient'):]==prev[prev.index(b'fn delta_quotient'):]
    e=[0,1,2,3,0xffffffff,1<<32,SMAX-1,SMAX,SMAX+1,SMAX+2,MAX-1,MAX]
    loads=[0,1,2,3,0xffffffff,1<<32,SMAX-1,SMAX]
    rows=[(a,l,0,k,flag,MAX,MAX,10) for a in e for l in loads for k in e for flag in (0,1)]
    for shift in range(11):
        for cw in e:
            for base in (0,1,SMAX-1,SMAX):
                for key in (0,1,2,SMAX,1<<63,MAX):
                    rows.append((SMAX,base,MAX,key,2,1<<63,cw,shift))
    rng=random.Random(0xeffd)
    for i in range(8192):
        flag=i%3;load=rng.randrange(1<<63);shift=rng.randrange(11)
        cw=rng.randrange(1<<64)
        rows.append((rng.randrange(1<<64),load,rng.randrange(1<<64),rng.randrange(1<<64),flag,rng.randrange(1<<64),cw,shift))
    rows.extend((a,l,z,c,flag,0,1,shift) for a in (0,MAX) for l in (SMAX+1,MAX,1) for z in (0,MAX)
        for c in (1,MAX) for flag in (0,2,3,MAX) for shift in (0,10,11,MAX))
    valid=invalid=overflow=0;digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row)
        if want[0]==0:
            valid+=1;assert all(cref(c,row)==want[1] for c in cs),(row,want,[cref(c,row) for c in cs])
            assert call(f,row,skew=i%8)==want
            prod=signed(want[1][2])*want[1][1]
            if prod<-(1<<63) or prod>SMAX:overflow+=1
            digest.update(struct.pack('<12Q',*row,*want[1]))
        else:
            invalid+=1;assert call(f,row,skew=i%8)==(ERR,None)
    shapes=0
    for row in [(0,0,0,0,0,0,0,0),(MAX,SMAX,MAX,1,1,MAX,MAX,10)]:
        for il in (0,1,63,64,65,80):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(64,32):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
      'negative_ceil':(b'ceil:u64 = int.add.wrap(rq,one_r)',b'ceil:u64 = int.sub.wrap(rq,one_r)',(MAX-2,2,0,MAX,0,0,0,0)),
      'positive_boundary':(b'eligible_p:bool = compare.le(pmk,floor)',b'eligible_p:bool = compare.lt(pmk,floor)',(2,2,0,1,0,0,0,0)),
      'negative_boundary':(b'eligible_n:bool = compare.le(cq,ck)',b'eligible_n:bool = compare.lt(cq,ck)',(MAX,1,0,MAX,0,0,0,0)),
      'shift_floor':(b'minw:u64 = const() {"value":2}',b'minw:u64 = const() {"value":1}',(0,0,0,0,2,1,0,1)),
      'curr_presence':(b'activeflag:u64 = const() {"value":2}',b'activeflag:u64 = const() {"value":1}',(0,0,0,0,2,1,1,0)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1
        mut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(mut,row)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 current-adjusted vruntime eligibility (bounded nonnegative load)',
       'comparison_cases':valid,'invalid_domain_refusals':invalid,'exact_wide_rhs_cases':overflow,'shape_refusals':shapes,
       'C_oracles':['O0 int128','O2 int128','O0 overflow fallback','O2 overflow fallback'],
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(obj.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

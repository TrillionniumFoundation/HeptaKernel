#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded original LP64 fair vruntime average and ineligible scalar copies."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_vruntime_eligible_values_lp64_v1_native import checked,signed,SMAX
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_vruntime_average_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-vruntime-average-v1-source-lock.json'

def model(mode,avg,base,zero,flag,cv,cw,shift):
    if mode>1 or base>SMAX or flag>2 or shift>10 or (mode==1 and flag!=2):return ERR,None
    weight=base;runtime=signed(avg);delta=0
    if base:
        if mode==0 and flag==2:
            w=max(2,cw>>shift) if shift else cw;weight+=w
            if weight>SMAX:return ERR,None
            runtime=signed((avg+signed((cv-zero)&MAX)*w)&MAX)
        if runtime<0 and runtime-(weight-1)<-(1<<63):return ERR,None
        delta=runtime//weight
    elif mode==0 and flag==2:
        delta=signed((cv-zero)&MAX)
    newzero=(zero+delta)&MAX
    if mode:
        return 0,((newzero+1)&MAX,delta&MAX,avg,zero)
    return 0,(newzero,delta&MAX,(avg-base*delta)&MAX,newzero)

def verify(foriginal,poriginal):
    checked(foriginal)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes()
        assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if foriginal:
        p=(foriginal/'fair.c').read_bytes()
        fs=b'\n\n'.join(re.search(expr,p).group(0) for expr in
           [rb'static inline\nvoid update_zero_vruntime[\s\S]*?\n\}',rb'u64 avg_vruntime\(struct cfs_rq[\s\S]*?\n\}',rb'static u64 ineligible_vruntime[\s\S]*?\n\}'])+b'\n'
        assert fs==(FIX/'vruntime-average.c').read_bytes()
    if poriginal:
        m=(poriginal/'math64.h').read_bytes();e=lock['math64']
        assert (len(m),sha(m),blob(m))==(e['bytes'],e['sha256'],e['blob'])
        d=re.search(rb'#define div64_long\(x, y\)[^\n]*',m).group(0)+b'\n'+re.search(rb'static inline s64 div64_s64\(s64 dividend[\s\S]*?\n\}',m).group(0)+b'\n'
        assert d==(FIX/'div-s64.c').read_bytes()

def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '')
    path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#define CONFIG_64BIT 1
#define max(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a>__b?__a:__b; })
#define WARN_ON_ONCE(x) do {if(x)abort();} while(0)
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(FIX/'include-sched-types.h').read_bytes()+b'''
struct sched_entity { u64 deadline,vruntime; unsigned char on_rq; struct load_weight h_load; };
struct cfs_rq { s64 sum_w_vruntime; u64 sum_weight,zero_vruntime; unsigned int sum_shift; struct sched_entity *curr; };
'''+(FIX/'vruntime-macros.h').read_bytes()+(FIX/'vruntime-functions.c').read_bytes()+(FIX/'avg-weight.c').read_bytes()+
       (FIX/'div-s64.c').read_bytes()+(FIX/'vruntime-average.c').read_bytes()+b'''
void oracle(u64 mode,u64 avg,u64 base,u64 zero,u64 flag,u64 cv,u64 cw,u64 shift,u64 *out) {
    struct sched_entity curr={.vruntime=cv,.on_rq=(flag==2),.h_load={.weight=cw}};
    struct cfs_rq rq={.sum_weight=base,.zero_vruntime=zero,.sum_shift=shift,.curr=flag?&curr:0};
    memcpy(&rq.sum_w_vruntime,&avg,8);
    out[0]=mode?ineligible_vruntime(&rq):avg_vruntime(&rq);
    out[1]=out[0]-zero-mode;out[2]=(u64)rq.sum_w_vruntime;out[3]=rq.zero_vruntime;
}
''')
    lib=b/(label+'.so')
    flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64]*8+[C.POINTER(C.c_uint64)];f.restype=None;return f

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    f=C.CDLL(str(lib)).native_linux_sched_vruntime_average_values_lp64_v1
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
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.fair_original,a.pelt_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();f,obj=native(compiler,src,b,'cold-a');_,obj2=native(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    prev=(ROOT/'src/linux_sched_fair_delta_lp64_v1.hepta').read_bytes()
    assert src[src.index(b'fn delta_quotient'):]==prev[prev.index(b'fn delta_quotient'):]
    edge=[0,1,2,3,0xffffffff,1<<32,SMAX-1,SMAX,SMAX+1,SMAX+2,MAX-1,MAX]
    loads=[0,1,2,3,0xffffffff,1<<32,SMAX-1,SMAX]
    rows=[(mode,avg,base,zero,flag,MAX,2,1) for mode in (0,1) for avg in edge for base in loads for zero in (0,MAX) for flag in (0,1,2)]
    for shift in range(11):
        for cw in edge:
            for base in (0,1,SMAX-1,SMAX):
                for cv in (0,1,2,SMAX,1<<63,MAX):
                    rows.append((0,SMAX,base,MAX,2,cv,cw,shift))
    rng=random.Random(0xa6e)
    for i in range(8192):
        mode=i%2;flag=2 if mode else i%3;base=rng.randrange(1<<63);shift=rng.randrange(11);cw=rng.randrange(1<<64)
        rows.append((mode,rng.randrange(1<<64),base,rng.randrange(1<<64),flag,rng.randrange(1<<64),cw,shift))
    rows.extend((mode,0,base,0,flag,0,1,shift) for mode in (0,1,2,MAX) for base in (SMAX+1,MAX,1) for flag in (0,2,3,MAX) for shift in (0,10,11,MAX))
    valid=invalid=0;digest=hashlib.sha256();by_mode=[0,0]
    for i,row in enumerate(rows):
        want=model(*row)
        if want[0]==0:
            valid+=1;by_mode[row[0]]+=1
            assert all(cref(c,row)==want[1] for c in cs),(row,want,[cref(c,row) for c in cs])
            assert call(f,row,skew=i%8)==want,(row,want)
            digest.update(struct.pack('<12Q',*row,*want[1]))
        else:
            invalid+=1;assert call(f,row,skew=i%8)==(ERR,None)
    shapes=0
    for row in [(0,0,0,0,0,0,0,0),(1,MAX,1,MAX,2,MAX,MAX,10)]:
        for il in (0,1,63,64,65,80):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(64,32):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
       'floor_rounding':(b'ceil:u64 = int.add.wrap(cnlower,one_cn)',b'ceil:u64 = int.sub.wrap(cnlower,one_cn)',(0,MAX,2,0,0,0,0,0)),
       'negative_bias_limit':(b'safe:bool = compare.le(magnitude,limit)',b'safe:bool = compare.lt(magnitude,limit)',(0,SMAX+1,1,0,0,0,0,0)),
       'zero_weight_entity':(b'delta:u64 = int.sub.wrap(curr_v,oz)',b'delta:u64 = int.add.wrap(curr_v,oz)',(0,0,0,1,2,2,0,0)),
       'ineligible_offset':(b'result:u64 = int.add.wrap(rinew,one_ri)',b'result:u64 = int.sub.wrap(rinew,one_ri)',(1,0,0,0,2,0,0,0)),
       'sum_rebase':(b'newsum:u64 = int.sub.wrap(raa,weighted)',b'newsum:u64 = int.add.wrap(raa,weighted)',(0,4,2,0,0,0,0,0)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1
        mut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(mut,row)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure bounded fair average/ineligible projection',
        'comparison_cases':valid,'by_mode':by_mode,'invalid_domain_refusals':invalid,'shape_refusals':shapes,
        'C_oracles':['GCC O0','GCC O2','GCC O1 -fsanitize=undefined -fno-sanitize-recover=undefined'],
        'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
        'native_object_sha256':sha(obj.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
        'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

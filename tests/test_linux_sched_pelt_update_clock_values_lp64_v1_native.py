#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied time projection and actual multi-object HIA chain vs original C."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_average_lp64_v1_native import model as avg_model
from test_linux_sched_pelt_accumulate_values_lp64_v1_native import checked,model as accum_model

ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_pelt_locked'
SRC=ROOT/'src/linux_sched_pelt_update_clock_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-clock-values-v1-source-lock.json'
M32=(1<<32)-1
OTHER={
 'accumulate':'linux_sched_pelt_accumulate_values_lp64_v1',
 'decay':'linux_sched_pelt_decay_v1',
 'segments':'linux_sched_pelt_segments_v1',
 'average':'linux_sched_pelt_average_lp64_v1',
}
SENTINELS=(0xf1,0xf2,0xf3,0xf4)
def model(now,last,period,l,r,u,load,runnable,running):
    if period>1023 or u>M32 or running>1:return ERR,None
    raw=(now-last)&MAX
    if raw>>63:return 0,(0,now,l,r,u,period)
    ticks=raw>>10
    if not ticks:return 0,(0,last,l,r,u,period)
    if not load:runnable=running=0
    value=accum_model(ticks,period,l,r,u,load,runnable,running)[1]
    returned,newl,newr,newu,newp=value
    return 0,(int(bool(returned)),(last+(ticks<<10))&MAX,newl,newr,newu,newp)

def check(poriginal,foriginal):
    checked(poriginal,foriginal)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    e=lock['fixture'];data=(ROOT/e['path']).read_bytes()
    assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if poriginal:
        p=(poriginal/'pelt.c').read_bytes()
        assert re.search(rb'static __always_inline int\n___update_load_sum[\s\S]*?\n\}',p).group(0)+b'\n'==data

def oracle(b,opt):
    source=b/(opt+'.c');h=(FIX/'sched-pelt.h').read_bytes()
    source.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef int64_t s64;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define unlikely(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+h.replace(b'#include <linux/types.h>',b'')+(ROOT/'tests/linux_reference/sched_fair_locked/include-sched-types.h').read_bytes()
       +(FIX/'capacity-shift.h').read_bytes()+(FIX/'sched-avg.h').read_bytes()+(FIX/'mul.c').read_bytes()+
       (FIX/'decay.c').read_bytes()+(FIX/'segments.c').read_bytes()+(FIX/'accumulate.c').read_bytes()+
       (FIX/'update-clock.c').read_bytes()+(FIX/'divider.h').read_bytes()+(FIX/'div-u64.c').read_bytes()+
       (FIX/'average.c').read_bytes()+b'''
void oracle(u64 now,u64 last,u32 period,u64 load_sum,u64 runnable_sum,u32 util_sum,
            unsigned long load,unsigned long runnable,int running,u64 *out) {
    struct sched_avg sa={.last_update_time=last,.period_contrib=period,.load_sum=load_sum,
                .runnable_sum=runnable_sum,.util_sum=util_sum,.load_avg=0xf2,.runnable_avg=0xf3,.util_avg=0xf4};
    out[0]=___update_load_sum(now,&sa,load,runnable,running);
    out[1]=sa.last_update_time;out[2]=sa.load_sum;out[3]=sa.runnable_sum;out[4]=sa.util_sum;out[5]=sa.period_contrib;
    out[6]=0xf1;
    if(out[0]) {
        ___update_load_avg(&sa,load);
        out[6]=get_pelt_divider(&sa);
    }
    out[7]=sa.load_avg;out[8]=sa.runnable_avg;out[9]=sa.util_avg;
}
''')
    lib=b/(opt+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',source,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint64,C.c_uint32,
                    C.c_uint64,C.c_uint64,C.c_int,C.POINTER(C.c_uint64)];f.restype=None
    return f

def objbuild(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    return obj

def linked(objects,b,label):
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,*objects])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    return C.CDLL(str(lib))

def export(lib,base):
    f=getattr(lib,'native_'+base);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f

def call(f,row,outwords,il=None,ol=None,skew=0):
    raw=struct.pack('<'+'Q'*len(row),*row)
    if il is None:il=len(raw)
    if ol is None:ol=outwords*8
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*80);o=C.create_string_buffer(b'\xaa'*(off+128))
    i0,o0=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);new=bytes(o)
    assert bytes(i)==i0 and new[:off]==o0[:off] and new[off+outwords*8:]==o0[off+outwords*8:]
    if rc:assert new==o0;return rc,None
    return rc,struct.unpack('<'+'Q'*outwords,new[off:off+outwords*8])

def cref(f,row):
    out=(C.c_uint64*10)();f(*row,out);return tuple(out)

def primitive_chain(fs,row,counters):
    now,last,p,l,r,u,w,runnable,running=row
    raw=(now-last)&MAX
    if raw>>63:return (0,now,l,r,u,p)
    ticks=raw>>10
    if not ticks:return (0,last,l,r,u,p)
    if not w:runnable=running=0
    rc,accum=call(fs['accumulate'],(ticks,p,l,r,u,w,runnable,running),5);assert rc==0
    counters['accumulate']+=1
    periods,rem=divmod((ticks+p)&MAX,1024)
    contrib=ticks&M32
    if periods:
        sums=[]
        for val in (l,r,u):
            rc,res=call(fs['decay'],(val,periods),1);assert rc==0
            sums.append(res[0]);counters['decay']+=1
        l,r,u=sums
        if w:
            rc,res=call(fs['segments'],(periods,1024-p,rem),1);assert rc==0
            contrib=res[0];counters['segments']+=1
    reference=(periods&M32,(l+w*contrib)&MAX,(r+runnable*contrib*1024)&MAX,(u+running*contrib*1024)&M32,rem)
    assert reference==accum
    return (int(bool(accum[0])),(last+(ticks<<10))&MAX,*accum[1:])

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--pelt-original',type=Path);p.add_argument('--fair-original',type=Path)
    a=p.parse_args();assert bool(a.pelt_original)==bool(a.fair_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original)
    cs=[oracle(b,opt) for opt in ('O0','O2')]
    src=SRC.read_bytes();obj=objbuild(compiler,src,b,'cold-a');obj2=objbuild(compiler,src,b,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    objs=[obj];objs2=[obj2];hashes={}
    receipt_folders={'decay':'native-linux-sched-pelt-v1-20261224','segments':'native-linux-sched-pelt-segments-v1-20261224','accumulate':'native-linux-sched-pelt-accumulate-v1-20261224','average':'native-linux-sched-pelt-average-v1-20261224'}
    for role,base in OTHER.items():
        data=(ROOT/'src'/(base+'.hepta')).read_bytes()
        p=objbuild(compiler,data,b,role);p2=objbuild(compiler,data,b,role+'-cold-b')
        assert p.read_bytes()==p2.read_bytes();objs.append(p);objs2.append(p2)
        hashes[role]={'source':sha(data),'object':sha(p.read_bytes())}
        saved=json.loads((ROOT/'validation'/receipt_folders[role]/'receipt.json').read_text())
        assert hashes[role]=={'source':saved['source_sha256'],'object':saved['native_object_sha256']}
    lib=linked(objs,b,'chain');linked(objs2,b,'chain-cold-b')
    assert (b/'chain.so').read_bytes()==(b/'chain-cold-b.so').read_bytes()
    f=export(lib,'linux_sched_pelt_update_clock_values_lp64_v1')
    fs={role:export(lib,base) for role,base in OTHER.items()}
    prev=(ROOT/'src/linux_sched_pelt_accumulate_values_lp64_v1.hepta').read_bytes()
    assert src[src.index(b'fn acc_segment'):]==prev[prev.index(b'fn acc_segment'):]
    rows=[]
    for period in range(1024):
        span=1024*(1024-period)
        ds=(0,1,1023,1024,1025,span-1,span,span+1,2016*(1<<20),2017*(1<<20),
            1<<52,(1<<63)-1,1<<63,MAX)
        for raw in ds:
            for w,running,runnable in [(0,1,1),(1,1,1),(MAX,0,MAX)]:
                last=MAX-512 if period%2 else 19
                rows.append(((last+raw)&MAX,last,period,MAX,MAX-1,M32,w,runnable,running))
    rng=random.Random(0x610c)
    for i in range(4096):
        last=rng.randrange(1<<64);raw=rng.randrange(1<<64) if i%2 else rng.randrange(1<<25)
        rows.append(((last+raw)&MAX,last,rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),
                    rng.randrange(1<<32),rng.randrange(1<<64) if i%3 else 0,rng.randrange(1<<64),rng.randrange(2)))
    counts={'accumulate':0,'decay':0,'segments':0,'average':0,'unchanged_avg':0}
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert want[0]==0
        rc,native=call(f,row,6,skew=i%8);assert (rc,native)==want,(row,want,(rc,native))
        assert primitive_chain(fs,row,counts)==native
        if native[0]:
            avginput=(row[6],native[2],native[3],native[4],native[5])
            rc,averages=call(fs['average'],avginput,4);assert (rc,averages)==avg_model(*avginput);counts['average']+=1
        else:
            averages=SENTINELS;counts['unchanged_avg']+=1
        combined=native+averages
        assert all(cref(c,row)==combined for c in cs),(row,combined,[cref(c,row) for c in cs])
        digest.update(struct.pack('<19Q',*row,*combined))
    domain=0
    for period in (0,1023,1024,MAX):
        for u in (0,M32,M32+1, MAX):
            for running in (0,1,2,MAX):
                row=(0,0,period,0,0,u,0,1,running)
                if model(*row)[0]:
                    assert call(f,row,6,skew=domain%8)==(ERR,None);domain+=1
    shapes=0
    for row in [(0,0,0,0,0,0,0,0,0),(MAX,0,1023,MAX,MAX,M32,1,1,1)]:
        for il in (0,1,71,72,73,88):
            for ol in (0,1,47,48,49,88):
                if (il,ol)!=(72,48):
                    assert call(f,row,6,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
       'signed_delta':(b'signed_high:u64 = const() {"value":9223372036854775808}',b'signed_high:u64 = const() {"value":9223372036854775807}',((1<<63)-1,0,0,0,0,0,1,1,1)),
       'tick_unit':(b'ten_t:u64 = const() {"value":10}',b'ten_t:u64 = const() {"value":9}',(512,0,0,0,0,0,1,1,1)),
       'idle_normalize':(b'time(ai,ao,ap,newtime,adelta,zero_a,zero_a,zero_a)',b'time(ai,ao,ap,newtime,adelta,zero_a,runnable,running_a)',(1024,0,0,0,0,0,0,1,1)),
       'period_return_width':(b'ret_periods:u64 = bit.and(acp,mask_a)',b'ret_periods:u64 = bit.or(acp,mask_a)',(1<<52,0,0,0,0,0,1,1,1)),
       'clock_quantization':(b'step:u64 = int.shl.checked(adelta,ten_a)',b'step:u64 = int.add.wrap(adelta,ten_a)',(1025,0,0,0,0,0,1,1,1)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1
        mut_obj=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mut_obj],b,'mut-'+label),'linux_sched_pelt_update_clock_values_lp64_v1')
        assert call(mut,row,6)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure PELT copied clock projection + actual linked native primitive chain',
       'comparison_cases':len(rows),'domain_refusals':domain,'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(obj.read_bytes()),
       'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'chain.so').read_bytes()),'linked_primitive_object_hashes':hashes,'linked_primitive_calls':counts,'source_lock_sha256':sha(LOCK.read_bytes()),
       'compiler_sha256':PIN,'full_upstream_verified':bool(a.pelt_original),'transcript_sha256':digest.hexdigest(),
       'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

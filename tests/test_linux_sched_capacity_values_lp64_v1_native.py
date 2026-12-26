#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure explicit CPU capacity/clamp numbers: no live CPU or scheduler reads."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_util_est_values_lp64_v1_native import checked
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
PFIX=ROOT/'tests/linux_reference/sched_pelt_locked'
SRC=ROOT/'src/linux_sched_capacity_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-capacity-values-v1-source-lock.json'

def model(util,lo,hi,cap,orig,hw,freq,on):
    if on>1:return ERR,None
    actual=(orig-max(hw,freq))&MAX
    basic=int(((util*1280)&MAX)<((cap*1024)&MAX))
    greater=int(((cap*1024)&MAX)>((orig*1078)&MAX))
    fits=basic
    if on:
        fits=bool(basic or ((orig,hi)!=(1024,1024) and hi<=orig))
        lower=min(lo,hi)
        if fits and util<lower and lower>actual:
            fits=MAX
    return 0,(actual,basic,greater,int(fits))

def verify(forig,porig):
    checked(forig,porig)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if forig:
        f=(forig/'fair.c').read_bytes()
        funcs=b'\n\n'.join(re.search(expr,f).group(0) for expr in [rb'static inline unsigned long get_actual_cpu_capacity[\s\S]*?\n\}',rb'static inline int util_fits_cpu[\s\S]*?\n\}'])+b'\n'
        macros=b'\n'.join(re.search(expr,f).group(0) for expr in [rb'#define fits_capacity[^\n]*',rb'#define capacity_greater[^\n]*'])+b'\n'
        assert funcs==(FIX/'capacity-functions.c').read_bytes() and macros==(FIX/'capacity-macros.h').read_bytes()

def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '')
    path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define max(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a>__b?__a:__b; })
#define min(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a<__b?__a:__b; })
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+(FIX/'include-sched-types.h').read_bytes()+(PFIX/'capacity-shift.h').read_bytes()+
       (FIX/'util-est-macros.h').read_bytes()+(FIX/'capacity-macros.h').read_bytes()+b'''
static unsigned long cap_mock,orig_mock,hw_mock,freq_mock;
static bool on_mock;
static unsigned long capacity_of(int ignored){(void)ignored;return cap_mock;}
static unsigned long arch_scale_cpu_capacity(int ignored){(void)ignored;return orig_mock;}
static int cpu_rq(int ignored){return ignored;}
static unsigned long hw_load_avg(int ignored){(void)ignored;return hw_mock;}
static unsigned long cpufreq_get_pressure(int ignored){(void)ignored;return freq_mock;}
static bool uclamp_is_used(void){return on_mock;}
'''+(FIX/'capacity-functions.c').read_bytes()+b'''
void oracle(u64 util,u64 lo,u64 hi,u64 cap,u64 orig,u64 hw,u64 freq,u64 on,u64 *out) {
    cap_mock=cap;orig_mock=orig;hw_mock=hw;freq_mock=freq;on_mock=on;
    out[0]=get_actual_cpu_capacity(0);out[1]=fits_capacity(util,cap);out[2]=capacity_greater(cap,orig);
    out[3]=(u64)util_fits_cpu(util,lo,hi,0);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64]*8+[C.POINTER(C.c_uint64)];f.restype=None;return f

def native(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode();assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    lib=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    f=C.CDLL(str(lib)).native_linux_sched_capacity_values_lp64_v1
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
    edge=[0,1,2,511,512,819,820,1023,1024,1025,1<<54,1<<63,MAX-1,MAX]
    rows=[(u,lo,hi,cap,orig,hw,freq,on) for u in edge for lo,hi in [(0,1024),(512,1024),(1024,1024),(1024,512),(MAX,MAX),(0,MAX)]
        for cap,orig in [(0,0),(512,512),(1024,1024),(819,1024),(MAX,MAX),(1<<54,1<<63)]
        for hw,freq in [(0,0),(1,2),(2,1),(512,1024),(MAX,0),(0,MAX)] for on in (0,1)]
    # Strict 80% fit boundary, plus actual pressure and clamp edges.
    for cap in range(1025):
        threshold=(cap*1024)//1280
        for u in [max(0,threshold-1),threshold,threshold+1]:
            rows.extend([(u,cap,cap,cap,cap,0,0,1),(u,cap,1024,cap,1024,1024-cap,0,1),(u,0,1024,cap,cap,0,0,0)])
    rng=random.Random(0xca9)
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(7))+(i%2,) for i in range(4096))
    digest=hashlib.sha256();return_counts={0:0,1:0,MAX:0}
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs),(row,want,[cref(c,row) for c in cs])
        assert call(f,row,skew=i%8)==want
        return_counts[want[1][-1]]+=1;digest.update(struct.pack('<12Q',*row,*want[1]))
    assert all(return_counts.values())
    invalid=0
    for enabled in (2,3,MAX):
        for value in (0,1024,MAX):
            row=(value,0,1024,value,value,0,0,enabled)
            assert call(f,row)==(ERR,None);invalid+=1
    shapes=0
    for row in [(0,0,0,0,0,0,0,0),(MAX,MAX,MAX,MAX,MAX,MAX,MAX,1)]:
        for il in (0,1,63,64,65,80):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(64,32):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    muts={
       'fit_strict':(b'fits:bool = compare.lt(util_scale,cap_scale)',b'fits:bool = compare.le(util_scale,cap_scale)',(0,0,0,0,0,0,0,0)),
       'capacity_margin':(b'p1078:u64 = const() {"value":1078}',b'p1078:u64 = const() {"value":1024}',(0,0,0,1030,1024,0,0,0)),
       'pressure_max':(b'take_hw:bool = compare.ge(ehw,efreq)',b'take_hw:bool = compare.lt(ehw,efreq)',(0,0,0,10,10,2,1,0)),
       'clamp_max_exception':(b'both_max:bool = bool.and(orig_max,clamp_max_scale)',b'both_max:bool = bool.or(orig_max,clamp_max_scale)',(1024,0,512,1024,1024,0,0,1)),
       'boost_fail':(b'unable:bool = compare.gt(lower,bactual)',b'unable:bool = compare.ge(lower,bactual)',(0,100,100,100,100,0,0,1)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1
        mut,_=native(compiler,src.replace(old,new),b,'mut-'+label)
        assert call(mut,row)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure supplied LP64 utilization/capacity clamp scalar projections',
       'comparison_cases':len(rows),'return_counts':{str(k):v for k,v in return_counts.items()},'invalid_domain_refusals':invalid,
       'shape_refusals':shapes,'compiled_mutants_detected':detected,'native_cold_objects_identical':True,
       'source_sha256':sha(src),'native_object_sha256':sha(obj.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
       'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),
       'live_cpu_reads':0,'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

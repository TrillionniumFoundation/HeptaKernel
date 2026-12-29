#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure uclamp bucket arithmetic and explicitly simulated post-parser conversion."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR,checked_source
from test_linux_sched_fair_delta_lp64_v1_native import check_source
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_uclamp_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
PFIX=ROOT/'tests/linux_reference/sched_pelt_locked'
SRC=ROOT/'src/linux_sched_uclamp_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-uclamp-values-v1-source-lock.json'
M32=(1<<32)-1
def model(count,val,clamp_id,mode,percent,status):
    if not 5<=count<=20 or val>M32 or status>M32 or max(clamp_id,mode)>1:return ERR,None
    delta=(1024+count//2)//count
    bid=min(val//delta,count-1)
    none=clamp_id*1024
    if not mode:percent,util,ret=10000,1024,0
    elif status:util,ret=1024,status if status<1<<31 else (status-(1<<32))&MAX
    elif percent>10000:util,ret=1024,(-34)&MAX
    else:util,ret=(percent*1024+5000)//10000,0
    return 0,(delta,bid,none,percent,util,ret)
def check(norig,forig,uorig):
    checked_source(norig);check_source(forig);lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if uorig:
        for n,e in lock['original'].items():
            d=(uorig/n).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        c=(norig/'core.c').read_bytes();h=(forig/'sched.h').read_bytes();ih=(forig/'include-sched.h').read_bytes()
        m=(uorig/'math.h').read_bytes();const=(uorig/'const.h').read_bytes();ki=(uorig/'init-Kconfig').read_bytes()
        pf=c[c.index(b'#define _POW10(exp)'):c.index(b'\nstatic ssize_t cpu_uclamp_write')].rstrip()+b'\n'
        bf=re.search(rb'static inline unsigned int uclamp_none[\s\S]*?\n\}',h).group(0)+b'\n'+re.search(rb'#define UCLAMP_BUCKET_DELTA[^\n]*',h).group(0)+b'\n'+re.search(rb'static inline unsigned int uclamp_bucket_id[\s\S]*?\n\}',h).group(0)+b'\n'
        rm=re.search(rb'#define UCLAMP_BUCKETS[^\n]*',ih).group(0)+b'\n'+re.search(rb'#define DIV_ROUND_CLOSEST __KERNEL_DIV_ROUND_CLOSEST',m).group(0)+b'\n'+re.search(rb'#define DIV_ROUND_CLOSEST_ULL[^\n]*\n(?:[^\n]*\\\n)*[^\n]*',m).group(0)+b'\n'+re.search(rb'#define __KERNEL_DIV_ROUND_CLOSEST[\s\S]*?\\\n\}\)',const).group(0)+b'\n'
        assert pf==(FIX/'percent.c').read_bytes() and bf==(FIX/'bucket.c').read_bytes() and rm==(FIX/'round-macros.h').read_bytes()
        assert re.search(rb'config UCLAMP_BUCKETS_COUNT[\s\S]*?\n(?=\s*help)',ki).group(0)==(FIX/'Kconfig-buckets').read_bytes()
        assert re.search(rb'enum uclamp_id \{\s*UCLAMP_MIN = 0,\s*UCLAMP_MAX,',ih)
def oracle(b,opt,count):
    label=f'{opt}-{count}';path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define min_t(t,a,b) ({t __a=(a);t __b=(b);__a<__b?__a:__b;})
#define do_div(x,d) ({u32 __r=(x)%(d);(x)/=(d);__r;})
enum uclamp_id {UCLAMP_MIN=0,UCLAMP_MAX,UCLAMP_CNT};
static u64 mock_percent;static int mock_status;
static char *strim(char *p){return p;}
static int cgroup_parse_float(char *buf,int shift,s64 *value){(void)buf;(void)shift;memcpy(value,&mock_percent,8);return mock_status;}
_Static_assert(sizeof(unsigned int)==4 && sizeof(unsigned long)==8,"LP64 only");
'''+f'#define CONFIG_UCLAMP_BUCKETS_COUNT {count}\n'.encode()+
       (FFIX/'include-sched-types.h').read_bytes()+(PFIX/'capacity-shift.h').read_bytes()+
       (FFIX/'util-est-macros.h').read_bytes()+(FIX/'round-macros.h').read_bytes()+
       (FIX/'bucket.c').read_bytes()+(FIX/'percent.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    char maxbuf[]="max",numberbuf[]="0";
    u32 status=in[5];memcpy(&mock_status,&status,4);mock_percent=in[4];
    struct uclamp_request req=capacity_from_percent(in[3]?numberbuf:maxbuf);
    out[0]=UCLAMP_BUCKET_DELTA;out[1]=uclamp_bucket_id(in[1]);out[2]=uclamp_none(in[2]);
    out[3]=(u64)req.percent;out[4]=req.util;out[5]=(u64)req.ret;
}
''')
    lib=b/(label+'.so');run(['gcc','-Wall','-Wextra','-Werror','-Wno-type-limits','-Wno-sign-compare','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*6)(*row);o=(C.c_uint64*6)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--nice-original',type=Path);p.add_argument('--fair-original',type=Path);p.add_argument('--uclamp-original',type=Path);a=p.parse_args()
    assert bool(a.nice_original)==bool(a.fair_original)==bool(a.uclamp_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.nice_original,a.fair_original,a.uclamp_original)
    cs={n:[oracle(b,opt,n) for opt in ('O0','O2')] for n in range(5,21)}
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'uclamp-values'),'linux_sched_uclamp_values_lp64_v1')
    rows=[(n,v,id,0,MAX,0) for n in range(5,21) for v in range(1026) for id in (0,1)]
    rows.extend((5,v%1024,v%2,1,v,0) for v in range(10001))
    for n in range(5,21):
        for v in (0,1,1024,1025,M32):
            for mode in (0,1):
                for pct in (0,1,4999,5000,10000,10001,1<<63,MAX):
                    for status in (0,1,M32,M32-33):
                        rows.append((n,v,1,mode,pct,status))
    rng=random.Random(0xc1a)
    rows.extend((rng.randrange(5,21),rng.randrange(1<<32),rng.randrange(2),rng.randrange(2),
        rng.randrange(1<<64) if i%2 else rng.randrange(10001),rng.randrange(1<<32) if i%3 else 0) for i in range(4096))
    digest=hashlib.sha256();profile_counts={}
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs[row[0]]),(row,want,[cref(c,row) for c in cs[row[0]]])
        assert call(f,row,6,skew=i%8)==want
        profile_counts[row[0]]=profile_counts.get(row[0],0)+1;digest.update(struct.pack('<12Q',*row,*want[1]))
    invalid=0
    base=[5,1024,0,1,10000,0]
    for pos,vals in [(0,(0,4,21,MAX)),(1,(M32+1,MAX)),(2,(2,MAX)),(3,(2,MAX)),(5,(M32+1,MAX))]:
        for val in vals:
            row=base.copy();row[pos]=val;assert call(f,row,6)==(ERR,None);invalid+=1
    shapes=0
    for row in (base,[20,M32,1,0,MAX,M32]):
        for il in (0,1,47,48,49,64):
            for ol in (0,1,47,48,49,64):
                if (il,ol)!=(48,48):assert call(f,row,6,il,ol)==(ERR,None);shapes+=1
    muts={
        'bucket_rounding':(b'numerator:u64 = int.add.wrap(scale,half)',b'numerator:u64 = int.sub.wrap(scale,half)',(5,205,0,0,0,0)),
        'bucket_saturation':(b'lower_id:bool = compare.le(raw_id,max_id)',b'lower_id:bool = compare.ge(raw_id,max_id)',(5,M32,0,0,0,0)),
        'percent_rounding':(b'halfdiv:u64 = const() {"value":5000}',b'halfdiv:u64 = const() {"value":0}',(5,0,0,1,9,0)),
        'percent_range':(b'inrange:bool = compare.le(rp,pmax)',b'inrange:bool = compare.lt(rp,pmax)',(5,0,0,1,10000,0)),
        'status_sign':(b'sign:u64 = const() {"value":2147483648}',b'sign:u64 = const() {"value":2147483649}',(5,0,0,1,0,1<<31)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_uclamp_values_lp64_v1')
        assert call(mut,row,6)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure uclamp bucket and supplied post-parser scalar rounding',
       'comparison_cases':len(rows),'profile_counts':profile_counts,'invalid_domain_refusals':invalid,'shape_refusals':shapes,
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.uclamp_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

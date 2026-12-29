#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied EEVDF request/deadline projection; avg callback is a local intent count."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_fair_delta_lp64_v1_native import model as calc,check_source
from test_linux_sched_vruntime_values_v1_native import verify
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_eevdf_deadline_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-eevdf-deadline-v1-source-lock.json'
M32=(1<<32)-1
def model(vr,deadline,custom,slice_,base,weight):
    if custom>1 or base>M32:return ERR,None
    if ((vr-deadline)&MAX)>>63:return 0,(0,slice_,deadline,0)
    if not weight:return ERR,None
    chosen=slice_ if custom else base
    d=calc(1,chosen,0,weight)[1]
    return 0,(1,chosen,(vr+d)&MAX,1)
def check(original):
    verify(original);lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    e=lock['fixture'];data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if original:
        f=(original/'fair.c').read_bytes()
        assert re.search(rb'static bool update_deadline[\s\S]*?\n\}',f).group(0)+b'\n'==data
        assert re.search(rb'unsigned int\s+sysctl_sched_base_slice\s*=',f)
        assert re.search(rb'unsigned char\s+custom_slice;', (original/'include-sched.h').read_bytes())
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
#define __maybe_unused __attribute__((unused))
'''+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'sched-macros.h').read_bytes()+b'''
struct sched_entity {struct load_weight h_load;u64 deadline,vruntime,slice;unsigned char custom_slice;};
struct cfs_rq {u64 zero_vruntime;unsigned int count;};
static unsigned int sysctl_sched_base_slice;
static u64 avg_vruntime(struct cfs_rq *rq){rq->count++;return rq->zero_vruntime;}
'''+(FFIX/'fair-functions.c').read_bytes()+(FFIX/'vruntime-macros.h').read_bytes()+
       (FFIX/'vruntime-functions.c').read_bytes()+(FIX/'update-deadline.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct sched_entity se={.vruntime=in[0],.deadline=in[1],.custom_slice=in[2],.slice=in[3],.h_load={.weight=in[5]}};
    struct cfs_rq rq={0};sysctl_sched_base_slice=in[4];
    out[0]=update_deadline(&rq,&se);out[1]=se.slice;out[2]=se.deadline;out[3]=rq.count;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*6)(*row);o=(C.c_uint64*4)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'eevdf-values'),'linux_sched_eevdf_deadline_values_lp64_v1')
    edges=[0,1,2,1023,1024,1048576,1<<32,(1<<63)-1,1<<63,MAX-1,MAX]
    rows=[(vr,deadline,custom,slice_,base,weight) for vr in edges for deadline in edges for custom in (0,1)
        for slice_,base,weight in [(0,0,0),(1,700000,1),(MAX,700000,1048576),(MAX,M32,MAX),(0,0,1048576),(0,M32+1,0)]]
    rng=random.Random(0xee0)
    rows.extend((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64)) for _ in range(8192))
    digest=hashlib.sha256();valid=invalid=unchanged=renewed=zero_weight_unchanged=0
    for i,row in enumerate(rows):
        want=model(*row)
        if want[0]:invalid+=1;assert call(f,row,4,skew=i%8)==(ERR,None)
        else:
            valid+=1;assert all(cref(c,row)==want[1] for c in cs)
            assert call(f,row,4,skew=i%8)==want
            if want[1][0]:renewed+=1
            else:
                unchanged+=1
                if not row[-1]:zero_weight_unchanged+=1
            digest.update(struct.pack('<10Q',*row,*want[1]))
    for row in [(0,0,2,0,0,1),(0,0,0,0,M32+1,1)]:
        assert call(f,row,4)==(ERR,None);invalid+=1
    shapes=0
    for row in [(0,0,0,0,0,1),(0,1,1,MAX,M32,0)]:
        for il in (0,1,47,48,49,64):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(48,32):assert call(f,row,4,il,ol)==(ERR,None);shapes+=1
    muts={
      'deadline_signed_boundary':(b'before:bool = compare.le(sign,diff)',b'before:bool = compare.lt(sign,diff)',(0,1<<63,0,1,2,1)),
      'custom_slice':(b'branch chc calc(cho,chv,chs,chw) calc(cho,chv,chb,chw)',b'branch chc calc(cho,chv,chb,chw) calc(cho,chv,chs,chw)',(0,0,1,1,2,1048576)),
      'normal_weight':(b'normal:u64 = const() {"value":1048576}',b'normal:u64 = const() {"value":1048575}',(0,0,1,MAX,2,1048576)),
      'deadline_add':(b'nd:u64 = int.add.wrap(av,adelta)',b'nd:u64 = int.sub.wrap(av,adelta)',(0,0,1,1,2,1048576)),
      'avg_intent':(b'd:u32 = call(po,q24,pr)',b'd:u32 = call(po,q24,ps)',(0,0,1,3,2,1048576)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_eevdf_deadline_values_lp64_v1')
        assert call(mut,row,4)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure copied EEVDF deadline request values and average callback intent',
       'comparison_cases':valid,'invalid_domain_refusals':invalid,'renewed':renewed,'unchanged':unchanged,'zero_weight_unchanged':zero_weight_unchanged,
       'shape_refusals':shapes,'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

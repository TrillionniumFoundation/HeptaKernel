#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure supplied GRUB reclaim bandwidth arithmetic without frequency control."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_deadline_values_lp64_v1_native import check
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_bandwidth_locked'
SRC=ROOT/'src/linux_sched_grub_reclaim_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-grub-values-v1-source-lock.json'
def model(delta,total,running,extra,maxbw,entity,ratio):
    inactive=(total-running)&MAX
    active=entity if ((inactive+extra)&MAX)>((maxbw-entity)&MAX) else (maxbw-inactive-extra)&MAX
    scaled=((active*ratio)&MAX)>>8
    return inactive,active,scaled,((delta*scaled)&MAX)>>20
def verify(forig,dorig):
    check(forig,dorig);lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if dorig:
        d=(dorig/'deadline.c').read_bytes();h=(forig/'sched.h').read_bytes()
        assert re.search(rb'static u64 grub_reclaim[\s\S]*?\n\}',d).group(0)+b'\n'==(FIX/'grub.c').read_bytes()
        assert re.search(rb'#define RATIO_SHIFT[^\n]*',h).group(0)+b'\n'==(FIX/'grub-macros.h').read_bytes()
        for name in (b'this_bw',b'running_bw',b'extra_bw',b'max_bw',b'bw_ratio'):
            assert re.search(rb'u64\s+'+name+rb';',h)
        assert re.search(rb'u64\s+dl_bw;', (forig/'include-sched.h').read_bytes())
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
struct rq {struct {u64 this_bw,running_bw,extra_bw,max_bw,bw_ratio;} dl;};
struct sched_dl_entity {u64 dl_bw;};
'''+(FIX/'macros.h').read_bytes()+(FIX/'grub-macros.h').read_bytes()+
       (FIX/'grub.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct rq rq={.dl={.this_bw=in[1],.running_bw=in[2],.extra_bw=in[3],.max_bw=in[4],.bw_ratio=in[6]}};
    struct sched_dl_entity entity={.dl_bw=in[5]};
    u64 u_inact=rq.dl.this_bw-rq.dl.running_bw;
    u64 u_act;
    if (u_inact + rq.dl.extra_bw > rq.dl.max_bw - entity.dl_bw)
        u_act=entity.dl_bw;
    else
        u_act=rq.dl.max_bw-u_inact-rq.dl.extra_bw;
    out[0]=u_inact;out[1]=u_act;
    u_act=(u_act*rq.dl.bw_ratio)>>RATIO_SHIFT;
    out[2]=u_act;out[3]=grub_reclaim(in[0],&rq,&entity);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*7)(*row);o=(C.c_uint64*4)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--deadline-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.deadline_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.fair_original,a.deadline_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'grub'),'linux_sched_grub_reclaim_values_lp64_v1')
    edge=[0,1,2,255,256,257,1048575,1048576,(1<<44)-1,1<<44,1<<63,MAX-1,MAX]
    rows=[(delta,total,running,extra,maxbw,entity,ratio) for delta in edge for total in edge for running in edge
        for extra,maxbw,entity,ratio in [(0,1048576,1,256),(1,1,1,257),(MAX,MAX,MAX,MAX),(0,0,0,0),(0,MAX,1,1)]]
    rng=random.Random(0x6ab)
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(7)) for i in range(8192))
    # Exact equality and +/- 1 around the active branch decision.
    for entity in range(0,1025):
        maxbw=1048576;active_threshold=maxbw-entity
        for extra in (0,1,2):
            for gap in (-1,0,1):
                inactive=active_threshold-extra+gap
                rows.append((MAX,inactive,0,extra,maxbw,entity,256))
    digest=hashlib.sha256();branches=[0,0]
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want for c in cs)
        assert call(f,row,4,skew=i%8)==(0,want)
        branches[int(((row[1]-row[2]+row[3])&MAX)>((row[4]-row[5])&MAX))]+=1
        digest.update(struct.pack('<11Q',*row,*want))
    shapes=0
    for row in [(0,0,0,0,0,0,0),(MAX,MAX,MAX,MAX,MAX,MAX,MAX)]:
        for il in (0,1,55,56,57,80):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(56,32):assert call(f,row,4,il,ol)==(ERR,None);shapes+=1
    muts={
       'inactive_sign':(b'inactive:u64 = int.sub.wrap(thisbw,runningbw)',b'inactive:u64 = int.add.wrap(thisbw,runningbw)',(1,10,1,0,20,1,256)),
       'branch':(b'use_entity:bool = compare.gt(summed,lhs)',b'use_entity:bool = compare.lt(summed,lhs)',(1,20,0,0,10,1,256)),
       'extra':(b'active:u64 = int.sub.wrap(remaining,re)',b'active:u64 = int.add.wrap(remaining,re)',(1,0,0,1,10,1,256)),
       'ratio_shift':(b'eight:u64 = const() {"value":8}',b'eight:u64 = const() {"value":7}',(1,0,0,0,1048576,1,256)),
       'bw_shift':(b'twenty:u64 = const() {"value":20}',b'twenty:u64 = const() {"value":19}',(1,0,0,0,1048576,1,256))
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_grub_reclaim_values_lp64_v1')
        assert call(mut,row,4)!=(0,model(*row));detected.append(label)
    receipt={'status':'PASS','scope':'pure copied GRUB reclaim arithmetic; no frequency control',
       'comparison_cases':len(rows),'branch_counts':branches,'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.deadline_original),
       'transcript_sha256':digest.hexdigest(),'live_cpu_reads':0,'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

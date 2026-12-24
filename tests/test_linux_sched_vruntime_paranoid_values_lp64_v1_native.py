#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded copied checked weighted-sum retry arithmetic on supplied rows."""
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
from test_linux_sched_vruntime_sum_values_lp64_v1_native import model as sum_model,LOCK as SUM_LOCK,FIX,FFIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_vruntime_paranoid_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-vruntime-paranoid-v1-source-lock.json'
def model(row):
    s,w,z,shift,v,r,n,*existing=row
    if shift>10 or n>8:return ERR,None
    first=shift;warn=0
    def weight(raw):return max(2,raw>>shift) if shift else raw
    while True:
        actual=weight(r);key=signed((v-z)&MAX);p=key*actual;total=signed(s)+p
        if -(1<<63)<=p<=SMAX and -(1<<63)<=total<=SMAX:
            return 0,(total&MAX,(w+actual)&MAX,shift,shift-first,warn)
        if shift>=10:return ERR,None
        shift+=1;s=w=0
        for i in range(n):
            rc,a=sum_model((0,s,w,z,existing[2*i],existing[2*i+1],shift))
            if rc:return ERR,None
            s,w=a[3],a[4];warn+=a[5]
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define CONFIG_64BIT 1
#define __maybe_unused __attribute__((unused))
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
#define check_mul_overflow(a,b,p) __builtin_mul_overflow(a,b,p)
#define check_add_overflow(a,b,p) __builtin_add_overflow(a,b,p)
#define BUG_ON(x) do {if(x)abort();}while(0)
static int warning;
#define WARN_ON_ONCE(x) do {warning+=!!(x);}while(0)
'''+(FFIX/'include-sched-types.h').read_bytes()+b'''
struct rb_node {struct rb_node *next;};
struct sched_entity {struct load_weight h_load;u64 vruntime,deadline;struct rb_node run_node;};
struct cfs_rq {s64 sum_w_vruntime;u64 sum_weight,zero_vruntime;unsigned int sum_shift;struct {struct rb_node *rb_leftmost;} tasks_timeline;};
#define __node_2_se(node) ((struct sched_entity *)((char *)(node)-offsetof(struct sched_entity,run_node)))
static struct rb_node *rb_next(struct rb_node *node){return node->next;}
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FFIX/'vruntime-functions.c').read_bytes()+(FFIX/'avg-weight.c').read_bytes()+
    (FIX/'vruntime-sum.c').read_bytes()+(FIX/'vruntime-paranoid.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    (void)sum_w_vruntime_sub;
    struct cfs_rq rq={.sum_weight=in[1],.zero_vruntime=in[2],.sum_shift=in[3]};memcpy(&rq.sum_w_vruntime,&in[0],8);
    struct sched_entity se={.vruntime=in[4],.h_load={.weight=in[5]}},copied[8]={0};u64 n=in[6];warning=0;
    for(u64 i=0;i<n;i++){
        copied[i].vruntime=in[7+2*i];copied[i].h_load.weight=in[8+2*i];
        copied[i].run_node.next=i+1<n?&copied[i+1].run_node:NULL;
    }
    rq.tasks_timeline.rb_leftmost=n?&copied[0].run_node:NULL;
    sum_w_vruntime_add_paranoid(&rq,&se);
    out[0]=(u64)rq.sum_w_vruntime;out[1]=rq.sum_weight;out[2]=rq.sum_shift;out[3]=rq.sum_shift-in[3];out[4]=warning;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.original)
    for lk,patterns in [(LOCK,(rb'static void\nsum_w_vruntime_add_paranoid\([\s\S]*?\n\}',)),(SUM_LOCK,(rb'static inline void\n__sum_w_vruntime_add\([\s\S]*?\n\}',rb'static void\nsum_w_vruntime_sub\([\s\S]*?\n\}'))]:
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.original:assert b'\n\n'.join(re.search(p,(a.original/'fair.c').read_bytes()).group(0) for p in patterns)+b'\n'==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'paranoid'),'linux_sched_vruntime_paranoid_values_lp64_v1')
    rng=random.Random(0x9a3);rows=[]
    for k in range(8192):
        z=rng.randrange(1<<64);n=rng.randrange(9);sh=rng.randrange(11)
        if k%2:
            v=(z+rng.randrange(-(1<<40),1<<40))&MAX;raw=rng.randrange(1<<28);s=rng.randrange(1<<64);w=rng.randrange(1<<64)
            existing=[x for i in range(8) for x in ((z+rng.randrange(-(1<<24),1<<24))&MAX,rng.randrange(1<<24))]
        else:
            v=rng.randrange(1<<64);raw=rng.randrange(1<<64);s=rng.randrange(1<<64);w=rng.randrange(1<<64)
            existing=[rng.randrange(1<<64) for i in range(16)]
        rows.append((s,w,z,sh,v,raw,n,*existing))
    # Explicit 1..10 retry witnesses with near-overflow products and no existing rows.
    for shift in range(11):rows.append((0,0,0,0,1<<50,1<<(13+shift),0,*([0]*16)))
    rows.extend([(0,0,0,0,1,SMAX,0,*([0]*16)),(0,0,0,11,0,0,0,*([0]*16)),(0,0,0,0,0,0,9,*([0]*16)),(0,0,0,10,MAX//2,MAX,0,*([0]*16))])
    digest=hashlib.sha256();valid=invalid=retries=0;retry_counts={}
    for k,row in enumerate(rows):
        want=model(row);got=call(f,row,5,skew=k%8);assert got==want,(row,want,got)
        if got[0]:invalid+=1;continue
        valid+=1;retries+=got[1][3];retry_counts[got[1][3]]=retry_counts.get(got[1][3],0)+1
        for c in cs:
            o=(C.c_uint64*5)();c((C.c_uint64*23)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<28Q',*row,*got[1]))
    assert len(retry_counts)==11,retry_counts
    shapes=0
    for row in (rows[0],rows[1]):
        for il in (0,1,183,184,185,208):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(184,40):assert call(f,row,5,il,ol)==(ERR,None);shapes+=1
    muts={'mul_guard':(b'fits:bool = compare.le(gw,quotient)',b'fits:bool = compare.lt(gw,quotient)'),
        'add_guard':(b'overflow:bool = bool.and(same,diff)',b'overflow:bool = bool.or(same,diff)'),
        'limit':(b'can:bool = compare.lt(osh,ten_o)',b'can:bool = compare.le(osh,ten_o)'),
        'rebuild':(b'nextidx:u64 = int.add.wrap(bidx,one_b)',b'nextidx:u64 = int.add.wrap(bidx,p8_b)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_vruntime_paranoid_values_lp64_v1')
        for row in rows:
            if call(mf,row,5)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary bounded copied checked weighted-sum retry arithmetic, no real tree traversal','comparison_cases':valid,
      'retry_counts':retry_counts,'total_retries':retries,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

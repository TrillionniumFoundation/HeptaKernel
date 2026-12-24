#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded copied 0/1/3/7-node EEVDF selection algorithm; no actual queues."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_protect_slice_values_lp64_v1_native import check as check_protect
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_pick_eevdf_copy_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-pick-eevdf-v1-source-lock.json'
def before(a,b):return bool(((a-b)&MAX)>>63)
def bit(mask,i):return bool(mask&(1<<(i-1)))
def coherent(n,em):
    sub=0
    for i in range(n,0,-1):
        if bit(em,i) or (2*i<=n and bit(sub,2*i)) or (2*i+1<=n and bit(sub,2*i+1)):
            sub|=1<<(i-1)
    return sub
def project(row):
    n,em,sm,flags,buddy,cd,cv,cp,*deadlines=row
    if n not in (0,1,3,7) or flags>31 or buddy>n or (em|sm)>((1<<n)-1) or sm!=coherent(n,em):return ERR,None,'invalid'
    active=(flags&3)==3;current=8 if active and flags&4 else 0
    order={0:[],1:[1],3:[2,1,3],7:[4,2,5,1,6,3,7]}[n]
    first=order[0] if order else 0
    if n+int(active)==1:return 0,((8 if active else first),),'sole'
    if (flags&24)==24 and buddy and bit(em,buddy):return 0,(buddy,),'buddy'
    if current and flags&8 and before(cv,cp):return 0,(8,),'protected_current'
    best=next((i for i in order if bit(em,i)),0)
    if not best:return 0,(current,),'no_tree_best'
    if current and before(cd,deadlines[best-1]):return 0,(8,),'current_earlier'
    return 0,(best,),'leftmost' if best==first else 'tree_search'
def check(original):
    check_protect(original);lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if original:
        f=(original/'fair.c').read_bytes()
        exact=b'\n\n'.join(re.search(expr,f).group(0) for expr in [rb'static struct sched_entity \*pick_eevdf[\s\S]*?\n\}',
               rb'struct sched_entity \*__pick_first_entity[\s\S]*?\n\}',rb'static inline bool protect_slice[\s\S]*?\n\}'])+b'\n'
        assert exact==d
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
typedef uint64_t u64;
typedef int64_t s64;
#define __maybe_unused __attribute__((unused))
#define PICK_BUDDY 1
static bool buddy_mock;
#define sched_feat(x) (buddy_mock)
#define WARN_ON_ONCE(x) do {if(x)abort();}while(0)
struct rb_node {struct rb_node *rb_left,*rb_right;};
struct root {struct rb_node *rb_node;};
struct cached {struct root rb_root;struct rb_node *rb_leftmost;};
struct sched_entity {u64 deadline,vruntime,vprot,min_vruntime,id;bool eligible,on_rq,sched_delayed;struct rb_node run_node;};
struct cfs_rq {struct cached tasks_timeline;struct sched_entity *curr,*next;u64 h_nr_queued,zero_vruntime,subtree;};
#define __node_2_se(node) ((struct sched_entity *)((char *)(node)-offsetof(struct sched_entity,run_node)))
static struct rb_node *rb_first_cached(struct cached *tree){return tree->rb_leftmost;}
static bool entity_eligible(struct cfs_rq *rq,struct sched_entity *se){(void)rq;return se->eligible;}
static bool vruntime_eligible(struct cfs_rq *rq,u64 min_vruntime){return (rq->subtree>>(min_vruntime-1))&1;}
static inline bool protect_slice(struct sched_entity *se);
struct sched_entity *__pick_first_entity(struct cfs_rq *rq);
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FFIX/'vruntime-functions.c').read_bytes()+(FIX/'pick-eevdf.c').read_bytes()+b'''
u64 oracle(const u64 *in){
    u64 n=in[0],em=in[1],sm=in[2],flags=in[3],buddy=in[4];
    struct sched_entity copied[8]={0},curr={.id=8,.deadline=in[5],.vruntime=in[6],.vprot=in[7],
          .on_rq=(flags&2)!=0,.eligible=(flags&4)!=0};
    for(u64 i=1;i<=n;i++){
        copied[i].id=i;copied[i].deadline=in[7+i];copied[i].eligible=(em>>(i-1))&1;
        copied[i].min_vruntime=i;copied[i].on_rq=1;
    }
    for(u64 i=1;i<=n;i++){
        if(2*i<=n)copied[i].run_node.rb_left=&copied[2*i].run_node;
        if(2*i+1<=n)copied[i].run_node.rb_right=&copied[2*i+1].run_node;
    }
    u64 first=n==7?4:n==3?2:n;
    struct cfs_rq rq={.tasks_timeline={.rb_root={.rb_node=n?&copied[1].run_node:NULL},
                      .rb_leftmost=first?&copied[first].run_node:NULL},.curr=(flags&1)?&curr:NULL,
                      .next=buddy?&copied[buddy]:NULL,.h_nr_queued=n+((flags&3)==3),.subtree=sm};
    buddy_mock=(flags&16)!=0;
    struct sched_entity *chosen=pick_eevdf(&rq,(flags&8)!=0);
    return chosen?chosen->id:0;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64)];f.restype=C.c_uint64;return f
def cref(f,row):return f((C.c_uint64*15)(*row))
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'pick-copy'),'linux_sched_pick_eevdf_copy_v1')
    rows=[]
    sorted_d=[40,20,60,10,30,50,70]
    for n in (0,1,3,7):
        for em in range(1<<n):
            sm=coherent(n,em)
            for flags in range(32):
                for buddy in range(n+1):
                    # Mix current deadline/protection states and modular tie/wrap.
                    rows.append((n,em,sm,flags,buddy,25,0,1,*sorted_d))
                    rows.append((n,em,sm,flags,buddy,70,1,0,*sorted_d))
    rng=random.Random(0xee)
    for k in range(4096):
        n=rng.choice((0,1,3,7));em=rng.randrange(1<<n);sm=coherent(n,em);flags=rng.randrange(32);buddy=rng.randrange(n+1)
        rows.append((n,em,sm,flags,buddy,rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),*(rng.randrange(1<<64) for _ in range(7))))
    digest=hashlib.sha256();reasons={}
    for k,row in enumerate(rows):
        rc,want,reason=project(row);assert rc==0
        assert all(cref(c,row)==want[0] for c in cs),(row,want,[cref(c,row) for c in cs])
        got=call(f,row,1,skew=k%8);assert got==(0,want),(row,got,want)
        reasons[reason]=reasons.get(reason,0)+1;digest.update(struct.pack('<16Q',*row,want[0]))
    assert len(reasons)==7
    invalid=0
    for n in (1,3,7):
        for em in range(1<<n):
            row=(n,em,coherent(n,em)^1,0,0,0,0,0,*sorted_d)
            assert call(f,row,1)==(ERR,None);invalid+=1
    for row in [(2,0,0,0,0,0,0,0,*sorted_d),(7,128,0,0,0,0,0,0,*sorted_d),
        (7,0,128,0,0,0,0,0,*sorted_d),(7,0,0,32,0,0,0,0,*sorted_d),(7,0,0,0,8,0,0,0,*sorted_d)]:
        assert call(f,row,1)==(ERR,None);invalid+=1
    shapes=0
    for row in (rows[0],rows[-1]):
        for il in (0,1,119,120,121,136):
            for ol in (0,1,7,8,9,64):
                if (il,ol)!=(120,8):assert call(f,row,1,il,ol)==(ERR,None);shapes+=1
    # Native mutations deliberately perturb arbitration/path logic, never actual state.
    muts={
       'sole_current':(b'branch current current_result(vo) publish(vo,vl)',b'branch current publish(vo,vl) current_result(vo)'),
       'buddy_feature':(b'enabled:bool = compare.eq(enabled_flags,m24)',b'enabled:bool = compare.ne(enabled_flags,m24)'),
       'protect':(b'branch both_p current_result(po) leftmost_check(pi,po,pn,pe,ps,pl,eight)',b'branch both_p leftmost_check(pi,po,pn,pe,ps,pl,eight) current_result(po)'),
       'heap_left':(b'branch subtree_good tree(cli,clo,cln,cle,cls,clc,clleft) node_check(cli,clo,cln,cle,cls,clc,clnode)',b'branch subtree_good node_check(cli,clo,cln,cle,cls,clc,clnode) tree(cli,clo,cln,cle,cls,clc,clleft)'),
       'curr_deadline':(b'branch earlier publish(ado,adc) publish(ado,adb)',b'branch earlier publish(ado,adb) publish(ado,adc)'),
    }
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_pick_eevdf_copy_v1')
        for row in rows:
            rc,want,_=project(row)
            if call(mut,row,1)!=(rc,want):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'pure bounded coherent copied 0/1/3/7-node EEVDF candidate-ID projection',
       'comparison_cases':len(rows),'branch_reason_counts':reasons,'invalid_domain_refusals':invalid,'shape_refusals':shapes,
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

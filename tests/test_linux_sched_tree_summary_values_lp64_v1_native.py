#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied scalar augmentation of one node with two optional summaries."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pick_eevdf_copy_v1_native import check, FIX, FFIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_tree_summary_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-tree-summary-v1-source-lock.json'
def model(row):
    v,s,ov,om,ox,lp,lv,lm,lx,rp,rv,rm,rx,e,root,curr,cs=row
    if max(lp,rp,e,root)>1 or curr>2:return ERR,None
    for p,x,a,b in ((rp,rv,rm,rx),(lp,lv,lm,lx)):
        if p:
            delta=(v-x)&MAX
            if 0<delta<1<<63:v=x
    mins=[s]+([lm] if lp else [])+([rm] if rp else [])
    maxs=[s]+([lx] if lp else [])+([rx] if rp else [])
    m,x=min(mins),max(maxs)
    qmin=min(cs if curr==2 else MAX,m if root else MAX)
    qmax=max(cs if curr==2 else 0,x if root else 0)
    return 0,(v,m,x,int((v,m,x)==(ov,om,ox)),qmin,qmax)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef uint64_t u64;
typedef int64_t s64;
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define max(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a>__b?__a:__b;})
struct rb_node {struct rb_node *rb_left,*rb_right;};
struct sched_entity {u64 vruntime,slice,min_vruntime,min_slice,max_slice;bool on_rq;struct rb_node run_node;};
struct cfs_rq {struct sched_entity *root,*curr;};
#define __node_2_se(node) ((struct sched_entity *)((char *)(node)-offsetof(struct sched_entity,run_node)))
static struct sched_entity *__pick_root_entity(struct cfs_rq *rq){return rq->root;}
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FIX/'tree-summaries.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct sched_entity se={.vruntime=in[0],.slice=in[1],.min_vruntime=in[2],.min_slice=in[3],.max_slice=in[4]};
    struct sched_entity left={.min_vruntime=in[6],.min_slice=in[7],.max_slice=in[8]};
    struct sched_entity right={.min_vruntime=in[10],.min_slice=in[11],.max_slice=in[12]};
    struct sched_entity curr={.on_rq=in[15]==2,.slice=in[16]};
    struct cfs_rq rq={.root=in[14]?&se:NULL,.curr=in[15]?&curr:NULL};
    se.run_node.rb_left=in[5]?&left.run_node:NULL;se.run_node.rb_right=in[9]?&right.run_node:NULL;
    out[3]=min_vruntime_update(&se,in[13]);
    out[0]=se.min_vruntime;out[1]=se.min_slice;out[2]=se.max_slice;out[4]=cfs_rq_min_slice(&rq);out[5]=cfs_rq_max_slice(&rq);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    lock=json.loads(LOCK.read_text());f=lock['fixture'];data=(ROOT/f['path']).read_bytes();assert (len(data),sha(data),blob(data))==(f['bytes'],f['sha256'],f['blob'])
    if a.original:
        raw=(a.original/'fair.c').read_bytes();names=['cfs_rq_min_slice','cfs_rq_max_slice','__min_vruntime_update','__min_slice_update','__max_slice_update','min_vruntime_update']
        exact=b'\n\n'.join(re.search(rb'static inline (?:u64|void|bool) '+n.encode()+rb'\([^;\n]*\)\n\{[\s\S]*?\n\}',raw).group(0) for n in names)+b'\n';assert exact==data
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    native=export(linked([x],b,'summary'),'linux_sched_tree_summary_values_lp64_v1')
    rng=random.Random(0xa99);rows=[];edges=[0,1,(1<<63)-1,1<<63,MAX-1,MAX]
    for v in edges:
        for lv in edges:
            for rv in edges:
                for flags in range(24):
                    lp=flags&1;rp=(flags>>1)&1;root=(flags>>2)&1;curr=flags//8
                    row=(v,lv,v,lv,rv,lp,lv,0,MAX,rp,rv,MAX,0,flags&1,root,curr,rv)
                    rows.append(row)
    for k in range(4096):
        rr=[rng.randrange(1<<64) for _ in range(17)]
        for j in (5,9,13,14):rr[j]=rng.randrange(2)
        rr[15]=rng.randrange(3)
        if k%2:rr[2:5]=model(rr)[1][:3]
        rows.append(tuple(rr))
    digest=hashlib.sha256();unchanged=0
    for k,row in enumerate(rows):
        expected=model(row);assert expected[0]==0
        result=call(native,row,6,skew=k%8);assert result==expected,(row,result,expected)
        for c in cs:
            out=(C.c_uint64*6)();c((C.c_uint64*17)(*row),out);assert tuple(out)==result[1],(row,tuple(out),result)
        unchanged+=result[1][3];digest.update(struct.pack('<23Q',*row,*result[1]))
    invalid=0
    for i in (5,9,13,14,15):
        for v in (3,MAX):
            row=list(rows[0]);row[i]=v;assert call(native,row,6)==(ERR,None);invalid+=1
    shapes=0
    for row in (rows[0],rows[-1]):
        for il in (0,1,135,136,137,144):
            for ol in (0,1,47,48,49,64):
                if (il,ol)!=(136,48):assert call(native,row,6,il,ol)==(ERR,None);shapes+=1
    muts={'minvr':(b'better:bool = bool.and(nonzero,pos)',b'better:bool = bool.or(nonzero,pos)'),
          'min':(b'better:bool = compare.lt(child,base)',b'better:bool = compare.gt(child,base)'),
          'max':(b'better:bool = compare.gt(child,base)',b'better:bool = compare.lt(child,base)'),
          'unchanged':(b'all:bool = bool.and(eqmin,emaxok)',b'all:bool = bool.or(eqmin,emaxok)'),
          'current':(b'active:bool = compare.eq(ecurr,two_e)',b'active:bool = compare.ne(ecurr,two_e)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        f=export(linked([mo],b,'mut-'+label),'linux_sched_tree_summary_values_lp64_v1')
        for row in rows:
            if call(f,row,6)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'copied scalar single node augmentation and queue min/max slice projections','comparison_cases':len(rows),
       'unchanged_cases':unchanged,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

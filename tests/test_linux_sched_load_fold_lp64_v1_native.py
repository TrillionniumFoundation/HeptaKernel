#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied Linux active-load fold, excludes original signed UB domain."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_load_fold_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-load-fold-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_load_fold_locked/fold.c'
M32=(1<<32)-1;S=1<<63
def i64(v):return v if v<S else v-(1<<64)
def model(running,adjust,uninterruptible,old):
    if running>M32:return ERR,None
    first=running-i64(adjust);active=first+i64(uninterruptible);delta=active-i64(old)
    if any(not -S<=x<S for x in (first,active,delta)):return ERR,None
    return 0,(delta&MAX,active&MAX)
def check(a):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    ident(FIX,l['fixture'])
    if not a.fair_original:return
    orig=a.loadavg_original/'loadavg.c';sched=a.fair_original/'sched.h'
    ident(orig,l['originals']['kernel/sched/loadavg.c']);ident(sched,l['originals']['kernel/sched/sched.h'])
    assert re.search(rb'long calc_load_fold_active[\s\S]*?\n\}',orig.read_bytes()).group(0)+b'\n'==FIX.read_bytes()
    fields=sched.read_bytes();assert re.search(rb'unsigned int\s+nr_running;',fields)
    assert re.search(rb'unsigned long\s+nr_uninterruptible;',fields) and re.search(rb'long\s+calc_load_active;',fields)
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
_Static_assert(sizeof(long)==8 && sizeof(int)==4,"LP64 only");
struct rq {unsigned int nr_running;unsigned long nr_uninterruptible;long calc_load_active;};
'''+FIX.read_bytes()+b'''
void oracle(const uint64_t *in,uint64_t *out){
 struct rq rq={.nr_running=(unsigned int)in[0],.nr_uninterruptible=in[2]};long adj;
 memcpy(&adj,&in[1],8);memcpy(&rq.calc_load_active,&in[3],8);
 out[0]=(uint64_t)calc_load_fold_active(&rq,adj);out[1]=(uint64_t)rq.calc_load_active;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*4)(*row);o=(C.c_uint64*2)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--loadavg-original',type=Path)
    a=p.parse_args();assert bool(a.fair_original)==bool(a.loadavg_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'fold'),NAME);rng=random.Random(0xcf5)
    edge=[0,1,2,S-2,S-1,S,S+1,S+2,MAX-1,MAX]
    rows=[(r,a,u,o) for r in (0,1,M32,M32+1) for a in edge for u in edge for o in edge]
    rows.extend((rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64)) for _ in range(8192))
    rows.extend((x,0,0,x) for x in (0,1,M32))
    digest=hashlib.sha256();valid=invalid=unchanged=0
    for i,row in enumerate(rows):
        want=model(*row)
        if want[0]==0:
            assert all(cref(c,row)==want[1] for c in cs);valid+=1
            unchanged+=int(want[1][0]==0)
            digest.update(struct.pack('<7Q',*row,0,*want[1]))
        else:
            invalid+=1;digest.update(struct.pack('<7Q',*row,ERR,0,0))
        assert call(f,row,2,skew=i%8)==want,(row,want,call(f,row,2))
    shapes=0
    for il in (0,1,31,32,33,64):
        for ol in (0,1,15,16,17,32):
            if (il,ol)!=(32,16):assert call(f,rows[0],2,il,ol)==(ERR,None);shapes+=1
    muts={
       'adjust_direction':(b'first:u64 = int.sub.wrap(r,a)',b'first:u64 = int.add.wrap(r,a)',(0,1,0,0)),
       'sum_direction':(b'active:u64 = int.add.wrap(af,au)',b'active:u64 = int.sub.wrap(af,au)',(0,0,1,0)),
       'delta_direction':(b'delta:u64 = int.sub.wrap(ga,gp)',b'delta:u64 = int.add.wrap(ga,gp)',(0,0,0,1)),
       'signed_sub_guard':(b'branch ok guard_add(o,first,u,oldv) invalid()',b'branch ok guard_add(o,first,u,oldv) guard_add(o,first,u,oldv)',(0,S,0,S)),
       'signed_add_guard':(b'branch add_ok guard_delta(ao,active,ap) invalid()',b'branch add_ok guard_delta(ao,active,ap) guard_delta(ao,active,ap)',(1,0,S-1,S)),
       'signed_delta_guard':(b'branch diff_ok finish(go,ga,delta) invalid()',b'branch diff_ok finish(go,ga,delta) finish(go,ga,delta)',(0,0,S,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,2)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure copied active load fold arithmetic, no actual runqueue or atomic operation',
      'comparison_cases':len(rows),'valid_original_c_cases':valid,'domain_refusals':invalid,'unchanged_cases':unchanged,
      'shape_refusals':shapes,'compiled_mutants_detected':detected,'native_cold_objects_identical':True,
      'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
      'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

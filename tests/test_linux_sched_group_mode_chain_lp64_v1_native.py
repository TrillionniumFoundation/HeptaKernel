#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied group mode coefficients, real linked nice/scale/share values."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR,checked_source,model as nice_model
from test_linux_sched_load_values_lp64_v1_native import checked as check_scale,scale
from test_linux_sched_entity_lag_values_lp64_v1_native import check,FIX,FFIX
from test_linux_sched_group_share_values_lp64_v1_native import model as share_model,LOCK as SHARE_LOCK,SMAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_group_mode_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-group-mode-v1-source-lock.json'
PRIMITIVES={
 'nice':('linux_sched_nice_values_v1','linux_sched_nice_values_v1','native-linux-sched-nice-v1-20261224'),
 'scale':('linux_sched_load_values_lp64_v1','linux_sched_load_scale_lp64_v1','native-linux-sched-load-values-v1-20261224'),
 'mode':('linux_sched_group_mode_values_lp64_v1','linux_sched_group_mode_values_lp64_v1',None),
 'share':('linux_sched_group_share_values_lp64_v1','linux_sched_group_share_values_lp64_v1','native-linux-sched-group-share-v1-20261224'),
}
def mode_model(row):
    mode,shares,runnable,cpus,cap=row
    if mode>4 or max(shares,cap)>SMAX or max(runnable>>10,cpus)>2147483647:return ERR,None
    tasks=max(1,runnable>>10);cpu=max(1,cpus);nr=(1,1,min(tasks,cpu),cpu,tasks)[mode];effective=nr*shares
    if effective>SMAX:return ERR,None
    return 0,(tasks,cpu,nr,effective,cap if mode==3 else effective,int(mode==0))
def chain(fs,row,counts=None):
    mode,shares,runnable,cpus,raw,avg,total,contrib=row
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        if role=='nice':return nice_model(*params)
        if role=='scale':return 0,scale(params[0])
        return (mode_model if role=='mode' else share_model)(params)
    rc,nice=invoke('nice',(0,MAX-19),5)
    if rc:return 'nice',None
    rc,sc=invoke('scale',(nice[3],),2)
    if rc:return 'scale',None
    rc,m=invoke('mode',(mode,shares,runnable,cpus,sc[0]),6)
    if rc:return 'mode',None
    if m[5]:return 'accepted',m+(m[3],)
    rc,out=invoke('share',(raw,avg,total,contrib,m[3],m[4]),3)
    if rc:return 'share',None
    return 'accepted',m+(out[2],)
def oracle(b,opt,sanitize,tables):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define max(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a>__b?__a:__b;})
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define clamp_t(t,a,l,h) __clamp((t)(a),(t)(l),(t)(h))
#define atomic_long_read(p) (*(p))
#define READ_ONCE(x) (x)
#define MIN_SHARES (1UL << 1)
#define SCHED_CAPACITY_SHIFT SCHED_FIXEDPOINT_SHIFT
_Static_assert(sizeof(long)==8,"LP64 only");
'''+tables+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'scale-macros.h').read_bytes()+(FIX/'macros.h').read_bytes()+b'''
struct task_group {long load_avg,shares,runnable_avg;int supplied_count;};
struct cfs_rq {struct task_group *tg;struct load_weight load;struct {unsigned long load_avg;} avg;long tg_load_avg_contrib;};
static int tg_cpus(struct task_group *tg){return max(1,tg->supplied_count);}
#define __calc_smp_shares original_leaf
'''+(FIX/'group-shares.c').read_bytes()+b'''
#undef __calc_smp_shares
static u64 saved_effective,saved_cap;
static long __calc_smp_shares(struct cfs_rq *rq,long shares,long cap){saved_effective=shares;saved_cap=cap;return original_leaf(rq,shares,cap);}
'''+(FIX/'group-modes.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct task_group tg={.load_avg=in[6],.shares=in[1],.runnable_avg=in[2],.supplied_count=in[3]};
    struct cfs_rq rq={.tg=&tg,.load={.weight=in[4]},.avg={.load_avg=in[5]},.tg_load_avg_contrib=in[7]};
    out[0]=tg_tasks(&tg);out[1]=tg_cpus(&tg);
    out[2]=(in[0]==2)?min(out[0],out[1]):in[0]==3?out[1]:in[0]==4?out[0]:1;
    out[5]=in[0]==0;saved_effective=saved_cap=in[1];
    switch(in[0]){
       case 0:out[6]=calc_up_shares(&rq);break;
       case 1:out[6]=calc_smp_shares(&rq);break;
       case 2:out[6]=calc_concur_shares(&rq);break;
       case 3:out[6]=calc_max_shares(&rq);break;
       case 4:out[6]=calc_tasks_shares(&rq);break;
    }
    out[3]=saved_effective;out[4]=saved_cap;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,abi) for role,(_,abi,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--nice-original',type=Path);p.add_argument('--fair-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args()
    assert bool(a.nice_original)==bool(a.fair_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    tables=checked_source(a.nice_original);check_scale(a.fair_original);check(a.fair_original,a.lag_original)
    for lk,names in [(SHARE_LOCK,['__calc_smp_shares']),(LOCK,['tg_tasks','calc_tasks_shares','calc_max_shares','calc_concur_shares','calc_smp_shares','calc_up_shares'])]:
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.fair_original:
            raw=(a.fair_original/'fair.c').read_bytes();assert b'\n\n'.join(re.search(rb'static (?:inline )?(?:int|long) '+n.encode()+rb'\([\s\S]*?\n\}',raw).group(0) for n in names)+b'\n'==d
    if a.fair_original:assert re.search(rb'# define SCHED_CAPACITY_SHIFT\s+SCHED_FIXEDPOINT_SHIFT',(a.fair_original/'include-sched.h').read_bytes())
    cs=[oracle(b,'O0',False,tables),oracle(b,'O2',False,tables),oracle(b,'O1',True,tables)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,abi,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
            hashes[role]=verify_provider(role,src,x,{'source':saved.get('source_sha256',saved.get('native_source_sha256')),'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'group-mode-chain'));linked(cold,b,'group-mode-chain-cold-b')
    assert (b/'group-mode-chain.so').read_bytes()==(b/'group-mode-chain-cold-b.so').read_bytes()
    rng=random.Random(0x99f);rows=[]
    for mode in range(5):
        for shares in (0,1,1024,1<<30,SMAX,SMAX+1):
            for runnable in (0,1,1024,2048,(2147483647<<10),(2147483648<<10),MAX):
                for cpus in (0,1,2,4,2147483647,2147483648):
                    rows.append((mode,shares,runnable,cpus,1024,1,2,1))
    for k in range(8192):
        rows.append((rng.randrange(5),rng.randrange(1<<32),rng.randrange(1<<20),rng.randrange(32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<40),rng.randrange(1<<32)))
    rows.append((5,1,1,1,1,1,1,1))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];modes={};digest=hashlib.sha256()
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);modes[row[0]]=modes.get(row[0],0)+1
            for c in cs:
                out=(C.c_uint64*7)();c((C.c_uint64*8)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<15Q',*row,*values))
    assert len(modes)==5
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('nice',sources['scale'],objs[1],hashes['nice'])
    except ValueError:rejected.append('wrong_nice_identity')
    else:raise AssertionError('wrong nice provider')
    muts={'mode':(b'concurrent:u64 = call(small,tasks,cpu)',b'concurrent:u64 = call(small,cpu,tasks)'),
        'scale':(b'ten:u64 = const() {"value":10}',b'ten:u64 = const() {"value":9}'),
        'share':(b'product:u64 = int.mul.wrap(dvl,dvs)',b'product:u64 = int.add.wrap(dvl,dvs)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1
        mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    shapes=0
    for row in ((0,0,0,0,0),(3,1024,1024,2,88761*1024)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,47,48,49,64):
                if (il,ol)!=(40,48):assert call(fs['mode'],row,6,il,ol)==(ERR,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied group mode and share arithmetic, supplied CPU count only','comparison_cases':len(accepted),
        'mode_counts':modes,'stage_counts':stages,'native_calls':counts,'shape_refusals':shapes,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'group-mode-chain.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['mode']['source'],'native_object_sha256':hashes['mode']['object'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

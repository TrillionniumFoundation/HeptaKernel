#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full copied PELT entity propagation numeric composition, no live state."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_average_lp64_v1_native import check,FIX as PFIX
from test_linux_sched_load_values_lp64_v1_native import checked as check_scale
from test_linux_sched_pelt_sa_values_lp64_v1_native import model as sa_model,LOCK as SA_LOCK,FIX
from test_linux_sched_pelt_propagate_chain_lp64_v1_native import model as ur_model,LOCK as UR_LOCK
from test_linux_sched_pelt_load_propagate_chain_lp64_v1_native import model as load_model,LOCK as LOAD_LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-sched-pelt-propagate-gate-v1-source-lock.json'
PRIMITIVES={
 'gate':('linux_sched_pelt_propagate_gate_values_lp64_v1','linux_sched_pelt_propagate_gate_values_lp64_v1',None),
 'ur':('linux_sched_pelt_propagate_values_lp64_v1','linux_sched_pelt_propagate_values_lp64_v1','native-linux-sched-pelt-propagate-chain-v1-20261224'),
 'load':('linux_sched_pelt_load_propagate_values_lp64_v1','linux_sched_pelt_load_propagate_values_lp64_v1','native-linux-sched-pelt-load-propagate-chain-v1-20261224'),
 'sa':('linux_sched_pelt_sa_values_lp64_v1','linux_sched_pelt_sa_values_lp64_v1','native-linux-sched-pelt-sa-v1-20261224'),
}
M32=(1<<32)-1
def signed(v):return v if v<1<<63 else v-(1<<64)
def gate_model(row):
    task,cf,pf,ps,cs=row
    if max(task,cf,pf)>1:return ERR,None
    if task or not cf:return 0,(0,cf,pf,ps)
    total=signed(ps)+signed(cs)
    if not -(1<<63)<=total<1<<63:return ERR,None
    return 0,(1,0,1,total&MAX)
MODELS={'gate':gate_model,'ur':ur_model,'load':load_model,'sa':sa_model}
def chain(fs,row,counts=None):
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        return MODELS[role](params)
    task,cf,pf,ps,cs,p,cu,eu,es,pu,pus,cr,er,ers,pr,prs,la,ls,ew,gs,gw,pa,pas=row
    if max(es,pus)>M32 or p>1023:return 'width',None
    rc,g=invoke('gate',row[:5],4)
    if rc:return 'gate',None
    if not g[0]:return 'accepted',g+(eu,es,pu,pus,er,ers,pr,prs,cs,la,ls,pa,pas)
    rc,u=invoke('ur',(1,cu,eu,es,p),5)
    if rc:return 'util',None
    if u[0]:
        rc,us=invoke('sa',(1,pu,pus,u[3],u[4]),4)
        if rc:return 'util_parent',None
        pu,pus=us[0],us[3]
    rc,r=invoke('ur',(0,cr,er,ers,p),5)
    if rc:return 'runnable',None
    if r[0]:
        rc,rs=invoke('sa',(0,pr,prs,r[3],r[4]),4)
        if rc:return 'runnable_parent',None
        pr,prs=rs[0],rs[3]
    rc,l=invoke('load',(cs,ls,la,u[2],ew,gs,gw,p),6)
    if rc:return 'load',None
    if l[1]:
        rc,fsum=invoke('sa',(0,pa,pas,l[4],l[5]),4)
        if rc:return 'load_parent',None
        pa,pas=fsum[0],fsum[3]
    return 'accepted',g+(u[1],u[2],pu,pus,r[1],r[2],pr,prs,l[0],l[3],l[2],pa,pas)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    ff=ROOT/'tests/linux_reference/sched_fair_locked'
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
#define max_t(t,a,b) ({t a1=(a);t b1=(b);a1>b1?a1:b1;})
#define min_t(t,a,b) ({t a1=(a);t b1=(b);a1<b1?a1:b1;})
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
#define min(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1<b1?a1:b1;})
#define trace_pelt_cfs_tp(x) ((void)(x))
#define trace_pelt_se_tp(x) ((void)(x))
'''+(PFIX/'sched-avg.h').read_bytes()+(PFIX/'sched-pelt.h').read_bytes()+(PFIX/'divider.h').read_bytes()+
    (PFIX/'capacity-shift.h').read_bytes()+(ff/'include-sched-types.h').read_bytes()+(ff/'scale-macros.h').read_bytes()+(PFIX/'div-u64.c').read_bytes()+
    (FIX/'pelt-sa-macros.h').read_bytes()+b'''
struct cfs_rq {struct sched_avg avg;struct load_weight load;long prop_runnable_sum;int propagate;};
struct sched_entity {struct sched_avg avg;struct load_weight load;struct cfs_rq *parent,*child;bool task;};
static bool entity_is_task(struct sched_entity *se){return se->task;}
static struct cfs_rq *group_cfs_rq(struct sched_entity *se){return se->child;}
static struct cfs_rq *cfs_rq_of(struct sched_entity *se){return se->parent;}
'''+(FIX/'pelt-propagate.c').read_bytes()+(FIX/'pelt-load-propagate.c').read_bytes()+(FIX/'pelt-propagate-gate.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_rq parent={0},child={0};struct sched_entity se={.parent=&parent,.child=&child,.task=in[0]};
    child.propagate=in[1];parent.propagate=in[2];memcpy(&parent.prop_runnable_sum,&in[3],8);memcpy(&child.prop_runnable_sum,&in[4],8);
    parent.avg.period_contrib=in[5];
    child.avg.util_avg=in[6];se.avg.util_avg=in[7];se.avg.util_sum=in[8];parent.avg.util_avg=in[9];parent.avg.util_sum=in[10];
    child.avg.runnable_avg=in[11];se.avg.runnable_avg=in[12];se.avg.runnable_sum=in[13];parent.avg.runnable_avg=in[14];parent.avg.runnable_sum=in[15];
    se.avg.load_avg=in[16];se.avg.load_sum=in[17];se.load.weight=in[18];child.avg.load_sum=in[19];child.load.weight=in[20];parent.avg.load_avg=in[21];parent.avg.load_sum=in[22];
    out[0]=propagate_entity_load_avg(&se);out[1]=child.propagate;out[2]=parent.propagate;out[3]=(u64)parent.prop_runnable_sum;
    out[4]=se.avg.util_avg;out[5]=se.avg.util_sum;out[6]=parent.avg.util_avg;out[7]=parent.avg.util_sum;
    out[8]=se.avg.runnable_avg;out[9]=se.avg.runnable_sum;out[10]=parent.avg.runnable_avg;out[11]=parent.avg.runnable_sum;
    out[12]=(u64)child.prop_runnable_sum;out[13]=se.avg.load_avg;out[14]=se.avg.load_sum;out[15]=parent.avg.load_avg;out[16]=parent.avg.load_sum;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,abi) for role,(_,abi,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original);check_scale(a.fair_original)
    for lk in (LOCK,SA_LOCK,UR_LOCK,LOAD_LOCK):
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.fair_original:
            raw=(a.fair_original/'fair.c').read_bytes();hdr=(a.fair_original/'sched.h').read_bytes();types=(a.fair_original/'compiler_types.h').read_bytes()
            if lk==LOCK:
                exact=b'\n\n'.join(re.search(rb'static inline (?:void|int) '+n.encode()+rb'\([\s\S]*?\n\}',raw).group(0) for n in ('add_tg_cfs_propagate','propagate_entity_load_avg'))+b'\n'
            elif lk==UR_LOCK:exact=b'\n\n'.join(re.search(rb'static inline void\n'+n.encode()+rb'\([\s\S]*?\n\}',raw).group(0) for n in ('update_tg_cfs_util','update_tg_cfs_runnable'))+b'\n'
            elif lk==LOAD_LOCK:exact=re.search(rb'static inline long se_weight\([\s\S]*?\n\}',hdr).group(0)+b'\n\n'+re.search(rb'static inline void\nupdate_tg_cfs_load\([\s\S]*?\n\}',raw).group(0)+b'\n'
            else:
                t=lock['original_compiler_types'];assert (len(types),sha(types),blob(types))==(t['bytes'],t['sha256'],t['blob'])
                exact=re.search(rb'#define __scalar_type_to_signed_cases[\s\S]*?default: \(x\)\)\)',types).group(0)+b'\n\n'+b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'#define add_positive[\s\S]*?\} while \(0\)',rb'#define __update_sa[\s\S]*?\} while \(0\)'))+b'\n'
            assert exact==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,abi,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'entity-propagate'));linked(cold,b,'entity-propagate-cold-b')
    assert (b/'entity-propagate.so').read_bytes()==(b/'entity-propagate-cold-b.so').read_bytes()
    rng=random.Random(0xe17);rows=[]
    for k in range(8192):
        r=[rng.randrange(1<<64) for _ in range(23)]
        for i in (0,1,2):r[i]=rng.randrange(2)
        if k%2:r[0]=0;r[1]=1
        r[5]=rng.randrange(1024);r[8]=rng.randrange(1<<32);r[10]=rng.randrange(1<<32);r[17]=rng.randrange(46719+r[5])
        r[18]=rng.choice([0,1,1048576,MAX]);r[20]=rng.choice([0,1,1048576,MAX,1<<42])
        if k%3==0:r[4]=0
        rows.append(tuple(r))
    base=[0]*23;base[1]=1;base[18]=1048576
    rows.append(tuple(base))
    for i,v in ((0,2),(5,1024),(3,(1<<63)-1),(13,1<<63),(17,MAX)):
        row=base.copy();row[i]=v
        if i==3:row[4]=1
        if i==13:row[11]=1
        rows.append(tuple(row))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();propagations=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);propagations+=values[0]
            for c in cs:
                out=(C.c_uint64*17)();c((C.c_uint64*23)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<40Q',*row,*values))
    assert propagations and stages.get('gate') and stages.get('runnable') and stages.get('load') and stages.get('width')
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('sa',sources['gate'],objs[0],hashes['sa'])
    except ValueError:rejected.append('wrong_sa_identity')
    else:raise AssertionError('wrong provider')
    muts={'gate':(b'active:bool = bool.and(taskoff,childon)',b'active:bool = bool.or(taskoff,childon)'),
        'ur':(b'min_div:u64 = const() {"value":46718}',b'min_div:u64 = const() {"value":46719}'),
        'load':(b'narrowed:u64 = bit.and(xw,m32_x)',b'narrowed:u64 = bit.and(xw,xw)'),
        'sa':(b'higher:bool = compare.gt(ps,pb)',b'higher:bool = compare.lt(ps,pb)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    shapes=0
    for row in ((0,1,0,0,1),(1,1,0,0,1)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(40,32):assert call(fs['gate'],row,4,il,ol)==(ERR,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied PELT entity propagation gate and util/runnable/weighted load value chain','comparison_cases':len(accepted),
        'propagated_cases':propagations,'stage_counts':stages,'shape_refusals':shapes,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'entity-propagate.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['gate']['source'],'native_object_sha256':hashes['gate']['object'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

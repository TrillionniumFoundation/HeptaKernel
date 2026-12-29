#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied PELT time/sums/averages and decayed/skip predicates."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_average_lp64_v1_native import model as avg_model,check as check_avg
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import model as clock_model,check,oracle as clock_oracle,objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-decayed-v1-source-lock.json'
PRIMITIVES={
 'clock':('linux_sched_pelt_update_clock_values_lp64_v1','native-linux-sched-pelt-clock-values-v1-20261224'),
 'average':('linux_sched_pelt_average_lp64_v1','native-linux-sched-pelt-average-v1-20261224'),
 'decayed':('linux_sched_pelt_decayed_values_lp64_v1',None),
}
M32=(1<<32)-1
def model(row):
    l,r,u,la,ra,ua,w,child,contrib,prop=row
    if u>M32 or max(child,prop)>1:return ERR,None
    decayed=int(not(l or r or u));warn=int(decayed and bool(la or ra or ua))
    queue=int(not w and decayed and not child and not contrib)
    return 0,(decayed,warn,queue,int(not w and warn),int(not(la or ua or prop)))
def chain(fs,row,counts=None):
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        if role=='clock':return clock_model(*params)
        if role=='average':return avg_model(*params)
        return model(params)
    rc,c=invoke('clock',row[:9],6)
    if rc:return 'clock',None
    la,ra,ua,w,child,contrib,prop=row[9:]
    if c[0]:
        rc,a=invoke('average',(row[6],*c[2:]),4)
        if rc:return 'average',None
        la,ra,ua=a[1:]
    rc,d=invoke('decayed',(*c[2:5],la,ra,ua,w,child,contrib,prop),5)
    if rc:return 'decayed',None
    return 'accepted',c+(la,ra,ua)+d
def oracle(b,opt,sanitize=False):
    clock_oracle(b,opt)
    p=b/(opt+('-ubsan' if sanitize else '')+'-decayed.c')
    p.write_bytes(b'#define oracle previous_clock_oracle\n'+(b/(opt+'.c')).read_bytes()+b'''
#undef oracle
#include <stdbool.h>
static int warning;
#define WARN_ON_ONCE(x) do {warning=!!(x);}while(0)
struct cfs_rq {struct sched_avg avg;struct load_weight load;bool child;bool propagate;u64 tg_load_avg_contrib;};
struct sched_entity {struct sched_avg avg;struct cfs_rq *group;};
static bool child_cfs_rq_on_list(struct cfs_rq *rq){return rq->child;}
static struct cfs_rq *group_cfs_rq(struct sched_entity *se){return se->group;}
'''+(FIX/'pelt-decayed.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_rq rq={.avg={.last_update_time=in[1],.period_contrib=in[2],.load_sum=in[3],.runnable_sum=in[4],.util_sum=in[5],.load_avg=in[9],.runnable_avg=in[10],.util_avg=in[11]},.load={.weight=in[12]},.child=in[13],.tg_load_avg_contrib=in[14],.propagate=in[15]};
    struct sched_avg *sa=&rq.avg;out[0]=___update_load_sum(in[0],sa,in[6],in[7],in[8]);
    out[1]=sa->last_update_time;out[2]=sa->load_sum;out[3]=sa->runnable_sum;out[4]=sa->util_sum;out[5]=sa->period_contrib;
    if(out[0])___update_load_avg(sa,in[6]);
    out[6]=sa->load_avg;out[7]=sa->runnable_avg;out[8]=sa->util_avg;
    warning=0;out[9]=load_avg_is_decayed(sa);out[10]=warning;
    warning=0;out[11]=cfs_rq_is_decayed(&rq);out[12]=warning;
    struct sched_entity se={.avg=*sa,.group=&rq};out[13]=skip_blocked_update(&se);
}
''')
    lib=p.with_suffix('.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original);check_avg(a.pelt_original,a.fair_original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();assert b'\n\n'.join(re.search(rb'static inline bool '+n.encode()+rb'\([^;\n]*\)\n\{[\s\S]*?\n\}',raw).group(0) for n in ('load_avg_is_decayed','cfs_rq_is_decayed','skip_blocked_update'))+b'\n'==d
    # Existing clock leaf already verified its exact original source. Ordinary
    # C flags are unchanged for clock; UBSan included for this valid range.
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'decayed-chain'));linked(cold,b,'decayed-chain-cold-b')
    assert (b/'decayed-chain.so').read_bytes()==(b/'decayed-chain-cold-b.so').read_bytes()
    rng=random.Random(0xdeca);rows=[]
    for k in range(8192):
        last=rng.randrange(1<<64);ticks=rng.choice([0,1,1023,1024,32768,1<<22]);now=(last+ticks*1024)&MAX
        vals=[rng.choice([0,1,rng.randrange(1<<32)]) for _ in range(3)]
        load=rng.choice([0,1,1024]);runnable=rng.choice([0,1]);running=rng.randrange(2)
        rows.append((now,last,rng.randrange(1024),*vals,load,runnable,running,*(rng.choice([0,1,rng.randrange(1024)]) for _ in range(3)),rng.choice([0,1,1024]),rng.randrange(2),rng.choice([0,1]),rng.randrange(2)))
    base=(0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0)
    rows.append(base)
    for j,v in ((2,1024),(5,M32+1),(13,2),(15,2)):
        r=list(base);r[j]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();decayed=warn=skip=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);decayed+=values[9];warn+=values[10];skip+=values[13]
            for c in cs:
                out=(C.c_uint64*14)();c((C.c_uint64*16)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<30Q',*row,*values))
    assert decayed and warn and skip
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('average',sources['decayed'],objs[2],hashes['average'])
    except ValueError:rejected.append('wrong_average_identity')
    else:raise AssertionError('wrong provider')
    muts={'decayed':(b'sum_b:u64 = bit.or(sum_a,cu)',b'sum_b:u64 = bit.and(sum_a,cu)')}
    # Perturb the actual native average divisor and clock tick scaling using
    # exact source patterns only.
    for role in ('average','clock'):
        for line in sources[role].splitlines():
            if (role=='average' and b'46718' in line) or (role=='clock' and b'1023' in line):
                old=line;new=line.replace(b'46718',b'46719').replace(b'1023',b'1022');muts[role]=(old,new);break
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    shapes=0
    for row in ((0,0,0,1,0,0,0,0,0,0),(1,2,3,4,5,6,7,1,8,1)):
        for il in (0,1,79,80,81,96):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(80,40):assert call(fs['decayed'],row,5,il,ol)==(ERR,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied PELT clock-average and decayed/skip predicates','comparison_cases':len(accepted),
        'decayed_cases':decayed,'warning_cases':warn,'skip_cases':skip,'stage_counts':stages,'shape_refusals':shapes,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'decayed-chain.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['decayed']['source'],'native_object_sha256':hashes['decayed']['object'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

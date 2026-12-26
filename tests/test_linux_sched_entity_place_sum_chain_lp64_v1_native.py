#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied EEVDF placement, rebase, weighted sum addition and eligibility values."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_vruntime_average_values_lp64_v1_native import verify
from test_linux_sched_entity_place_chain_lp64_v1_native import FIX,FFIX,LOCK as PLACE_LOCK
from test_linux_sched_entity_place_rebase_chain_lp64_v1_native import chain as place_chain,oracle as base_oracle
from test_linux_sched_vruntime_sum_values_lp64_v1_native import model as sum_model,LOCK as SUM_LOCK
from test_linux_sched_vruntime_eligible_values_lp64_v1_native import model as eligible_model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
PRIMITIVES={
 'average':('linux_sched_vruntime_average_values_lp64_v1','native-linux-sched-vruntime-average-v1-20261224'),
 'fair':('linux_sched_fair_delta_lp64_v1','native-linux-sched-fair-delta-v1-20261224'),
 'place':('linux_sched_entity_place_values_lp64_v1','native-linux-sched-entity-place-chain-v1-20261224'),
 'rebase':('linux_sched_zero_vruntime_values_lp64_v1','native-linux-sched-entity-place-rebase-chain-v1-20261224'),
 'sum':('linux_sched_vruntime_sum_values_lp64_v1','native-linux-sched-vruntime-sum-v1-20261224'),
 'eligible':('linux_sched_vruntime_eligible_values_lp64_v1','native-linux-sched-vruntime-eligible-v1-20261224'),
}
def chain(fs,row,counts=None):
    stage,p=place_chain(fs,row,counts)
    if stage!='accepted':return stage,None
    sum_,base,zero,cur,cv,cw,shift,*_=row;ew=row[16]
    params=(0,p[13],base,p[14],p[5],ew,shift)
    if counts is not None:counts['sum']+=1
    rc,s=call(fs['sum'],params,6) if fs else sum_model(params)
    if rc:return 'sum',None
    ep=(s[3],s[4],p[14],p[5],cur,cv,cw,shift)
    if counts is not None:counts['eligible']+=1
    rc,e=call(fs['eligible'],ep,4) if fs else eligible_model(*ep)
    if rc:return 'eligible',None
    return 'accepted',p+s+(e[3],)
def oracle(b,opt,sanitize,wide):
    # Reuse exact previous C fixture construction, then add two original
    # copied scalar functions; never execute real enqueue or RB routines.
    tag=opt+('-ubsan' if sanitize else '')
    base_oracle(b,opt,sanitize)
    p=b/(tag+('-wide' if wide else '-fallback')+'-sum.c')
    p.write_bytes(b'#define oracle place_stage_oracle\n'+(b/(tag+'.c')).read_bytes()+b'''
#undef oracle
#undef WARN_ON_ONCE
static int sum_warning;
#define WARN_ON_ONCE(x) do {sum_warning=!!(x);}while(0)
#define check_mul_overflow(a,b,p) __builtin_mul_overflow(a,b,p)
'''+(b'#define CONFIG_ARCH_SUPPORTS_INT128 1\n' if wide else b'')+(FIX/'vruntime-sum.c').read_bytes()+(FFIX/'eligible.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    (void)sum_w_vruntime_sub;
    place_stage_oracle(in,out);
    struct cfs_rq rq={.zero_vruntime=out[14],.sum_weight=in[1],.sum_shift=in[6]};
    memcpy(&rq.sum_w_vruntime,&out[13],8);
    struct sched_entity se={.vruntime=out[5],.h_load={.weight=in[16]}};
    struct sched_entity curr={.vruntime=in[4],.h_load={.weight=in[5]},.on_rq=in[3]==2};rq.curr=in[3]?&curr:0;
    out[15]=avg_vruntime_weight(&rq,in[16]);out[16]=(u64)entity_key(&rq,&se);out[17]=out[15]*out[16];sum_warning=0;
    __sum_w_vruntime_add(&rq,&se);
    out[18]=(u64)rq.sum_w_vruntime;out[19]=rq.sum_weight;out[20]=sum_warning;out[21]=entity_eligible(&rq,&se);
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
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.fair_original,a.pelt_original)
    for lk,patterns in [(PLACE_LOCK,(rb'static void\nplace_entity\([\s\S]*?\n\}',)),(SUM_LOCK,(rb'static inline void\n__sum_w_vruntime_add\([\s\S]*?\n\}',rb'static void\nsum_w_vruntime_sub\([\s\S]*?\n\}'))]:
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.fair_original:assert b'\n\n'.join(re.search(p,(a.fair_original/'fair.c').read_bytes()).group(0) for p in patterns)+b'\n'==d
    cs=[oracle(b,opt,ubsan,wide) for wide in (True,False) for opt,ubsan in [('O0',False),('O2',False),('O1',True)]]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'place-sum'));linked(cold,b,'place-sum-cold-b')
    assert (b/'place-sum.so').read_bytes()==(b/'place-sum-cold-b.so').read_bytes()
    rng=random.Random(0xee7fa);rows=[]
    SMAX=(1<<63)-1
    for k in range(8192):
        if k%2:
            sum_=rng.randrange(-(1<<40),1<<40)&MAX;base=rng.randrange(1<<24);cw=rng.randrange(1<<24);ew=rng.randrange(1,1<<24);lag=rng.randrange(-(1<<24),1<<24)&MAX
        else:
            sum_=rng.randrange(1<<64);base=rng.randrange(1<<63);cw=rng.randrange(1<<64);ew=rng.randrange(1<<64);lag=rng.randrange(1<<64)
        rows.append((sum_,base,rng.randrange(1<<64),rng.randrange(3),rng.randrange(1<<64),cw,rng.randrange(11),rng.randrange(8),rng.randrange(4),rng.randrange(8),lag,rng.randrange(1<<64),rng.randrange(2),rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<32),ew))
    base=(1,1,0,0,0,0,0,1,0,1,1,0,0,0,0,1000,2)
    rows.extend([base,(0,SMAX,0,0,0,0,0,0,0,0,0,0,0,0,0,1000,1),(SMAX-1,SMAX,0,0,0,0,0,1,0,1,MAX-9,0,0,0,0,1000,1)])
    for j,v in ((1,1<<63),(13,2),(16,0),(9,8)):
        r=list(base);r[j]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();updates=eligible=warning=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);updates+=values[9];eligible+=values[21];warning+=values[20]
            for c in cs:
                out=(C.c_uint64*22)();c((C.c_uint64*17)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<39Q',*row,*values))
    assert updates and eligible and stages.get('sum') and stages.get('eligible'),(updates,eligible,stages)
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('sum',sources['place'],objs[2],hashes['sum'])
    except ValueError:rejected.append('wrong_sum_identity')
    else:raise AssertionError('wrong provider')
    muts={'sum':(b'product:u64 = int.mul.wrap(key,actual)',b'product:u64 = int.add.wrap(key,actual)'),
          'eligible':(b'branch eligible_p yes() no()',b'branch eligible_p no() yes()')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    receipt={'status':'PASS','scope':'ordinary linked copied EEVDF placement-rebase-sum-eligibility arithmetic, no enqueue operation','comparison_cases':len(accepted),
        'second_rebase_cases':updates,'eligible_cases':eligible,'warning_cases':warning,'stage_counts':stages,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'place-sum.so').read_bytes()),'provider_identities':hashes,
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

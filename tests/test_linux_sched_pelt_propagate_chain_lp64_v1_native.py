#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied runnable/util propagation and actual native typed sum updates."""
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
from test_linux_sched_pelt_sa_values_lp64_v1_native import model as sa_model,LOCK as SA_LOCK,FIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_pelt_propagate_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-propagate-v1-source-lock.json'
PRIMITIVES={
 'propagate':('linux_sched_pelt_propagate_values_lp64_v1',None),
 'sa':('linux_sched_pelt_sa_values_lp64_v1','native-linux-sched-pelt-sa-v1-20261224'),
}
M32=(1<<32)-1
def signed(v):return v if v<1<<63 else v-(1<<64)
def model(row):
    mode,child,avg,sum_,p=row
    if mode>1 or p>1023 or mode==1 and sum_>M32:return ERR,None
    da=(child-avg)&MAX
    if not da:return 0,(0,avg,sum_,0,0)
    new_sum=(child*(46718+p))&(M32 if mode else MAX)
    delta=signed(new_sum)-signed(sum_)
    if not -(1<<63)<=delta<1<<63:return ERR,None
    return 0,(1,child,new_sum,da,delta&MAX)
def chain(fs,row,counts=None):
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        return (model if role=='propagate' else sa_model)(params)
    mode,child,oldavg,oldsum,period,pa,ps=row
    if mode==1 and ps>M32:return 'parent_width',None
    rc,p=invoke('propagate',row[:5],5)
    if rc:return 'propagate',None
    if not p[0]:return 'accepted',p+(pa,ps)
    rc,s=invoke('sa',(mode,pa,ps,p[3],p[4]),4)
    if rc:return 'sa',None
    return 'accepted',p+(s[0],s[3])
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
#define max_t(t,a,b) ({t a1=(a);t b1=(b);a1>b1?a1:b1;})
'''+(PFIX/'sched-avg.h').read_bytes()+(PFIX/'sched-pelt.h').read_bytes()+(PFIX/'divider.h').read_bytes()+
    (FIX/'pelt-sa-macros.h').read_bytes().replace(b'#define __update_sa(',b'#define original_update_sa(')+b'''
static u64 changed,delta_avg_copy,delta_sum_copy;
#define __update_sa(s,n,da,ds) do {changed=1;delta_avg_copy=(u64)(da);delta_sum_copy=(u64)(ds);original_update_sa(s,n,da,ds);}while(0)
struct sched_entity {struct sched_avg avg;};
struct cfs_rq {struct sched_avg avg;};
'''+(FIX/'pelt-propagate.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out) {
    struct cfs_rq parent={0},child={0};struct sched_entity se={0};parent.avg.period_contrib=in[4];
    changed=delta_avg_copy=delta_sum_copy=0;
    if(in[0]){
        parent.avg.util_avg=in[5];parent.avg.util_sum=in[6];child.avg.util_avg=in[1];se.avg.util_avg=in[2];se.avg.util_sum=in[3];
        update_tg_cfs_util(&parent,&se,&child);out[1]=se.avg.util_avg;out[2]=se.avg.util_sum;out[5]=parent.avg.util_avg;out[6]=parent.avg.util_sum;
    }else{
        parent.avg.runnable_avg=in[5];parent.avg.runnable_sum=in[6];child.avg.runnable_avg=in[1];se.avg.runnable_avg=in[2];se.avg.runnable_sum=in[3];
        update_tg_cfs_runnable(&parent,&se,&child);out[1]=se.avg.runnable_avg;out[2]=se.avg.runnable_sum;out[5]=parent.avg.runnable_avg;out[6]=parent.avg.runnable_sum;
    }
    out[0]=changed;out[3]=delta_avg_copy;out[4]=delta_sum_copy;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    sl=json.loads(SA_LOCK.read_text());e=sl['fixture'];sd=(ROOT/e['path']).read_bytes();assert (len(sd),sha(sd),blob(sd))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();types=(a.fair_original/'compiler_types.h').read_bytes();e=sl['original_compiler_types'];assert (len(types),sha(types),blob(types))==(e['bytes'],e['sha256'],e['blob'])
        assert b'\n\n'.join(re.search(rb'static inline void\n'+n.encode()+rb'\([\s\S]*?\n\}',raw).group(0) for n in ('update_tg_cfs_util','update_tg_cfs_runnable'))+b'\n'==d
        assert re.search(rb'#define __scalar_type_to_signed_cases[\s\S]*?default: \(x\)\)\)',types).group(0)+b'\n\n'+b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'#define add_positive[\s\S]*?\} while \(0\)',rb'#define __update_sa[\s\S]*?\} while \(0\)'))+b'\n'==sd
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'propagate-chain'));linked(cold,b,'propagate-chain-cold-b')
    assert (b/'propagate-chain.so').read_bytes()==(b/'propagate-chain-cold-b.so').read_bytes()
    rng=random.Random(0xfef);rows=[];edges=(0,1,1024,M32,1<<63,MAX)
    for mode in range(2):
        for child in edges:
            for avg in edges:
                for sum_ in edges:
                    for period in (0,1,1023,1024):
                        rows.append((mode,child,avg,sum_,period,MAX,M32))
    for k in range(8192):
        mode=rng.randrange(2);mask=M32 if mode else MAX
        rows.append((mode,rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(mask+1),rng.randrange(1024),rng.randrange(1<<64),rng.randrange(mask+1)))
    rows.extend([(2,0,0,0,0,0,0),(1,0,0,0,0,0,M32+1)])
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();changed=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);changed+=values[0]
            for c in cs:
                out=(C.c_uint64*7)();c((C.c_uint64*7)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<14Q',*row,*values))
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('sa',sources['propagate'],objs[0],hashes['sa'])
    except ValueError:rejected.append('wrong_sa_identity')
    else:raise AssertionError('wrong provider')
    muts={'propagate':(b'min_div:u64 = const() {"value":46718}',b'min_div:u64 = const() {"value":46719}'),
        'sa':(b'higher:bool = compare.gt(ps,pb)',b'higher:bool = compare.lt(ps,pb)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    shapes=0
    for row in ((0,1,0,0,0),(1,1,0,0,1023)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(40,40):assert call(fs['propagate'],row,5,il,ol)==(ERR,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied PELT runnable/util propagation and typed sum floor','comparison_cases':len(accepted),
        'changed_cases':changed,'stage_counts':stages,'shape_refusals':shapes,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'propagate-chain.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['propagate']['source'],'native_object_sha256':hashes['propagate']['object'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

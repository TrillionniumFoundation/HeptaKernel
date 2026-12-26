#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied PELT weighted load propagation with real typed floor provider."""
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
from test_linux_sched_load_values_lp64_v1_native import checked as check_scale,scale
from test_linux_sched_pelt_sa_values_lp64_v1_native import model as sa_model,LOCK as SA_LOCK,FIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_pelt_load_propagate_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-load-propagate-v1-source-lock.json'
PRIMITIVES={
 'propagate':('linux_sched_pelt_load_propagate_values_lp64_v1','linux_sched_pelt_load_propagate_values_lp64_v1',None),
 'sa':('linux_sched_pelt_sa_values_lp64_v1','linux_sched_pelt_sa_values_lp64_v1','native-linux-sched-pelt-sa-v1-20261224'),
 'scale':('linux_sched_load_values_lp64_v1','linux_sched_load_scale_lp64_v1','native-linux-sched-load-values-v1-20261224'),
}
M32=(1<<32)-1;SMAX=(1<<63)-1
def signed(v):return v if v<1<<63 else v-(1<<64)
def model(row):
    prop,esum,eavg,util,ew,gsum,gw,period=row
    if period>1023 or util>M32 or esum>46718+period:return ERR,None
    if not prop:return 0,(0,0,esum,eavg,0,0)
    div=46718+period
    if signed(prop)>=0:r=min(signed((prop+esum)&MAX),div)
    else:
        down=scale(gw)[1];narrowed=down&M32
        if down and not narrowed:return ERR,None
        estimate=gsum//narrowed if down else 0
        r=min(esum,estimate)
    r=max(r,util>>10);weight=scale(ew)[1];weighted=weight*r
    if weighted>SMAX:return ERR,None
    avg=weighted//div;delta_avg=(avg-eavg)&MAX
    if not delta_avg:return 0,(0,0,esum,eavg,0,0)
    return 0,(0,1,r,avg,delta_avg,(weighted-weight*esum)&MAX)
def chain(fs,row,counts=None):
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        if role=='scale':return 0,scale(params[0])
        return (model if role=='propagate' else sa_model)(params)
    rc,p=invoke('propagate',row[:8],6)
    if rc:return 'propagate',None
    if not p[1]:return 'accepted',p+row[8:]
    # Independently call real native scale provider and verify weighted sum
    # delta against the supplied entity weight when propagation changes.
    rc,w=invoke('scale',(row[4],),2);assert rc==0
    if ((w[1]*p[2]-w[1]*row[1])&MAX)!=p[5]:return 'cross',None
    rc,s=invoke('sa',(0,*row[8:],p[4],p[5]),4)
    if rc:return 'sa',None
    return 'accepted',p+(s[0],s[3])
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    ff=ROOT/'tests/linux_reference/sched_fair_locked'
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
#define min_t(t,a,b) ({t a1=(a);t b1=(b);a1<b1?a1:b1;})
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
#define min(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1<b1?a1:b1;})
'''+(PFIX/'sched-avg.h').read_bytes()+(PFIX/'sched-pelt.h').read_bytes()+(PFIX/'divider.h').read_bytes()+
    (PFIX/'capacity-shift.h').read_bytes()+(ff/'include-sched-types.h').read_bytes()+(ff/'scale-macros.h').read_bytes()+
    (PFIX/'div-u64.c').read_bytes()+(FIX/'pelt-sa-macros.h').read_bytes().replace(b'#define __update_sa(',b'#define original_update_sa(')+b'''
static u64 changed,delta_avg_copy,delta_sum_copy;
#define __update_sa(s,n,da,ds) do {changed=1;delta_avg_copy=(u64)(da);delta_sum_copy=(u64)(ds);original_update_sa(s,n,da,ds);}while(0)
struct sched_entity {struct sched_avg avg;struct load_weight load;};
struct cfs_rq {struct sched_avg avg;struct load_weight load;long prop_runnable_sum;};
'''+(FIX/'pelt-load-propagate.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_rq parent={0},child={0};struct sched_entity se={0};parent.avg.period_contrib=in[7];parent.avg.load_avg=in[8];parent.avg.load_sum=in[9];
    memcpy(&child.prop_runnable_sum,&in[0],8);se.avg.load_sum=in[1];se.avg.load_avg=in[2];se.avg.util_sum=in[3];se.load.weight=in[4];child.avg.load_sum=in[5];child.load.weight=in[6];
    changed=delta_avg_copy=delta_sum_copy=0;
    update_tg_cfs_load(&parent,&se,&child);out[0]=(u64)child.prop_runnable_sum;out[1]=changed;out[2]=se.avg.load_sum;out[3]=se.avg.load_avg;out[4]=delta_avg_copy;out[5]=delta_sum_copy;out[6]=parent.avg.load_avg;out[7]=parent.avg.load_sum;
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
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    sl=json.loads(SA_LOCK.read_text());e=sl['fixture'];sd=(ROOT/e['path']).read_bytes();assert (len(sd),sha(sd),blob(sd))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();types=(a.fair_original/'compiler_types.h').read_bytes();e=sl['original_compiler_types'];assert (len(types),sha(types),blob(types))==(e['bytes'],e['sha256'],e['blob'])
        hdr=(a.fair_original/'sched.h').read_bytes();assert re.search(rb'static inline long se_weight\([\s\S]*?\n\}',hdr).group(0)+b'\n\n'+re.search(rb'static inline void\nupdate_tg_cfs_load\([\s\S]*?\n\}',raw).group(0)+b'\n'==d
        assert re.search(rb'#define __scalar_type_to_signed_cases[\s\S]*?default: \(x\)\)\)',types).group(0)+b'\n\n'+b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'#define add_positive[\s\S]*?\} while \(0\)',rb'#define __update_sa[\s\S]*?\} while \(0\)'))+b'\n'==sd
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,abi,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'load-propagate-chain'));linked(cold,b,'load-propagate-chain-cold-b')
    assert (b/'load-propagate-chain.so').read_bytes()==(b/'load-propagate-chain-cold-b.so').read_bytes()
    rng=random.Random(0xfe10);rows=[]
    for k in range(8192):
        period=rng.randrange(1024)
        rows.append((rng.choice([0,1,MAX,rng.randrange(1<<64)]),rng.randrange(46719+period),rng.randrange(1<<64),rng.randrange(1<<32),
            rng.choice([0,1,1048576,MAX,rng.randrange(1<<40)]),rng.randrange(1<<64),rng.choice([0,1,1048576,MAX]),period,rng.randrange(1<<64),rng.randrange(1<<64)))
    base=(1,1,0,0,1048576,100,1048576,0,0,0)
    rows.extend([(MAX,100,0,0,1048576,1,1<<42,0,0,0),base,(0,*base[1:]),(MAX,*base[1:]),(1,1,0,M32,MAX,100,1,0,0,0),(1,46719,*base[2:]),(1,*base[1:7],1024,*base[8:])])
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();changed=negative=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);changed+=values[1];negative+=signed(row[0])<0
            for c in cs:
                out=(C.c_uint64*8)();c((C.c_uint64*10)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<18Q',*row,*values))
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('sa',sources['propagate'],objs[0],hashes['sa'])
    except ValueError:rejected.append('wrong_sa_identity')
    else:raise AssertionError('wrong provider')
    muts={'propagate':('propagate',b'min_div:u64 = const() {"value":46718}',b'min_div:u64 = const() {"value":46719}'),
        'divisor_width':('propagate',b'narrowed:u64 = bit.and(xw,m32_x)',b'narrowed:u64 = bit.and(xw,xw)'),
        'sa':('sa',b'higher:bool = compare.gt(ps,pb)',b'higher:bool = compare.lt(ps,pb)'),
        'scale':('scale',b'ten:u64 = const() {"value":10}',b'ten:u64 = const() {"value":9}')}
    detected=[]
    for label,(role,old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+label);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+label))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(label);break
        else:raise AssertionError(label)
    shapes=0
    for row in (base[:8],rows[0][:8]):
        for il in (0,1,63,64,65,80):
            for ol in (0,1,47,48,49,64):
                if (il,ol)!=(64,48):assert call(fs['propagate'],row,6,il,ol)==(ERR,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied PELT weighted load propagation and typed sum floor','comparison_cases':len(accepted),
        'changed_cases':changed,'negative_contribution_cases':negative,'stage_counts':stages,'shape_refusals':shapes,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'load-propagate-chain.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['propagate']['source'],'native_object_sha256':hashes['propagate']['object'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

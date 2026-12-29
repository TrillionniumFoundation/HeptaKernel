#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied PELT attach/detach arithmetic and actual native typed sum chain."""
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
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-attach-v1-source-lock.json'
PRIMITIVES={
 'coeff':('linux_sched_pelt_attach_coeff_values_lp64_v1',None),
 'sa':('linux_sched_pelt_sa_values_lp64_v1','native-linux-sched-pelt-sa-v1-20261224'),
}
M32=(1<<32)-1;SMAX=(1<<63)-1
def signed(v):return v if v<=SMAX else v-(1<<64)
def model(row):
    mode,p,raw,la,ua,ra,l,u,r,prop=row
    if mode>1 or p>1023 or u>M32:return ERR,None
    w=scale(raw)[1]
    if mode:
        pd=(-l)&MAX;da=(-la)&MAX;ds=(w*pd)&MAX
    else:
        div=46718+p;u=(ua*div)&M32;r=(ra*div)&MAX;l=(la*div)&MAX
        if w<l:
            denom=w&M32
            if not denom:return ERR,None
            l//=denom
        else:l=1
        pd=l;da=la;ds=(w*l)&MAX
    new=signed(prop)+signed(pd)
    if not -(1<<63)<=new<=SMAX:return ERR,None
    return 0,(l,u,r,da,ds,pd,new&MAX)
def chain(fs,row,counts=None):
    mode,p,raw,la,ua,ra,l,u,r,prop,pt,et,ep,pla,pls,pua,pus,pra,prs,pf=row
    if ep>M32 or pus>M32 or pf>1:return 'width',None
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        return (model if role=='coeff' else sa_model)(params)
    rc,c=invoke('coeff',row[:10],7)
    if rc:return 'coeff',None
    rc,sl=invoke('sa',(0,pla,pls,c[3],c[4]),4)
    if rc:return 'load',None
    if mode:
        rc,su=invoke('sa',(1,pua,pus,(-ua)&MAX,(-u)&MAX),4)
        if rc:return 'util',None
        rc,sr=invoke('sa',(0,pra,prs,(-ra)&MAX,(-r)&MAX),4)
        if rc:return 'runnable',None
        pua,pus,pra,prs=su[0],su[3],sr[0],sr[3]
    else:
        et=pt;ep=p
        pua=(pua+ua)&MAX;pus=(pus+c[1])&M32;pra=(pra+ra)&MAX;prs=(prs+c[2])&MAX
    return 'accepted',(et,ep,*c[:3],c[6],1,sl[0],sl[3],pua,pus,pra,prs,1)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    ff=ROOT/'tests/linux_reference/sched_fair_locked'
    seweight=(FIX/'pelt-load-propagate.c').read_bytes().split(b'\n\n',1)[0]+b'\n'
    enqdeq=(FIX/'pelt-reweight.c').read_bytes().split(b'\n\nstatic void reweight_entity',1)[0]+b'\n'
    propagate=(FIX/'pelt-propagate-gate.c').read_bytes().split(b'\n\nstatic inline int',1)[0]+b'\n'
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
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
#define trace_pelt_cfs_tp(x) ((void)(x))
'''+(PFIX/'sched-avg.h').read_bytes()+(PFIX/'sched-pelt.h').read_bytes()+(PFIX/'divider.h').read_bytes()+
    (FFIX/'include-sched-types.h').read_bytes()+(FFIX/'scale-macros.h').read_bytes()+(PFIX/'div-u64.c').read_bytes()+(FIX/'pelt-sa-macros.h').read_bytes()+b'''
struct sched_entity {struct sched_avg avg;struct load_weight load;};
struct cfs_rq {struct sched_avg avg;long prop_runnable_sum;int propagate;};
static int intent;
static void cfs_rq_util_change(struct cfs_rq *unused,int zero){(void)unused;(void)zero;intent++;}
'''+seweight+enqdeq+propagate+(FIX/'pelt-attach.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_rq parent={.avg={.period_contrib=in[1],.last_update_time=in[10],.load_avg=in[13],.load_sum=in[14],.util_avg=in[15],.util_sum=in[16],.runnable_avg=in[17],.runnable_sum=in[18]},.propagate=in[19]};
    struct sched_entity se={.load={.weight=in[2]},.avg={.load_avg=in[3],.util_avg=in[4],.runnable_avg=in[5],.load_sum=in[6],.util_sum=in[7],.runnable_sum=in[8],.last_update_time=in[11],.period_contrib=in[12]}};
    memcpy(&parent.prop_runnable_sum,&in[9],8);intent=0;
    if(in[0])detach_entity_load_avg(&parent,&se);else attach_entity_load_avg(&parent,&se);
    out[0]=se.avg.last_update_time;out[1]=se.avg.period_contrib;out[2]=se.avg.load_sum;out[3]=se.avg.util_sum;out[4]=se.avg.runnable_sum;
    out[5]=(u64)parent.prop_runnable_sum;out[6]=parent.propagate;out[7]=parent.avg.load_avg;out[8]=parent.avg.load_sum;out[9]=parent.avg.util_avg;out[10]=parent.avg.util_sum;
    out[11]=parent.avg.runnable_avg;out[12]=parent.avg.runnable_sum;out[13]=intent;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-sign-compare','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original);check_scale(a.fair_original)
    from test_linux_sched_pelt_load_propagate_chain_lp64_v1_native import LOCK as LOAD_LOCK
    from test_linux_sched_pelt_reweight_chain_lp64_v1_native import LOCK as REWEIGHT_LOCK
    from test_linux_sched_pelt_entity_propagate_chain_lp64_v1_native import LOCK as GATE_LOCK
    for lk in (LOCK,SA_LOCK,LOAD_LOCK,REWEIGHT_LOCK,GATE_LOCK):
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.fair_original:
            raw=(a.fair_original/'fair.c').read_bytes();hdr=(a.fair_original/'sched.h').read_bytes()
            if lk==LOCK:exact=b'\n\n'.join(re.search(rb'static void '+n.encode()+rb'\([\s\S]*?\n\}',raw).group(0) for n in ('attach_entity_load_avg','detach_entity_load_avg'))+b'\n'
            elif lk==LOAD_LOCK:exact=re.search(rb'static inline long se_weight\([\s\S]*?\n\}',hdr).group(0)+b'\n\n'+re.search(rb'static inline void\nupdate_tg_cfs_load\([\s\S]*?\n\}',raw).group(0)+b'\n'
            elif lk==REWEIGHT_LOCK:exact=b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'static inline void\nenqueue_load_avg\([\s\S]*?\n\}',rb'static inline void\ndequeue_load_avg\([\s\S]*?\n\}',rb'static void reweight_entity\([\s\S]*?\n\}'))+b'\n'
            elif lk==GATE_LOCK:exact=b'\n\n'.join(re.search(rb'static inline (?:void|int) '+n.encode()+rb'\([\s\S]*?\n\}',raw).group(0) for n in ('add_tg_cfs_propagate','propagate_entity_load_avg'))+b'\n'
            else:
                types=(a.fair_original/'compiler_types.h').read_bytes();t=lock['original_compiler_types'];assert (len(types),sha(types),blob(types))==(t['bytes'],t['sha256'],t['blob'])
                exact=re.search(rb'#define __scalar_type_to_signed_cases[\s\S]*?default: \(x\)\)\)',types).group(0)+b'\n\n'+b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'#define add_positive[\s\S]*?\} while \(0\)',rb'#define __update_sa[\s\S]*?\} while \(0\)'))+b'\n'
            assert exact==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'attach-chain'));linked(cold,b,'attach-chain-cold-b')
    assert (b/'attach-chain.so').read_bytes()==(b/'attach-chain-cold-b.so').read_bytes()
    rng=random.Random(0xa77ac);rows=[]
    for k in range(8192):
        row=[rng.randrange(1<<64) for i in range(20)]
        row[0]=rng.randrange(2);row[1]=rng.randrange(1024);row[2]=rng.choice([0,1,1048576,MAX,1<<42]);row[7]=rng.randrange(1<<32);row[12]=rng.randrange(1<<32);row[16]=rng.randrange(1<<32);row[19]=rng.randrange(2)
        rows.append(tuple(row))
    base=[0]*20;base[2]=1048576;base[3]=1;base[4]=1;base[5]=1
    rows.append(tuple(base))
    for i,v in ((0,2),(1,1024),(7,M32+1),(16,M32+1),(2,1<<42),(2,0),(9,SMAX)):
        r=base.copy();r[i]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();attach=detach=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);attach+=row[0]==0;detach+=row[0]==1
            for c in cs:
                out=(C.c_uint64*14)();c((C.c_uint64*20)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<34Q',*row,*values))
    assert attach and detach
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('sa',sources['coeff'],objs[0],hashes['sa'])
    except ValueError:rejected.append('wrong_sa_identity')
    else:raise AssertionError('wrong provider')
    muts={'coeff':(b'divisor:u64 = bit.and(bw,mask)',b'divisor:u64 = bit.and(bw,bw)'),
          'sa':(b'higher:bool = compare.gt(ps,pb)',b'higher:bool = compare.lt(ps,pb)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    shapes=0
    for row in (base[:10],(1,0,1,1,1,1,1,1,1,0)):
        for il in (0,1,79,80,81,96):
            for ol in (0,1,55,56,57,64):
                if (il,ol)!=(80,56):assert call(fs['coeff'],row,7,il,ol)==(ERR,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied PELT attach/detach coefficients and typed sum arithmetic','comparison_cases':len(accepted),
        'attach_cases':attach,'detach_cases':detach,'stage_counts':stages,'shape_refusals':shapes,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'attach-chain.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['coeff']['source'],'native_object_sha256':hashes['coeff']['object'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

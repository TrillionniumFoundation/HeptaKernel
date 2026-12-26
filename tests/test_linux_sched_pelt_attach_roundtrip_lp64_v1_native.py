#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied PELT attach then detach numerical sequence without identity assumptions."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_pelt_average_lp64_v1_native import check
from test_linux_sched_load_values_lp64_v1_native import checked as check_scale
from test_linux_sched_pelt_attach_chain_lp64_v1_native import chain as attach_chain,oracle as stage_oracle,LOCK as ATTACH_LOCK,FIX
from test_linux_sched_pelt_sa_values_lp64_v1_native import LOCK as SA_LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
PRIMITIVES={
 'coeff':('linux_sched_pelt_attach_coeff_values_lp64_v1','native-linux-sched-pelt-attach-chain-v1-20261224'),
 'sa':('linux_sched_pelt_sa_values_lp64_v1','native-linux-sched-pelt-sa-v1-20261224'),
}
M32=(1<<32)-1
def chain(fs,row,counts=None):
    if row[0]!=0:return 'mode',None
    first,a=attach_chain(fs,row,counts)
    if first!='accepted':return 'first_'+first,None
    # Reuse actual copied entity sums/time and actual copied parent result.
    next_row=(1,row[1],row[2],row[3],row[4],row[5],a[2],a[3],a[4],a[5],row[10],a[0],a[1],a[7],a[8],a[9],a[10],a[11],a[12],a[6])
    second,d=attach_chain(fs,next_row,counts)
    if second!='accepted':return 'second_'+second,None
    return 'accepted',a+d
def oracle(b,opt,sanitize):
    stage_oracle(b,opt,sanitize)
    tag=opt+('-ubsan' if sanitize else '');p=b/(tag+'-roundtrip.c')
    p.write_bytes(b'#define oracle original_stage\n'+(b/(tag+'.c')).read_bytes()+b'''
#undef oracle
void oracle(const u64 *in,u64 *out){
    original_stage(in,out);
    u64 next[20]={1,in[1],in[2],in[3],in[4],in[5],out[2],out[3],out[4],out[5],in[10],out[0],out[1],out[7],out[8],out[9],out[10],out[11],out[12],out[6]};
    original_stage(next,out+14);
}
''')
    lib=p.with_suffix('.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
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
    for lk in (ATTACH_LOCK,SA_LOCK,LOAD_LOCK,REWEIGHT_LOCK,GATE_LOCK):
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.fair_original:
            raw=(a.fair_original/'fair.c').read_bytes();hdr=(a.fair_original/'sched.h').read_bytes()
            if lk==ATTACH_LOCK:exact=b'\n\n'.join(re.search(rb'static void '+n.encode()+rb'\([\s\S]*?\n\}',raw).group(0) for n in ('attach_entity_load_avg','detach_entity_load_avg'))+b'\n'
            elif lk==LOAD_LOCK:exact=re.search(rb'static inline long se_weight\([\s\S]*?\n\}',hdr).group(0)+b'\n\n'+re.search(rb'static inline void\nupdate_tg_cfs_load\([\s\S]*?\n\}',raw).group(0)+b'\n'
            elif lk==REWEIGHT_LOCK:exact=b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'static inline void\nenqueue_load_avg\([\s\S]*?\n\}',rb'static inline void\ndequeue_load_avg\([\s\S]*?\n\}',rb'static void reweight_entity\([\s\S]*?\n\}'))+b'\n'
            elif lk==GATE_LOCK:exact=b'\n\n'.join(re.search(rb'static inline (?:void|int) '+n.encode()+rb'\([\s\S]*?\n\}',raw).group(0) for n in ('add_tg_cfs_propagate','propagate_entity_load_avg'))+b'\n'
            else:
                types=(a.fair_original/'compiler_types.h').read_bytes();t=lock['original_compiler_types'];assert (len(types),sha(types),blob(types))==(t['bytes'],t['sha256'],t['blob'])
                exact=re.search(rb'#define __scalar_type_to_signed_cases[\s\S]*?default: \(x\)\)\)',types).group(0)+b'\n\n'+b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'#define add_positive[\s\S]*?\} while \(0\)',rb'#define __update_sa[\s\S]*?\} while \(0\)'))+b'\n'
            assert exact==d
    cs=[oracle(b,'O0',False),oracle(b,'O2',False),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'attach-roundtrip'));linked(cold,b,'attach-roundtrip-cold-b')
    assert (b/'attach-roundtrip.so').read_bytes()==(b/'attach-roundtrip-cold-b.so').read_bytes()
    rng=random.Random(0xa77b);rows=[]
    for k in range(8192):
        row=[rng.randrange(1<<64) for i in range(20)]
        row[0]=0;row[1]=rng.randrange(1024);row[2]=rng.choice([0,1,1048576,MAX,1<<42]);row[7]=rng.randrange(1<<32);row[12]=rng.randrange(1<<32);row[16]=rng.randrange(1<<32);row[19]=rng.randrange(2)
        rows.append(tuple(row))
    base=[0]*20;base[2]=1048576;base[3]=1;base[4]=1;base[5]=1
    rows.append(tuple(base))
    for i,v in ((0,1),(1,1024),(16,M32+1),(2,0)):
        r=base.copy();r[i]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();parent_identical=0;prop_restored=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);parent_identical+=values[21:27]==row[13:19];prop_restored+=values[19]==row[9]
            for c in cs:
                out=(C.c_uint64*28)();c((C.c_uint64*20)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<48Q',*row,*values))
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
    receipt={'status':'PASS','scope':'ordinary linked copied PELT attach-detach roundtrip arithmetic, no identity assumption','comparison_cases':len(accepted),
        'parent_fields_identical_cases':parent_identical,'contribution_restored_cases':prop_restored,'stage_counts':stages,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'attach-roundtrip.so').read_bytes()),'provider_identities':hashes,
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()

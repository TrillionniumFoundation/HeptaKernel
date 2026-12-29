#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconcile PSI copied sample arithmetic through the exact #434 shared provider."""
import argparse,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_psi_avgs_lp64_v1_native import check,caller as v1caller,oracle,cref,model,n_caller,identity,P1,P2,P3,R1,R2
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_psi_avgs_lp64_v2';OLD='linux_sched_psi_avgs_lp64_v1';SAMPLE='linux_psi_sample_value_v1'
SRC=ROOT/'src'/(NAME+'.hepta');LOCK=ROOT/'compatibility/native-linux-sched-psi-avgs-v2-provider-lock.json';M32=(1<<32)-1
def native_import(compiler,src,b,label,symbols):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert {l.split()[-1] for l in run(['nm','-u',obj]).decode().splitlines()}=={'native_'+s for s in symbols}
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==sum(symbols.values()) and all('R_X86_64_PLT32' in l for l in rel)
    for s,n in symbols.items():assert sum(('native_'+s+' -') in l for l in rel)==n
    return obj
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('psi','math','loadavg'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();vs=[getattr(a,n+'_original') for n in ('psi','math','loadavg')];assert all(vs) or not any(vs)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;ext=check(a)
    lock=json.loads(LOCK.read_text());sample=lock['sample'];assert lock['upstream_pin']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    sb=(ROOT/sample['source_path']).read_bytes();sl=(ROOT/sample['source_lock_path']).read_bytes()
    assert blob(sb)==sample['source_blob'] and sha(sb)==sample['source_sha256'] and blob(sl)==sample['source_lock_blob'] and sha(sl)==sample['source_lock_sha256']
    slj=json.loads(sl);assert slj['existing_provider']['git_blob']==ext['source_blob'] and slj['existing_provider']['object_sha256']==ext['object_sha256']
    src=SRC.read_bytes();old=(ROOT/'src'/(OLD+'.hepta')).read_bytes();oldr=json.loads((ROOT/lock['prior_v1_receipt']).read_text())
    assert oldr['status']=='PASS' and sha(old)==oldr['source_sha256']
    s1=(ROOT/'src'/(P1+'.hepta')).read_bytes();s2=(ROOT/'src'/(P2+'.hepta')).read_bytes();s3=(ROOT/ext['source_path']).read_bytes()
    p1=[objbuild(compiler,s1,b,'p1-'+v) for v in ('a','b')]
    p2=[n_caller(compiler,s2,b,'p2-'+v) for v in ('a','b')]
    p3=[objbuild(compiler,s3,b,'p3-'+v) for v in ('a','b')]
    ps=[native_import(compiler,sb,b,'sample-'+v,{P3:1}) for v in ('a','b')]
    xs=[native_import(compiler,src,b,'caller-'+v,{P1:3,P2:3,SAMPLE:1}) for v in ('a','b')]
    for pair in (p1,p2,p3,ps,xs):assert pair[0].read_bytes()==pair[1].read_bytes()
    assert sha(ps[0].read_bytes())==sample['object_sha256'] and sha(p3[0].read_bytes())==ext['object_sha256']
    providers={'calc_load':identity(s1,p1[0],R1),'calc_load_n':identity(s2,p2[0],R2),
      'div_u64':{'source':sha(s3),'object':sha(p3[0].read_bytes()),'remote_commit':ext['commit'],'remote_blob':ext['source_blob']},
      'psi_sample':{'source':sha(sb),'object':sha(ps[0].read_bytes()),'remote_commit':sample['commit'],'remote_blob':sample['source_blob']}}
    oldobj=v1caller(compiler,old,b,'old-caller');assert sha(oldobj.read_bytes())==oldr['native_object_sha256']
    deps=[p1[0],p2[0],p3[0],ps[0]]
    for index,s in enumerate((P1,P2,P3,SAMPLE)):
        objs=[xs[0]]+[v for i,v in enumerate(deps) if i!=index]
        miss=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/('missing-'+s+'.so')),*map(str,objs)],capture_output=True)
        assert miss.returncode and s in miss.stderr.decode()
    bad=src.replace(b'import native_linux_psi_sample_value_v1(u64,u64)',b'import native_linux_psi_sample_value_v1(u64,u32)',1)
    mismatch=subprocess.run([str(compiler)],input=bad,env={'PATH':''},capture_output=True);assert mismatch.returncode!=0
    libs=[linked([xs[i],p2[i],p1[i],ps[i],p3[i],oldobj],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];olds=[export(v,OLD) for v in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    rng=random.Random(0x7151)
    rows=[(a,b,c,n,t,d) for a,b,c in [(0,0,0),(0,2048,4096),(MAX,MAX-1,MAX-2)]
          for n in (0,1,2,31,1<<31,M32) for t in (0,1,100,1<<32,MAX//100,MAX//100+1,MAX)
          for d in (1,100,M32,1<<32,(1<<32)+1,MAX)]
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(3))+(rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64)) for _ in range(4096))
    rows.extend([(0,1,2,M32+1,1,1),(0,1,2,MAX,1,1),(0,1,2,0,1,0),(0,1,2,0,1,1<<32)])
    digest=hashlib.sha256();valid=invalid=0
    for i,row in enumerate(rows):
        want=model(row)
        if want[0]==0:valid+=1;assert all(cref(c,row)==want[1] for c in cs)
        else:invalid+=1
        assert all(call(f,row,3,skew=i%8)==want for f in fs+olds)
        digest.update(struct.pack('<10Q',*row,want[0],*(want[1] if want[1] is not None else (0,0,0))))
    assert digest.hexdigest()==oldr['transcript_sha256'] and len(rows)==oldr['comparison_cases']
    shapes=0
    for il in (0,1,47,48,49,80):
        for ol in (0,1,23,24,25,48):
            if (il,ol)!=(48,24):
                assert all(call(f,rows[0],3,il,ol)==(ERR,None) for f in fs+olds);shapes+=1
    # Guard-bypass is discriminating without a division fault: the shared
    # sample provider refuses low-u32 zero with an out-of-domain sentinel,
    # so parent must still reject without writing.
    mutant=src.replace(b'valid:bool = bool.and(width,nonzero)',b'valid:bool = bool.or(width,nonzero)',1)
    mo=native_import(compiler,mutant,b,'mut-guard',{P1:3,P2:3,SAMPLE:1})
    mf=export(linked([mo,p2[0],p1[0],ps[0],p3[0]],b,'mut-guard'),NAME)
    row=(0,1,2,0,1,1<<32);assert call(mf,row,3)!=model(row)
    wrong=sb.replace(b'fixed:u64 = const() {"value":2048}',b'fixed:u64 = const() {"value":2047}',1)
    wo=native_import(compiler,wrong,b,'wrong-sample',{P3:1})
    assert sha(wrong)!=sample['source_sha256'] and sha(wo.read_bytes())!=sample['object_sha256']
    wf=export(linked([xs[0],p2[0],p1[0],wo,p3[0]],b,'wrong-sample'),NAME)
    row=(0,0,0,0,1,1);assert call(wf,row,3)!=model(row)
    report={'status':'PASS','scope':'pure supplied PSI statistical averages V2 with shared #434 sample arithmetic, no actual PSI or state',
      'comparison_cases':len(rows),'valid_original_c_cases':valid,'domain_refusals':invalid,'shape_refusals':shapes,
      'historical_v1_source_unchanged':True,'historical_v1_native_object_sha256':sha(oldobj.read_bytes()),
      'historical_v1_transcript_byte_equivalent':True,'historical_v1_receipt_sha256':sha((ROOT/lock['prior_v1_receipt']).read_bytes()),
      'compiled_mutants_detected':['pre_sample_domain_guard','same_name_sample_provider'],
      'typed_relocations':7,'transitive_typed_relocations':2,'provider_refusals':['missing_calc_load_link','missing_calc_load_n_link','missing_div_u64_link','missing_psi_sample_link','typed_width_mismatch_compile','wrong_sample_identity'],
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'provider_identities':providers,
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'provider_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.psi_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

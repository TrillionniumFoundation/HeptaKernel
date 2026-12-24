#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied PELT accumulate V2 reconciles canonical typed segment and decay math."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX,ERR
from test_linux_sched_pelt_accumulate_values_lp64_v1_native import checked,oracle,cref,model,M32,LOCK
from test_linux_sched_pelt_segments_scalar_v1_native import caller as seg_caller
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_pelt_accumulate_values_lp64_v2';OLD='linux_sched_pelt_accumulate_values_lp64_v1'
D='linux_sched_pelt_decay_scalar_v1';S='linux_sched_pelt_segments_scalar_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
R=ROOT/'validation/native-linux-sched-pelt-accumulate-v1-20261224/receipt.json'
DR=ROOT/'validation/native-linux-sched-pelt-decay-scalar-v1-20261224/receipt.json'
SR=ROOT/'validation/native-linux-sched-pelt-segments-scalar-v1-20261224/receipt.json'
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert {l.split()[-1] for l in run(['nm','-u',obj]).decode().splitlines()}=={'native_'+D,'native_'+S}
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==4 and all('R_X86_64_PLT32' in l for l in rel)
    assert sum(('native_'+D+' -') in l for l in rel)==3 and sum(('native_'+S+' -') in l for l in rel)==1
    return obj
def identify(src,obj,path):
    r=json.loads(path.read_text())
    if r['status']!='PASS' or sha(src)!=r['source_sha256'] or sha(obj.read_bytes())!=r['native_object_sha256']:raise ValueError('identity')
    return {'source':sha(src),'object':sha(obj.read_bytes())}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--pelt-original',type=Path);p.add_argument('--fair-original',type=Path);a=p.parse_args()
    assert bool(a.pelt_original)==bool(a.fair_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.pelt_original,a.fair_original)
    src=SRC.read_bytes();old=(ROOT/'src'/(OLD+'.hepta')).read_bytes();ds=(ROOT/'src'/(D+'.hepta')).read_bytes();ss=(ROOT/'src'/(S+'.hepta')).read_bytes()
    r=json.loads(R.read_text());assert r['status']=='PASS' and sha(old)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    assert b'fn decay_factor(' not in src and b'fn segment_decay(' not in src and b'fn acc_segment(' not in src
    oldobj=objbuild(compiler,old,b,'base');assert sha(oldobj.read_bytes())==r['native_object_sha256']
    psd=[objbuild(compiler,ds,b,'decay-'+v) for v in ('a','b')]
    pss=[seg_caller(compiler,ss,b,'segments-'+v) for v in ('a','b')]
    xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert all(pair[0].read_bytes()==pair[1].read_bytes() for pair in (psd,pss,xs))
    providers={'decay':identify(ds,psd[0],DR),'segments':identify(ss,pss[0],SR)}
    for name,objs in [(D,[xs[0],pss[0]]),(S,[xs[0],psd[0]])]:
        missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/('missing-'+name+'.so')),*map(str,objs)],capture_output=True)
        assert missing.returncode and name in missing.stderr.decode()
    bad=src.replace(b'import native_linux_sched_pelt_segments_scalar_v1(u64,u32,u32)',b'import native_linux_sched_pelt_segments_scalar_v1(u64,u64,u32)',1)
    mismatch=subprocess.run([str(compiler)],input=bad,env={'PATH':''},capture_output=True);assert mismatch.returncode!=0
    libs=[linked([xs[i],pss[i],psd[i],oldobj],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];olds=[export(v,OLD) for v in libs];cs=[oracle(b,opt) for opt in ('O0','O2')]
    ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub])
    uf=C.CDLL(str(ub)).oracle;uf.argtypes=cs[0].argtypes;uf.restype=None;cs.append(uf)
    rows=[]
    for period in range(1024):
        d=(0,1,1023-period,1024-period,1025-period,2016*1024-period,2017*1024-period,
           (((1<<32)*1024)-period)&MAX,(-period)&MAX,MAX)
        for delta in d:
            for load,runnable,running in [(0,0,0),(1,1,1),(1,0,1),(MAX,MAX,0)]:
                rows.append((delta,period,MAX,MAX-1,M32,load,runnable,running))
    rng=random.Random(0xacc)
    for k in range(8192):
        load=rng.randrange(1<<64) if k%3 else 0
        rr=rng.randrange(1<<64) if load else 0;runflag=rng.randrange(2) if load else 0
        rows.append((rng.randrange(1<<64) if k%2 else rng.randrange(1024*2048),
            rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),load,rr,runflag))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert want[0]==0 and all(cref(c,row)==want[1] for c in cs)
        assert all(call(f,row,5,skew=i%8)==want for f in fs+olds)
        digest.update(struct.pack('<13Q',*row,*want[1]))
    assert len(rows)==r['comparison_cases'] and digest.hexdigest()==r['transcript_sha256']
    refusals=0
    for period in [0,1023,1024,MAX]:
        for util in [0,M32,M32+1,MAX]:
            for running in [0,1,2,MAX]:
                for load,rr in [(0,0),(0,1),(1,0),(1,1)]:
                    row=(1,period,MAX,MAX,util,load,rr,running)
                    if model(*row)[0]:
                        assert all(call(f,row,5,skew=refusals%8)==(ERR,None) for f in fs+olds);refusals+=1
    shapes=0
    for row in [(0,0,0,0,0,0,0,0),(MAX,1023,MAX,MAX,M32,1,1,1)]:
        for il in [0,1,63,64,65,80]:
            for ol in [0,1,39,40,41,80]:
                if (il,ol)!=(64,40):assert all(call(f,row,5,il,ol)==(ERR,None) for f in fs+olds);shapes+=1
    assert refusals==r['domain_refusals'] and shapes==r['shape_refusals']
    muts={
       'segment_width':(b'd1typed:u32 = int.cast(d1)',b'd1typed:u32 = int.cast(brem)',(1024,0,MAX,MAX,M32,1,1,1)),
       'decay_source':(b'dec_l:u64 = call(old_l,bperiods)',b'dec_l:u64 = call(old_r,bperiods)',(1024,0,999,0,0,0,0,0)),
       'period_remainder':(b'mask_period:u64 = const() {"value":1023}',b'mask_period:u64 = const() {"value":1022}',(1,0,0,0,0,1,1,1))}
    detected=[]
    for label,(prev,new,row) in muts.items():
        assert src.count(prev)==1;mo=caller(compiler,src.replace(prev,new),b,'mut-'+label)
        f=export(linked([mo,pss[0],psd[0]],b,'mut-'+label),NAME);assert call(f,row,5)!=model(*row),label;detected.append(label)
    ms=ss.replace(b'unit:u64 = const() {"value":1024}',b'unit:u64 = const() {"value":1023}',1)
    mp=seg_caller(compiler,ms,b,'wrong-segments')
    try:identify(ms,mp,SR);raise AssertionError('wrong provider accepted')
    except ValueError:pass
    mf=export(linked([xs[0],mp,psd[0]],b,'wrong-segments'),NAME);row=(1024,0,0,0,0,1,0,0)
    assert call(mf,row,5)!=model(*row);detected.append('same_name_segment_provider')
    report={'status':'PASS','scope':'pure copied PELT accumulate_sum V2 canonical typed math dependencies, no live scheduler or state',
      'comparison_cases':len(rows),'domain_refusals':refusals,'shape_refusals':shapes,
      'historical_exact_corpus_repeat':True,'historical_transcript_byte_equivalent':True,'historical_v1_source_unchanged':True,
      'compiled_mutants_detected':detected,'provider_refusals':['missing_decay_link','missing_segments_link','typed_width_mismatch_compile','wrong_provider_identity'],
      'typed_relocations':4,'transitive_typed_relocations':2,'provider_identities':providers,'native_cold_objects_identical':True,
      'linked_shared_cold_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),
      'base_source_sha256':sha(old),'base_object_sha256':sha(oldobj.read_bytes()),'base_receipt_sha256':sha(R.read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.pelt_original),
      'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

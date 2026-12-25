#!/usr/bin/env python3
"""Matched scalar byteorder caller×provider valid value/status/refusal cost."""
import argparse,hashlib,json,os,statistics,struct,subprocess,tempfile,importlib.util
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(a,**kw):return subprocess.run([str(x) for x in a],capture_output=True,check=True,**kw).stdout
def load(n,p):
 spec=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser()
 for k in ('prior-root','qualified-build','semantic','analyzer'):p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args();b=a.qualified_build.resolve();prior=a.prior_root.resolve();assert sha(a.semantic)=='64f02779ef31fdf0e555e4be423efaa23ac0f1cbbccc1e4046666bbc75a0c2e7'
 assert sha(a.analyzer)=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 x=json.loads(a.semantic.read_bytes());assert x['status']=='PASS_ORDINARY_ANONYMOUS_SCALAR_BYTEORDER_JOINT_VALIDATION_V2'
 cmp=load('compare',prior/'tests/linux_scalar_byteorder_values_v1_compare.py');dec=load('strict',a.analyzer)
 dec.NAMES=set(cmp.NAMES)|set('native_linux_'+z+'_value_v1' for z in ('swab16','swab32','swab64','swahw32','swahb32'));assert len(dec.NAMES)==8
 arms=['original_canonical','joint_canonical','original_projection','joint_projection'];strict={}
 for arm in arms:
  for order in (0,1):
   hist=x['objects'][arm][order];so=b/(arm+str(order)+'.so')
   assert sha(so)==hist['elf']['sha256'] and not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so])
   for i in (0,1):assert sha(b/(arm+str(order)+str(i)+'.o'))==hist['objects'][i]['sha256']
   st=dec.analyze(so,8);assert st==hist['strict'] and st['engineering_pass']==8 and st['engineering_hold']==0;strict[arm+str(order)]=st
 # All eight original complete graphs independently strict before timing or preflight target calls.
 for i,k in enumerate(('le','be')):assert sha(b/(k+'.so'))==x['original_c_profiles'][i]['sha256']
 rows=[(m,v,p,t,int(valid),want) for m,v,p,t in cmp.cases() for valid,want in [cmp.model(16<<m,v,p,t)]]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);corpus=d/'corpus.bin';corpus.write_bytes(b''.join(struct.pack('<6Q',*row) for row in rows));assert sha(corpus)=='348d72db3f2ad4f7795381b39676ce1509afdce86f71b1598f5fdc513010409c'
  bench=d/'bench';fixture=R/'tests/fixtures/linux_scalar_byteorder_joint_validation_v2_cost/bench.c';run(['gcc','-O2','-Wall','-Wextra','-Werror',fixture,'-o',bench,'-ldl'])
  samples=[];strata=[];cpu=min(os.sched_getaffinity(0));phases=['same_value','swap_value','valid_status','invalid_profile_target','invalid_mode']
  for width in range(3):
   for phase in range(5):
    count=(2 if phase==4 else sum((m==width and (bool(valid) and (p!=t)==phase if phase<2 else bool(valid) if phase==2 else not valid)) for m,v,p,t,valid,w in rows)*(2 if phase==3 else 1))
    labels=arms+(['C'] if phase<2 else [])
    for order in (0,1):
     for flip in (0,1):
      lines=run(['taskset','-c',cpu,bench,*[b/(k+str(order)+'.so') for k in arms],b/'le.so',b/'be.so',corpus,width,phase,flip]).decode().splitlines();ss=[]
      for line in lines:
       rr,slot,k,n,rep,elapsed,checksum=map(int,line.split());assert n==count and n*rep>=65536
       ss.append(dict(width=16<<width,phase=phases[phase],link_order=order,process_flip=flip,round=rr,slot=slot,arm=labels[k],rows=n,repetitions=rep,calls=n*rep,elapsed_ns=elapsed,checksum=checksum))
      assert len(ss)==len(labels)**2 and len({z['checksum'] for z in ss})==1
      for k in labels:assert sorted(z['slot'] for z in ss if z['arm']==k)==list(range(len(labels)))
      med={k:statistics.median(z['elapsed_ns'] for z in ss if z['arm']==k) for k in labels}
      strata.append(dict(width=16<<width,phase=phases[phase],link_order=order,process_flip=flip,median_ns=med,joint_over_original_canonical=med['joint_canonical']/med['original_canonical'],joint_over_original_projection=med['joint_projection']/med['original_projection'],joint_projection_over_canonical=med['joint_projection']/med['joint_canonical'],**({'joint_projection_over_C':med['joint_projection']/med['C']} if phase<2 else {})))
      samples.extend(ss)
  print(json.dumps(dict(scope='Only original anonymous supplied integer rows. Original C valid value only; status and invalid profile/target both mode0/1, original invalid mode2/MAX HIA-only; full exact original corpus checked on all arms before each timing stratum. No actual buffer/state/packets/system, no swahb32 caller reach. All eight exact whole graphs strictly reverified prior to calls.',semantic_sha256=sha(a.semantic),strict=strict,corpus_sha256=sha(corpus),actual_samples=samples,strata=strata,timed_calls=sum(z['calls'] for z in samples),cpu=cpu,timing_nondeterministic=True),indent=2,sort_keys=True))
if __name__=='__main__':main()

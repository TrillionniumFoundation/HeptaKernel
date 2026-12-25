#!/usr/bin/env python3
"""One exact packing scalar ABI alternate in prior reviewed anonymous numerical caller.

No actual system, kernel, RNG, storage, packet, device, or register state. Every
linked conservative frame bound is verified before any candidate caller runs.
"""
import argparse,hashlib,importlib.util,json,os,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
SWAP_SRC='4dab40f99dfc97d717ce808147123889bd9b1af7ee08abe3a2ae5858cf1575cf';SWAP_OBJ='c46b6fdf2385139cf19897b36104091eb0c9359b38f3b3b2db82aad103ec659b'
NEW_SRC='03463416310ef6cff97a3ee3ef8407a7dea766661e73950382bb0858e4c2e61c';NEW_OBJ='83d778ec49cc2288cc40704be29e7a13a0695a30582d54e0bfbd03975940e555'
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return subprocess.run(list(map(str,a)),check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**k).stdout
def budget(p):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=5.3*(1<<30) and s.f_favail>=70000,'shared workspace floor'
def abi(raw):
 assert raw[:8]==b'HIALVW01';v,n,stride=struct.unpack_from('<QQQ',raw,8);assert v==1 and stride==320 and len(raw)==32+n*320
 rows=[]
 for i in range(n):
  off=32+i*320;k,l,a,ret,e=struct.unpack_from('<5Q',raw,off);name=raw[off+168:off+168+l].decode()
  assert k==2 and a<=16
  rows.append((name,tuple(struct.unpack_from('<'+'Q'*a,raw,off+40)),ret,e))
 return sorted(rows)
def main():
 p=argparse.ArgumentParser()
 p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True)
 for x in ('joint-root','sort-root','packing-root'):p.add_argument('--'+x,type=Path,default=R)
 a=p.parse_args();budget(a.joint_root);assert sha(a.compiler.read_bytes())==COMP
 basepath=a.joint_root/'tests/linux_ordinary_array_packing_taus_joint_v1.py';assert sha(basepath.read_bytes())=='06c383561d4faf804dc49dc677fe2dbc181cd83748d9f080bfb94fa2038cceec'
 sp=importlib.util.spec_from_file_location('exact_prior_joint',basepath);base=importlib.util.module_from_spec(sp);sp.loader.exec_module(base)
 lock_raw=(a.joint_root/'compatibility/native-linux-ordinary-array-packing-taus-joint-v1-input-lock.json').read_bytes();assert sha(lock_raw)==base.LOCK_SHA
 lock=json.loads(lock_raw);assert lock['new_choices']==[2,3,6,7,8,9]
 prior=a.joint_root/'validation/native-linux-ordinary-array-packing-taus-swap4-joint-v1-20261225/a.json';raw=prior.read_bytes()
 assert sha(raw)=='1409936b12f691537e0a358d53ff5fce94a120a4c579197f7e2c4c2df5c9e002' and blob(raw)=='5a62acdca1713b4a960762c44152cd646c111176'
 prev=json.loads(raw);oldprof={x['order']:x for x in prev['profiles'] if x['variant']=='swap4'};assert len(oldprof)==2
 pf=a.packing_root/'validation/native-linux-packing-byte-segments-v1-20261225/report.json';proof=pf.read_bytes()
 assert sha(proof)=='6b8c73eab432edb74136149dd25fd48075991cd609cf88b3dd8097b78189fcbb' and blob(proof)=='132fd867f978a7ad8cbb24863720b8cb5d915aa0'
 pr=json.loads(proof);assert pr['new_source_object_pins']['packing']==[NEW_SRC,NEW_OBJ]
 sort=(a.sort_root/'src/linux_sort_s32_swap4_alt_v1.hepta').read_bytes();pack=(a.packing_root/'src/linux_packing_u64_byte_segments_v1.hepta').read_bytes()
 assert sha(sort)==SWAP_SRC and sha(pack)==NEW_SRC and blob(pack)=='f620e094486cea51bc0a53d2d86ee3ba2dd8eba6'
 with tempfile.TemporaryDirectory(prefix='ordinary-packing-byte-segments-joint-',dir='/tmp') as tmp:
  d=Path(tmp);objs={};fns={};pins={}
  # Only the six original already-selected ordinary objects are materialized.
  for i in [3,6,7,8,9,10,11,12,13,14]:
   row=lock['inputs'][i];b=(a.joint_root/row['path']).read_bytes();assert (len(b),sha(b))==(row['bytes'],row['sha256'])
   q=d/row['path'];q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(b)
  choices=[('sort_swap4',sort,SWAP_SRC,SWAP_OBJ),('pack_segments',pack,NEW_SRC,NEW_OBJ)]
  for i in (3,6,7,8,9):
   row=lock['inputs'][i];choices.append((i,(d/row['path']).read_bytes(),row['sha256'],row['object_sha256']))
  for i,s,sh,oh in choices:
   budget(a.joint_root);assert sha(s)==sh;o=run(a.compiler,input=s,env={'PATH':''});assert sha(o)==oh and o==run(a.compiler,input=s,env={'PATH':''})
   q=d/(str(i)+'.o');q.write_bytes(o);objs[i]=q;fns[i]=len(re.findall(rb'^fn ',s,re.M))
   assert not run('nm','-u',q).strip() and b'There are no relocations' in run('readelf','-Wr',q)
   pins[str(i)]={'source_sha256':sh,'object_sha256':oh,'object_bytes':len(o)}
  ar=[]
  for k in (6,'pack_segments'):
   q=objs[k];f=d/(str(k)+'.abi');run('objcopy','--dump-section','.hia.abi='+str(f),q,d/(str(k)+'-abi-copy.o'));ar.append(f.read_bytes())
  assert abi(ar[0])==abi(ar[1]) and len(abi(ar[0]))==2
  dec=d/lock['inputs'][14]['path'];sp=importlib.util.spec_from_file_location('stack',dec);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);m.NAMES=base.NAMES
  profiles=[];ready=[]
  # Verify both variants and both link orders before any candidate code is run.
  for variant,choice in [('prior_swap4',['sort_swap4',3,6,7,8,9]),('segments',['sort_swap4',3,'pack_segments',7,8,9])]:
   for order in ('forward','reverse'):
    selected=choice if order=='forward' else choice[::-1];so=d/(variant+'-'+order+'.so')
    run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*[objs[i] for i in selected],'-o',so)
    assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
    static=m.analyze(so,sum(fns[i] for i in choice));assert static['engineering_pass']==13 and static['engineering_hold']==0
    old=oldprof[order];oldstat=old['fixed_frame_analysis'];oldent=oldstat['entries'];ent=static['entries'];assert set(ent)==set(oldent)==base.NAMES
    if variant=='prior_swap4':
     assert sha(so.read_bytes())==old['library_sha256'] and static==oldstat
    else:
     for name in ent:
      if name in ('native_linux_pack_u64_values_v1','native_linux_unpack_u64_values_v1'):
       expect=pr['stack']['new'][0]['static_analysis']['entries'][name]['old_engineering_formula_bytes'];assert ent[name]['old_engineering_formula_bytes']==expect
      else:assert ent[name]['native_SP_excursion_bound']==oldent[name]['native_SP_excursion_bound'],name
    ready.append((variant,order,so,static))
  assert len(ready)==4
  for variant,order,so,static in ready:
   budget(a.joint_root);guards=[]
   old=oldprof[order]
   for i,calls in zip(range(10,14),(12,6,4,10)):
    name=f'{variant}-{order}-guard-{i}';g=d/(name+'.c');g.write_bytes((d/lock['inputs'][i]['path']).read_bytes())
    run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','-I.',g.name,'-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',name,cwd=d)
    actual=json.loads(run(d/name));assert actual['status']=='PASS' and actual['actual_calls']==calls and actual['guard_faults']==2 and actual['stack_bytes']==16384 and actual['caller_reserve_bytes']==4096
    guards.append(actual)
   sm=base.smoke(so);assert sm==old['ordinary_composition'] and guards==old['actual_guard']
   profiles.append({'variant':variant,'order':order,'library_sha256':sha(so.read_bytes()),'fixed_frame_analysis':static,'actual_guard':guards,'ordinary_composition':sm})
  budget(a.joint_root)
 report={'scope':'One independent scalar packing candidate substituted in the exact prior six-object ordinary anonymous copied numeric caller. Original same input, same guard sources, same export contract, no kernel or actual RNG state, actual device/register/policy or production use. Only local synthetic numeric composition as previously evaluated.','prior_joint_commit':'2bf8c2b16ba66228045247cf0e4055461cf391d6','prior_joint_receipt_sha256':sha(raw),'prior_joint_receipt_blob':blob(raw),'input_lock_sha256':sha(lock_raw),'candidate_commit':'80f9b1c6085367913cfc4b83f19a4b6c069ed4a5','candidate_receipt_sha256':sha(proof),'candidate_receipt_blob':blob(proof),'source_object_pins':pins,'candidate_same_abi_signatures':True,'exact_abi_table_bytes_equal':ar[0]==ar[1],'actual_nonreplacement_raw_bounds_exact':True,'all_four_static_pass_before_any_candidate_execution':True,'object_count_per_variant':6,'unique_exports':13,'profiles':profiles,'total_actual_composed_calls':sum(p['ordinary_composition']['actual_calls'] for p in profiles),'total_actual_guard_calls':sum(sum(g['actual_calls'] for g in p['actual_guard']) for p in profiles),'prior_lock_unchanged':True,'whole_linux_acceptance':'HOLD'}
 a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({'composed_calls':report['total_actual_composed_calls'],'guard_calls':report['total_actual_guard_calls'],'strict_profiles':4,'actual_same_ABI_full_bytes':report['exact_abi_table_bytes_equal']},sort_keys=True))
if __name__=='__main__':main()

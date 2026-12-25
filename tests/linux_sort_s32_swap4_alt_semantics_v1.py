#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact old ordinary array corpus and fixed-stack controls on the reviewed four-byte exchange alternate."""
import argparse,hashlib,json,re,subprocess,sys,tempfile,importlib.util
from pathlib import Path
R=Path(__file__).resolve().parents[1]
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
OLD='20600a3fcbae3da75d2aaa7817daf5b9d7b1925030e7f9c92ab06a52766ee96e';OLDO='f6cf137604e08112616b627241cea5e89a41ce182f8194399ea3305148717b63'
NEW='4dab40f99dfc97d717ce808147123889bd9b1af7ee08abe3a2ae5858cf1575cf';NEWO='c46b6fdf2385139cf19897b36104091eb0c9359b38f3b3b2db82aad103ec659b'
HEAP='ce5d645ae9bfef10c22b9a8af313f673f2c61c5e70513dd7759179e41038a6ea';HEAPO='5e4c3139c47476c90f4e31534ac0d0f5d7acf0bfeb88e82aa0c1f7be0497db17'
PINS=[(NEW,NEWO)]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError(f'exit {p.returncode}: {p.stderr.decode(errors="replace")[:5000]}')
 return p.stdout
def rep(s,a,b,n=1):assert s.count(a)==n,(a,s.count(a),n);return s.replace(a,b)
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--prior-root',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 oldlock=a.prior_root/'compatibility/native-linux-priority-arrays-stack-alt-v1-input-lock.json';raw=oldlock.read_bytes();assert sha(raw)=='6d06a3fb318e23069baee03cfec2aa44f758d47324e28a547b45084654af4bdf';lock=json.loads(raw);assert len(lock['inputs'])==23
 actual=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for row in lock['inputs']:
   b=(a.prior_root/row['path']).read_bytes();assert (len(b),sha(b))==(row['bytes'],row['sha256']);out=d/row['path'];out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(b)
  decoder=d/'tests/linux_priority_arrays_stack_v1.py';sp=importlib.util.spec_from_file_location('ordinary_stack',decoder);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={'native_linux_sort_s32_values_v1'}
  author=R/'tools/author_linux_sort_s32_swap4_alt_v1.py';assert run(sys.executable,author,'--prior-root',a.prior_root,'--check').decode().strip()==NEW;ap=importlib.util.spec_from_file_location('author',author);am=importlib.util.module_from_spec(ap);ap.loader.exec_module(am);versions=[am.build(a.prior_root)];assert len(versions)==len(PINS)
  for i,((source,obj),s) in enumerate(zip(PINS,versions),1):
   assert sha(s)==source;binary=run(comp,input=s,env={'PATH':''});assert sha(binary)==obj and binary==run(comp,input=s,env={'PATH':''});o=d/f'candidate-{i}.o';o.write_bytes(binary);so=d/f'candidate-{i}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);r=st.analyze(so,len(re.findall(rb'^fn ',s,re.M)));assert r['engineering_pass']==1;actual.append({'variant':i,'source_sha256':source,'object_sha256':obj,'actual_linked_sha256':sha(so.read_bytes()),'stack':r})
  cand=R/'src/linux_sort_s32_swap4_alt_v1.hepta';(d/'src/linux_sort_s32_swap4_alt_v1.hepta').write_bytes(cand.read_bytes());(d/'tools/author_linux_sort_s32_swap4_alt_v1.py').write_bytes((R/'tools/author_linux_sort_s32_swap4_alt_v1.py').read_bytes())
  original=d/'tests/linux_sort_s32_kunit_native_v1.py';s=original.read_text();s=rep(s,OLD,NEW);s=rep(s,OLDO,NEWO);s=rep(s,'author_linux_sort_s32_values_v1.py','author_linux_sort_s32_swap4_alt_v1.py',2);s=rep(s,'src/linux_sort_s32_values_v1.hepta','src/linux_sort_s32_swap4_alt_v1.hepta');s=rep(s,'assert run(sys.executable,ROOT/"tools/author_linux_sort_s32_swap4_alt_v1.py","--check").decode().strip()==SOURCE_SHA','assert sha((ROOT/"src/linux_sort_s32_swap4_alt_v1.hepta").read_bytes())==SOURCE_SHA')
  anchor=b'l_128:u64 = const() {"value":128}';wrong=b'l_128:u64 = const() {"value":0}';assert cand.read_bytes().count(anchor)==1
  s=rep(s,"b'mask:u64 = const() {\"value\":2147483648}'",repr(anchor));s=rep(s,"b'mask:u64 = const() {\"value\":0}'",repr(wrong));spth=original.with_name('hole_semantic_replay.py');spth.write_text(s);out=d/'sort.json';run(sys.executable,spth,'--compiler',comp,'--report',out);old=json.loads((d/'validation/native-linux-sort-s32-kunit-v1-20261224/report.json').read_bytes());new=json.loads(out.read_bytes())
  canon=lambda rows:[{k:x[k] for k in ('name','exit','transcript_sha256','calls','assertions')} for x in rows]
  assert canon(old['original_body_profiles'])==canon(new['original_body_profiles']);assert old['strict_original_C_UBSan']==new['strict_original_C_UBSan'];assert old['generic_differential']==new['generic_differential'];assert new['compiled_wrong_sign']['actual_wrong_output']==[0,-1]
  # Reuse exact original combined sort/heap anonymous guard with already reviewed low-stack heap.
  k=decoder.read_text();k=rep(k,OLD,NEW);k=rep(k,OLDO,NEWO);k=rep(k,'4a4ffdac0782e5be0d1582fd7e87196baf66f04097fa002909cd17221b6495f3',HEAP);k=rep(k,'ca8f133ae9a05277415e093c8e4ca39739e7a9a0e0feea98a237b16abaf8e09e',HEAPO);k=rep(k,'"linux_sort_s32_values_v1":','"linux_sort_s32_swap4_alt_v1":');k=rep(k,'"linux_min_heap_s32_values_v1":','"linux_min_heap_s32_stack_alt_v1":');k=rep(k,'allfn==18','allfn==16');stackpth=decoder.with_name('hole_stack_replay.py');stackpth.write_text(k);stackout=d/'stack.json';run(sys.executable,stackpth,'--compiler',comp,'--report',stackout);stnew=json.loads(stackout.read_bytes());stold=json.loads((d/'validation/native-linux-priority-arrays-stack-v1-20261224/report.json').read_bytes());assert stnew['status']==stold['status']=='ACTUAL_HOST_GUARD_PASS'
  for x,y in zip(stold['results'],stnew['results']):assert x['ordinary_guard']==y['ordinary_guard'] and x['order']==y['order'] and y['static_analysis']['engineering_hold']==0 and y['static_analysis']['engineering_pass']==6
  report={'schema':'ordinary-sort-s32-swap4-v1-semantics-v1','status':'PASS_LOCAL_ORDINARY_VALUE_CANDIDATE_ONLY','compiler_sha256':COMP,'prior_lock_sha256':sha(raw),'static_iteration_receipts':actual,'patched_sort_runner_sha256':sha(spth.read_bytes()),'patched_stack_runner_sha256':sha(stackpth.read_bytes()),'actual_sort_semantics':new,'actual_combined_stack':stnew,'scope':'Only reviewed anonymous signed32 copied arrays. Same numeric heap sort, source-level four-byte read borrow and exchange. Candidate source verified against exact original bounded body and numerical oracle, same cap/error/preflight and no-move store behavior, two guarded combined profiles with already reviewed heap, strict 16KiB engineering unchanged. No real kernel or production use.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'static_rejected':0,'original_body_profiles':6,'generic_rows':908,'guard_profiles':2,'engineering_pass':6}))
if __name__=='__main__':main()

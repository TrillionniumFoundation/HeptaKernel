#!/usr/bin/env python3
"""Fixed #434 122-object metadata union + #436 nine neutral target-codegen host objects.

Only locked metadata gates run; never link or execute input objects or emitted code.
Requires the exact preexisting archive paths reproduced by the prior materializer.
"""
import hashlib,json,os,random,subprocess,sys
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b)}
def main():
 w=Path(sys.argv[1]).resolve(); out=Path(sys.argv[2]).resolve()
 p=w/'hk_bit_scan_20261224/repo/validation/native-hia-view-prelink192-approved-union-v1-20261224/run.py'
 raw=p.read_bytes(); assert blob(raw)=='43be15547bd4cea07c0893dca35ee48e31d5397d'
 ns={'__file__':str(p),'__name__':'fixed_prior_materializer'}
 def finish(w,o,rows,objects,allrec,prior15):
  prior=w/'hk_bit_scan_20261224/prelink192-union-index-r1/receipt.json'
  pr=prior.read_bytes();assert sha(pr)=='0e13576269ca1cb49fe8cee3748736d4c626687248510e8198eeb5933c9a76da'
  old=json.loads(pr);assert rows==old['objects'] and len(objects)==122
  ix=(w/'hk_bit_scan_20261224/repo/validation/native-hia-view-prelink192-approved-union-index-v1-20261224/index.json').read_bytes();assert blob(ix)=='c939e7e5bcc098927ccb7f274ecc264a60ff2ea6'
  ixj=json.loads(ix);assert ixj['receipt_bytes']==len(pr) and ixj['receipt_sha256']==sha(pr)
  base=w/'hk_root_20261224/link-abi-envelope-stage'; q=(base/'validation/hia-neutral-i386-codegen-dispatch-v1-20261224/receipt.json').read_bytes()
  assert sha(q)=='18de05f63d8e64ba466297d410620343d65193fe51970049f3e7f40ed0ba5185'
  root=json.loads(q);pins=root['provider_pins'];pins['dispatcher']=['hia_neutral_i386_codegen_dispatch_v1',root['dispatcher_source_sha256'],root['dispatcher_object_sha256']]
  assert len(pins)==9
  cc=w/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';assert sha(cc.read_bytes())==root['compiler_sha256']
  records=ns['records'];bundle=ns['bundle'];oracle=ns['oracle'];guard=ns['gate_call_guarded'];budget=ns['budget']
  # Source and object identity checked before permitting any new input to the gate.
  old_ex={n for rr in allrec for k,n,_ in rr if k==2};old_im={n for rr in allrec for k,n,_ in rr if k==1}
  fresh=[];new_rr=[];new_rows=[]
  for key,(name,sp,op) in sorted(pins.items()):
   path=w/'hk_block_values_20261224/elf32data_publish/src/hia_neutral_rodata_elf32_object_v1.hepta' if key=='data' else base/'src'/(name+'.hepta')
   src=path.read_bytes();assert sha(src)==sp
   if key=='data':assert blob(src)=='bc9c4527557cdef49ce23fc429ebd933e6ffb2da'
   builds=[]
   for _ in range(2):
    budget(w);r=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True,timeout=30);assert r.returncode==0 and sha(r.stdout)==op;builds.append(r.stdout)
   assert builds[0]==builds[1]
   b=builds[0];rr,rels=records(b)
   assert op not in {x['object']['sha256'] for x in rows+new_rows} and blob(src) not in {x['source_blob'] for x in rows+new_rows}
   row={'key':key,'ordinal':122+len(fresh),'source_blob':blob(src),'source_sha256':sp,'object':ident(b),'records':len(rr),'actual_plt32':rels,'exports':sorted(n for k,n,_ in rr if k==2),'imports':sorted(n for k,n,_ in rr if k==1)}
   assert len(row['exports'])==1 and not old_ex.intersection(row['exports']) and not old_im.intersection(row['exports'])
   fresh.append(b);new_rr.append(rr);new_rows.append(row)
  new_ex=[n for rr in new_rr for k,n,_ in rr if k==2];new_im=[n for rr in new_rr for k,n,_ in rr if k==1]
  assert len(new_ex)==len(set(new_ex))==9 and len(new_im)==8 and set(new_im)<=set(new_ex) and not old_ex.intersection(new_im)
  assert sum(r['actual_plt32'] for r in new_rows)==8 and sum(r['records'] for r in new_rows)==17
  assert len(objects+fresh)==131
  objects+=fresh
  import hia_view_prelink192 as basegate
  import hia_view_prelink192_index as indexgate
  core=w/'hk_bit_scan_20261224/qualified_tools/core/native-compiler-rebuilt-2'
  o.mkdir();gates={};keep={};gp={}
  for arm,mod in [('base',basegate),('index-a',indexgate),('index-b',indexgate)]:
   d=o/arm;d.mkdir();keep[arm],gates[arm],gp[arm]=mod.load_gate(d,core)
  assert gp['base']==old['profile_gates']['base'] and gp['index-a']==gp['index-b']==old['profile_gates']['index-a']
  for n in ('gate.o','gate.so'):assert (o/'index-a'/n).read_bytes()==(o/'index-b'/n).read_bytes()
  oldcases={r['name']:r for r in old['observations'] if r['arm']=='base'}
  original=list(range(122));origshuf=original.copy();random.Random(192122).shuffle(origshuf)
  full=list(range(131));shuf=full.copy();random.Random(131192).shuffle(shuf)
  extra=list(range(122,131))
  provider=next(r['ordinal'] for r in new_rows if r['key']=='data')
  cases=[('prior-forward',original,0,'forward'),('prior-reverse',original[::-1],0,'reverse'),('prior-shuffle',origshuf,0,'shuffle'),('new-nine-forward',extra,0,None),('new-nine-reverse',extra[::-1],0,None),('combined-forward',full,0,None),('combined-reverse',full[::-1],0,None),('combined-shuffle',shuf,0,None),('missing-new-provider',[i for i in full if i!=provider],10,None),('duplicate-new-provider',full+[provider],9,None),('missing-prior-provider',[i for i in full if i!=74],10,None),('duplicate-prior-provider',full+[74],9,None),('post-controls',full,0,None)]
  obs=[]
  for name,ids,want,ref in cases:
   raws=[objects[i] for i in ids];data=bundle(raws);assert len(data)<=16777216
   one=[]
   for arm,f in gates.items():
    budget(o);code,ans,ws,mem=guard(f,data,output_size=1600,scratch_size=131072)
    assert code==want,(name,arm,code,want)
    assert all(x['complete_mapping_matches'] for x in mem.values())
    r={'name':name,'arm':arm,'actual':code,'input':ident(data),'output':ident(ans),'workspace':ident(ws),'guarded_readonly':True}
    if want:assert ans==b'\xa5'*len(ans);r['output_unchanged']=True
    else:r['oracle']=oracle(raws,ans,ws)
    if ref:
     priorrow=oldcases[ref];assert all(priorrow[k]==r[k] for k in ('actual','input','output','workspace','oracle'))
    one.append(r);obs.append(r)
   assert all({k:v for k,v in x.items() if k!='arm'}=={k:v for k,v in one[0].items() if k!='arm'} for x in one)
  stage=sum(p.stat().st_size for p in o.rglob('*') if p.is_file());assert stage<=12*(1<<20);budget(o)
  report={'scope':'Fixed prior #434 122 metadata objects plus exact previously verified #436 nine neutral target-codegen host objects. Only metadata gate runs; no input linking or execution; no emitted code execution, no production or broad ordinary graph. Strict codegen dispatch stack HOLD remains.','prior_union_commit':'83c077470784ba8402cecc7618673a76720d0be9','prior_materializer_blob':blob(raw),'prior_index_commit':'f2c0caa228ee9a30dca5cd672cceecc855658384','prior_index_profile_commit':'9f8c80a5041f8b22f3750cac2b94074fa2d256bb','prior_index_manifest_blob':blob(ix),'prior_index_receipt':ident(pr),'neutral_codegen_commit':'644a9519','codegen_receipt_blob':blob(q),'codegen_receipt':ident(q),'data_source_commit':'a67a289e51529127b4a032dc3190b9920a54cae9','gates':gp,'prior_122_roster_exact':True,'objects':new_rows,'new_objects':9,'combined_objects':131,'combined_exports':298,'combined_import_records':229,'combined_records':527,'combined_plt32':519,'disjoint_name_and_source_identity':True,'actual_metadata_calls':len(obs),'positive':sum(r['actual']==0 for r in obs),'negative':sum(r['actual']!=0 for r in obs),'input_object_compiles':48,'input_object_executions':0,'candidate_links':0,'target_code_executions':0,'observations':obs,'stage_bytes':stage,'whole_linux_acceptance':'HOLD'}
  (o/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('objects','gates','observations')},sort_keys=True))
 ns['finish']=finish
 prefix=raw.decode().split(' # No candidate shared object or executable is produced.',1)[0]
 exec(compile(prefix+'\n finish(w,o,rows,objects,allrec,prior15)\n',str(p),'exec'),ns)
 ns['main']()
if __name__=='__main__':main()

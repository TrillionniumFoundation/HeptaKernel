#!/usr/bin/env python3
"""Verify original chosen static graph's new object provenance, without linking."""
import argparse,copy,json,struct,subprocess,sys,tempfile
from pathlib import Path
from build import HERE,SELECT,exact_roster,elf,ident,sha,require,COMPILER
from verify import check,policy
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--object-root',required=True,type=Path);ap.add_argument('--source-dir',required=True,type=Path);ap.add_argument('--output',required=True,type=Path);a=ap.parse_args()
 rows,index,roster,witness=exact_roster();frozen,known,preferred=policy(rows)
 wi=json.loads((SELECT/'witness-index.json').read_text());selection=json.loads((SELECT/wi['frozen_prefer_known_machine_provenance']['file']).read_text());m,edges=check(rows,selection,True,True)
 batch_records=[];new={};outputs={}
 for start in range(0,42,7):
  p=HERE/('batch-'+str(start).zfill(2)+'.json');raw=p.read_bytes();r=json.loads(raw)
  require(r['start']==start and r['count']==7 and r['passed']==7,'batch incomplete')
  require(r['compiler_sha256']==COMPILER and r['fixed_index']==index and r['fixed_selected_witness']==witness,'batch wrong identity')
  require([x['source']['git_blob'] for x in r['results']]==roster[start:start+7],'batch wrong roster')
  batch_records.append({'path':p.name,**ident(raw)})
  for x in r['results']:
   b=x['source']['git_blob'];require(b not in new,'duplicate recovered source')
   require(x['cold_identical'] and x['status']=='PASS_EXACT_OBJECT_ABI_RELOCATABLE_ONLY','not qualified')
   require(ident((a.source_dir/(b+'.hepta')).read_bytes())==x['source'],'wrong materialized source')
   prefix='batch-00-corrected' if start==0 else 'batch-'+str(start).zfill(2)
   dd=a.object_root/prefix/b;q=(dd/'cold-a/stdout.o').read_bytes();t=(dd/'cold-b/stdout.o').read_bytes()
   require(q==t and elf(q,rows[b])==x['inspection'] and elf(t,rows[b])==x['inspection'],'replay mismatch')
   require(all(v['stdout']==ident(q) and v['returncode']==0 for v in x['cold_arms']),'bad cold identities')
   new[b]=x['inspection'];outputs[b]=q
 require(set(new)==set(roster),'wrong recovered roster')
 chosen=[]
 for b in sorted(selection):
  if b in new:obj=new[b]['object']['sha256'];tag='new_dual_cold_object_only'
  else:
   old={x['object'] for x in rows[b]['occurrences'] if x['object']};require(len(old)==1,'ambiguous prior identity');obj=next(iter(old));tag='previous_inventory_known_machine_provenance_not_rebuilt'
  chosen.append({'source_blob':b,'object_sha256':obj,'provenance':tag})
 # Corrupt only in-memory ELF metadata/bytes. No candidate execution.
 b=next(b for b in roster if new[b]['actual_typed_PLT32_calls']);q=outputs[b];row=rows[b];controls={}
 def refusal(name,raw,want):
  try:elf(raw,row)
  except ValueError as e:
   require(str(e)==want,'unexpected refusal '+str(e));controls[name]=str(e)
  else:raise ValueError('mutated object accepted')
 bad=bytearray(q);bad[0]=0;refusal('wrong-magic',bad,'wrong ELF identity')
 shoff=struct.unpack_from('<Q',q,40)[0];n,shstr=struct.unpack_from('<HH',q,60);s=[struct.unpack_from('<IIQQQQIIQQ',q,shoff+i*64) for i in range(n)]
 st=q[s[shstr][4]:s[shstr][4]+s[shstr][5]]
 def fileoff(name):
  return next(x[4] for x in s if st[x[0]:st.index(0,x[0])].decode()==name)
 off=fileoff('.hia.abi')+32+32;bad=bytearray(q);bad[off]^=8;refusal('wrong-ABI-effects',bad,'typed ABI differs from source')
 off=fileoff('.rela.text');bad=bytearray(q);bad[off+8]^=1;refusal('wrong-relocation-type',bad,'wrong PLT32 relocation')
 at=struct.unpack_from('<Q',q,off)[0];bad=bytearray(q);bad[fileoff('.text')+at-1]=0x90;refusal('non-call-relocation',bad,'relocation not typed external CALL')
 # Wrong fixed object from a different known source cannot pass exact ABI.
 other=next(t for a,t in outputs.items() if a!=b);refusal('wrong-object',other,'typed ABI differs from source')
 report={'status':'PASS_ALL_42_MISSING_INDIVIDUAL_OBJECT_IDENTITIES_RECORDED_STATIC_UPDATED','actual_new_link':False,'actual_kernel_caller_qualified':False,'whole_linux_acceptance':'HOLD','production_changed':False,'fixed_index':index,'fixed_witness':witness,'batch_receipts':batch_records,'static_prior_selection_metrics':m,'updated_selected_object_identities':381,'newly_rebuilt_sources':42,'prior_known_sources_not_rebuilt':339,'missing_object_identity_sources':0,'new_abi_records':sum(len(x['abi_records']) for x in new.values()),'new_exports':sum(len(x['exports']) for x in new.values()),'new_declared_imports':sum(len(x['undefined']) for x in new.values()),'new_actual_typed_PLT32_calls':sum(x['actual_typed_PLT32_calls'] for x in new.values()),'independent_cold_compiles':84,'controls':controls,'selection_not_reoptimized':True,'selected_objects':chosen}
 require(not a.output.exists(),'existing output');a.output.write_text(json.dumps(report,sort_keys=True,separators=(',',':'))+'\n')
 print(json.dumps({k:v for k,v in report.items() if k not in ['selected_objects','batch_receipts']},sort_keys=True))
if __name__=='__main__':main()

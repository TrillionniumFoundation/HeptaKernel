#!/usr/bin/env python3
"""Audit exact frozen ordinary receipts and linked call bytes, no native execution."""
import argparse,collections,hashlib,json,os,pathlib as P,re,struct,subprocess
p=argparse.ArgumentParser();p.add_argument('--root',type=P.Path,required=True);p.add_argument('--forward',type=P.Path,required=True);p.add_argument('--reverse',type=P.Path,required=True);p.add_argument('--override',action='append',default=[]);a=p.parse_args()
roots={k:P.Path(v) for kv in a.override for k,v in [kv.split('=',1)]}
lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-six-pr-selected-typed-site-closure-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,pin):assert all(pin[k]==v for k,v in ident(b).items());return b
def resource():
 s=os.statvfs(a.forward);d=dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail);assert d['available_bytes']>=int(5.3*(1<<30)) and d['available_inodes']>=70000;return d
start=resource();receipt_sources={}
def load(key):
 pin=lock[key];path=roots.get(key,a.root)/pin['path'];raw=check(path.read_bytes(),pin);r=json.loads(raw);sh={}
 for n,info in sorted(r.get('shards',{}).items()):
  sh[n]=json.loads(check((path.parent/n).read_bytes(),info))
 receipt_sources[key]=dict(head=pin['head'],path=pin['path'],sha256=pin['sha256'],git_blob_sha1=pin['git_blob_sha1'],shards=len(sh))
 return r,sh
def rows(sh,prefix):
 return [(n,i,x) for n,list0 in sh.items() if n.startswith(prefix) for i,x in enumerate(list0)]
def edge(x):return (x['caller_object'],x['symbol'],x['provider_object'])
pr,ps=load('plan');s=[x for n,i,x in rows(ps,'selected_rows-')];h=[x for n,i,x in rows(ps,'held_rows-')];assert len(s)==180 and len(h)==103
byobj={x['object_sha256']:x for x in s};owners={n:x['object_sha256'] for x in s for n in x['exports']};assert len(byobj)==180 and len(owners)==477
plan={edge(x):x for n,i,x in rows(ps,'source_typed_edges-')};assert len(plan)==316
for ca,sym,pro in plan:assert ca in byobj and pro in byobj and owners[sym]==pro
actual,actsh=load('actual');act=actual['terminal_summary'];assert act['selected_objects']==180 and act['held_objects']==103 and act['selected_exports']==477 and act['source_typed_edges']==316 and act['machine_actual_plt32']==635
assert act['actual_linux_replacements']==0 and act['two_cold_machine_objects_identical']
_,_=load('entry_audit')
def image(path,pin):
 b=path.read_bytes();assert hashlib.sha256(b).hexdigest()==pin['sha256'] and len(b)==pin['bytes']
 assert b[:6]==b'\x7fELF\x02\x01';shoff=struct.unpack_from('<Q',b,40)[0];ents,n,strid=struct.unpack_from('<HHH',b,58);assert ents==64
 sh=[struct.unpack_from('<IIQQQQIIQQ',b,shoff+i*ents) for i in range(n)]
 names=b[sh[strid][4]:sh[strid][4]+sh[strid][5]]
 def nm(off):return names[off:names.index(b'\0',off)]
 t=next(x for x in sh if nm(x[0])==b'.text');va,off,sz=t[3:6]
 symbols={}
 for l in subprocess.check_output(['nm','-D','--defined-only',str(path)],text=True).splitlines():
  v=l.split()
  if len(v)==3 and v[1]=='T':symbols[v[2]]=int(v[0],16)
 assert set(symbols)==set(owners) and pin['dynamic_exports']==477
 return b,va,off,sz,symbols
imgs=[image(x,pin) for x,pin in zip((a.forward,a.reverse),act['ordered_link_images'])]
ep,esh=load('prior_edge_receipt');ear={edge(x):(n,i,x) for n,i,x in rows(esh,'edge_ledger-')};assert set(ear)==set(plan)
static=collections.Counter();offsets=set();destinations=set()
for k,(n,i,x) in ear.items():
 assert all(x[z]==plan[k][z] for z in ('parameters','results','effects'))
 assert len(x['actual_relocated_call_sites'])==len(x['source_call_sites'])>0
 static[k]=len(x['actual_relocated_call_sites'])
 for call in x['actual_relocated_call_sites']:
  loc=(k[0],call['object_call_offset']);assert loc not in offsets;offsets.add(loc)
  assert len(call['final'])==2
  for j,(rec,(b,va,off,sz,syms)) in enumerate(zip(call['final'],imgs)):
   pc=rec['address'];assert va<=pc and pc+5<=va+sz;ins=b[off+pc-va:off+pc-va+5];assert ins.hex()==rec['opcode'] and ins[0]==0xe8
   target=pc+5+int.from_bytes(ins[1:],byteorder='little',signed=True)
   assert target==rec['destination']==syms[k[1]];assert (j,pc) not in destinations;destinations.add((j,pc))
assert sum(static.values())==len(offsets)==635 and len(destinations)==1270
cfg,csh=load('cfg_receipt');cr={edge(x):(n,i,x) for n,i,x in rows(csh,'edge_ledger-')};assert set(cr)==set(plan)
proof={};kinds=collections.Counter()
for k,(n,i,x) in cr.items():
 if x['status']=='MUST_EXECUTE_ON_NORMAL_RETURN':
  w=x['machine_cfg_mandatory_normal_return_proofs'];assert w and all(q['prior_actual_normal_return_calls']>0 for q in w)
  proof[k]=dict(kind='CFG_NORMAL_RETURN_MANDATORY',receipt_key='cfg_receipt',shard=n,index=i,exports=sorted({q['export'] for q in w}))
 elif x['status']=='PREVIOUS_MANDATORY_OR_CAUSAL':
  nn,ii,z=ear[k];assert x['prior_unique_mutant_causal'] and z['previous_and_replayed_unique_mutant_causal_consumers']
  proof[k]=dict(kind='EXACT_PRIOR_CAUSAL_MUTANT_WITNESS',receipt_key='prior_edge_receipt',shard=nn,index=ii,exports=z['previous_and_replayed_unique_mutant_causal_consumers'])
 else:assert x['status']=='UNPROVEN_DYNAMIC_EDGE_HOLD'
assert len(proof)==43
counts=[];actual_new_native_calls=ep['terminal_summary']['paired_new_native_calls']+ep['terminal_summary']['mutant_new_native_calls']
for key in lock['conditioned_proof_order']:
 rec,sh=load(key);t=rec['terminal_summary'];old=len(proof);assert t['prior_mandatory_or_causal']==old and t['actual_linux_replacements']==0 and not t['runtime_instruction_trace_claimed']
 ws=rows(sh,'conditioned-row-' if key=='condition_receipt' else 'rows-');seen={}
 for n,i,x in ws:
  k=tuple(x['edge']);assert k in plan and k not in proof
  assert x['export'] in owners and owners[x['export']]==k[0]
  assert not x.get('unknown_path_accepted',x.get('unknown_paths_accepted',False))
  if key!='byteorder_receipt':assert x.get('normal_return_requires_edge_for_recorded_input',x.get('normal_return_contradiction_requires_edge_for_defined_fixture',False))
  else:assert x['observed_both_caller_identity_and_direct_provider']
  if k not in seen:seen[k]=dict(kind='CONDITIONED_NORMAL_RETURN_EXCLUSION',receipt_key=key,shard=n,index=i,exports=[x['export']])
  else:seen[k]['exports']=sorted(set(seen[k]['exports']+[x['export']]))
 assert len(seen)==t['new_proved_distinct_edges'];proof.update(seen);assert len(proof)==t['cumulative_mandatory_or_causal'] and 316-len(proof)==t['remaining_unproven_dynamic_edges']
 actual_new_native_calls+=t['actual_new_native_calls'];counts.append(dict(receipt_key=key,witness_rows=len(ws),new_distinct_edges=len(seen),cumulative=len(proof),recorded_actual_calls=t['actual_new_native_calls']))
assert set(proof)==set(plan)
ledger=[]
for k in sorted(proof):
 v=proof[k];kinds[v['kind']]+=1
 ledger.append(dict(caller_object=k[0],caller_source=byobj[k[0]]['source']['path'],caller_pr=byobj[k[0]]['source']['pr'],symbol=k[1],provider_object=k[2],provider_source=byobj[k[2]]['source']['path'],provider_pr=byobj[k[2]]['source']['pr'],physical_static_sites=static[k],final_static_targets=2*static[k],witness=v))
# Separately validate exact previously published full distinct-edge ledger.
closure,csh=load('closure_receipt');published={edge(x):x for n,i,x in rows(csh,'edge_ledger-')}
assert len(published)==316 and set(published)==set(proof)
assert all(published[edge(x)]==x for x in ledger)
assert closure['terminal_summary']['typed_edges_with_normal_return_or_causal_witness']==316
sites=[];seen=set();counts=collections.Counter();bylane=collections.Counter();multiplicity=collections.Counter()
for k,(n,i,x) in ear.items():
 links=x['actual_relocated_call_sites'];multiplicity[len(links)]+=1
 branchless={y['object_call_offset'] for w in x['mandatory_branchless_normal_return_proofs'] for y in w['link_sites']}
 assert branchless<={y['object_call_offset'] for y in links}
 for link in links:
  offset=link['object_call_offset'];k0=(k[0],offset);assert k0 not in seen;seen.add(k0)
  singleton=len(links)==1;branch=offset in branchless
  status='SITE_WITNESS_SINGLETON_AND_BRANCHLESS' if singleton and branch else 'SITE_WITNESS_SINGLETON_EDGE' if singleton else 'SITE_WITNESS_EXPLICIT_BRANCHLESS_PATH' if branch else 'SITE_SPECIFIC_HOLD_MULTIPLE_POSSIBLE_SITES'
  counts[status]+=1;bylane[(byobj[k[0]]['source']['pr'],status)]+=1
  sites.append(dict(caller_object=k[0],caller_source=byobj[k[0]]['source']['path'],caller_pr=byobj[k[0]]['source']['pr'],provider_object=k[2],symbol=k[1],object_call_offset=offset,final_static_target_bytes=link['final'],edge_site_count=len(links),status=status,edge_witness=proof[k],explicit_branchless_witness=branch,static_receipt_key='prior_edge_receipt',static_receipt_shard=n,static_receipt_index=i))
assert len(sites)==635 and counts['SITE_WITNESS_SINGLETON_AND_BRANCHLESS']==16 and counts['SITE_WITNESS_SINGLETON_EDGE']==196 and counts['SITE_WITNESS_EXPLICIT_BRANCHLESS_PATH']==18 and counts['SITE_SPECIFIC_HOLD_MULTIPLE_POSSIBLE_SITES']==405
sites.sort(key=lambda x:(x['caller_object'],x['object_call_offset']))
# Assert the earlier complete baseline site ledger exactly reconstructs from
# independently checked original proof receipts and current exact ELF bytes.
base,bsh=load('site_base');base_rows={ (x['caller_object'],x['object_call_offset']):x for n,i,x in rows(bsh,'site_rows-')}
baseline={(x['caller_object'],x['object_call_offset']):x for x in sites}
assert len(base_rows)==635 and base_rows==baseline
base_counts=base['terminal_summary'];assert base_counts['conservative_individual_site_witness_lower_bound']==230 and base_counts['site_specific_hold']==405
new={};delta=[];prior_calls=0
for key in ('site_block','site_stat','site_byte','site_math','site_mixed','site_final'):
 rec,sh=load(key);t=rec['terminal_summary'];prior=230+len(new)
 assert t['prior_individual_site_witness_lower_bound']==prior and t['selected_typed_edges_still_316']==316 and t['actual_linux_replacements']==0 and not t['runtime_instruction_trace_claimed']
 count=0
 for n,i,x in rows(sh,'rows-'):
  ca,sym,pro=x['edge'];k=(ca,x['object_call_offset']);assert k in baseline and k not in new
  z=baseline[k];assert z['symbol']==sym and z['provider_object']==pro and z['status']=='SITE_SPECIFIC_HOLD_MULTIPLE_POSSIBLE_SITES'
  assert x['normal_return_requires_specific_site_for_recorded_input'] and not x['unknown_path_accepted'];assert owners[x['export']]==ca
  fixture=x['fixture'];args=fixture['args'];expected=fixture['expected'];out=fixture['output_hex'];wanted=[list(bytes.fromhex(v)) for v in out]
  assert x['actual_both']==[dict(status=expected,output_hex=out)]*2
  def compatible(a):
   v=a['known_outputs'];return a['status']==expected and len(v)==len(wanted) and all(len(b)==len(c) and all(i is None or i==j for i,j in zip(b,c)) for b,c in zip(v,wanted))
  assert not any(compatible(v) for v in x['no_site_possible_status_and_known_bytes'])
  assert any(v['status']==expected and v['known_outputs']==wanted for v in x['positive_model_status_and_known_bytes'])
  assert x['positive_model_paths'] and x['positive_model_evidence']['abstract_steps']<=120000
  new[k]=dict(kind='CONDITIONED_INDIVIDUAL_SITE_NORMAL_RETURN_EXCLUSION',receipt_key=key,shard=n,index=i,export=x['export']);count+=1
 assert count==t['new_proved_individual_sites'] and 230+len(new)==t['cumulative_individual_site_witness_lower_bound'] and 405-len(new)==t['remaining_site_specific_hold']
 prior_calls+=t['actual_new_native_calls'];delta.append(dict(receipt_key=key,sites=count,recorded_twin_native_calls=t['actual_new_native_calls'],cumulative_sites=230+len(new)))
assert len(new)==405
ledger2=[];kinds2=collections.Counter();lane2=collections.Counter()
for k,z in sorted(baseline.items()):
 if k in new:w=new[k]
 else:
  assert z['status'].startswith('SITE_WITNESS_')
  w=dict(kind=z['status'],receipt_key='site_base',edge_witness=z['edge_witness'],static_receipt_shard=z['static_receipt_shard'],static_receipt_index=z['static_receipt_index'])
 kinds2[w['kind']]+=1;lane2[z['caller_pr']]+=1
 ledger2.append(dict(caller_object=k[0],object_call_offset=k[1],caller_pr=z['caller_pr'],caller_source=z['caller_source'],symbol=z['symbol'],provider_object=z['provider_object'],edge_site_count=z['edge_site_count'],witness=w))
assert len(ledger2)==635 and sum(kinds2.values())==635
end=resource();print(json.dumps(dict(scope=lock['scope'],selected_objects=180,held_objects=103,selected_exports=477,typed_edges=316,distinct_typed_edges_with_witness=316,physical_static_sites=635,separate_individual_sites_with_mandatory_or_causal_witness=635,site_specific_hold=0,verified_both_final_e8_targets=1270,site_witness_counts=dict(kinds2),site_witnesses_by_caller_pr={str(k):v for k,v in sorted(lane2.items())},ordered_image_sha256=[q['sha256'] for q in act['ordered_link_images']],site_delta_counts=delta,recorded_twin_actual_calls_in_site_deltas=prior_calls,recorded_calls_not_unique_inputs=True,native_calls_during_this_read_only_audit=0,runtime_trace_claimed=False,single_invocation_all_site_claim=False,all_input_coverage_claim=False,actual_linux_replacements=0,whole_linux='HOLD',receipt_sources=receipt_sources,site_ledger=ledger2,resource_before=start,resource_after=end),sort_keys=True,indent=2))

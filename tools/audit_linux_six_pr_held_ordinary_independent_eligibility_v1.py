#!/usr/bin/env python3
"""Read only old object metadata and exact new copied-value evidence receipts."""
import argparse,collections,hashlib,json,os,pathlib as P
p=argparse.ArgumentParser();p.add_argument('--plan-root',type=P.Path,required=True);p.add_argument('--sample-root',type=P.Path,required=True);p.add_argument('--lib-root',type=P.Path,required=True);a=p.parse_args()
lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-six-pr-held-ordinary-independent-eligibility-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,p):
 assert 'bytes' in p and 'sha256' in p
 assert all(p[k]==v for k,v in ident(b).items() if k in p);return b
def resource():
 s=os.statvfs(a.plan_root);r=dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail);assert r['available_bytes']>=int(5.3*(1<<30)) and r['available_inodes']>=70000;return r
start=resource()
def load(root,p):
 f=root/p['path'];return f,json.loads(check(f.read_bytes(),p))
def rows(root,p,prefix):
 f,r=load(root,p)
 return r,[x for n,v in sorted(r['shards'].items()) if n.startswith(prefix) for x in json.loads(check((f.parent/n).read_bytes(),v))]
plan,held=rows(a.plan_root,lock['base'][0],'held_rows-');_,selected=rows(a.plan_root,lock['base'][0],'selected_rows-');scan,allrows=rows(a.sample_root,lock['base'][1],'manifest_rows-')
hs={x['object_sha256']:x for x in held};assert len(hs)==103 and len(selected)==180
meta={x['object_sha256']:x for x in allrows if x.get('object_sha256') in hs};assert len(meta)==103
_,actual=load(a.lib_root,lock['current_lib'][0]);_,inv=load(a.lib_root,lock['current_lib'][1]);_,err=load(a.lib_root,lock['current_lib'][2])
assert actual['status']=='PASS' and len(actual['objects'])==156 and len(actual['actual_link_orders'])==2 and not actual['linked_undefined_symbols'] and not actual['linked_dynamic_dependencies']
cur={x['module']:x for x in inv['selected_modules']};obj={x['module']:x for x in actual['objects']}
# Exact mutually exclusive old regular is eligible only as independent
# support provider, not a change to the frozen selected fast provider.
regular=cur['linux_unaligned_fixed_v1'];ro=obj[regular['module']];assert regular['object_sha256']==ro['object_sha256'] and regular['object_sha256'] in hs
assert hs[regular['object_sha256']]['reason']=='explicit mutually exclusive old provider'
fast=next(x for x in selected if 'native_linux_put_unaligned_le16_v1' in x['exports']);assert fast['object_sha256']!=regular['object_sha256'] and set(fast['exports'])==set(regular['exports']) and len(regular['exports'])==20
eligible={}
for pin in lock['nls']+[dict(lock['current_lib'][2],module='linux_errname_v1')]:
 _,r=load(a.lib_root,pin);m=pin['module'];assert r['status']=='PASS' and r['production_symbols_replaced']==0
 if m=='linux_errname_v1':assert r['scope']=='ordinary x86-64 errno integer to text label/null; caller-owned output, not kernel error policy/logging'
 else:assert r['scope']=='ordinary exact fixed single-byte Unicode/byte/case tables; no registry, loading or actual filesystem' and r['original_c_comparisons']==407838
 c=cur[m];o=obj[m];q=next(x for x in r['graph']['modules'] if x['module']==m);h=c['object_sha256'];old=meta[h]
 assert old['pr']==438 and old['source_sha256']==c['source_sha256']==q['source_sha256']==r['source_sha256'] and o['object_sha256']==q['object_sha256']==h
 assert old['module_labels']==[m] and set(old['exports'])==set(c['exports'])==set(o['exports'])==set(q['exports'])
 assert set(c['imports'])==set(q['imports'])==set(o['relocations'])
 if m=='linux_errname_v1':assert not c['imports'] and len(c['exports'])==1
 else:
  assert c['imports']==['native_linux_put_unaligned_le16_v1'] and len(c['exports'])==6
  s=next(x for x in r['graph']['modules'] if x['module']=='linux_unaligned_fixed_v1');assert s['object_sha256']==regular['object_sha256']
 eligible[h]=dict(module=m,source_sha256=c['source_sha256'],object_sha256=h,exports=c['exports'],imports=c['imports'],object_bytes=q['object_bytes'],prior_evidence_levels=old['evidence_levels'],current_standalone_receipt=pin,exact_old_and_current_identity=True,actual_current_156_graph_member=True,prior_original_c_comparisons=r['original_c_comparisons'],scope=r['scope'])
assert len(eligible)==10 and sum(len(v['exports']) for v in eligible.values())==55
ledger=[];counts=collections.Counter()
for h,x in sorted(hs.items()):
 if h in eligible:status='EXACT_COPIED_VALUE_INDEPENDENT_CANDIDATE';detail=eligible[h]
 elif h==regular['object_sha256']:status='OLD_MUTUALLY_EXCLUSIVE_PROVIDER_STILL_HELD';detail=dict(independent_support_provider_possible=True,source_sha256=regular['source_sha256'],exports=regular['exports'])
 else:status='RETAIN_ORIGINAL_UNREVIEWED_HOLD';detail=dict(no_source_read_or_eligibility_inference=True)
 counts[status]+=1;ledger.append(dict(object_sha256=h,sampled_lanes=x['sampled_lanes'],original_reasons=x['reason'],eligibility=status,detail=detail,old_frozen_hold_unchanged=True))
assert counts=={'EXACT_COPIED_VALUE_INDEPENDENT_CANDIDATE':10,'OLD_MUTUALLY_EXCLUSIVE_PROVIDER_STILL_HELD':1,'RETAIN_ORIGINAL_UNREVIEWED_HOLD':92}
end=resource();print(json.dumps(dict(scope=lock['scope'],frozen_selected_180_unchanged=True,frozen_held_103_unchanged=True,held_sample_metadata_lane_counts={str(k):v for k,v in sorted(collections.Counter(x['sampled_lanes'][0] for x in held).items())},eligibility_counts=dict(counts),independent_candidate_objects=10,independent_candidate_exports=55,support_regular_provider=dict(module=regular['module'],object_sha256=regular['object_sha256'],source_sha256=regular['source_sha256'],exports=regular['exports'],old_fast_selected_object=fast['object_sha256'],mutually_exclusive=True),potential_isolated_graph_objects=11,potential_isolated_graph_exports=75,prior_original_c_comparisons_sum_not_new=sum(x['prior_original_c_comparisons'] for x in eligible.values()),new_actual_link_this_audit=False,new_native_calls=0,source_reads=0,actual_linux_replacements=0,whole_linux='HOLD',held_rows=ledger,resource_before=start,resource_after=end),sort_keys=True,indent=2))

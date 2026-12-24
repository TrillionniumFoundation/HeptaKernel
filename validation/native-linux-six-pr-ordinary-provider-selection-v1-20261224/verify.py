#!/usr/bin/env python3
"""Verify exact static assignment witnesses independently, using Python integers only."""
import argparse,json,hashlib,copy
from pathlib import Path
HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/'native-linux-six-pr-ordinary-current-static-v1-20261224'
def ident(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def require(ok,message):
 if not ok:raise ValueError(message)
def load():
 idxraw=(SOURCE/'index.json').read_bytes();idx=json.loads(idxraw)
 require(ident(idxraw)['git_blob']=='c0c8b8792e42217efba8c40fb7cb31fa3ebda2ca','wrong index')
 rows={}
 for n,d in sorted(idx['parts'].items()):
  if not n.startswith('sources-'):continue
  raw=(SOURCE/n).read_bytes();require(ident(raw)==d,'wrong shard')
  for r in json.loads(raw):
   require(r['blob'] not in rows,'duplicate source');rows[r['blob']]=r
 return rows,ident(idxraw)
def policy(rows):
 roles={'math_v22_current_actual','math_v22_current_actual_replacement','math_v22_shared_actual','actual_all312_extension_or_shared'}
 actual=roles|{'frozen_180_actual_joint','separate_11_ordinary_compact_alternative','math_v23_cost_mutually_exclusive_not_v22_joint','copied_owner_approved_anonymous_wire_permutation','exact_ordinary_crc64_byte_provider','string_exact_external_provider'}
 frozen={b for b,r in rows.items() if any(roles.intersection(o['roles']) for o in r['occurrences'])}
 known={b for b,r in rows.items() if any(o['object'] for o in r['occurrences'])}
 preferred={b for b in known if any(actual.intersection(o['roles']) or o['object']=='541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b' for o in rows[b]['occurrences'])}
 return frozen,known,preferred
def check(rows,selected,full=False,freeze=False):
 require(len(set(selected))==len(selected),'duplicate source in witness')
 require(set(selected)<=rows.keys(),'unknown source')
 s=set(selected);frozen,known,preferred=policy(rows)
 require(not freeze or frozen<=s,'frozen ALL312 missing')
 owners={};universe=set()
 for r in rows.values():universe.update(r['exports'])
 for b in s:
  for n in rows[b]['exports']:
   require(n not in owners,'duplicate export');owners[n]=b
 edges=[]
 for b in s:
  for name,signature in rows[b]['imports'].items():
   p=owners.get(name)
   require(p is not None and rows[p]['exports'][name]==signature,'missing exact typed provider')
   edges.append([b,name,p])
 require(not full or set(owners)==universe,'missing name')
 metrics={'sources':len(s),'covered_names':len(owners),'typed_edges':len(edges),'all312_exact_sources_retained':len(s&frozen),'preferred_actual_object_source_identities':len(s&preferred),'known_machine_object_source_identities':len(s&known),'unknown_machine_object_source_identities':len(s-known),'missing_names':sorted(universe-set(owners))}
 return metrics,sorted(edges)
def canonical(obj):return (json.dumps(obj,sort_keys=True,separators=(',',':'))+'\n').encode()
def verify():
 rows,idx=load();report=json.loads((HERE/'receipt.json').read_text());widx=json.loads((HERE/'witness-index.json').read_text())
 require(report['input_index']==idx,'input identity mismatch')
 require(len(rows)==459 and len({n for r in rows.values() for n in r['exports']})==1042,'universe mismatch')
 require(set(widx)==set(report['solver_runs']),'run roster mismatch')
 objective_keys={'coverage':'covered_names','all312':'all312_exact_sources_retained','preferred':'preferred_actual_object_source_identities','known':'known_machine_object_source_identities'}
 results={}
 for label,meta in sorted(widx.items()):
  raw=(HERE/meta['file']).read_bytes();require(ident(raw)==meta['selected_identity'],'bad selected file')
  selected=json.loads(raw);run=report['solver_runs'][label];m,e=check(rows,selected,run['require_all_names'],run['freeze_exact_ALL312_sources'])
  require(m==run['independent_exact_witness_metrics'],'metric mismatch')
  require(ident(canonical({'selected':selected,'edges':e,'metrics':m}))==meta['original_solver_witness_identity'],'witness mismatch')
  require(m[objective_keys[run['objective']]]==run['exact_integer_recomputed_objective'],'wrong recorded objective')
  require(all(m[objective_keys[k]]==v for k,v in run['fixed_integer_objective_equalities']),'wrong objective equality')
  require(m['covered_names']==1042,'not full coverage')
  results[label]=m
 label='frozen_prefer_known_machine_provenance';selected=json.loads((HERE/widx[label]['file']).read_text());s=set(selected);m,e=check(rows,selected,True,True);frozen,known,preferred=policy(rows)
 require(len(frozen)==118 and m['all312_exact_sources_retained']==118,'retention proof failed')
 controls={}
 def refuse(name,expected,r,ss,full=False,freeze=False):
  try:check(r,ss,full,freeze)
  except ValueError as ex:
   require(str(ex)==expected,'unexpected refusal: '+str(ex));controls[name]=str(ex)
  else:raise ValueError('negative control accepted: '+name)
 refuse('unknown-source','unknown source',rows,selected+['0'*40])
 refuse('duplicate-source','duplicate source in witness',rows,selected+[selected[0]])
 occupied={n for b in selected for n in rows[b]['exports']}
 conflict=next(b for b in sorted(rows.keys()-s) if occupied.intersection(rows[b]['exports']))
 refuse('duplicate-export','duplicate export',rows,selected+[conflict])
 caller,name,p=next(x for x in e if x[0]!=x[2])
 refuse('removed-provider','missing exact typed provider',rows,[b for b in selected if b!=p])
 refuse('removed-frozen-source','frozen ALL312 missing',rows,[b for b in selected if b!=min(frozen)],False,True)
 mutated=dict(rows);mutated[caller]=copy.deepcopy(rows[caller]);mutated[caller]['imports'][name]={'synthetic_invalid_ABI_metadata':True}
 refuse('wrong-ABI-metadata-only','missing exact typed provider',mutated,selected)
 return {'status':'PASS_INDEPENDENT_INTEGER_WITNESS_VERIFICATION_STATIC_ONLY','actual_new_link':False,'production_changed':False,'whole_linux_acceptance':'HOLD','scope':'fixed ordinary inventory metadata only','input_index':idx,'runs':results,'controls':controls,'primary_proof':{'covered_names':1042,'integer_upper_bound':1042,'retained_exact_ALL312':118,'integer_upper_bound_ALL312':118},'secondary_objective_claim':'solver-reported optimum, integer witness/objective exact checked; not externally certified'}
if __name__=='__main__':print(json.dumps(verify(),sort_keys=True,indent=2))

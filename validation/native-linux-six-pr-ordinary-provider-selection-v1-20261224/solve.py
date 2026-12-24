#!/usr/bin/env python3
"""Static exact binary ordinary typed-source selection; never compiles, links, or executes candidates."""
import argparse,collections,hashlib,json,platform,time
from pathlib import Path
import numpy as np
import scipy
from scipy.optimize import Bounds,LinearConstraint,milp
from scipy.sparse import coo_matrix
HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/'native-linux-six-pr-ordinary-current-static-v1-20261224'
def ident(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def load():
 idx=json.loads((SOURCE/'index.json').read_bytes());assert not idx['complete_current_combined_graph_linked'] and idx['whole_linux_acceptance']=='HOLD'
 rows=[]
 for n,d in sorted(idx['parts'].items()):
  if n.startswith('sources-'):
   raw=(SOURCE/n).read_bytes();assert ident(raw)==d;rows.extend(json.loads(raw))
 assert len(rows)==459 and len({x['blob'] for x in rows})==459
 return idx,rows
def setup(rows):
 B={x['blob']:x for x in rows};P=collections.defaultdict(list)
 for b,x in B.items():
  for n,s in x['exports'].items():P[n].append(b)
 imports=[]
 for b,x in B.items():
  for n,s in x['imports'].items():
   providers=sorted(a for a in P[n] if B[a]['exports'][n]==s);assert providers
   imports.append((b,n,providers))
 assert len(P)==1042 and len(imports)==826
 roles={'math_v22_current_actual','math_v22_current_actual_replacement','math_v22_shared_actual','actual_all312_extension_or_shared'}
 actual=roles|{'frozen_180_actual_joint','separate_11_ordinary_compact_alternative','math_v23_cost_mutually_exclusive_not_v22_joint','copied_owner_approved_anonymous_wire_permutation','exact_ordinary_crc64_byte_provider','string_exact_external_provider'}
 base={b for b,x in B.items() if any(set(o['roles'])&roles for o in x['occurrences'])}
 known={b for b,x in B.items() if any(o['object'] for o in x['occurrences'])}
 preferred={b for b,x in B.items() if b in known and (any(set(o['roles'])&actual for o in x['occurrences']) or any(o['object']=='541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b' for o in x['occurrences']))}
 assert len(base)==118 and sum(len(B[b]['exports']) for b in base)==312 and base<=preferred<=known
 return B,P,imports,base,known,preferred
def validate(B,P,imports,base,known,preferred,selected,full,frozen):
 assert selected<=set(B)
 cover=collections.defaultdict(list)
 for b in selected:
  for n in B[b]['exports']:cover[n].append(b)
 assert all(len(v)==1 for v in cover.values())
 assert not full or set(cover)==set(P)
 assert not frozen or base<=selected
 edges=[]
 for b,n,ps in imports:
  if b not in selected:continue
  exact=[x for x in ps if x in selected];assert len(exact)==1
  edges.append([b,n,exact[0]])
 return {'sources':len(selected),'covered_names':len(cover),'typed_edges':len(edges),'all312_exact_sources_retained':len(base&selected),'preferred_actual_object_source_identities':len(preferred&selected),'known_machine_object_source_identities':len(known&selected),'unknown_machine_object_source_identities':len(selected-known),'missing_names':sorted(set(P)-set(cover))},sorted(edges)
def main():
 assert __debug__
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--output',type=Path,required=True);args=ap.parse_args();o=args.output.resolve();assert not o.exists() and not o.is_relative_to(HERE)
 index,rows=load();B,P,imports,base,known,preferred=setup(rows);keys=sorted(B);ix={b:i for i,b in enumerate(keys)}
 # Independent-component decomposition of source conflict/dependency graph.
 adj={b:set() for b in keys}
 for providers in P.values():
  for b in providers:adj[b].update(set(providers)-{b})
 for b,n,providers in imports:
  for x in providers:
   if x!=b:adj[b].add(x);adj[x].add(b)
 components=[];seen=set()
 for b in keys:
  if b in seen:continue
  q=[b];visited={b}
  while q:
   x=q.pop()
   for z in adj[x]-visited:visited.add(z);q.append(z)
  seen|=visited;components.append(sorted(visited))
 assert seen==set(B)
 o.mkdir();reports={};witnesses={}
 def vector(name):
  if name=='coverage':return np.array([len(B[b]['exports']) for b in keys],dtype=float)
  if name=='all312':return np.array([b in base for b in keys],dtype=float)
  if name=='preferred':return np.array([b in preferred for b in keys],dtype=float)
  if name=='known':return np.array([b in known for b in keys],dtype=float)
  raise AssertionError(name)
 def solve(label,objective,full,frozen,equalities=()):
  rr=[];cc=[];vv=[];lo=[];hi=[]
  def row(vals,l,h):
   k=len(lo);lo.append(l);hi.append(h)
   for b,v in vals.items():
    if v:rr.append(k);cc.append(ix[b]);vv.append(v)
  for n,g in sorted(P.items()):row({b:1 for b in g},1 if full else 0,1)
  for b,n,g in imports:
   v={x:-1 for x in g};v[b]=v.get(b,0)+1;row(v,-np.inf,0)
  for name,value in equalities:
   v=vector(name);row({b:int(v[i]) for i,b in enumerate(keys) if v[i]},value,value)
  lb=np.zeros(len(keys));ub=np.ones(len(keys))
  if frozen:
   for b in base:lb[ix[b]]=1
  matrix=coo_matrix((vv,(rr,cc)),shape=(len(lo),len(keys))).tocsc()
  c=-vector(objective);t=time.monotonic()
  z=milp(c,integrality=np.ones(len(keys)),bounds=Bounds(lb,ub),constraints=LinearConstraint(matrix,lo,hi),options={'time_limit':30,'mip_rel_gap':0})
  rec={'status_code':int(z.status),'status_message':z.message,'objective':objective,'require_all_names':full,'freeze_exact_ALL312_sources':frozen,'fixed_integer_objective_equalities':list(equalities),'constraints':len(lo),'variables':len(keys),'elapsed_ms':round((time.monotonic()-t)*1000,3),'mip_gap':None if getattr(z,'mip_gap',None) is None else float(z.mip_gap),'mip_node_count':None if getattr(z,'mip_node_count',None) is None else int(z.mip_node_count),'solver_maximization_objective':None if z.fun is None else -float(z.fun),'solver_maximization_dual_bound':None if getattr(z,'mip_dual_bound',None) is None else -float(z.mip_dual_bound)}
  reports[label]=rec
  if z.x is None:
   (o/'partial.json').write_text(json.dumps(reports,sort_keys=True,indent=2)+'\n')
   raise AssertionError((label,z.status,z.message))
  assert all(abs(v-round(v))<=1e-8 for v in z.x)
  selected={keys[i] for i,v in enumerate(z.x) if round(v)==1}
  metrics,edges=validate(B,P,imports,base,known,preferred,selected,full,frozen)
  obj=sum(int(vector(objective)[ix[b]]) for b in selected)
  assert abs(rec['solver_maximization_objective']-obj)<=1e-8
  assert z.status==0 and rec['mip_gap']==0 and abs(rec['solver_maximization_dual_bound']-obj)<=1e-8
  for name,value in equalities:assert sum(int(vector(name)[ix[b]]) for b in selected)==value
  rec['exact_integer_recomputed_objective']=obj;rec['independent_exact_witness_metrics']=metrics
  witnesses[label]={'selected':sorted(selected),'edges':edges,'metrics':metrics}
  return selected,obj
 # All-name feasibility and unconstrained maximum both actual solves.
 _,cover=solve('full_coverage','coverage',True,False);assert cover==1042
 _,maxcover=solve('global_max_coverage','coverage',False,False);assert maxcover==len(P)==1042
 # Independent hard freeze scenario, not merely a consequence inferred from previous solve.
 _,frozenmax=solve('frozen_ALL312_max_coverage','coverage',False,True);assert frozenmax==1042
 # Lexicographic policy: maximal coverage first, retain every actually proven ALL312 source next.
 _,retained=solve('global_preserve_ALL312','all312',True,False);assert retained==118
 _,actualmax=solve('frozen_prefer_other_actual_object_identities','preferred',True,True)
 selected,knownmax=solve('frozen_prefer_known_machine_provenance','known',True,True,(('preferred',actualmax),))
 metrics,edges=validate(B,P,imports,base,known,preferred,selected,True,True)
 # Mathematical global lexicographic proof: all 1042 names is the trivial hard upper bound;
 # all 118 original sources is exact hard upper bound. Subsequent integer objectives use
 # HiGHS zero-gap equal bound; assignments and objective rechecked with exact integers.
 proof={'coverage_integer_upper_bound':len(P),'coverage_exact_witness_attained':1042,'ALL312_retention_integer_upper_bound':len(base),'ALL312_retention_exact_witness_attained':118,'actual_preference_solver_zero_gap_verified_integer':actualmax,'known_machine_provenance_solver_zero_gap_verified_integer':knownmax,'global_full_coverage_feasible':True,'frozen_full_coverage_feasible':True,'no_unsat_core_needed':True,'coverage_and_ALL312_retention_optimal_without_relying_on_float_dual':True,'secondary_preference_optimality_solver_reported_and_exact_integer_witness_checked_not_a_formal_external_solver_certificate':True,'alternative_equal_priority_witnesses_not_claimed_unique':True}
 report={'status':'PASS_STATIC_1042_FULL_COVERAGE_WITH_EXACT_ALL312_FROZEN_NO_NEW_LINK','whole_linux_acceptance':'HOLD','production_changed':False,'actual_new_link':False,'actual_kernel_caller_qualified':False,'scope':'bounded ordinary source typed names only; no real kernel, permission, IPC, network, physical, or previously excluded bodies','input_index':ident((SOURCE/'index.json').read_bytes()),'solver_versions':{'python':platform.python_version(),'numpy':np.__version__,'scipy':scipy.__version__,'backend':'SciPy milp HiGHS','time_limit_seconds_per_solve':30},'connected_components':len(components),'component_sizes_descending':sorted(map(len,components),reverse=True),'object_priority_definition':['coverage maximize 1042 distinct names','preserve ALL312 118 exact proved sources','prefer known-object identities from previously actual evidence explicitly enumerated role policy','maximize known object provenance without sacrificing earlier tiers'],'candidate_counts':{'sources':len(B),'distinct_names':len(P),'imports':len(imports),'ALL312_exact_sources':len(base),'preferred_actual_known_source_identities':len(preferred),'known_machine_identity_sources':len(known)},'proof':proof,'solver_runs':reports,'recommended_static_witness_metrics':metrics}
 for name,w in witnesses.items():
   f=o/(name+'.json');f.write_text(json.dumps(w,sort_keys=True,separators=(',',':'))+'\n')
 (o/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'metrics':metrics,'proof':proof,'runs':{n:(x['status_code'],x['exact_integer_recomputed_objective'],x['mip_node_count']) for n,x in reports.items()}},sort_keys=True))
if __name__=='__main__':main()

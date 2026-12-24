#!/usr/bin/env python3
"""Exact integer linear upper-bound certificates; optional SciPy discovery only."""
import argparse,json,sys
from pathlib import Path
from verify import load,policy,check,require,HERE,ident
def problem(rows,tier):
 keys=sorted(rows);frozen,known,preferred=policy(rows)
 objectives={'preferred':preferred,'known':known}
 c={b:int(b in objectives[tier]) for b in keys}
 owners={}
 for b in keys:
  for n,s in rows[b]['exports'].items():owners.setdefault(n,[]).append(b)
 # Standard form for maximization: all inequalities <=, equalities free.
 eq={n:({b:1 for b in bs},1) for n,bs in sorted(owners.items())}
 if tier=='known':eq['@fixed_preferred']=({b:1 for b in sorted(preferred)},225)
 ub={}
 for b in keys:
  for n,s in sorted(rows[b]['imports'].items()):
   ps={p:-1 for p in owners[n] if rows[p]['exports'][n]==s}
   ps[b]=ps.get(b,0)+1
   ub[b+':'+n]=(ps,0)
 for b in keys:
  ub['@upper:'+b]=({b:1},1)
  ub['@lower:'+b]=({b:-1},-int(b in frozen))
 return c,eq,ub
def exact(rows,tier,cert):
 c,eq,ub=problem(rows,tier)
 # Certificate y >= 0 for inequalities, unrestricted equality multipliers;
 # exact sum of rows equals objective coefficients, yields exact upper bound.
 require(set(cert)=={'equalities','inequalities','bound'},'bad certificate schema')
 sums={b:0 for b in c};rhs=0
 for which,table in [('equalities',eq),('inequalities',ub)]:
  multipliers=cert[which]
  require(isinstance(multipliers,dict) and multipliers.keys()<=table.keys(),'unknown constraint')
  for key,m in multipliers.items():
   require(type(m) is int and m!=0 and (which=='equalities' or m>0),'invalid multiplier')
   coeff,r=table[key];rhs+=m*r
   for b,v in coeff.items():sums[b]+=m*v
 require(sums==c,'dual coefficient mismatch')
 require(rhs==cert['bound'],'bound mismatch')
 return rhs
def discover(rows,tier):
 import numpy as np
 from scipy.optimize import linprog
 from scipy.sparse import lil_matrix
 c,eq,ub=problem(rows,tier);keys=sorted(c);ix={b:i for i,b in enumerate(keys)}
 def arr(table):
  a=lil_matrix((len(table),len(keys)));rhs=[]
  for i,(coeff,r) in enumerate(table.values()):
   for b,v in coeff.items():a[i,ix[b]]=v
   rhs.append(r)
  return a.tocsr(),rhs
 aeq,beq=arr(eq);aub,bub=arr(ub)
 # Bounds explicit in ub, so scipy default non-negativity is not used.
 z=linprog(-np.array([c[b] for b in keys]),A_ub=aub,b_ub=bub,A_eq=aeq,b_eq=beq,bounds=[(None,None)]*len(keys),method='highs')
 require(z.status==0 and z.success,'LP failed')
 def sparse(table,v):
  require(all(abs(float(x)-round(float(x)))<1e-8 for x in v),'dual not integral')
  return {k:-round(float(x)) for k,x in zip(table,v) if round(float(x))}
 cert={'equalities':sparse(eq,z.eqlin.marginals),'inequalities':sparse(ub,z.ineqlin.marginals),'bound':-round(float(z.fun))}
 exact(rows,tier,cert)
 return cert
def verify(certs):
 rows,idx=load();require(set(certs)=={'preferred','known'},'bad tier roster')
 widx=json.loads((HERE/'witness-index.json').read_text());w=HERE/widx['frozen_prefer_known_machine_provenance']['file']
 m,_=check(rows,json.loads(w.read_text()),True,True)
 out={}
 for tier,key in [('preferred','preferred_actual_object_source_identities'),('known','known_machine_object_source_identities')]:
  c=certs[tier];bound=exact(rows,tier,c)
  require(bound==m[key],'bound not reached by integer witness')
  _,eq,ub=problem(rows,tier)
  out[tier]={'exact_integer_upper_bound':bound,'exact_witness_objective':m[key],'source_columns':len(rows),'equality_rows':len(eq),'inequality_rows':len(ub),'nonzero_equality_multipliers':len(c['equalities']),'nonzero_inequality_multipliers':len(c['inequalities'])}
 # Actual proof-validator faults; no source modifications.
 import copy
 controls={}
 def refuse(name,cert,expected):
  try:exact(rows,'preferred',cert)
  except ValueError as e:
   require(str(e)==expected,'wrong refusal');controls[name]=str(e)
  else:raise ValueError('mutant accepted')
 bad=copy.deepcopy(certs['preferred']);bad['bound']+=1;refuse('wrong-bound',bad,'bound mismatch')
 bad=copy.deepcopy(certs['preferred']);bad['equalities'][next(iter(bad['equalities']))]+=1
 # If initial -1 became zero, reject invalid multiplier; use +2 instead.
 # Regenerate with +2 so original +/-1 cannot become zero.
 bad=copy.deepcopy(certs['preferred']);key=next(iter(bad['equalities']));bad['equalities'][key]+=2
 refuse('wrong-equality-multiplier',bad,'dual coefficient mismatch')
 bad=copy.deepcopy(certs['preferred']);bad['inequalities'][next(iter(bad['inequalities']))]=-1;refuse('negative-inequality-multiplier',bad,'invalid multiplier')
 return {'status':'PASS_EXACT_INTEGER_UPPER_BOUND_CERTIFICATES','actual_new_link':False,'whole_linux_acceptance':'HOLD','input_index':idx,'tiers':out,'controls':controls}
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--discover',type=Path);args=ap.parse_args()
 if args.discover:
  require(not args.discover.exists(),'output exists')
  rows,_=load();c={t:discover(rows,t) for t in ('preferred','known')};verify(c);args.discover.write_text(json.dumps(c,sort_keys=True,indent=2)+'\n')
 else:
  c=json.loads((HERE/'dual-certificates.json').read_text())
 print(json.dumps(verify(c),sort_keys=True,indent=2))
if __name__=='__main__':main()

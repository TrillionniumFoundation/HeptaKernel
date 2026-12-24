#!/usr/bin/env python3
"""Exact selected ordinary weakly connected components, metadata only."""
import json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;SELECT=HERE.parent/'native-linux-six-pr-ordinary-provider-selection-v1-20261224'
PROVENANCE=HERE.parent/'native-linux-six-pr-ordinary-machine-provenance-v1-20261224'
sys.path.insert(0,str(SELECT))
from verify import load,check,ident,require
def inventory():
 rows,idx=load();wi=json.loads((SELECT/'witness-index.json').read_text())
 src=(SELECT/wi['frozen_prefer_known_machine_provenance']['file']).read_bytes();require(ident(src)==wi['frozen_prefer_known_machine_provenance']['selected_identity'],'wrong witness')
 selected=json.loads(src);metrics,edges=check(rows,selected,True,True)
 provenance=(PROVENANCE/'update.json').read_bytes();pr=json.loads(provenance);objects={r['source_blob']:r for r in pr['selected_objects']}
 require(set(objects)==set(selected),'wrong provenance roster')
 adj={b:set() for b in selected}
 for a,n,b in edges:adj[a].add(b);adj[b].add(a)
 seen=set();groups=[]
 for b in sorted(selected):
  if b in seen:continue
  todo=[b];seen.add(b);g=[]
  while todo:
   x=todo.pop();g.append(x)
   for q in sorted(adj[x]-seen):todo.append(q);seen.add(q)
  groups.append(sorted(g))
 groups.sort(key=lambda g:(-len(g),g));out=[]
 for i,g in enumerate(groups):
  s=set(g);e=[r for r in edges if r[0] in s];require(all(r[2] in s for r in e),'open component')
  roles=[{role for o in rows[b]['occurrences'] for role in o['roles']} for b in g]
  all312={'math_v22_current_actual','math_v22_current_actual_replacement','math_v22_shared_actual','actual_all312_extension_or_shared'}
  prior=('EXACT_OBJECTS_COEXIST_IN_ALL312_GRAPH' if all(r&all312 for r in roles) else 'EXACT_OBJECTS_COEXIST_IN_FROZEN_180_GRAPH' if all('frozen_180_actual_joint' in r for r in roles) else 'SEPARATE_EXACT_GRAPH_EVIDENCE_REQUIRES_OWNER_CHECK')
  out.append({'component':i,'sources':g,'objects':[objects[b]['object_sha256'] for b in g],'exports':sum(len(rows[b]['exports']) for b in g),'typed_edges':len(e),'prior_joint_classification':prior,'disposition':'HOLD_LARGE_COMPONENT_NO_LINK' if len(g)>5 else 'METADATA_ONLY_NOT_NEWLY_LINKED','complete_typed_closure':True})
 require(len(seen)==381 and len(groups)==89 and sum(x['exports'] for x in out)==1042 and sum(x['typed_edges'] for x in out)==583,'partition mismatch')
 return {'status':'PASS_EXACT_WEAK_COMPONENT_PARTITION_STATIC_ONLY','production_changed':False,'whole_linux_acceptance':'HOLD','actual_new_link':False,'input_index':idx,'fixed_witness':ident(src),'fixed_machine_update':ident(provenance),'metrics':metrics,'component_count':89,'largest_component_sources':274,'components':out},rows,edges
if __name__=='__main__':
 report,*_=inventory();print(json.dumps(report,sort_keys=True,separators=(',',':')))

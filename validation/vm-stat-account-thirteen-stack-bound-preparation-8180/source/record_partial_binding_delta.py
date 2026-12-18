#!/usr/bin/env python3
"""Complete reversible JSON-value changes for inert partial bindings."""
from pathlib import Path
import copy,hashlib,json
P=Path('/tmp/heptakernel-8180-thirteen-stack-binding/source')
B=Path('/tmp/heptakernel-8180-vm-linked99-recovery/source-blobs')
def identity(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def encode(x):return (json.dumps(x,indent=2)+'\n').encode()
changes=[]
for name,sha in [('partial-input-recipe.json','7f4011703543232d9ea96bc9b44460d761a0e1f3'),
                 ('partial-restoration-catalog.json','c12a9879c5584e604ea42b3c4f983385aeba60c1')]:
 before=(B/sha).read_bytes();after=(P/name).read_bytes();a=json.loads(before);b=json.loads(after)
 assert identity(before)['git_blob']==sha and encode(a)==before and encode(b)==after
 patches=[]
 def compare(x,y,path):
  if type(x)==type(y) and type(x) is dict and x.keys()==y.keys():
   for key in x:compare(x[key],y[key],path+[key])
  elif type(x)==type(y) and type(x) is list and len(x)==len(y):
   for index in range(len(x)):compare(x[index],y[index],path+[index])
  elif x!=y:patches.append(dict(path=path,before=x,after=y))
 compare(a,b,[])
 restored=copy.deepcopy(b)
 for patch in reversed(patches):
  node=restored
  for key in patch['path'][:-1]:node=node[key]
  key=patch['path'][-1];assert node[key]==patch['after'];node[key]=patch['before']
 assert encode(restored)==before
 changes.append(dict(path=name,baseline=identity(before),partial=identity(after),changes=patches,
     complete_reverse_original_bytes_equal=True))
value=dict(schema='heptakernel.thirteen-stack-partial-binding-data-relation.v1',
 status='SOURCE_ONLY_ORIGINAL_GRAPH_KNOWN_INSPECTOR_RESULTS_PENDING',files=changes,
 candidate_driver_modified=False,restorer_or_Analyzer_executed=False,
 partial_files_are_not_active_runtime_inputs=True)
(P/'partial-data-relation.json').write_bytes(encode(value))
print(json.dumps(identity((P/'partial-data-relation.json').read_bytes())))

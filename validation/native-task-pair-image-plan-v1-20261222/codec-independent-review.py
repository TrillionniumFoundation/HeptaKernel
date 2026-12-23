import sys,ast,json,hashlib,tarfile,types
from pathlib import Path,PurePosixPath
root=Path('/home/qq/heptakernel-cc6-image-plan-v1')
original=root/'capsule-r1/native-evidence.tar.xz'
compact=root/'capsule-compact-r1/native-evidence.input-codec.tar.xz'
codec=Path('/home/qq/heptakernel-cc6-work/tools/pack_task_pair_image_plan_evidence.py')
out=root/'codec-independent-review-native-validation-r1';out.mkdir(mode=0o700)
review_source=sys.stdin.read()
(out/'review.py').write_text(review_source)
def ident(p):
 raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
start_original,start_compact,start_codec=ident(original),ident(compact),ident(codec)
assert start_original['sha256']=='a7cc334aee088043ad31c2beda18079f7ba982145ef5574d382af9a0dd1eda03'
assert start_codec['sha256']=='5fc3516c5373e27c41ea9a7a654a46a21d04dc0aa88a9f71fc5decc41803037c'
def read(p):
 items={}
 with tarfile.open(p,'r:xz') as t:
  for m in t:
   n=PurePosixPath(m.name);assert not n.is_absolute() and '..' not in n.parts and str(n)==m.name and m.name not in ('','.')
   assert m.isfile() and m.name not in items and 0<=m.mode<=0o777
   raw=t.extractfile(m).read();assert len(raw)==m.size;items[m.name]=(raw,m.mode)
 return items
before=read(original);encoded=read(compact)
source=encoded['codec/task_pair_image_plan_v1_cases.py'][0]
assert hashlib.sha256(source).hexdigest()=='e8b4022fb079ecb286b8f1d5f079a7dfe7781a4dbac983ab60872f2abb60b659'
tree=ast.parse(source);defs={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
reachable=set();todo=['cases']
while todo:
 name=todo.pop()
 if name in reachable:continue
 reachable.add(name)
 todo.extend(n.func.id for n in ast.walk(defs[name]) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in defs and n.func.id not in reachable)
assert reachable=={'cases','fixture','put','word'}
module=types.ModuleType('independent_input_only_case_catalog');exec(compile(source,'pinned-input-cases','exec'),module.__dict__)
def forbidden(*a,**kw):raise AssertionError('Reference/output generator must never run')
module.reference=module.execute_model=module.selftest=forbidden
catalog={};cases=0
for index,(label,old,pair,fresh,lengths) in enumerate(module.cases()):
 cases+=1
 for rootno,raw in enumerate((old,pair,fresh)):
  guarded=bytes([0x41+rootno])*64+raw+bytes([0xb7-rootno])*64
  digest=hashlib.sha256(guarded).hexdigest()
  if digest not in catalog:catalog[digest]=(guarded,dict(case=index,label=label,root=rootno))
  else:assert catalog[digest][0]==guarded
assert cases==2589
index=json.loads(encoded['codec/input-recipes.json'][0]);recipes=index['recipes']
assert index['original_archive']=={k:start_original[k] for k in ('bytes','sha256')}
retained=set(encoded)-{'codec/task_pair_image_plan_v1_cases.py','codec/input-recipes.json'}
assert set(before)==retained|set(recipes) and not retained&set(recipes)
count=0;bytecount=0
for name,(actual,mode) in before.items():
 if name in recipes:
  row=recipes[name];assert name.startswith('payload/')
  restored,recipe=catalog[row['sha256']]
  assert recipe==row['input_recipe'] and len(restored)==row['bytes'] and mode==row['mode']
 else:restored,restored_mode=encoded[name];assert mode==restored_mode
 assert restored==actual,name
 count+=1;bytecount+=len(actual)
manifest=json.loads(before['archive-members.json'][0]);paths=json.loads(before['original-paths.json'][0])
assert set(before)=={r['member'] for r in manifest}|{'archive-members.json','original-paths.json'}
assert len(manifest)==3284 and len(paths)==3319
for row in manifest+paths:
 raw,mode=before[row['member']]
 assert (len(raw),hashlib.sha256(raw).hexdigest(),mode)==(row['bytes'],row['sha256'],row['mode'])
assert sum(r['bytes'] for r in manifest)==79563989
assert ident(original)==start_original and ident(compact)==start_compact and ident(codec)==start_codec
result=dict(status='PASS',scope='independent full original-versus-decoded byte and mode comparison; no native subject execution',
 reviewer=ident(out/'review.py'),codec=start_codec,original=start_original,compact=start_compact,
 input_module_sha256=hashlib.sha256(source).hexdigest(),reachable_input_functions=sorted(reachable),
 output_reference_functions_poisoned=True,input_cases=2589,recipe_members=len(recipes),
 original_members_compared=count,all_member_bytes_compared=bytecount,payloads=3284,payload_bytes=79563989,original_paths=3319,
 output_models_executed=0,new_hia_compilers=0,new_native_calls=0,new_guests=0)
(out/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))

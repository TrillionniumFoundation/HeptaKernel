import ast,copy,hashlib,importlib.util,json,os,sys,time,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/fionbio-forward-preflight32')
NEW=D/'source';OUT=D/'output';OUT.mkdir()
OLD=Path('/data/heptakernel-284970-build/native105-4b95e1d0c83c/source')
CHILD=Path('/data/heptakernel-284970-build/fionbio106-inventory-eba0b32-components-v2')
FROZEN=Path('/data/heptakernel-284970-build/native106-94056ce96251/source')
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def gitblob(path):
 raw=Path(path).read_bytes()
 return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path)
 module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module)
 return module
def functions(path):
 return {node.name:node for node in ast.parse(Path(path).read_bytes()).body
  if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))}
report=dict(schema='heptakernel.fionbio-forward-boot-component-preflight.v1',status='FAIL',
 native_compiles=0,link_invocations=0,guest_executions=0,runtime_qualified=False,
 full_runtime_source_admission_claimed=False,full_linux_acceptance='HOLD')
try:
 source_rows=json.loads((D/'sources.json').read_bytes())
 source_checks={}
 for row in source_rows:
  path=NEW/row['path'];assert gitblob(path)==row['git_blob']
  compile(ast.parse(path.read_bytes(),filename=str(path)),str(path),'exec')
  source_checks[row['path']]=dict(identity=identity(path),git_blob=row['git_blob'])
 baseline_report=json.loads((CHILD/'output/report.json').read_bytes())
 assert baseline_report['status']=='PASS'
 before=dict(baseline_report['source_inputs'])
 for item in baseline_report['original_reports'].values():before[item['path']]=item
 for item in baseline_report['links']['fionbio106'].values():
  if isinstance(item,dict) and 'path' in item:before[item['path']]=item
 for name,item in before.items():assert identity(name)==item
 sys.path[:0]=[str(OLD/'tests'),str(OLD/'tools')]
 import disk_init_nonblock_runtime_build_support as native
 original=json.loads(Path(baseline_report['original_reports']['nonblock105']['path']).read_bytes())
 assert original['linked_object_count']==105 and original['status']=='COMPILED'
 labels=[
 ('stop_start','test_disk_init_stop_start_runtime_binding.py'),
 ('activation_start','test_disk_init_activation_start_runtime_binding.py'),
 ('boot_observe','test_disk_init_boot_observe_runtime_binding.py'),
 ('boot_progress','test_disk_init_boot_progress_runtime_binding.py'),
 ('paging_activate','test_disk_init_paging_activate_runtime_binding.py')]
 preserved={}
 for label,filename in labels:
  old=load('before_'+label,OLD/'tests'/filename)
  preserved[label]=getattr(old,label+'_layer')(original)
 codec=load('disk_init_fionbio_inventory_codec',CHILD/'source/tests/disk_init_fionbio_inventory_codec.py')
 tls=load('disk_init_tls_runtime_binding_support',CHILD/'source/tests/disk_init_tls_runtime_binding_support.py')
 boot=load('disk_init_bootcall_runtime_binding_support',CHILD/'source/tests/disk_init_bootcall_runtime_binding_support.py')
 sys.path[:0]=[str(NEW/'tests'),str(CHILD/'source/tests'),str(FROZEN/'tools'),str(FROZEN/'tests')]
 helper=load('disk_init_fionbio_forward_binding_support',NEW/'tests/disk_init_fionbio_forward_binding_support.py')
 inventory=codec.loads_inventory((CHILD/'output/inventory106.json').read_bytes())
 assert len(inventory['object_paths'])==106
 images=[native.image_elf(Path(baseline_report['links']['fionbio106'][field]['path']).read_bytes())
  for field in ('elf','elf32')]
 result=helper.bind_complete_inventory(images,inventory)
 proof=json.loads((CHILD/'output/proofs-64.json').read_bytes())['bootcall']
 assert result==proof
 assert result==json.loads(json.dumps(result))
 controls=[]
 def reject(name,changed_images,changed_inventory):
  try:helper.bind_complete_inventory(changed_images,changed_inventory)
  except (AssertionError,KeyError,TypeError,ValueError) as error:
   controls.append(dict(name=name,error=type(error).__name__,message=str(error)));return
  raise AssertionError('accepted altered full106 input: '+name)
 bad=copy.deepcopy(inventory);bad.pop('fionbio')
 reject('missing-fionbio-inventory',images,bad)
 bad=copy.deepcopy(inventory);bad['unknown']=True
 reject('unknown-inventory-key',images,bad)
 bad=copy.deepcopy(inventory);bad['kind']=boot.NONBLOCK_KIND
 reject('105-kind-with106-objects',images,bad)
 bad=copy.deepcopy(inventory);bad['object_paths']=bad['object_paths'][:105];bad['object_sha256']=bad['object_sha256'][:105]
 reject('missing-last-object',images,bad)
 bad=copy.deepcopy(inventory);bad['object_sha256'][105]='0'*64
 reject('last-object-digest',images,bad)
 raw=bytearray(Path(baseline_report['links']['fionbio106']['elf']['path']).read_bytes())
 offset=images[0]['sections']['.hia.uabi']['offset']+7744+40
 raw[offset]^=1
 reject('third-uabi-member-byte',[native.image_elf(raw),images[1]],inventory)
 assert len(controls)==6
 unchanged_functions={}
 projection_results={}
 for label,filename in labels:
  old_functions=functions(OLD/'tests'/filename);new_functions=functions(NEW/'tests'/filename)
  assert set(old_functions)==set(new_functions)
  exempt={'run',label+'_layer'}
  identical=[]
  for name,node in old_functions.items():
   if name in exempt:continue
   assert ast.dump(node,include_attributes=False)==ast.dump(new_functions[name],include_attributes=False),(filename,name)
   identical.append(name)
  old_layer=old_functions[label+'_layer'];new_layer=copy.deepcopy(new_functions[label+'_layer'])
  leading=1 if isinstance(new_layer.body[0],ast.Expr) and isinstance(new_layer.body[0].value,ast.Constant) and isinstance(new_layer.body[0].value.value,str) else 0
  inserted=new_layer.body.pop(leading)
  assert isinstance(inserted,ast.If) and 'disk_init_fionbio_forward_binding_support' in ast.unparse(inserted)
  assert ast.dump(old_layer,include_attributes=False)==ast.dump(new_layer,include_attributes=False)
  new=load(Path(filename).stem,NEW/'tests'/filename)
  assert getattr(new,label+'_layer')(original)==preserved[label]
  unchanged_functions[filename]=identical
  projection_results[label]=dict(original_count=105,preserved_count=preserved[label]['linked_object_count'],
   original_selector_exact_equal=True,new106_selector_prefix_removed_ast_equal=True)
 for name,item in before.items():assert identity(name)==item
 for path,digest in zip(inventory['object_paths'],inventory['object_sha256'],strict=True):
  assert identity(path)['sha256']==digest
 for row in source_rows:assert gitblob(NEW/row['path'])==row['git_blob']
 report.update(status='PASS',source_checks=source_checks,
  real106_elf_bits=[64,32],complete106_bound_before_prefix=True,
  full_original_component_binding_equal=True,metadata_bytes=9376,
  userview_owner_indices=[75,103,105],negative_controls=controls,
  original105_projections=projection_results,unchanged_control_and_binding_functions=unchanged_functions,
  original_input_identity_count=len(before),all106_original_objects_reread=True,
  original_inputs_unchanged=True,full_current_runtime_verify_executed=False,
  full_current_runtime_verify_requires_fresh_complete_build=True)
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 save(OUT/'report.json',report)
 print(json.dumps({key:value for key,value in report.items() if key not in
  ('source_checks','unchanged_control_and_binding_functions','traceback')},sort_keys=True),flush=True)

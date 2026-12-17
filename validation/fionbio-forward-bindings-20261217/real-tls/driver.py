import ast,copy,hashlib,importlib.util,json,sys,time,traceback
from collections import Counter
from pathlib import Path
D=Path('/data/heptakernel-284970-build/native106-tls-real-elf-preflight04');NEW=D/'source';OUT=D/'output';OUT.mkdir()
OLD=Path('/data/heptakernel-284970-build/native105-4b95e1d0c83c/source')
CHILD=Path('/data/heptakernel-284970-build/fionbio106-inventory-eba0b32-components-v2')
FROZEN=Path('/data/heptakernel-284970-build/native106-94056ce96251/source')
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def gitblob(path):
 raw=Path(path).read_bytes();return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
 sys.modules[name]=module;spec.loader.exec_module(module);return module
report=dict(schema='heptakernel.fionbio106-tls-real-elf-controls-preflight.v1',status='FAIL',
 native_compiles=0,assembler_invocations=0,link_invocations=0,guest_executions=0,mutated_images_executed=0,
 runtime_qualified=False,full_runtime_source_admission_claimed=False,full_runtime_report_constructed=False,
 frozen940_build_status='FAILED',full_linux_acceptance='HOLD')
try:
 source_rows=json.loads((D/'sources.json').read_bytes())
 for row in source_rows:
  p=NEW/row['path'];assert gitblob(p)==row['git_blob_sha1'];compile(ast.parse(p.read_bytes()),str(p),'exec')
 baseline_path=CHILD/'output/report.json';baseline=json.loads(baseline_path.read_bytes())
 assert baseline['status']=='PASS'
 before=dict(baseline['source_inputs']);before[str(baseline_path)]=identity(baseline_path)
 for item in baseline['original_reports'].values():before[item['path']]=item
 for item in baseline['links']['fionbio106'].values():
  if isinstance(item,dict) and 'path' in item:before[item['path']]=item
 for name in ('inventory106.json','proofs-64.json','proofs-32.json','symbols-64.json','symbols-32.json'):
  p=CHILD/'output'/name;before[str(p)]=identity(p)
 for name,item in before.items():assert identity(name)==item
 sys.path[:0]=[str(OLD/'tests'),str(OLD/'tools')]
 import disk_init_nonblock_runtime_build_support as native105
 parser=native105.image_elf
 codec=load('disk_init_fionbio_inventory_codec',CHILD/'source/tests/disk_init_fionbio_inventory_codec.py')
 tls=load('disk_init_tls_runtime_binding_support',CHILD/'source/tests/disk_init_tls_runtime_binding_support.py')
 boot=load('disk_init_bootcall_runtime_binding_support',CHILD/'source/tests/disk_init_bootcall_runtime_binding_support.py')
 sys.path[:0]=[str(NEW/'tests'),str(CHILD/'source/tests'),str(FROZEN/'tools'),str(FROZEN/'tests')]
 # Load exact production106 dispatchers, never replace a function or rebase ROOT.
 runtime=load('build_disk_init_runtime',FROZEN/'tools/build_disk_init_runtime.py')
 selected=load('build_disk_init_fionbio_runtime',FROZEN/'tools/build_disk_init_fionbio_runtime.py')
 frame=load('test_disk_init_tls_frame_runtime_binding',NEW/'tests/test_disk_init_tls_frame_runtime_binding.py')
 get=load('test_disk_init_tls_get_runtime_binding',NEW/'tests/test_disk_init_tls_get_runtime_binding.py')
 assert frame.runtime is get.runtime is runtime
 assert frame.support is get.support is tls
 assert selected.NATIVE_OBJECT_COUNT==106
 modules_before={}
 for name,module in tuple(sys.modules.items()):
  path=getattr(module,'__file__',None)
  if path and any(Path(path).resolve().is_relative_to(root) for root in (OLD,CHILD,FROZEN,NEW)):
   modules_before[name]=identity(path)
 paths=[Path(baseline['links']['fionbio106'][key]['path']) for key in ('elf','elf32')]
 images=[parser(path.read_bytes()) for path in paths]
 assert [image['bits'] for image in images]==[64,32]
 symbols64=json.loads((CHILD/'output/symbols-64.json').read_bytes())
 symbols32=json.loads((CHILD/'output/symbols-32.json').read_bytes())
 assert symbols64==images[0]['symbols'] and symbols32==images[1]['symbols']
 symbols={name:row['value'] for name,row in symbols64.items()}
 for name in selected.CALLS.values():assert symbols32[name]['value']==symbols[name]
 inventory=codec.loads_inventory((CHILD/'output/inventory106.json').read_bytes())
 assert inventory['kind']==tls.FIONBIO_KIND
 positive=tls.bind_inventory(images[0],inventory);assert positive==tls.bind_inventory(images[1],inventory)
 saved64=json.loads((CHILD/'output/proofs-64.json').read_bytes())['bootcall']
 saved32=json.loads((CHILD/'output/proofs-32.json').read_bytes())['bootcall']
 assert saved64==saved32
 assert positive['metadata_inventory']==saved64['complete_runtime_metadata_inventory']
 assert positive['native_object_count']==106 and positive['userviews_binding']['metadata_bytes']==9376
 save(OUT/'metadata-positive.json',positive)
 transport=runtime.tls_frame_binding(*paths,symbols)
 assert transport==selected.tls_frame_binding(*paths,symbols)
 assert len(bytes.fromhex(transport['frame_dispatch_bytes_hex']))==35
 assert [len(bytes.fromhex(row['guard_bytes_hex'])) for row in transport['get_copyout_transports']]==[14,14]
 assert transport['kind']=='hia-tls-get-frame-v1'
 callback=selected.fionbio_callback_binding(*paths,symbols)
 save(OUT/'tls-transport-positive.json',transport);save(OUT/'fionbio-transport-positive.json',callback)
 frame_out=OUT/'frame';frame_out.mkdir();get_out=OUT/'get';get_out.mkdir()
 controls=[];stages=[]
 def run(label,call,wanted):
  start=len(controls);begin=time.monotonic();call()
  assert len(controls)-start==wanted,(label,len(controls)-start,wanted)
  stages.append(dict(name=label,rejected_controls=wanted,duration_seconds=time.monotonic()-begin))
  save(OUT/'progress.json',dict(status='RUNNING',stages=stages,controls=controls))
 run('tls-frame-instruction-controls',lambda:frame.transport_controls(paths,images,symbols,frame_out,controls),50)
 run('tls-frame-symbol-controls',lambda:frame.symbol_controls(paths,symbols,controls,fionbio_runtime=selected),22)
 run('tls-get-instruction-controls',lambda:get.transport_controls(paths,images,symbols,get_out,controls),72)
 run('tls-get-symbol-controls',lambda:get.symbol_controls(paths,symbols,controls),10)
 def metadata():
  assert get.metadata_controls(inventory,paths,images,get_out,controls)==positive
 run('tls-get-complete-metadata-controls',metadata,62)
 assert len(controls)==len({row['name'] for row in controls})==216
 # Execute the exact new count expression using real production44 call rows.
 tree=ast.parse((NEW/'tests/test_disk_init_loader_alias_retire_refusal.py').read_bytes())
 nodes=[n for n in ast.walk(tree) if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='expected_calls' for x in n.targets)]
 assert len(nodes)==1
 expected=eval(compile(ast.Expression(nodes[0].value),'<new-retire-count-expression>','eval'),{'selected_runtime':selected})
 calls=runtime.call_binding(*paths,symbols)
 assert len(calls)==len(selected.CALLS)==expected==44
 assert Counter(row['target_symbol'] for row in calls.values())==Counter(selected.CALLS.values())
 assert len(set(row['target_symbol'] for row in calls.values()))==34
 save(OUT/'real44-call-bindings.json',calls)
 for name,item in before.items():assert identity(name)==item
 for name,item in modules_before.items():assert identity(item['path'])==item
 for path,digest in zip(inventory['object_paths'],inventory['object_sha256'],strict=True):assert identity(path)['sha256']==digest
 for row in source_rows:assert gitblob(NEW/row['path'])==row['git_blob_sha1']
 artifacts={}
 for p in sorted(OUT.rglob('*')):
  if p.is_file() and p.name not in ('report.json','manifest.json'):artifacts[str(p.relative_to(OUT))]=identity(p)
 save(OUT/'manifest.json',artifacts)
 report.update(status='PASS',source_files=[{k:v for k,v in row.items() if k!='content'} for row in source_rows],
  original_component_report=identity(baseline_path),actual_images=[identity(p) for p in paths],
  actual_original_inputs_unchanged=True,original_input_count=len(before),loaded_modules=modules_before,
  source_module_roots_preserved=True,complete106_metadata_binding_equal_to_saved_component=True,
  actual_transport=dict(frame_dispatch_bytes=35,legacy_guard_bytes=14,owned_guard_bytes=14),
  negative_controls=controls,negative_control_count=216,stages=stages,
  real_retire_count_expression=44,real_current_unique_call_exports=34,
  real_retire_variant_guest_executions=0,real_retire_variant_builder_executed=False,
  all106_original_objects_reread=True,full_new_test_entry_verifiers_pending=True,
  full_new_frame258_and_get202_runs_pending=True,
  artifacts=identity(OUT/'manifest.json'),artifact_count=len(artifacts),
  copied_changed_images_never_executed=True,python=identity(Path(sys.executable).resolve()))
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 save(OUT/'report.json',report)
 print(json.dumps({k:report.get(k) for k in ('status','error','negative_control_count','actual_transport',
  'real_retire_count_expression','real_current_unique_call_exports','original_input_count',
  'artifact_count','full_new_test_entry_verifiers_pending')},sort_keys=True),flush=True)

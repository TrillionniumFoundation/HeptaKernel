import ast,copy,hashlib,importlib.util,json,sys,time
from pathlib import Path
D=Path('/data/heptakernel-284970-build/production106-binding-preflight50')
ROOT=Path('/data/heptakernel-284970-build/native106-5a65bec5e394/source')
BUILD=ROOT/'build/disk-init-runtime/revisions/20261217T235430Z-b4638dcd9daa/build'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_fionbio_runtime_build_support as native
import disk_init_bootcall_runtime_binding_support as binding
def identity(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,obj):
 with Path(path).open('x') as f:json.dump(obj,f,indent=2,sort_keys=True);f.write('\n')
freeze_path=ROOT.parent/'evidence/source-freeze-before.json'
freeze_id=identity(freeze_path);freeze=json.loads(freeze_path.read_bytes())
assert freeze['source_commit']=='5a65bec5e3940a3b60f0f99fc36cae65c8146cb2'
assert freeze['staged_file_count']==len(freeze['all_files'])==3031
def sources_unchanged():
 assert identity(freeze_path)==freeze_id
 for name,row in freeze['all_files'].items():
  p=ROOT/name;raw=p.read_bytes()
  assert not p.is_symlink() and p.resolve().is_relative_to(ROOT)
  assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'],name
  assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob_sha1'],name
  assert ('100755' if p.stat().st_mode&0o111 else '100644')==row['mode'],name
sources_unchanged()
native_path=BUILD/'native/report.json';native_id=identity(native_path)
built=json.loads(native_path.read_bytes());assert built['status']=='COMPILED' and built['linked_object_count']==106
inventory=native.metadata_inventory(built)
reports={};modules={};module=native;current=built
while current['linked_object_count']>=94:
 count=current['linked_object_count'];reports[count]=current;modules[count]=module
 current=module.read_preserved_runtime(current);module=module.base
images=[BUILD/'guest.elf',BUILD/'guest32.elf'];image_ids=[identity(p) for p in images]
finals=[native.image_elf(p.read_bytes()) for p in images]
complete=[binding.bind_inventory(final,inventory) for final in finals]
assert complete[0]==complete[1] and complete[0]['native_object_count']==106
loaded={};syntax=[];unchanged_functions=[]
for name in ('stop_start','activation_start','paging_activate','boot_observe'):
 p=D/'source/tests'/('disk_init_'+name+'_runtime_build_support.py')
 src=p.read_text();tree=ast.parse(src,filename=str(p));compile(src,str(p),'exec')
 oldtree=ast.parse((ROOT/'tests'/p.name).read_text())
 oldfunc={n.name:n for n in oldtree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
 newfunc={n.name:n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
 assert oldfunc.keys()==newfunc.keys()
 changed={'select_inventory'} if name!='stop_start' else {'stop_start_text_binding','linked_binding'}
 if name=='boot_observe':changed.add('boot_observe_graph_text_binding')
 for key in oldfunc:
  if key not in changed:
   assert ast.dump(oldfunc[key])==ast.dump(newfunc[key]),(name,key)
   unchanged_functions.append(name+':'+key)
 if name!='stop_start':
  target=copy.deepcopy(newfunc['select_inventory'])
  candidates=[n for n in target.body if isinstance(n,ast.If) and isinstance(n.test,ast.Compare) and 'FIONBIO_KIND' in ast.dump(n.test)]
  assert len(candidates)==1;target.body.remove(candidates[0])
  assert ast.dump(target)==ast.dump(oldfunc['select_inventory'])
 spec=importlib.util.spec_from_file_location('production50_'+name,p)
 new=importlib.util.module_from_spec(spec);spec.loader.exec_module(new)
 assert Path(new.__file__).resolve()==p and new.ROOT==D/'source'
 loaded[name]=new;syntax.append(identity(p))
selectors=[];refusals=[]
def must_refuse(label,call):
 try:call()
 except (AssertionError,KeyError,ValueError,TypeError) as error:
  refusals.append(dict(case=label,error_type=type(error).__name__));return
 raise AssertionError('accepted invalid inventory: '+label)
def mutations(original):
 values=[]
 for key in ('fionbio','tls_get_copyout'):
  bad=copy.deepcopy(original);bad.pop(key);values.append(('missing-'+key,bad))
 bad=copy.deepcopy(original);bad['unexpected']=True;values.append(('extra-key',bad))
 bad=copy.deepcopy(original);bad['kind']='unknown';values.append(('unknown-kind',bad))
 bad=copy.deepcopy(original);bad['object_paths'].pop();bad['object_sha256'].pop();values.append(('short-object-list',bad))
 bad=copy.deepcopy(original);bad['object_paths'][-1]=bad['object_paths'][0];values.append(('duplicate-path',bad))
 bad=copy.deepcopy(original);bad['object_paths'][0]+='.changed';values.append(('changed-prefix-path',bad))
 bad=copy.deepcopy(original);bad['object_sha256'][0]='0'*64;values.append(('changed-prefix-hash',bad))
 bad=copy.deepcopy(original);bad['callers'].append(copy.deepcopy(bad['callers'][0]));values.append(('extra-caller',bad))
 bad=copy.deepcopy(original);bad['callers'][0]['row']['path']+='.changed';values.append(('changed-caller',bad))
 return values
for name,count in (('activation_start',95),('paging_activate',96),('boot_observe',97)):
 new=loaded[name];old=modules[count];prefix=reports[count]
 assert new.select_inventory(prefix)==old.select_inventory(prefix)
 selectors.append(dict(module=name,kind='authored-default',objects=count))
 for source_count in (103,104,105):
  previous=modules[source_count].metadata_inventory(reports[source_count])
  assert new.select_inventory(prefix,previous) is previous
  assert old.select_inventory(prefix,previous) is previous
  selectors.append(dict(module=name,kind=previous['kind'],objects=source_count))
 must_refuse(name+':original-rejects-fionbio',lambda:old.select_inventory(prefix,inventory))
 assert new.select_inventory(prefix,inventory) is inventory
 selectors.append(dict(module=name,kind=inventory['kind'],objects=106))
 for label,bad in mutations(inventory):
  must_refuse(name+':'+label,lambda bad=bad:new.select_inventory(prefix,bad))
bindings=[]
for name,count,function in (
 ('stop_start',94,'stop_start_text_binding'),
 ('activation_start',95,'activation_start_text_binding'),
 ('paging_activate',96,'paging_activate_text_binding'),
 ('boot_observe',97,'boot_observe_graph_text_binding')):
 new=loaded[name];old=modules[count];prefix=reports[count]
 must_refuse(name+':original-text-binding-rejects-fionbio',
             lambda:getattr(old,function)(prefix,finals[0],bootcall_inventory=inventory))
 observed=[getattr(new,function)(prefix,final,bootcall_inventory=inventory) for final in finals]
 assert observed[0]==observed[1]
 bindings.append(dict(module=name,objects=count,ELF_bits=[64,32],binding=observed[0]))
# Evaluate the unchanged production expression on actual inventories. This is
# an expression check, not an execution of linked_binding or its full verifier.
stop_tree=ast.parse((D/'source/tests/disk_init_stop_start_runtime_build_support.py').read_text())
fn=next(n for n in stop_tree.body if isinstance(n,ast.FunctionDef) and n.name=='linked_binding')
assignment=next(n for n in fn.body if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='userviews_inventory')
expression=compile(ast.fix_missing_locations(ast.Expression(assignment.value)),str(D/'forwarding-expression'),'eval')
forwarding=[]
for value in (None,modules[103].metadata_inventory(reports[103]),modules[104].metadata_inventory(reports[104]),modules[105].metadata_inventory(reports[105]),inventory):
 result=eval(expression,dict(bootcall_inventory=value,bootcall_support=binding))
 wanted=None if value is None or value['kind']==binding.TLS_FRAME_KIND else value
 assert result is wanted
 forwarding.append(dict(kind=value['kind'] if value else None,forwarded=result is not None))
bad=copy.deepcopy(inventory);bad['object_sha256'][105]='0'*64
must_refuse('complete-binder:changed-final-object-hash',lambda:binding.bind_inventory(finals[0],bad))
bad=copy.deepcopy(inventory);bad['fionbio']['native']['object_sha256']='0'*64
must_refuse('complete-binder:changed-fionbio-owner-hash',lambda:binding.bind_inventory(finals[0],bad))
sources_unchanged();assert identity(native_path)==native_id and [identity(p) for p in images]==image_ids
write(D/'bindings.json',bindings);write(D/'complete-binding.json',complete[0])
report=dict(schema='heptakernel.native106-production-boot-binding-preflight.v1',status='PASS',
 source_commit=freeze['source_commit'],original_failed_build_status_preserved=True,
 source_freeze=freeze_id,unchanged_source_files=3031,native_report=native_id,
 original_native_status='COMPILED',original_images=image_ids,new_production_sources=syntax,
 unchanged_function_ASTs=unchanged_functions,original_selector_branches_unchanged=True,
 positive_selector_cases=selectors,refusals=refusals,
 actual_text_bindings=8,actual_complete_ELF_bindings=2,forwarding_expression_cases=forwarding,
 bindings=identity(D/'bindings.json'),complete_binding=identity(D/'complete-binding.json'),
 source_ROOT_override=False,verifier_replacement=False,full_linked_binding_executions=0,
 native_compilations=0,guest_executions=0,full_runtime_verifier_executions=0,
 full_linux_acceptance='HOLD')
write(D/'report.json',report)
print(json.dumps(dict(status='PASS',positive_selector_cases=len(selectors),refusals=len(refusals),
 actual_text_bindings=8,actual_complete_ELF_bindings=2,unchanged_source_files=3031,
 report=identity(D/'report.json'),native_compilations=0,guest_executions=0),sort_keys=True),flush=True)

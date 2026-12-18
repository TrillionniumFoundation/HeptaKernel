import ast,copy,hashlib,importlib.util,json,sys,time
from pathlib import Path
D=Path('/data/heptakernel-284970-build/production106-usercopy-preflight51')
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
current=built;module=native;prefix_records=[]
while current['linked_object_count']>80:
 prefix_records.append(dict(objects=current['linked_object_count'],output=current['output']))
 current=module.read_preserved_runtime(current);module=module.base
assert current['linked_object_count']==80 and current['status']=='COMPILED'
receipt=current['preserved_exec_prepare_runtime_report']
assert identity(receipt['path'])==receipt
current=json.loads(Path(receipt['path']).read_bytes())
assert current['linked_object_count']==79 and current['status']=='COMPILED'
preserved=[receipt]
for count,embedded,report_key in (
 (78,'preserved_exec_fetch_runtime_native','preserved_exec_fetch_runtime_report'),
 (77,'preserved_usercopy_runtime_native','preserved_usercopy_runtime_report')):
 receipt=current[report_key];assert identity(receipt['path'])==receipt
 actual=json.loads(Path(receipt['path']).read_bytes())
 assert actual==current[embedded]
 assert actual['linked_object_count']==count and actual['status']=='COMPILED'
 preserved.append(receipt);current=actual
usercopy=current
p=D/'source/tests/disk_init_usercopy_runtime_build_support.py'
src=p.read_text();tree=ast.parse(src,filename=str(p));compile(src,str(p),'exec')
oldtree=ast.parse((ROOT/'tests'/p.name).read_text())
oldfunc={n.name:n for n in oldtree.body if isinstance(n,ast.FunctionDef)}
newfunc={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
assert set(newfunc)==set(oldfunc)|{'bind_fionbio_userviews_inventory'}
unchanged=[]
for name in oldfunc:
 if name=='linked_binding':continue
 assert ast.dump(oldfunc[name])==ast.dump(newfunc[name]),name
 unchanged.append(name)
spec=importlib.util.spec_from_file_location('production51_usercopy',p)
new=importlib.util.module_from_spec(spec);spec.loader.exec_module(new)
assert new.ROOT==D/'source' and Path(new.__file__).resolve()==p
assert usercopy['schema']==new.SCHEMA
metadata=new.object_elf(Path(usercopy['object_paths'][75]).read_bytes())['sections']['.hia.uabi']['data']
assert len(metadata)==6432
images=[BUILD/'guest.elf',BUILD/'guest32.elf'];image_ids=[identity(p) for p in images]
finals=[native.image_elf(p.read_bytes()) for p in images]
proofs=[new.bind_fionbio_userviews_inventory(usercopy,final,metadata,inventory) for final in finals]
assert proofs[0]==proofs[1]
additions=[new._added_text_binding(usercopy,final) for final in finals]
assert additions[0]==additions[1] and len(additions[0])==13
refusals=[]
def refuse(label,call):
 try:call()
 except (AssertionError,KeyError,ValueError,TypeError) as error:
  refusals.append(dict(case=label,error_type=type(error).__name__));return
 raise AssertionError('accepted invalid input: '+label)
for key in sorted(inventory):
 bad=copy.deepcopy(inventory);bad.pop(key)
 refuse('missing-key:'+key,lambda bad=bad:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata,bad))
bad=copy.deepcopy(inventory);bad['extra']=True
refuse('extra-key',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata,bad))
bad=copy.deepcopy(inventory);bad['kind']=binding.NONBLOCK_KIND
refuse('old-kind-with106',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata,bad))
bad=copy.deepcopy(inventory);bad['object_paths'].pop();bad['object_sha256'].pop()
refuse('short-object-list',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata,bad))
bad=copy.deepcopy(inventory);bad['object_paths'][-1]=bad['object_paths'][0]
refuse('duplicate-path',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata,bad))
bad=copy.deepcopy(inventory);bad['object_sha256'][-1]=bad['object_sha256'][0]
refuse('duplicate-object-hash',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata,bad))
bad=copy.deepcopy(inventory);bad['object_sha256'][0]='0'*64
refuse('changed77-prefix-hash',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata,bad))
bad=copy.deepcopy(inventory);bad['object_sha256'][105]='0'*64
refuse('changed-final-object-hash',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata,bad))
refuse('short-original-metadata',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],metadata[:-1],inventory))
changed=bytearray(metadata);changed[-1]^=1
refuse('changed-original-metadata',lambda:new.bind_fionbio_userviews_inventory(usercopy,finals[0],bytes(changed),inventory))
for image,final in zip(images,finals,strict=True):
 raw=bytearray(image.read_bytes());section=final['sections']['.hia.uabi']
 offset=section['offset']
 for owner,start in ((75,0),(103,6432),(105,7744)):
  changed=bytearray(raw);changed[offset+start+31]^=1
  altered=native.image_elf(bytes(changed))
  refuse('actual-ELF'+str(final['bits'])+':changed-owner'+str(owner),
         lambda altered=altered:new.bind_fionbio_userviews_inventory(usercopy,altered,metadata,inventory))
sources_unchanged()
assert identity(native_path)==native_id and [identity(p) for p in images]==image_ids
for receipt in preserved:assert identity(receipt['path'])==receipt
write(D/'userviews-binding.json',proofs[0]);write(D/'original-thirteen-object-text-bindings.json',additions[0])
report=dict(schema='heptakernel.native106-production-usercopy-binding-preflight.v1',status='PASS',
 source_commit=freeze['source_commit'],source_freeze=freeze_id,unchanged_source_files=3031,
 original_failed_build_status_preserved=True,original_native_status='COMPILED',
 actual_preserved_77_report=preserved[-1],preserved_report_chain=preserved,
 native_report=native_id,original_images=image_ids,new_production_source=identity(p),
 unchanged_function_ASTs=unchanged,actual_userviews_ELF_bindings=2,
 actual_original_thirteen_text_bindings=26,refusals=refusals,
 metadata_owner_indices=[75,103,105],metadata_sizes=[6432,1312,1632],metadata_offsets=[0,6432,7744],
 binding=identity(D/'userviews-binding.json'),text_bindings=identity(D/'original-thirteen-object-text-bindings.json'),
 source_ROOT_override=False,verifier_replacement=False,full_linked_binding_executions=0,
 native_compilations=0,guest_executions=0,full_runtime_verifier_executions=0,
 full_linux_acceptance='HOLD')
write(D/'report.json',report)
print(json.dumps(dict(status='PASS',actual_userviews_ELF_bindings=2,
 actual_original_thirteen_text_bindings=26,refusals=len(refusals),unchanged_source_files=3031,
 report=identity(D/'report.json'),native_compilations=0,guest_executions=0),sort_keys=True),flush=True)

from pathlib import Path
import copy,hashlib,json,sys
BASE=Path('/home/qian-qi/heptakernel-284970-build')
ROOT=BASE/'work97'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_boot_observe_runtime_build_support as owner
sha=lambda b:hashlib.sha256(b).hexdigest()
def identity(p):
 p=Path(p).resolve();raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=sha(raw))
source=BASE/'runtime-audit96/inputs/structural-built96.json'
raw=source.read_bytes();old=json.loads(raw)
assert old['linked_object_count']==len(old['object_paths'])==len(old['object_sha256'])==96
assert [sha(Path(p).read_bytes()) for p in old['object_paths']]==old['object_sha256']
part_path=BASE/'boot-observe97-audit/native/report.json'
part_raw=part_path.read_bytes();assert sha(part_raw)=='c417698f9df56b6f59f9842598e0152a1ca74be1cfa267db78a6d54bf3e16ba1'
part=json.loads(part_raw);caller=part['caller']
assert part['schema']=='heptakernel.disk-init-boot-observe-native.v1' and part['status']=='COMPILED'
assert part['native_object_count']==1 and part['external_provider_count']==0
assert caller['object_sha256']==sha(Path(caller['path']).read_bytes())=='f4fb0423397606aaa8e0e039dc90ea0c31b80c6d075519d4e125562e00c45b03'
assert caller['path'] not in old['object_paths'] and caller['object_sha256'] not in old['object_sha256']
out=BASE/'runtime-audit97/inputs'
out.mkdir(parents=True,exist_ok=False)
(out/'original-structural-built96.json').write_bytes(raw)
previous=copy.deepcopy(old)
previous.update(schema=owner.base.SCHEMA,status='COMPILED',output=str(out/'paging-activate-runtime'),
 fixture_only=True,full_source_native_build_executed=False,full_runtime_gate_executed=False,
 full_runtime_qualified=False,runtime_qualified=False,
 status_interpretation='Referenced original native objects are compiled; this derived report is a structural fixture only.')
previous_path=out/'paging-activate-runtime/report.json';previous_path.parent.mkdir()
previous_path.write_text(json.dumps(previous,indent=2,sort_keys=True)+'\n')
built=copy.deepcopy(previous)
built.update(schema=owner.SCHEMA,output=str(out),linked_object_count=97,
 object_paths=old['object_paths']+[caller['path']],object_sha256=old['object_sha256']+[caller['object_sha256']],
 boot_observe=part,boot_observe_report=identity(part_path),
 boot_observe_predecessor_storage='sha256-bound-json-report',
 preserved_paging_activate_runtime_report=identity(previous_path),
 boot_observe_added_object_count=1,boot_observe_existing_objects_unchanged=96,
 base_native_object_count=96,new_native_object_count=1,
 new_object_paths=[caller['path']],new_object_sha256=[caller['object_sha256']],
 boot_observation_publication_owned_by_hia=True,assembly_boot_observation_publications=False,
 boot_observe_ordinary_graphs_added=1,boot_observe_new_closed_ordinary_graph=True,
 boot_observe_mixed_native_prelink_gate_claimed=False)
if 'ordinary_graph_sizes' in previous:built['ordinary_graph_sizes']=previous['ordinary_graph_sizes']+[1]
assert owner.read_preserved_runtime(built)==previous
inventory=owner.metadata_inventory(built)
assert inventory['kind']==owner.bootcall_support.BOOT_OBSERVE_KIND
assert inventory['object_paths']==built['object_paths'] and len(inventory['callers'])==3
target=out/'structural-built97.json';target.write_text(json.dumps(built,indent=2,sort_keys=True)+'\n')
assert json.loads(target.read_bytes())==built
assert source.read_bytes()==raw and part_path.read_bytes()==part_raw
for count in (94,95):
 p=BASE/f'runtime-audit96/inputs/structural-previous{count}.json'
 (out/p.name).write_bytes(p.read_bytes())
compiler_check=dict(present='compiler_identities' in old,keys=sorted(old.get('compiler_identities',{})))
if 'compiler_identities' in old:
 c=old['compiler_identities']
 compiler_check.update(core_matches=part['compilers']['core']==c.get('core'),
  disjoint_sha_matches=caller['compiler_sha256']==c.get('disjoint',{}).get('sha256'))
report=dict(schema='heptakernel.boot-observe97-structural-inputs.v1',status='PASS',
 source96=identity(source),source96_bytes_preserved=identity(out/'original-structural-built96.json'),
 previous96=identity(previous_path),structural97=identity(target),component=identity(part_path),
 original96_objects_unchanged=True,original_objects=97,new_original_objects=1,
 metadata_owner_indices=[93,94,95],ordinary_tail_index=96,metadata_bytes=2656,
 predecessor_compiler_identity_fields=compiler_check,
 explicit_fixture_schema_annotations=True,full_source_native_build_executed=False,
 full_runtime_gate_executed=False,full_runtime_qualified=False,native_executions=0,guest_executions=0)
(out/'input-map.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report,sort_keys=True))

import hashlib,json,sys
from pathlib import Path
ROOT=Path('/data/heptakernel-284970-build/native106-5a65bec5e394/source')
D=ROOT.parent/'evidence/production-binding-observer49';D.mkdir(mode=0o700)
BUILD=ROOT/'build/disk-init-runtime/revisions/20261217T235430Z-b4638dcd9daa/build'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_fionbio_runtime_build_support as native
import disk_init_bootcall_runtime_binding_support as binding
import disk_init_fionbio_inventory_codec as codec
def identity(path):
 raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
path=BUILD/'native/report.json';original=identity(path);built=json.loads(path.read_bytes())
assert built['status']=='COMPILED' and built['linked_object_count']==len(built['object_paths'])==106
inventory=native.metadata_inventory(built)
with (D/'inventory106.json').open('x') as f:json.dump(codec.to_json_inventory(inventory),f,indent=2,sort_keys=True);f.write('\n')
images=[BUILD/'guest.elf',BUILD/'guest32.elf'];ids=[identity(x) for x in images]
proofs=[binding.bind_inventory(native.image_elf(p.read_bytes()),inventory) for p in images]
assert proofs[0]==proofs[1]
proof=proofs[0]
assert proof['kind']==binding.FIONBIO_KIND and proof['native_object_count']==106
with (D/'complete-bootcall-binding.json').open('x') as f:json.dump(proof,f,indent=2,sort_keys=True);f.write('\n')
prefixes=[];module=native;current=built
while hasattr(module,'read_preserved_runtime') and hasattr(module,'base'):
 prefixes.append(dict(module=str(Path(module.__file__).resolve()),objects=current['linked_object_count'],output=current['output']))
 current=module.read_preserved_runtime(current);module=module.base
names=['tests/disk_init_'+n+'_runtime_build_support.py' for n in ('boot_observe','paging_activate','activation_start','stop_start','boot_progress')]
sources={name:built['source_inputs'].get(str(ROOT/name)) for name in names}
assert identity(path)==original and [identity(x) for x in images]==ids
sections=proof['complete_runtime_metadata_inventory']['sections']
report=dict(schema='heptakernel.native106-production-link-diagnostic.v1',status='PASS',
 original_failed_build_status_preserved=True,native_report=original,native_status=built['status'],
 native_objects=106,inventory=identity(D/'inventory106.json'),complete_binding=identity(D/'complete-bootcall-binding.json'),
 original_images=ids,section_members={name:[dict(object_index=x['object_index'],offset=x['offset'],bytes=x['bytes']) for x in row['members']] for name,row in sections.items()},
 prefix_reports=prefixes,production_helpers_in_native_source_inputs=sources,
 original_files_unchanged=True,native_compilations=0,guest_executions=0,
 full_runtime_verifier_executions=0,full_linux_acceptance='HOLD')
with (D/'report.json').open('x') as f:json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
print(json.dumps(report,sort_keys=True),flush=True)

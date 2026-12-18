import ast,hashlib,json,os,sys,time
from pathlib import Path
PARAMS=json.loads((Path(__file__).resolve().parent/'pipeline-parameters.json').read_bytes())
D=Path(PARAMS['root']);ROOT=D/'source';EV=D/'evidence'
def identity(path):
 p=Path(path);data=p.read_bytes()
 return dict(absolute_path=str(p),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest(),mode='100755' if p.stat().st_mode&0o111 else '100644')
assert hashlib.sha256(Path('/usr/bin/python3.12').read_bytes()).hexdigest()=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
expected={row['path']:row for row in json.loads((EV/'candidate-git-source-manifest.json').read_bytes())}
assert len(expected)==PARAMS['expected_staged_files']
all_files={}
for name,row in expected.items():
 path=ROOT/name;assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT)
 observed=identity(path);assert observed['bytes']==row['bytes'] and observed['git_blob_sha1']==row['git_blob_sha1'] and observed['mode']==row['mode'],name
 all_files[name]=observed
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_fionbio_runtime as runtime
assert Path(runtime.__file__).resolve()==ROOT/'tools/build_disk_init_fionbio_runtime.py'
paths=runtime.source_paths();assert len(paths)==len(set(paths))
source_inputs=[]
for path in sorted(paths):
 path=path.resolve();assert path.is_relative_to(ROOT),path
 name=str(path.relative_to(ROOT));assert name in all_files,name
 source_inputs.append(dict(path=name,**all_files[name]))
native_paths=runtime.native.source_paths()
for path in native_paths:assert str(path.resolve().relative_to(ROOT)) in all_files
qualified_sources=['.github/workflows/native-hia-nonblock-default-matrix.yml','.github/workflows/native-hia-nonblock-runtime.yml','tools/check_disk_init_nonblock_default_receipts.py','tools/check_disk_init_nonblock_full_qualification.py','tools/check_disk_init_nonblock_saved_components.py','tests/test_disk_init_nonblock_pinned_history.py','tests/test_disk_init_nonblock_dupfd_runtime.py','tests/disk_init_nonblock_dupfd_runtime_support.py','tests/linux_nonblock_pinned_history_reference.py','tests/linux_reference/nonblock_history_supervisor.c']
qualified_sources.extend(PARAMS['additional_qualification_paths'])
assert len(qualified_sources)==len(set(qualified_sources))
for name in qualified_sources:
 assert name in all_files
 if name.endswith('.py'):ast.parse((ROOT/name).read_text(),filename=name)
record=dict(schema='heptakernel.exact-native-source-freeze.v1',source_commit=PARAMS['candidate_commit'],source_tree=PARAMS['candidate_tree'],source_kind='exact-Git-API-bound-native-subset',full_git_checkout=False,source_count=len(source_inputs),native_source_count=len(native_paths),staged_file_count=len(all_files),all_files=all_files,source_inputs=source_inputs,qualification_source_paths=qualified_sources,problems=[],python=identity('/usr/bin/python3.12'),layout=json.loads((EV/'namespace-layout.json').read_bytes()),observed_unix_ns=time.time_ns(),native_compilations=0,guest_executions=0)
out=EV/'source-freeze-before.json'
with out.open('x') as handle:json.dump(record,handle,indent=2,sort_keys=True);handle.write('\n')
print(json.dumps(dict(status='EXACT_SOURCE_FREEZE_PASS',source_commit=record['source_commit'],staged_files=len(all_files),source_inputs=len(source_inputs),native_source_inputs=len(native_paths),source_freeze=identity(out)),sort_keys=True),flush=True)

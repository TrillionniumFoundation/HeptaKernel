import gzip, hashlib, io, json, pathlib, subprocess, tarfile
root=pathlib.Path('/workspace/scratch/5301d3881cb7/heptakernel')
out=root/'validation/native-link-truncate-integration-20261208'
out.mkdir(exist_ok=False)
def sha(data): return hashlib.sha256(data).hexdigest()
def dump(path,obj): path.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
groups={name:root/'build'/name for name in ['integrated-link-views-r1','integrated-truncate-host-r1','integrated-truncate-guest-r1']}
reports={name:json.loads((path/'report.json').read_text()) for name,path in groups.items()}
checks={}
for name,r in reports.items():
 assert r['status']=='PASS'
 inputs=r.get('source_inputs',r.get('inputs'))
 checks[name]={key:{'expected':value,'actual':sha((root/key).read_bytes())} for key,value in inputs.items()}
 assert all(v['expected']==v['actual'] for v in checks[name].values())
 (out/(name+'-report.json.gz')).write_bytes(gzip.compress(json.dumps(r,indent=2,sort_keys=True).encode()+b'\n',mtime=0))
dump(out/'input-readback.json',checks)
manifest={}
archive=out/'originals.tar.xz'
with tarfile.open(archive,'w:xz',preset=6) as tar:
 for group,path in groups.items():
  for file in sorted(path.rglob('*')):
   if '__pycache__' in file.parts or file.suffix=='.pyc': continue
   assert not file.is_symlink(),str(file)
   if not file.is_file(): continue
   data=file.read_bytes(); key=group+'/'+file.relative_to(path).as_posix()
   manifest[key]={'bytes':len(data),'sha256':sha(data)}
   info=tarfile.TarInfo(key);info.size=len(data);info.mode=0o755 if file.stat().st_mode & 0o111 else 0o644;info.mtime=0;info.uid=info.gid=0
   tar.addfile(info,io.BytesIO(data))
seen=set()
with tarfile.open(archive,'r:xz') as tar:
 for member in tar:
  data=tar.extractfile(member).read(); assert member.name not in seen
  assert manifest[member.name]=={'bytes':len(data),'sha256':sha(data)}
  seen.add(member.name)
assert seen==set(manifest)
(out/'manifest.json.gz').write_bytes(gzip.compress(json.dumps(manifest,indent=2,sort_keys=True).encode()+b'\n',mtime=0))
log=(root/'build/integrated-link-truncate-make-r1.log').read_bytes();(out/'make.stdout-stderr').write_bytes(log)
base='/workspace/scratch/1e41ad526045/heptakernel-tools'
command=['make','-j3','test-native-hia-link-views','test-vfs-truncate-syscalls','test-guest-native-vfs-truncate-syscalls','PYTHON=python3','HEPTA_COMPILER='+base+'/core/native-compiler','HEPTA_LINK_VIEWS_UPSTREAM_ROOT='+base+'/hepta-link-views-authoring','HEPTA_LINK_VIEWS_COMPILER_DIR=/tmp/heptakernel-link-views-session-build/views-bootstrap-final','HEPTA_LINK_SCALAR_COMPILER_DIR='+base+'/link-scalar','HEPTA_KERNEL_COMPILER_DIR='+base+'/kernel','HEPTA_SYSCALL_CAPTURE_COMPILER_DIR='+base+'/syscall','QEMU='+base+'/qemu-system-x86_64','QEMU_BINARY='+base+'/qemu-root/usr/bin/qemu-system-x86_64','NATIVE_HIA_LINK_VIEWS_OUTPUT=build/integrated-link-views-r1','NATIVE_VFS_TRUNCATE_HOST_OUTPUT=build/integrated-truncate-host-r1','NATIVE_VFS_TRUNCATE_GUEST_OUTPUT=build/integrated-truncate-guest-r1']
dump(out/'command.json',dict(command=command,returncode=0,cwd=str(root),stdout_stderr='make.stdout-stderr',stdout_stderr_sha256=sha(log)))
closure_command=['python3','-I','-S','-B','tools/check_closure.py']
closure=subprocess.run(closure_command,cwd=root,capture_output=True)
(out/'full-acceptance.stdout').write_bytes(closure.stdout);(out/'full-acceptance.stderr').write_bytes(closure.stderr)
dump(out/'full-acceptance-command.json',dict(command=closure_command,returncode=closure.returncode))
assert closure.returncode==2
c=json.loads(closure.stdout);dump(out/'full-acceptance.json',c)
v,h,g=[reports[k] for k in groups]
summary=dict(schema='heptakernel.native-link-truncate-integration.v1',status='PASS',base_local_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),published_parent='0f6913218be2ee680833a4f399621e86764f4e0a',make_returncode=0,all_source_inputs_reread_unchanged=True,source_input_counts={n:len(x) for n,x in checks.items()},archive=dict(file=archive.name,bytes=archive.stat().st_size,sha256=sha(archive.read_bytes()),members=len(manifest),all_members_reopened=True),borrowed_views=dict(call_profiles=len(v['actual_calls']),compiler_refusals=len(v['compiler_refusals']),gate_observations=len(v['gate_observations']),malformed_input_observations=len(v['malformed_input_observations']),native_compiler_controls=len(v['native_compiler_controls']),legacy_cases=len(v['legacy']['cases']),guest_executions=0),truncate_host=dict(full_state_calls=h['campaign']['calls'],original_comparison_calls=h['original_comparison']['calls'],linux_calls=h['linux']['calls'],guards=h['guards']['calls'],compiled_controls=len(h['controls'])),truncate_guest={k:g[k] for k in ['guest_runs','actual_exec_publications','positive_raw_captures','positive_native_truncate_calls','positive_post_exec_calls','compiled_controls']},full_linux_acceptance='HOLD',full_acceptance_returncode=closure.returncode,remote_ci_success_claimed=False,repeated_execution_not_additional_semantic_coverage=True)
dump(out/'summary.json',summary)
(out/'README.md').write_text('''# Borrowed-view and native ftruncate integration

This fresh three-target main Make campaign executes the integrated sequential-v2,
borrowed-view and ftruncate source tree. All three targets pass on their first
integration attempt; the prior component development failures remain preserved
in their original validation directories. This rerun binds the combined input
snapshot and adds no new semantic coverage to the original campaigns.

`originals.tar.xz` retains every campaign source, compiler control, object,
linked image, observation, raw output and report. `manifest.json.gz` gives each
member length and SHA-256; every member was reopened and compared. The three
compressed reports and `input-readback.json` retain the complete source receipts.
`command.json` and `make.stdout-stderr` retain the actual parallel Make command
and its zero exit status.

The borrowed-view compiler profile itself runs no guest. Native ftruncate runs
22 PC/Q35 processes after actual executable publication, including controlled
refusals and seven distinct compiled defects on both machines. General Linux
acceptance remains HOLD with exit status 2. Remote Actions success is not claimed.
''')
print(json.dumps(summary,indent=2,sort_keys=True))

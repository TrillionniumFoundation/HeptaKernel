#!/usr/bin/env python3
import ast, hashlib, json
from pathlib import Path
D=Path('/tmp/heptakernel-284970/toolchain-readiness01')
A=Path('/tmp/heptakernel-284970/exec100-original-artifact01/complete-original-files')
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
cache={}
for p in sorted(D.glob('published-source-cache-*.json')):
 for r in json.loads(p.read_bytes()):
  b=r['source'].encode();assert (len(b),sha(b),git(b))==(r['bytes'],r['sha256'],r['git_blob_sha1'])
  assert r['path'] not in cache
  cache[r['path']]=r
repo_py=set(json.loads((D/'repository-python-paths.json').read_bytes()))
original={}
for p in sorted(A.rglob('*')):
 if not p.is_file():continue
 parts=p.relative_to(A).parts
 if 'inputs' not in parts:continue
 i=parts.index('inputs');rel='/'.join(parts[i+1:])
 if not rel.startswith(('src/','tests/','tools/','compatibility/','docs/')):continue
 b=p.read_bytes();original.setdefault(rel,[]).append(dict(path=str(p),bytes=len(b),sha256=sha(b),git_blob_sha1=git(b)))
expected_original=json.loads((D/'original-input-git-identities.json').read_bytes())
for rel,rows in original.items():
 if not rel.endswith('.py') or rel in cache:continue
 p=Path(rows[0]['path']);b=p.read_bytes()
 assert git(b)==expected_original[rel],(rel,git(b),expected_original[rel])
 cache[rel]=dict(path=rel,bytes=len(b),sha256=sha(b),git_blob_sha1=git(b),source=b.decode())
def prefix(prefix):
 return {str(p.relative_to(A/prefix)):p for p in (A/prefix).rglob('*') if p.is_file()}
assert len(original)==147
edges={}
for name,row in cache.items():
 tree=ast.parse(row['source'],filename=name);deps=set()
 for node in ast.walk(tree):
  names=[]
  if isinstance(node,ast.Import):names=[x.name for x in node.names]
  elif isinstance(node,ast.ImportFrom) and node.module:
   names=[node.module,*[node.module+'.'+x.name for x in node.names]]
  for n in names:
   suffix=n.replace('.','/')+'.py'
   for pre in ('','tools/','tests/'):
    p=pre+suffix
    if p in repo_py:deps.add(p)
 edges[name]=sorted(deps)
def closure(seeds):
 done=set();todo=list(seeds);missing=[]
 while todo:
  p=todo.pop()
  if p in done:continue
  done.add(p)
  if p not in edges:missing.append(p);continue
  todo+=edges[p]
 return done,sorted(missing)
stack={'tools/check_disk_init_boot_stack.py','compatibility/disk-init-boot-stack-abi.json',
 'tests/test_disk_init_boot_stack.py','tests/virtio_blk_legacy_support.py'}
prelink={'src/hia_view_prelink24.hepta','compatibility/hia-view-prelink24-lock.json',
 'src/hia_view_prelink32.hepta','compatibility/hia-view-prelink32-lock.json'}
for name in ('compatibility/hia-view-prelink24-lock.json','compatibility/hia-view-prelink32-lock.json'):
 p=Path(original[name][0]['path']);prelink.update(json.loads(p.read_bytes())['preserved_inputs'])
fd_own={'src/disk_init_exec_fd_plan.hepta','compatibility/disk-init-exec-fd-plan-abi.json',
 'src/vfs_fd_exec_close.hepta','src/x86_vfs_exec_io_syscalls.hepta',
 'tests/disk_init_exec_fd_plan_build_support.py','docs/native-disk-init-exec-fd-plan.md',
 'compatibility/hia-toolchain-lock.json'}|stack
fd_imports,fd_missing=closure(['tests/disk_init_exec_fd_plan_build_support.py'])
assert not fd_missing,fd_missing
fd_sources=fd_own|set(prefix('exec-vectors-disjoint-compiler/inputs'))|prelink|fd_imports
candidate_own={'src/disk_init_exec_candidate.hepta','compatibility/disk-init-exec-candidate-abi.json',
 'tools/author_disk_init_exec_candidate.py','tests/disk_init_exec_candidate_build_support.py',
 'docs/native-disk-init-exec-candidate.md','src/disk_init_exec_vectors.hepta',
 'src/vfs_open_existing_path.hepta','src/disk_init_exec_fd_plan.hepta',
 'compatibility/disk-init-exec-image-plan-abi.json','src/x86_vfs_syscall_frame.hepta',
 'tests/test_disk_init_exec_candidate.py','tests/disk_init_exec_candidate_reference.py',
 'tests/test_disk_init_exec_fd_plan.py','tests/disk_init_exec_vectors_reference.py',
 'tests/test_disk_init_exec_vectors.py','tests/fixtures/disk_init_exec_vectors_copy_double.c',
 'tests/disk_init_exec_elf_support.py','tests/virtio_blk_legacy_support.py'}
initial=(candidate_own|set(prefix('exec-vectors-qualification/usercopy-plan/inputs'))|
 set(prefix('exec-vectors-qualification/transfer/inputs'))|fd_sources|
 set(prefix('exec-vectors-user-views-compiler/inputs'))|stack)
candidate_imports,candidate_missing=closure(p for p in initial if p.endswith('.py'))
assert not candidate_missing,candidate_missing
candidate_sources=initial|candidate_imports
vectors_sources=set(prefix('exec-vectors-qualification/native/inputs'))|{'tests/disk_init_exec_elf_support.py'}
vectors_imports,vectors_missing=closure(p for p in vectors_sources if p.endswith('.py'))
assert not vectors_missing,vectors_missing
vectors_sources|=vectors_imports
def describe(paths):
 missing=sorted(p for p in paths if p not in original)
 changed=sorted(p for p in paths if p in original and p in cache and not any(r['sha256']==cache[p]['sha256'] for r in original[p]))
 return dict(total_paths=len(paths),python_paths=sum(p.endswith('.py') for p in paths),
  absent_from_original_artifact=missing,absent_count=len(missing),changed_original_paths=changed,
  source_identities={p:{k:v for k,v in cache[p].items() if k!='source'} if p in cache else
    dict(path=p,original_copies=original.get(p,[]),content_not_fetched_in_this_ast_pass=True) for p in sorted(paths)})
def artifact_check(dirname):
 directory=A/dirname; report=json.loads((directory/'report.json').read_bytes())
 rows=report.get('artifacts')
 if not isinstance(rows,dict):return None
 actual={str(p.relative_to(directory)):dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
  for p in sorted(directory.rglob('*')) if p.is_file() and p.name not in ('report.json','candidate-lock.json')}
 # Production excludes only the two top-level files, never every nested report.
 actual={str(p.relative_to(directory)):dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
  for p in sorted(directory.rglob('*')) if p.is_file() and p not in {directory/'report.json',directory/'candidate-lock.json'}}
 return dict(files=len(actual),expected_files=len(rows),complete_bytes_and_sha_inventory_equal=actual==rows,
  missing=sorted(set(rows)-set(actual)),extra=sorted(set(actual)-set(rows)),
  changed=sorted(k for k in set(rows)&set(actual) if rows[k]!=actual[k]))
tools={}
for name in ('python3.13','x86_64-linux-gnu-ld.bfd','x86_64-linux-gnu-nm','x86_64-linux-gnu-objdump','x86_64-linux-gnu-objcopy'):
 p=Path('/usr/bin')/name
 if p.is_file():
  b=p.read_bytes();tools[str(p)]=dict(bytes=len(b),sha256=sha(b))
report=dict(schema='heptakernel.exec100-exec101-reproduction-dependencies-readonly.v1',
 status='STATIC_AUDIT_COMPLETE',source_ref='b506aabe730194a3becd4b4e52cc455b8120824d',
 original_source_ref='50d7de7d80539a6efa691cf6e66fd25d6134e039',
 parsed_python_modules=len(cache),parsed_source_bytes=sum(r['bytes'] for r in cache.values()),
 original_unique_input_files=len(original),source_programs_imported=0,compiler_executions=0,
 native_entry_calls=0,guest_executions=0,
 source_path_derivation='Original unchanged provider input inventories plus exact fixed source_paths declarations and actual Python AST Import/ImportFrom traversal; no product module execution.',
 original_user_views_artifacts=artifact_check('exec-vectors-user-views-compiler'),
 vectors=describe(vectors_sources),candidate=describe(candidate_sources),
 unresolved_source_texts=sorted(set(vectors_missing+candidate_missing)),fd_sources=sorted(fd_sources),
 actual_import_edges=edges,observed_system_tools=tools,
 producer_validator_execution_count=0,
 qualification='Not executed; original reports unchanged; full qualification remains required.',
 runtime_qualified=False,full_linux_acceptance='HOLD')
(D/'readiness-report-02.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:report[k] for k in ('status','parsed_python_modules','parsed_source_bytes','original_unique_input_files','unresolved_source_texts','original_user_views_artifacts','observed_system_tools')}))
for label in ('vectors','candidate'):
 r=report[label];print(json.dumps(dict(component=label,**{k:r[k] for k in ('total_paths','python_paths','absent_count','absent_from_original_artifact','changed_original_paths')})))
p=D/'readiness-report-02.json';b=p.read_bytes();print(json.dumps(dict(report=str(p),bytes=len(b),sha256=sha(b),git_blob_sha1=git(b))))


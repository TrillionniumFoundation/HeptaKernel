import ast,collections,copy,hashlib,importlib,json,sys,traceback
from pathlib import Path
D=Path(__file__).resolve().parent
P=json.loads((D/'parameters.json').read_bytes());R=Path(P['runtime']);N=D/'source'
def ident(path):
 path=Path(path).resolve();data=path.read_bytes()
 return dict(path=str(path),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest())
def save(): (D/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
report=dict(schema='heptakernel.nonblock106-histories-source-preflight.v1',status='FAIL',
 runtime_commit=P['commit'],runtime_tree=P['tree'],full_git_checkout=False,full_linux_acceptance='HOLD',
 native_compiler_invocations=0,native_entrypoint_executions=0,guest_executions=0,
 full_runtime_verifier_executions=0,selected604_verifier_executions=0,
 build_report_created=False,actual106_qualification_pass=False)
try:
 freeze=Path(P['freeze']);freeze_id=ident(freeze);f=json.loads(freeze.read_bytes())
 assert f['source_commit']==P['commit'] and f['source_tree']==P['tree'] and not f['problems']
 assert f['staged_file_count']==len(f['all_files'])==3031
 def check_source():
  assert ident(freeze)==freeze_id
  for name,row in f['all_files'].items():
   path=R/name;actual=ident(path)
   assert not path.is_symlink() and all(actual[k]==row[k] for k in ('bytes','sha256','git_blob_sha1')),name
   assert ('100755' if path.stat().st_mode&0o111 else '100644')==row['mode'],name
  return len(f['all_files'])
 report['frozen_source_files_before']=check_source();nodes={}
 for prefix,files in (('source',P['files']),('original',P['old'])):
  for name,row in files.items():
   path=D/prefix/name;actual=ident(path)
   assert all(actual[k]==row[k] for k in ('bytes','sha256','git_blob_sha1')),name
   a=ast.parse(path.read_bytes(),filename=str(path));compile(path.read_bytes(),str(path),'exec')
   nodes[prefix,name]={n.name:n for n in a.body if isinstance(n,ast.FunctionDef)}
 def canon(n):
  n=copy.deepcopy(n)
  for q in ast.walk(n):
   if isinstance(q,ast.Constant) and q.value=='complete immutable original and105 native text':q.value='complete immutable original and106 native text'
  return ast.dump(n,include_attributes=False)
 pairs=[
 ('tests/test_disk_init_nonblock_runtime.py','tests/test_disk_init_nonblock106_runtime.py',['observe','run_case']),
 ('tests/test_disk_init_nonblock_dupfd_runtime.py','tests/test_disk_init_nonblock106_dupfd_runtime.py',['observe','run_case','verify_program_plan']),
 ('tests/test_disk_init_nonblock_pinned_history.py','tests/test_disk_init_nonblock106_pinned_history.py',['verify_original_artifacts','bind_original_history','replay_saved_guest','main'])]
 equal=[]
 for old,new,functions in pairs:
  for name in functions:
   assert canon(nodes['original',old][name])==canon(nodes['source',new][name]),(new,name)
   equal.append(dict(original=old,new=new,function=name,immutable_text_label_only_105_to106=name=='observe'))
 strict=ast.parse(P['strict']).body[0]
 for name in (pairs[0][1],pairs[1][1]):
  assert canon(nodes['source',name]['require_candidate'])==canon(strict)
 preserve=[];moved_assertions=[]
 for old,new,functions in [
 (pairs[0][0],pairs[0][1],['main']),
 (pairs[1][0],pairs[1][1],['main','verify_inputs']),
 (pairs[2][0],pairs[2][1],['checked_guest','verify_saved','run'])]:
  for name in functions:
   def assertions(n):return collections.Counter(canon(q) for q in ast.walk(n) if isinstance(q,ast.Assert))
   a=assertions(nodes['original',old][name]);b=assertions(nodes['source',new][name])
   if old==pairs[0][0] and name=='main':
    old_assert=canon(ast.parse("assert sha(raw)==row['sha256']").body[0])
    new_assert=canon(ast.parse("assert row['path']==name and row['bytes']==len(raw) and row['sha256']==sha(raw)").body[0])
    assert a[old_assert]==1
    assert assertions(nodes['source',new]['freeze_sources'])[new_assert]==1
    del a[old_assert]
    moved_assertions.append(dict(path=new,original_function='main',new_function='freeze_sources',
      sha256_equality_preserved=True,additional_path_and_byte_count_bound=True))
   if name=='verify_inputs':
    old_assert=canon(ast.parse("assert verify_source_inputs(report,reference)==report['source_binding']").body[0])
    new_assert=canon(ast.parse("assert verify_source_inputs(report,reference,built)==report['source_binding']").body[0])
    assert a[old_assert]==b[new_assert]==1
    del a[old_assert];del b[new_assert]
   assert not(a-b),(new,name,a-b)
   preserve.append(dict(path=new,function=name,original_assertions=sum(a.values()),new_assertions=sum(b.values())))
 def audit(event,args):
  if event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn'):raise RuntimeError('source preflight forbids subprocess: '+event)
 sys.addaudithook(audit)
 sys.path[:0]=[str(N/'tests'),str(N/'tools'),str(R/'tests'),str(R/'tools')]
 ordinary=importlib.import_module('test_disk_init_nonblock106_runtime')
 dupfd=importlib.import_module('test_disk_init_nonblock106_dupfd_runtime')
 exact=importlib.import_module('test_disk_init_nonblock106_pinned_history')
 assert ordinary.runtime is dupfd.runtime and exact.guest is dupfd.original_histories is ordinary
 assert ordinary.linux_reference is dupfd.linux_reference is exact.pinned.history
 assert Path(ordinary.runtime.__file__).resolve()==R/'tools/build_disk_init_fionbio_runtime.py'
 assert Path(ordinary.history.__file__).resolve()==R/'tests/disk_init_nonblock_runtime_support.py'
 assert Path(dupfd.history.__file__).resolve()==R/'tests/disk_init_nonblock_dupfd_runtime_support.py'
 assert Path(ordinary.linux_reference.__file__).resolve()==N/'tests/linux_nonblock106_runtime_reference.py'
 selected_path=R/'build/linux-ofd-nonblock-reference105/report.json';selected=json.loads(selected_path.read_bytes())
 assert selected['status']=='PASS' and not selected['development_host_only']
 static={Path(p).resolve() for p in ordinary.runtime.runtime_source_paths()}
 assert all(p.is_relative_to(R) and p.relative_to(R).as_posix() in f['all_files'] for p in static)
 # An explicit source-set fixture without status/schema/native/proof fields.
 # Never serialized as a runtime/build report, and never used for a guest.
 source_fixture={'source_inputs':{p.relative_to(R).as_posix():{k:v for k,v in ident(p).items() if k in ('path','bytes','sha256')} for p in sorted(static)}}
 sources={}
 for name,module in (('ordinary',ordinary),('dupfd',dupfd)):
  roots,paths=module.source_inventory(selected,source_fixture)
  assert roots==dict(runtime=str(R),additional_tests=str(N),selected_reference=selected['source_repository'])
  assert len(paths)==len(set(paths))
  sources[name]=dict(roots=roots,count=len(paths),paths=list(map(str,paths)))
 for name,row in source_fixture['source_inputs'].items():
  assert all(row[k]==f['all_files'][name][k] for k in ('bytes','sha256'))
 assert len(exact.extra_source_paths())==7
 first=next(iter(source_fixture['source_inputs']))
 altered=copy.deepcopy(source_fixture);del altered['source_inputs'][first]
 variants=[('missing-runtime-input',altered)]
 altered=copy.deepcopy(source_fixture);altered['source_inputs'][first]['sha256']='0'*64
 variants.append(('changed-runtime-input-hash',altered))
 altered=copy.deepcopy(source_fixture);altered['source_inputs']['../outside.py']={k:v for k,v in ident(N/'tests/test_disk_init_nonblock106_runtime.py').items() if k in ('path','bytes','sha256')}
 variants.append(('runtime-input-escapes-root',altered));refused=[]
 for label,changed in variants:
  for name,module in (('ordinary',ordinary),('dupfd',dupfd)):
   try:module.source_inventory(selected,changed)
   except (AssertionError,FileNotFoundError):refused.append(name+':'+label)
   else:raise AssertionError(('accepted changed source fixture',name,label))
 assert len(refused)==6
 report.update(status='PASS',sources={name:ident(N/name) for name in P['files']},
  originals={name:ident(D/'original'/name) for name in P['old']},
  unchanged_algorithm_functions=equal,all_original_assertions_preserved=preserve,moved_source_binding_assertions=moved_assertions,
  strict106_candidate_function_equal_to_frozen_original=True,
  imported_wrappers=[ident(module.__file__) for module in (ordinary,exact,dupfd)],
  source_inventory_fixture_only=True,source_fixture_has_no_build_status=True,
  static_runtime_paths=len(static),source_sets=sources,source_inventory_refusals=refused,
  pinned_extra_source_paths=sorted(map(str,exact.extra_source_paths())),
  selected_reference_read_for_source_paths_only=ident(selected_path),
  frozen_source_files_after=check_source(),python=ident(sys.executable))
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());save();raise
save()
print(json.dumps(dict(status=report['status'],new_source_files=len(P['files']),unchanged_algorithm_functions=len(equal),
 source_inventory_refusals=len(refused),original_runtime_sources_unchanged=report['frozen_source_files_after'],
 native_compiler_invocations=0,guest_executions=0,actual106_qualification_pass=False)),flush=True)

from pathlib import Path
import ast,copy,hashlib,json,os,re,subprocess,sys,tempfile
import yaml
REPO=Path('/workspace/scratch/cf5004cdb9a7/HeptaKernel')
BASE=REPO.parent
SCRATCH=Path('/workspace/library-files/.heptakernel-build-cf5004cdb9a7-20261230')
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):
 path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value,sort_keys=True)+'\n')
paths=['.github/workflows/saved-evidence-completion-contracts.yml','.github/workflows/hia-production-kernel-entry-v3.yml']
loaded={};checks=[];protected={name:identity(REPO/name) for name in ('Makefile','README.md','docs/build.md')}
for name in paths:
 value=yaml.load((REPO/name).read_text(),Loader=yaml.BaseLoader);loaded[name]=value
 for job in value['jobs'].values():
  for step in job['steps']:
   if 'run' not in step:continue
   result=subprocess.run(['bash','-n'],input=step['run'].encode(),capture_output=True)
   assert result.returncode==0,(name,step.get('name'),result.stderr.decode())
   parts=re.findall(r"<<'PYCODE'[^\n]*\n(.*?)\nPYCODE(?:\n|$)",step['run'],re.S)
   for code in parts:ast.parse(code)
   checks.append(dict(kind='syntax',workflow=name,step=step.get('name'),bash_exit=0,python_heredocs=len(parts)))
light=loaded[paths[0]]
assert light['on']['push']['paths']==light['on']['pull_request']['paths']
assert len(light['on']['push']['paths'])==len(set(light['on']['push']['paths']))
full=loaded[paths[1]]
assert full['on']['push']['paths']==[paths[1]] and full['on']['push']['branches']==['main']
assert 'workflow_dispatch' in full['on'] and 'pull_request' not in full['on']
assert full['concurrency']==dict(group='production-kernel-entry-v3-${{ github.sha }}',**{'cancel-in-progress':'false'})
steps=full['jobs']['build-and-qualify']['steps'];names=[step.get('name') for step in steps]
prepare_name='Admit complete guest evidence and prepare the runner-only default candidate'
assert names.index('Execute and independently replay all twenty-four runtime105 cases')<names.index('Preserve the complete qualified checkpoint')<names.index(prepare_name)
assert names.index(prepare_name)<names.index('Exercise actual bare Make adoption and the original runtime105 verifier')<names.index('Bind the candidate default to unchanged original reports and images')
prepare_step=next(step for step in steps if step.get('name')==prepare_name)
code=re.search(r"<<'PYCODE'[^\n]*\n(.*?)\nPYCODE",prepare_step['run'],re.S).group(1)
namespace={'__name__':'metadata_guard_fixture'};exec(compile(code,'workflow-default-guard','exec'),namespace)
prepare=namespace['prepare'];guard_sha=hashlib.sha256(code.encode()).hexdigest()
original_make=(REPO/'Makefile').read_bytes()
def fixture(base,forbidden=None,make_extra=b'',execution_change=None,aggregate_change=None):
 checkout=base/'checkout';output=base/'task';entry=output/'entry'
 checkout.mkdir(parents=True);entry.mkdir(parents=True)
 for name,body in {'Makefile':original_make+make_extra,'README.md':b'metadata documentation only\n','docs/build.md':b'metadata build documentation only\n','src/unit.fixture':b'not HIA; never compiled\n',paths[1]:(REPO/paths[1]).read_bytes()}.items():
  path=checkout/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(body)
 images={}
 for label in ('linked','image'):
  path=entry/(label+'.fixture');path.write_bytes(b'not ELF; not executable\n'+label.encode());images[label]=identity(path)
 previous=None
 for count,stem in ((102,'anon-config'),(103,'paging-config'),(104,'memory-commit'),(105,'user-entry')):
  source={'src/unit.fixture':identity(checkout/'src/unit.fixture')}
  if forbidden and forbidden[0]==count:source[forbidden[1]]=identity(checkout/forbidden[1])
  value=dict(unit_fixture_only=True,schema='heptakernel.disk-init-'+stem+'-runtime-build.v1',status='BUILT',native_linked_object_count=count,source_inputs=source,executable=images)
  if previous:value['baseline_report']=previous
  path=entry/('runtime'+str(count))/'report.json';save(path,value);previous=identity(path)
 save(entry/'report.json',dict(unit_fixture_only=True,schema='heptakernel.production-kernel-entry.v3',status='BUILT',native_objects=105,mode='fresh',source_inputs={'Makefile':identity(checkout/'Makefile')},composition_report=previous,kernel=images))
 rows=[dict(suite=suite,case=dict(name='metadata-'+str(i))) for suite,count in (('runtime',12),('anon',4),('mprotect',4),('usercopy',4)) for i in range(count)]
 common=dict(unit_fixture_only=True,status='PASS',build_report=previous,runtime_image=images['image'],native_linked_object_count=105,runtime_qualified=True,complete_production_matrix_qualified=True,counts=dict(boots=24,complete_24_case_matrix=True),results=rows,all_captured_cases_semantically_replayed=True,default_runtime_installed=False,full_linux_acceptance='HOLD')
 schema='heptakernel.disk-init-user-entry-runtime-qualification.v1'
 execution=dict(common,schema=schema,new_guest_executions=24,development_filtered=False,selected_suites=['runtime','anon','mprotect','usercopy'])
 if execution_change:execution.update(execution_change)
 save(entry/'execution/report.json',execution)
 aggregate=dict(common,schema=schema+'.aggregate',new_guest_executions=0,qualified_observed_guest_boots=24,execution_reports=[identity(entry/'execution/report.json')])
 if aggregate_change:aggregate.update(aggregate_change)
 save(entry/'aggregate/report.json',aggregate)
 return output,checkout
controls=[]
with tempfile.TemporaryDirectory(prefix='hosted-default-guard-',dir=SCRATCH) as directory:
 base=Path(directory)
 output,checkout=fixture(base/'positive')
 before=(checkout/'Makefile').read_bytes();result=prepare(output,checkout)
 after=before.replace(b'include tools/hia_production_boot_v1.mk\n',b'include tools/hia_production_boot_v1.mk\ninclude tools/hia_production_boot_v3.mk\n',1).replace(b'all: production-kernel\n',b'all: production-kernel-v3\n',1)
 assert (checkout/'Makefile').read_bytes()==after and result['status']=='READY_FOR_ADOPTION'
 assert all(identity(row['path'])==row for row in result['original_reports'].values())
 assert (output/'default-check/Makefile.before').read_bytes()==before
 assert (output/'default-check/Makefile.after').read_bytes()==after
 controls.append(dict(name='two_exact_make_edits_and_original_report_custody',status='PASS',fixture_only=True))
 cases=[]
 for count in (102,103,104,105):
  for name in ('Makefile','README.md','docs/build.md'):cases.append(('forbidden-'+str(count)+'-'+name.replace('/','-'),dict(forbidden=(count,name)),None))
 for label,kwargs in (
  ('execution-failed',dict(execution_change={'status':'FAIL'})),('aggregate-failed',dict(aggregate_change={'status':'FAIL'})),
  ('filtered-execution',dict(execution_change={'development_filtered':True})),('short-execution',dict(execution_change={'new_guest_executions':23})),
  ('aggregate-executes',dict(aggregate_change={'new_guest_executions':1})),('aggregate-not-qualified',dict(aggregate_change={'complete_production_matrix_qualified':False})),
  ('already-includes-v3',dict(make_extra=b'include tools/hia_production_boot_v3.mk\n')),('duplicate-default-goal',dict(make_extra=b'all: production-kernel\n'))):cases.append((label,kwargs,None))
 cases.extend([('changed-image',{},'image'),('changed-source',{},'source')])
 for label,kwargs,mutation in cases:
  output,checkout=fixture(base/label,**kwargs);before=(checkout/'Makefile').read_bytes()
  if mutation=='image':(output/'entry/image.fixture').write_bytes(b'replaced metadata image')
  if mutation=='source':(checkout/'src/unit.fixture').write_bytes(b'replaced metadata source')
  try:prepare(output,checkout)
  except AssertionError as error:
   assert (checkout/'Makefile').read_bytes()==before and not (output/'default-check').exists()
   controls.append(dict(name=label,status='REFUSED_BEFORE_MAKE_CHANGE',reason=str(error),fixture_only=True))
  else:raise AssertionError(('accepted invalid metadata guard fixture',label))
archive_source=next(step for step in steps if step.get('name')=='Freeze the complete evidence archiver')['run']
archive_code=re.search(r"<<'PYCODE'[^\n]*\n(.*?)\nPYCODE",archive_source,re.S).group(1)
archives=[]
with tempfile.TemporaryDirectory(prefix='hosted-archive-phases-',dir=SCRATCH) as directory:
 payload=Path(directory)/'output';payload.mkdir(mode=0o700);private=payload/'private';private.mkdir(mode=0o700)
 path=private/'fake-tool';path.write_bytes(b'archive fixture only, never executed\n');path.chmod(0o751)
 log=payload/'stderr';log.write_bytes(b'complete original stream\n');log.chmod(0o600)
 for suffix in ('.qualified-checkpoint',''):
  execution=subprocess.run([sys.executable,'-I','-S','-B','-'],input=archive_code.encode(),capture_output=True,env={**os.environ,'HIA_PRODUCTION_V3_CI_ROOT':str(payload),'HIA_EVIDENCE_ARCHIVE_SUFFIX':suffix})
  assert execution.returncode==0,execution.stderr.decode()
  index=json.loads((payload.with_name(payload.name+suffix+'.tar.xz.index.json')).read_bytes())
  assert index['files']['private']['mode']==0o700 and index['files']['private/fake-tool']['mode']==0o751 and index['files']['stderr']['mode']==0o600
  archives.append(dict(phase=index['archive_phase'],exit=0,members=index['members'],stdout=execution.stdout.decode(),stderr=execution.stderr.decode(),fixture_only=True))
assert {name:identity(REPO/name) for name in protected}==protected
report=dict(schema='heptakernel.entry-workflow-source-check.v2',status='SOURCE_AND_METADATA_GUARDS_PASS',workflows={name:identity(REPO/name) for name in paths},validator=identity(__file__),syntax_checks=checks,guard_python_sha256=guard_sha,guard_controls=controls,archive_python_sha256=hashlib.sha256(archive_code.encode()).hexdigest(),archive_fixtures=archives,repository_default_files_unchanged=protected,workflow_execution=False,new_hia_compiler_invocations=0,new_native_kernel_executions=0,new_guest_executions=0,hosted_execution='PENDING')
out=BASE/'entry-workflows-source-check-r2.json';out.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],guard_controls=len(controls),guard_refusals=len(controls)-1,archive_phases=len(archives),receipt=identity(out)),sort_keys=True))

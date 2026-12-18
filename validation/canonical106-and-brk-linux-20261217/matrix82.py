import collections,hashlib,json,os,re,shlex,shutil,subprocess,sys,time,traceback
from pathlib import Path
# Parameterized successor of exact desktop driver 666d893f69b778e050d299e877c4330e547ca4ac.
# Preparation only: execution still requires actual build/reference PASS receipts.
import argparse
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--campaign-root',type=Path,required=True)
p.add_argument('--source-commit',required=True)
p.add_argument('--source-tree',required=True)
p.add_argument('--expected-source-files',type=int,required=True)
p.add_argument('--build-summary',type=Path)
p.add_argument('--reference-summary',type=Path)
p.add_argument('--tool-manifest',type=Path)
p.add_argument('--matrix-backing',type=Path)
p.add_argument('--evidence-name',default='complete-gates01')
p.add_argument('--qemu',default='/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu')
p.add_argument('--qemu-binary',default='/home/qian-qi/heptakernel-284970-build/qemu/runtime/usr/bin/qemu-system-x86_64')
p.add_argument('--compiler-inputs',type=Path,default=Path('/home/qian-qi/heptakernel-284970-build/runtime103-default-compiler-inputs.json'))
OPTIONS=p.parse_args()
assert re.fullmatch('[0-9a-f]{40}',OPTIONS.source_commit) and re.fullmatch('[0-9a-f]{40}',OPTIONS.source_tree)
assert OPTIONS.expected_source_files>0 and re.fullmatch('[A-Za-z0-9_-]+',OPTIONS.evidence_name)
D=OPTIONS.campaign_root.resolve()
ROOT=D/'source';EV=D/'evidence';ATT=EV/OPTIONS.evidence_name;BUILD=ROOT/'build';CACHE=BUILD/'disk-init-runtime'
BUILD_SUMMARY=OPTIONS.build_summary or EV/'build01/summary.json'
REFERENCE_SUMMARY=OPTIONS.reference_summary or EV/'reference01/summary.json'
TOOL_MANIFEST=OPTIONS.tool_manifest or EV/'stage-init-report.json'
MATRIX_BACKING=OPTIONS.matrix_backing or D/'matrix-build'
COMMIT=OPTIONS.source_commit
TREE=OPTIONS.source_tree
QEMU=OPTIONS.qemu
QB=OPTIONS.qemu_binary
CONFIG=OPTIONS.compiler_inputs
WORKFLOW=ROOT/'.github/workflows/native-hia-nonblock-default-matrix.yml'
WORKFLOW_SHA='98d837d6e5ef5372459db3d20658b3f3e6c1c195ae40d32bf939ab639ed5b646'
ATT.mkdir()
def identity(p,resolve=False):
 p=Path(p);p=p.resolve() if resolve else p;data=p.read_bytes()
 return dict(path=str(p),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest())
def create_json(path,value):
 with Path(path).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
def create_text(path,value):
 with Path(path).open('x') as f:f.write(value)
frozen_path=EV/'source-freeze-before.json';frozen_identity=identity(frozen_path);frozen=json.loads(frozen_path.read_bytes())
def verify_sources():
 assert identity(frozen_path)==frozen_identity
 assert frozen['source_commit']==COMMIT and frozen['source_tree']==TREE and not frozen['problems']
 assert frozen['staged_file_count']==len(frozen['all_files'])==OPTIONS.expected_source_files
 for name,row in frozen['all_files'].items():
  path=ROOT/name;assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink(),name
  actual=identity(path)
  assert all(actual[key]==row[key] for key in ('bytes','sha256','git_blob_sha1')),name
  assert ('100755' if path.stat().st_mode&0o111 else '100644')==row['mode'],name
 return len(frozen['all_files'])
def verify_tools():
 rows=json.loads(TOOL_MANIFEST.read_bytes())['tools']
 for old in rows:
  new=identity(old['path'])
  assert all(new[key]==old[key] for key in ('bytes','sha256','git_blob_sha1')),old['path']
 return len(rows)
def disk_state():
 return {str(p):dict(zip(('total','used','free'),shutil.disk_usage(p))) for p in (D,MATRIX_BACKING)}
def memory_state():
 values={}
 for line in Path('/proc/meminfo').read_text().splitlines():
  name,value=line.split(':',1)
  if name in ('MemAvailable','MemTotal','SwapFree'):values[name]=value.strip()
 return values
summary=dict(schema='heptakernel.native106-original102-and-fionbio-execution.v1',status='RUNNING',
 source_commit=COMMIT,source_tree=TREE,source_kind='exact-Git-API-bound-native-subset',full_git_checkout=False,
 full_linux_acceptance='HOLD',full_hia_rewrite_complete=False,original8d_status_unchanged='ENSURE_FAILED',original94056_status_unchanged='ENSURE_FAILED',
 commands=[],blocked=[],runtime_qualified_report_field_modified=False,original_producer_reports_modified=False,
 original_test_source_modified=False,source_freeze=frozen_identity,make_workers=4,original_test_internal_timeouts_unchanged=True,
 finite_job_timeout_seconds=43200,source_freeze_file_count=OPTIONS.expected_source_files)
def progress():
 temp=ATT/'progress.json.tmp'
 temp.write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');os.replace(temp,ATT/'progress.json')
def invoke(name,argv):
 item=dict(name=name,argv=[str(x) for x in argv],cwd=str(ROOT),started_unix_ns=time.time_ns())
 create_json(ATT/(name+'.command.json'),item);summary['active_command']=name;progress()
 print(json.dumps(dict(phase=name,argv=item['argv']),sort_keys=True),flush=True)
 start=time.monotonic()
 with (ATT/(name+'.stdout')).open('xb') as out,(ATT/(name+'.stderr')).open('xb') as err:
  result=subprocess.run(item['argv'],cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,check=False)
 item.update(exit_code=result.returncode,duration_seconds=time.monotonic()-start,finished_unix_ns=time.time_ns(),
  stdout=identity(ATT/(name+'.stdout')),stderr=identity(ATT/(name+'.stderr')))
 create_json(ATT/(name+'.status.json'),item);summary['commands'].append(item);summary.pop('active_command',None);progress()
 print(json.dumps(dict(phase=name,exit_code=result.returncode,duration_seconds=item['duration_seconds']),sort_keys=True),flush=True)
 return result.returncode
def workflow_block(name):
 anchor='      - name: '+name+'\n'
 text=WORKFLOW.read_text();assert text.count(anchor)==1,name
 return text.split(anchor,1)[1].split('      - name:',1)[0]
def make_variables(block,function):
 source=block.split(function+'() {',1)[1].split('\n          }',1)[0]
 result={}
 for line in source.splitlines():
  line=line.strip()
  if line.endswith('\\'):line=line[:-1].rstrip()
  match=re.fullmatch(r'([A-Z][A-Z0-9_]*)=(.*)',line)
  if match:
   words=shlex.split(match.group(2));assert len(words)==1,(line,words)
   assert match.group(1) not in result
   result[match.group(1)]=words[0]
 assert result['PYTHON']=='python3'
 return result

def bound_execution_python(build_summary,built,build_summary_path):
 def original_file(path):
  path=Path(path).resolve();raw=path.read_bytes()
  return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
   git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
 invocation=build_summary['argv'][0]
 assert invocation==build_summary['independent_verify_command'][0]==sys.executable=='/usr/bin/python3.12'
 python=original_file(invocation)
 closure_identity=built['native']['fionbio_usercopy_closure_report']
 assert {k:v for k,v in original_file(closure_identity['path']).items() if k!='git_blob_sha1'}==closure_identity
 closure=json.loads(Path(closure_identity['path']).read_bytes())
 assert closure==built['native']['fionbio_usercopy_closure']
 worker_argv0={}
 for label in ('original105','component'):
  saved=closure['input_verifications'][label]['command']
  worker_argv0[label]=saved['argv'][0]
  assert saved['argv'][0]==invocation and saved['returncode']==0
  assert saved['python']=={k:v for k,v in python.items() if k!='git_blob_sha1'}
 return dict(invocation=invocation,python=python,native_build_summary=original_file(build_summary_path),
  closure_report=closure_identity,worker_argv0=worker_argv0,
  original_workflow_python='python3',actual_make_python=invocation)

def current_runtime():
 names=('report.json','kernel-multiboot.elf','kernel.elf')
 return dict(current=os.readlink(CACHE/'current'),symlinks={n:os.readlink(CACHE/n) for n in names},
             files={n:identity(CACHE/n,True) for n in names},
             revisions=sorted(p.name for p in (CACHE/'revisions').iterdir()))
def unchanged_runtime():
 actual=current_runtime();assert actual==summary['initial_runtime'],(summary['initial_runtime'],actual)
 return actual
def record_report(path):
 path=Path(path)
 if not path.is_file():return dict(path=str(path),status='NOT_PRODUCED')
 raw=path.read_bytes()
 try:report=json.loads(raw)
 except Exception as error:return dict(identity=identity(path),status='UNREADABLE_JSON',error=repr(error))
 result=dict(identity=identity(path),status=report.get('status'),schema=report.get('schema'))
 if 'error' in report:result['error']=report['error']
 for key in ('guest_boots','actual_syscalls','completed_returns','host_transport_calls','fionbio_guest_qualified','pinned_linux_boots','same_input_pinned_histories','actual_hia_syscalls','runtime_target_count'):
  if key in report:result[key]=report[key]
 return result
def write_cache_bindings(directory,prefix):
 directory.mkdir(parents=True,exist_ok=True)
 create_text(directory/(prefix+'current-before.txt'),os.readlink(CACHE/'current')+'\n')
 raw=''.join(identity(CACHE/name,True)['sha256']+'  build/disk-init-runtime/'+name+'\n' for name in ('report.json','kernel-multiboot.elf','kernel.elf'))
 create_text(directory/(prefix+'runtime-before.sha256'),raw)
def finish_cache_bindings(directory,prefix,name):
 create_text(directory/(prefix+'current-after.txt'),os.readlink(CACHE/'current')+'\n')
 assert (directory/(prefix+'current-before.txt')).read_bytes()==(directory/(prefix+'current-after.txt')).read_bytes()
 code=invoke(name,['sha256sum','--check','--strict',str(directory/(prefix+'runtime-before.sha256'))])
 if code==0:
  target=directory/(prefix+'runtime-after-check.log')
  with target.open('xb') as f:f.write((ATT/(name+'.stdout')).read_bytes())
 return code
def expanded_plan(name,argv,targets):
 code=invoke(name,['/usr/bin/env','LC_ALL=C','make','--dry-run','--trace','--no-print-directory',*[value for value in argv[1:] if value!='--output-sync=target']])
 text=(ATT/(name+'.stdout')).read_text()
 logical=[];buf=''
 for line in text.splitlines():
  buf+=line
  if buf.endswith('\\'):buf=buf[:-1]+' ';continue
  logical.append(buf);buf=''
 if buf:logical.append(buf)
 current=None;commands=[];by_target={t:[] for t in targets}
 for line in logical:
  marker=re.search(r": (?:update target|target) '([^']+)'",line)
  if marker:current=marker.group(1);continue
  if not line or line.startswith(('#','make[')):continue
  if current is not None:
   row=dict(target=current,command=line);commands.append(row)
   if current in by_target:by_target[current].append(line)
 plan=dict(exit_code=code,requested_targets=targets,requested_count=len(targets),expanded_recipe_counter=dict(collections.Counter(row['command'] for row in commands)),commands=commands,by_target=by_target)
 create_json(ATT/(name+'.expanded-recipes.json'),plan)
 assert code==0,(name,code)
 return plan
def target_reports(plan):
 result={}
 for target,commands in plan['by_target'].items():
  found=[]
  for command in commands:
   try:words=shlex.split(command)
   except ValueError:continue
   for i,word in enumerate(words[:-1]):
    if word=='--output':
     path=Path(words[i+1]);path=path if path.is_absolute() else ROOT/path
     path=path if path.suffix=='.json' else path/'report.json'
     if path.is_relative_to(ROOT/'build') and str(path) not in [r.get('path') for r in found]:
      found.append(dict(path=str(path),observation=record_report(path)))
  result[target]=found
 return result

class CachePrerequisiteFailed(RuntimeError):
 pass

start=time.monotonic()
try:
 assert not sys.flags.optimize and __debug__
 assert identity('/usr/bin/python3.12')['sha256']=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
 assert os.environ['GITHUB_SHA']==COMMIT and os.environ['TMPDIR']==str(D/'tmp')
 assert os.environ['PATH']=='/usr/sbin:/usr/bin:/sbin:/bin' and 'LD_LIBRARY_PATH' not in os.environ and 'LD_PRELOAD' not in os.environ
 assert verify_sources()==OPTIONS.expected_source_files
 summary['pinned_file_count']=verify_tools();summary['disk_before']=disk_state();summary['memory_before']=memory_state()
 assert min(row['free'] for row in summary['disk_before'].values())>1024**3,'less than one GiB free for new output'
 assert identity(WORKFLOW)['sha256']==WORKFLOW_SHA
 ensure_summary=json.loads(BUILD_SUMMARY.read_bytes())
 assert ensure_summary['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' and ensure_summary['exit_code']==0
 assert ensure_summary['source_commit']==COMMIT and ensure_summary['sources_unchanged'] and ensure_summary['pinned_tools_unchanged']
 reference_summary=json.loads(REFERENCE_SUMMARY.read_bytes())
 assert reference_summary['status']=='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS' and reference_summary['source_commit']==COMMIT
 assert reference_summary['source_inputs_unchanged'] is True
 summary['native_build_summary']=identity(BUILD_SUMMARY);summary['reference_summary']=identity(REFERENCE_SUMMARY)
 summary['initial_runtime']=current_runtime();built=json.loads((CACHE/'report.json').read_bytes())
 assert built['schema']=='heptakernel.disk-init-fionbio-runtime-build.v1' and built['status']=='BUILT'
 assert built['native_linked_object_count']==106 and len(built['native_call_binding'])==44
 assert len({row['target_symbol'] for row in built['native_call_binding'].values()})==34
 assert built['runtime_qualified'] is False
 assert identity(CACHE/'report.json',True)==ensure_summary['runtime_report']
 summary['execution_python_binding']=bound_execution_python(ensure_summary,built,BUILD_SUMMARY)
 assert identity(CONFIG)['sha256']=='4abdfd009e75a2b328e4c31fc2e2a8fb954146a5ceb20d885e396ddd0c45afa7'
 args=json.loads(CONFIG.read_bytes())['compiler_arguments'];assert len(args)==30
 producer=dict(zip(args[::2],args[1::2],strict=True))
 var_to_arg=dict(HEPTA_COMPILER='--core-compiler',HEPTA_KERNEL_COMPILER_DIR='--kernel-compiler-dir',
  HEPTA_LINK_VIEWS_COMPILER_DIR='--views-compiler-dir',HEPTA_LINK_SUBVIEWS_COMPILER_DIR='--subviews-compiler-dir',
  HEPTA_LINK_DISJOINT_COMPILER_DIR='--disjoint-compiler-dir',HEPTA_SYSCALL_CAPTURE_COMPILER_DIR='--capture-compiler-dir',
  HEPTA_USER_FRAME_COMPILER_DIR='--user-frame-compiler-dir',HEPTA_IRQ_USER_COMPILER_DIR='--irq-compiler-dir',
  HEPTA_VM_VIEWS_COMPILER_DIR='--vm-views-compiler-dir',HEPTA_USER_VIEWS_COMPILER_DIR='--user-views-compiler-dir',
  HEPTA_ANONCALL_COMPILER_DIR='--anoncall-compiler-dir',HEPTA_BOOTCALL_COMPILER_DIR='--bootcall-compiler-dir',
  HEPTA_TLS_SNAPSHOT_COMPILER='--tls-snapshot-compiler',HEPTA_KERNEL_TLS_COMPILER_REPORT='--kernel-tls-compiler-report',
  HEPTA_TLSCALL_COMPILER_DIR='--tlscall-compiler-dir')
 block=workflow_block('Qualify actual boot memory admission and the standalone disk runtime')
 original_vars=make_variables(block,'run_runtime_make')
 targets=[word for line in block.splitlines() if line.strip().startswith('run_runtime_make ') for word in line.split() if word.startswith('test-')]
 assert len(targets)==len(set(targets))==102 and targets[0]=='test-disk-init-runtime-cache'
 baseline=(ROOT/'.github/workflows/native-ext2-vfs-syscall.yml').read_text()
 anchor='      - name: Qualify actual boot memory admission and the standalone disk runtime\n'
 baseline_block=baseline.split(anchor,1)[1].split('      - name:',1)[0]
 baseline_targets=[word for line in baseline_block.splitlines() if line.strip().startswith('run_runtime_make ') for word in line.split() if word.startswith('test-')]
 assert targets==baseline_targets
 nonblock_mk=ROOT/'tools/disk_init_nonblock_runtime.mk'
 matrix_mk=nonblock_mk.read_text().split('DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS :=',1)[1].split('\n.PHONY:',1)[0]
 mk_targets=[word for word in matrix_mk.split() if word.startswith('test-')]
 assert mk_targets==targets[1:]
 fionbio_mk=ROOT/'tools/disk_init_fionbio_runtime.mk'
 assert identity(fionbio_mk)['git_blob_sha1']=='441989b61024ba739972847262cc55ef6de92352'
 assert 'DISK_INIT_FIONBIO_DEFAULT_MATRIX_TARGETS = $(DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS)' in fionbio_mk.read_text()
 variables=dict(original_vars)
 variables['PYTHON']=summary['execution_python_binding']['invocation']
 for var,arg in var_to_arg.items():assert var in variables;variables[var]=producer[arg]
 variables['QEMU']=QEMU;variables['QEMU_BINARY']=QB
 variables['DISK_INIT_RUNTIME_ENSURER']='tools/ensure_disk_init_fionbio_runtime.py'
 assert set(variables)==set(original_vars)
 assert {key for key in variables if variables[key]!=original_vars[key]}==set(var_to_arg)|{'QEMU','QEMU_BINARY','DISK_INIT_RUNTIME_ENSURER','PYTHON'}
 assert variables['DISK_INIT_RUNTIME_OUTPUT']=='build/disk-init-runtime'
 extra_vars=dict(variables)
 extra_vars.update(DISK_INIT_FIONBIO_RUNTIME_OUTPUT='build/disk-init-runtime',
  DISK_INIT_FIONBIO_STACK_TEST_OUTPUT='build/disk-init-fionbio-runtime106-stack',
  DISK_INIT_FIONBIO_TRANSPORT_TEST_OUTPUT='build/disk-init-fionbio-runtime106-transport',
  DISK_INIT_FIONBIO_GUEST_TEST_OUTPUT='build/disk-init-fionbio-runtime106-guest',
  DISK_INIT_FIONBIO_LINUX_REFERENCE='build/linux-ofd-nonblock-reference105/report.json',
  DISK_INIT_FIONBIO_TEST_JOBS='4')
 summary['requested_runtime_targets']=targets;summary['original_workflow_identity']=identity(WORKFLOW)
 summary['original_make_variables']=original_vars;summary['actual_make_variables']=variables
 summary['actual_extra_make_variables']=extra_vars
 summary['full_source_entrypoint_identities']={str(p.relative_to(ROOT)):identity(p) for p in (
  fionbio_mk,nonblock_mk,ROOT/'tests/test_disk_init_fionbio_runtime.py',
  ROOT/'tests/disk_init_fionbio_runtime_support.py',ROOT/'tools/check_disk_init_fionbio_syscall_exit_stack.py',
  ROOT/'tests/test_disk_init_build_cache.py',ROOT/'tools/ensure_disk_init_fionbio_runtime.py')}
 summary['local_adaptations']=['original successful build and both saved closure worker argv pin the exact Python invocation and binary identity',
  'fresh physical matrix-build82 output with four original Linux reference directories mounted read-only at their original logical paths',
  'original qualified producer paths and QEMU wrapper paths',
  'same immutable106 native cache prepared once before the matrix',
  'four GNU make workers instead of original workflow two',
  'explicit106 ensurer selected by the frozen106 Make entry',
  'all original102 target names retained in their exact original order',
  'additional106 stack,transport,and eight-HIA/eight-same-input-pinned campaign use disjoint outputs',
  'separate finite keep-going commands retain every original failure without asserting105 qualification on106',
  'read-only compiler symlink preserves resolved original compiler/report path identities']
 compiler_alias=BUILD/'ext2-syscall-bootcall-compiler'
 assert not compiler_alias.exists() and not compiler_alias.is_symlink()
 compiler_alias.symlink_to(producer['--bootcall-compiler-dir'],target_is_directory=True)
 assert {key:value for key,value in identity(compiler_alias/'compiler-rebuilt-2',True).items() if key!='git_blob_sha1'}==built['native']['compiler_identities']['bootcall']
 summary['compiler_alias']=dict(path=str(compiler_alias),target=os.readlink(compiler_alias),
  compiler=identity(compiler_alias/'compiler-rebuilt-2',True),report=identity(compiler_alias/'report.json',True),
  original_producer_directory_modified=False)
 def make_argv(goals,extra=False,workers=1):
  selected=extra_vars if extra else variables
  return ['make','--no-print-directory','--output-sync=target','--keep-going','--jobs='+str(workers),*goals,
          *[key+'='+value for key,value in selected.items()]]
 progress()
 cache_argv=make_argv([targets[0]])
 cache_plan=expanded_plan('00-cache-plan',cache_argv,[targets[0]])
 cache_code=invoke('01-original-cache',cache_argv)
 unchanged_runtime()
 if cache_code != 0:
  summary['blocked'].append(dict(stage='original101-and-additional-fionbio',reason='original serial cache prerequisite failed',cache_exit_code=cache_code))
  raise CachePrerequisiteFailed('original serial cache prerequisite failed')
 cache_dir=BUILD/'disk-init-runtime-cache-test'
 if not cache_dir.is_dir():cache_dir.mkdir()
 write_cache_bindings(cache_dir,'ci-')
 matrix_argv=make_argv(targets[1:],workers=4)
 matrix_plan=expanded_plan('02-original101-plan',matrix_argv,targets[1:])
 matrix_code=invoke('03-original101-matrix',matrix_argv)
 unchanged_runtime()
 summary['target_reports']={**target_reports(cache_plan),**target_reports(matrix_plan)}
 finish_cache_bindings(cache_dir,'ci-','04-original102-runtime-hash-check')
 extras=['test-disk-init-fionbio-stack','test-disk-init-fionbio-transport','test-disk-init-fionbio-runtime']
 extras_argv=make_argv(extras,extra=True,workers=3)
 extra_plan=expanded_plan('05-fionbio-extra-plan',extras_argv,extras)
 extras_code=invoke('06-fionbio-stack-transport-eight-hia-eight-pinned',extras_argv)
 unchanged_runtime()
 summary['additional_target_reports']=target_reports(extra_plan)
 guest_report=BUILD/'disk-init-fionbio-runtime106-guest/report.json'
 guest_observation=record_report(guest_report)
 saved_code=None
 if guest_observation.get('status')=='PASS' and guest_observation.get('fionbio_guest_qualified') is True and guest_observation.get('guest_boots')==8:
  saved_code=invoke('07-fionbio-eight-case-saved-readback',make_argv(['verify-disk-init-fionbio-runtime'],extra=True))
 else:
  summary['blocked'].append(dict(stage='07-fionbio-eight-case-saved-readback',reason='actual eight-case106 campaign did not save a qualified PASS report',report=guest_observation));progress()
 unchanged_runtime()
 provider_report=built['native']['usercopy_providers_report']['path']
 pio_code=invoke('08-original-pio-providers',[sys.executable,'-B',str(ROOT/'tests/test_disk_init_pio_providers.py'),
  '--provider-report',provider_report,'--output',str(BUILD/'disk-init-pio-providers-host')])
 summary['original102_execution_prerequisites']=dict(cache_exit_code=cache_code,remaining101_exit_code=matrix_code,pio_provider_exit_code=pio_code)
 summary['fionbio_execution_prerequisites']=dict(additional_make_exit_code=extras_code,saved_readback_exit_code=saved_code)
 summary['original105_qualification_checkers_executed']=False
 summary['original105_qualification_fields_claimed']=False
 summary['final_runtime']=unchanged_runtime()
 summary['sources_unchanged']=verify_sources()==OPTIONS.expected_source_files;summary['pinned_tools_unchanged']=verify_tools()==summary['pinned_file_count']
 summary['final_reports']={name:record_report(BUILD/name/'report.json') for name in (
  'disk-init-runtime-cache-test','disk-init-pio-providers-host',
  'disk-init-fionbio-runtime106-stack','disk-init-fionbio-runtime106-transport','disk-init-fionbio-runtime106-guest')}
 all_commands_pass=all(row['exit_code']==0 for row in summary['commands'])
 reports=summary['final_reports']
 summary['original102_make_passed']=cache_code==matrix_code==0
 summary['fionbio_eight_case_campaign_passed']=extras_code==saved_code==0 and reports['disk-init-fionbio-runtime106-guest'].get('status')=='PASS'
 summary['status']='NATIVE106_ORIGINAL102_AND_FIONBIO_GATES_PASS' if all_commands_pass and not summary['blocked'] and summary['original102_make_passed'] and summary['fionbio_eight_case_campaign_passed'] else 'GATES_FAILED'
except CachePrerequisiteFailed as error:
 summary['status']='GATES_BLOCKED';summary['error']=repr(error)
 summary['final_runtime']=unchanged_runtime()
 summary['sources_unchanged']=verify_sources()==OPTIONS.expected_source_files;summary['pinned_tools_unchanged']=verify_tools()==summary['pinned_file_count']
except BaseException as error:
 summary['status']='RUNNER_ERROR';summary['error']=repr(error);traceback.print_exc()
finally:
 summary['duration_seconds']=time.monotonic()-start
 summary['disk_after']=disk_state();summary['memory_after']=memory_state()
 create_json(ATT/'summary.json',summary);progress()
 print(json.dumps({key:summary[key] for key in ('status','error','duration_seconds','blocked','final_reports') if key in summary},sort_keys=True),flush=True)
sys.exit(0 if summary['status']=='NATIVE106_ORIGINAL102_AND_FIONBIO_GATES_PASS' else 1)

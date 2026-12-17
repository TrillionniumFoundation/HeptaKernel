import collections,hashlib,json,os,re,shlex,shutil,subprocess,sys,time,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/native105-4b95e1d0c83c')
ROOT=D/'source';EV=D/'evidence';ATT=EV/'complete-gates01';BUILD=ROOT/'build';CACHE=BUILD/'disk-init-runtime'
MATRIX_BACKING=Path('/home/qian-qi/heptakernel-284970-build/native105-4b95e1d0c83c-build')
COMMIT='4b95e1d0c83c5f56b354b31bd09b1ad672deb6be'
TREE='c3bde9c323ab2c87b9bbf4d980902272f0940333'
QEMU='/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu'
QB='/home/qian-qi/heptakernel-284970-build/qemu/runtime/usr/bin/qemu-system-x86_64'
CONFIG=Path('/home/qian-qi/heptakernel-284970-build/runtime103-default-compiler-inputs.json')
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
 assert frozen['staged_file_count']==len(frozen['all_files'])==2994
 for name,row in frozen['all_files'].items():
  path=ROOT/name;assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink(),name
  actual=identity(path)
  assert all(actual[key]==row[key] for key in ('bytes','sha256','git_blob_sha1')),name
  assert ('100755' if path.stat().st_mode&0o111 else '100644')==row['mode'],name
 return len(frozen['all_files'])
def verify_tools():
 rows=json.loads((EV/'stage-init-report.json').read_bytes())['tools']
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
summary=dict(schema='heptakernel.native105-original102-and-additional-execution.v1',status='RUNNING',
 source_commit=COMMIT,source_tree=TREE,source_kind='exact-Git-API-bound-native-subset',full_git_checkout=False,
 full_linux_acceptance='HOLD',full_hia_rewrite_complete=False,original8d_status_unchanged='ENSURE_FAILED',
 commands=[],blocked=[],runtime_qualified_report_field_modified=False,original_producer_reports_modified=False,
 original_test_source_modified=False,source_freeze=frozen_identity,make_workers=4,original_test_internal_timeouts_unchanged=True,
 finite_job_timeout_seconds=43200,source_freeze_file_count=2994)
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
 for key in ('guest_boots','actual_syscalls','completed_returns','host_transport_calls','candidate_default105_qualified','nonblock_guest_qualified','nonblock_dupfd_guest_qualified','runtime_target_count'):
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
 code=invoke(name,['make','--dry-run','--trace','--no-print-directory',*argv[1:]])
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

start=time.monotonic()
try:
 assert not sys.flags.optimize and __debug__
 assert identity('/usr/bin/python3.12')['sha256']=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
 assert os.environ['GITHUB_SHA']==COMMIT and os.environ['TMPDIR']==str(D/'tmp')
 assert os.environ['PATH']=='/usr/sbin:/usr/bin:/sbin:/bin' and 'LD_LIBRARY_PATH' not in os.environ and 'LD_PRELOAD' not in os.environ
 assert verify_sources()==2994
 summary['pinned_file_count']=verify_tools();summary['disk_before']=disk_state();summary['memory_before']=memory_state()
 assert min(row['free'] for row in summary['disk_before'].values())>1024**3,'less than one GiB free for new output'
 assert identity(WORKFLOW)['sha256']==WORKFLOW_SHA
 ensure_summary=json.loads((EV/'build01/summary.json').read_bytes())
 assert ensure_summary['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' and ensure_summary['exit_code']==0
 assert ensure_summary['source_commit']==COMMIT and ensure_summary['sources_unchanged'] and ensure_summary['pinned_tools_unchanged']
 reference_summary=json.loads((EV/'reference01/summary.json').read_bytes())
 assert reference_summary['status']=='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS' and reference_summary['source_commit']==COMMIT
 summary['native_build_summary']=identity(EV/'build01/summary.json');summary['reference_summary']=identity(EV/'reference01/summary.json')
 summary['initial_runtime']=current_runtime();built=json.loads((CACHE/'report.json').read_bytes())
 assert built['schema']=='heptakernel.disk-init-nonblock-runtime-build.v1' and built['status']=='BUILT'
 assert built['native_linked_object_count']==105 and len(built['native_call_binding'])==43
 assert built['runtime_qualified'] is False
 assert identity(CACHE/'report.json',True)==ensure_summary['runtime_report']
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
 extra_block=workflow_block('Observe the NONBLOCK105 candidate and exact same histories on pinned Linux')
 original_vars=make_variables(block,'run_runtime_make');extra_original_vars=make_variables(extra_block,'run_nonblock_make')
 targets=[word for line in block.splitlines() if line.strip().startswith('run_runtime_make ') for word in line.split() if word.startswith('test-')]
 assert len(targets)==len(set(targets))==102 and targets[0]=='test-disk-init-runtime-cache'
 baseline=(ROOT/'.github/workflows/native-ext2-vfs-syscall.yml').read_text()
 anchor='      - name: Qualify actual boot memory admission and the standalone disk runtime\n'
 baseline_block=baseline.split(anchor,1)[1].split('      - name:',1)[0]
 baseline_targets=[word for line in baseline_block.splitlines() if line.strip().startswith('run_runtime_make ') for word in line.split() if word.startswith('test-')]
 assert targets==baseline_targets
 matrix_mk=(ROOT/'tools/disk_init_nonblock_runtime.mk').read_text().split('DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS :=',1)[1].split('\n.PHONY:',1)[0]
 mk_targets=[word for word in matrix_mk.split() if word.startswith('test-')]
 assert mk_targets==targets[1:]
 def mapped_vars(original):
  result=dict(original)
  for var,arg in var_to_arg.items():assert var in result;result[var]=producer[arg]
  result['QEMU']=QEMU;result['QEMU_BINARY']=QB
  assert set(result)==set(original)
  assert set(k for k in result if result[k]!=original[k])==set(var_to_arg)|{'QEMU','QEMU_BINARY'}
  return result
 variables=mapped_vars(original_vars);extra_vars=mapped_vars(extra_original_vars)
 assert variables['DISK_INIT_RUNTIME_ENSURER']=='tools/ensure_disk_init_nonblock_runtime.py'
 assert variables['DISK_INIT_RUNTIME_OUTPUT']==extra_vars['DISK_INIT_NONBLOCK_RUNTIME_OUTPUT']=='build/disk-init-runtime'
 assert extra_vars['DISK_INIT_NONBLOCK_LINUX_REFERENCE']=='build/linux-ofd-nonblock-reference105/report.json'
 summary['requested_runtime_targets']=targets;summary['original_workflow_identity']=identity(WORKFLOW)
 summary['original_make_variables']=original_vars;summary['actual_make_variables']=variables
 summary['original_extra_make_variables']=extra_original_vars;summary['actual_extra_make_variables']=extra_vars
 summary['local_adaptations']=['original qualified producer paths and QEMU wrapper paths',
  'same immutable native cache prepared once before the matrix','four GNU make workers instead of workflow two',
  'additional NONBLOCK gates run after serial cache gate and before the remaining101 goals',
  'pinned Linux cache copied byte-for-byte and validated through unchanged original validator',
  'read-only compiler symlink preserves resolved original compiler/report path identities',
  'keep going across independent command failures; original checker preconditions require every upstream command success; original tests and checkers unchanged']
 compiler_alias=BUILD/'ext2-syscall-bootcall-compiler';assert not compiler_alias.exists() and not compiler_alias.is_symlink()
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
 cache_dir=BUILD/'disk-init-runtime-cache-test'
 if not cache_dir.is_dir():cache_dir.mkdir()
 write_cache_bindings(cache_dir,'ci-')
 extra_dir=BUILD/'nonblock-runtime-ci';write_cache_bindings(extra_dir,'')
 extras_argv=make_argv(['test-disk-init-nonblock-qualification'],extra=True,workers=3)
 extra_plan=expanded_plan('02-extra-plan',extras_argv,['test-disk-init-nonblock-binding','test-disk-init-nonblock-transport','test-disk-init-nonblock-runtime'])
 extras_code=invoke('03-additional-223-140-four-guests',extras_argv)
 unchanged_runtime()
 guest_report=BUILD/'disk-init-nonblock-runtime105-guest/report.json'
 guest_observation=record_report(guest_report)
 if guest_observation.get('status')=='PASS':
  invoke('04-exact-four-pinned',[sys.executable,'-I','-S','-B',str(ROOT/'tests/test_disk_init_nonblock_pinned_history.py'),
   '--guest-report',str(guest_report),'--qemu',QEMU,'--qemu-binary',QB,'--output',str(BUILD/'disk-init-nonblock-runtime105-pinned-history')])
 else:
  summary['blocked'].append(dict(stage='04-exact-four-pinned',reason='original four-HIA-guest report is not PASS',report=guest_observation));progress()
 unchanged_runtime()
 invoke('05-dupfd-two-hia-two-pinned',[sys.executable,'-I','-S','-B',str(ROOT/'tests/test_disk_init_nonblock_dupfd_runtime.py'),
  '--runtime-report',str(CACHE/'report.json'),'--linux-reference',str(BUILD/'linux-ofd-nonblock-reference105/report.json'),
  '--qemu',QEMU,'--qemu-binary',QB,'--output',str(BUILD/'disk-init-nonblock-runtime105-dupfd')])
 unchanged_runtime()
 finish_cache_bindings(extra_dir,'','06-additional-runtime-hash-check')
 matrix_argv=make_argv(targets[1:],workers=4)
 matrix_plan=expanded_plan('07-original101-plan',matrix_argv,targets[1:])
 matrix_code=invoke('08-original101-matrix',matrix_argv)
 unchanged_runtime()
 summary['target_reports']={**target_reports(cache_plan),**target_reports(matrix_plan)}
 summary['additional_target_reports']=target_reports(extra_plan)
 finish_cache_bindings(cache_dir,'ci-','09-original102-runtime-hash-check')
 assert (cache_dir/'ci-current-before.txt').read_bytes()==(extra_dir/'current-after.txt').read_bytes()
 cross_code=invoke('10-original102-and-additional-runtime-hash-check',['sha256sum','--check','--strict',str(cache_dir/'ci-runtime-before.sha256')])
 if cross_code==0:
  with (extra_dir/'original102-and-additional-runtime-check.log').open('xb') as f:f.write((ATT/'10-original102-and-additional-runtime-hash-check.stdout').read_bytes())
 provider_report=built['native']['usercopy_providers_report']['path']
 pio_code=invoke('11-original-pio-providers',[sys.executable,'-B',str(ROOT/'tests/test_disk_init_pio_providers.py'),
  '--provider-report',provider_report,'--output',str(BUILD/'disk-init-pio-providers-host')])
 summary['original102_execution_prerequisites']=dict(cache_exit_code=cache_code,remaining101_exit_code=matrix_code,pio_provider_exit_code=pio_code)
 default_code=None
 if cache_code==matrix_code==pio_code==0:
  default_code=invoke('12-original-default-receipts',[sys.executable,'-I','-S','-B',str(ROOT/'tools/check_disk_init_nonblock_default_receipts.py')])
 else:
  summary['blocked'].append(dict(stage='12-original-default-receipts',reason='original workflow requires cache,101-goal make,and PIO provider commands all exit0',actual=summary['original102_execution_prerequisites']));progress()
 if default_code==0 and not summary['blocked'] and all(row['exit_code']==0 for row in summary['commands']):
  invoke('13-original-full-qualification',[sys.executable,'-I','-S','-B',str(ROOT/'tools/check_disk_init_nonblock_full_qualification.py')])
 else:
  summary['blocked'].append(dict(stage='13-original-full-qualification',reason='all original102 and additional original gate commands must pass before the final qualification checker',default_receipt_exit_code=default_code,failed_commands=[row['name'] for row in summary['commands'] if row['exit_code']!=0]));progress()
 summary['final_runtime']=unchanged_runtime()
 summary['sources_unchanged']=verify_sources()==2994;summary['pinned_tools_unchanged']=verify_tools()==summary['pinned_file_count']
 summary['final_reports']={name:record_report(BUILD/name/'report.json') for name in (
  'disk-init-coordination-summary','nonblock-default105-qualification','disk-init-nonblock-runtime105-binding',
  'disk-init-nonblock-runtime105-transport','disk-init-nonblock-runtime105-guest',
  'disk-init-nonblock-runtime105-pinned-history','disk-init-nonblock-runtime105-dupfd')}
 all_commands_pass=all(row['exit_code']==0 for row in summary['commands'])
 final=summary['final_reports']['nonblock-default105-qualification']
 summary['status']='NATIVE105_COMPLETE_DEFAULT_QUALIFICATION_PASS' if all_commands_pass and not summary['blocked'] and final.get('status')=='PASS' and final.get('candidate_default105_qualified') is True else 'GATES_FAILED'
except BaseException as error:
 summary['status']='RUNNER_ERROR';summary['error']=repr(error);traceback.print_exc()
finally:
 summary['duration_seconds']=time.monotonic()-start
 summary['disk_after']=disk_state();summary['memory_after']=memory_state()
 create_json(ATT/'summary.json',summary);progress()
 print(json.dumps({key:summary[key] for key in ('status','error','duration_seconds','blocked','final_reports') if key in summary},sort_keys=True),flush=True)
sys.exit(0 if summary['status']=='NATIVE105_COMPLETE_DEFAULT_QUALIFICATION_PASS' else 1)

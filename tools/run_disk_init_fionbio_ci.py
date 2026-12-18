#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute complete106 CI phases; preserve all original targets and receipts."""
from __future__ import annotations
import argparse, collections, hashlib, importlib.util, json, os, re, shlex, shutil
import subprocess, sys, time, traceback
from pathlib import Path

BASELINE='.github/workflows/native-hia-nonblock-default-matrix.yml'
BASELINE_BLOB='097f6641004a1118f7b5fda4f977882517a6a463'
FREEZER_BLOB='e284108774d6870c5ee4a96ed698fdb22cc5119c'
MATRIX_SCHEMA='heptakernel.native106-original102-and-fionbio-execution.v1'
MATRIX_PASS='NATIVE106_ORIGINAL102_AND_FIONBIO_GATES_PASS'
PRODUCERS=dict(HEPTA_COMPILER='--core-compiler',HEPTA_KERNEL_COMPILER_DIR='--kernel-compiler-dir',
 HEPTA_LINK_VIEWS_COMPILER_DIR='--views-compiler-dir',HEPTA_LINK_SUBVIEWS_COMPILER_DIR='--subviews-compiler-dir',
 HEPTA_LINK_DISJOINT_COMPILER_DIR='--disjoint-compiler-dir',HEPTA_SYSCALL_CAPTURE_COMPILER_DIR='--capture-compiler-dir',
 HEPTA_USER_FRAME_COMPILER_DIR='--user-frame-compiler-dir',HEPTA_IRQ_USER_COMPILER_DIR='--irq-compiler-dir',
 HEPTA_VM_VIEWS_COMPILER_DIR='--vm-views-compiler-dir',HEPTA_USER_VIEWS_COMPILER_DIR='--user-views-compiler-dir',
 HEPTA_ANONCALL_COMPILER_DIR='--anoncall-compiler-dir',HEPTA_BOOTCALL_COMPILER_DIR='--bootcall-compiler-dir',
 HEPTA_TLS_SNAPSHOT_COMPILER='--tls-snapshot-compiler',HEPTA_KERNEL_TLS_COMPILER_REPORT='--kernel-tls-compiler-report',
 HEPTA_TLSCALL_COMPILER_DIR='--tlscall-compiler-dir')

def identity(path,resolve=False):
 path=Path(path);path=path.resolve() if resolve else path;raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def create_json(path,value):
 with Path(path).open('x') as stream:json.dump(value,stream,indent=2,sort_keys=True);stream.write('\n')

def create_text(path,value):
 with Path(path).open('x') as stream:stream.write(value)

def workflow_block(text,name):
 anchor='      - name: '+name+'\n';assert text.count(anchor)==1
 return text.split(anchor,1)[1].split('      - name:',1)[0]

def make_variables(block,function):
 source=block.split(function+'() {',1)[1].split('\n          }',1)[0];result={}
 for line in source.splitlines():
  line=line.strip()
  if line.endswith('\\'):line=line[:-1].rstrip()
  match=re.fullmatch(r'([A-Z][A-Z0-9_]*)=(.*)',line)
  if match:
   words=shlex.split(match.group(2));assert len(words)==1 and match.group(1) not in result
   result[match.group(1)]=words[0]
 assert result['PYTHON']=='python3';return result

def targets_in(block):
 return [word for line in block.splitlines() if line.strip().startswith('run_runtime_make ')
         for word in line.split() if word.startswith('test-')]

def expanded_recipes(text,targets,code):
 logical=[];buf=''
 for line in text.splitlines():
  buf+=line
  if buf.endswith('\\'):buf=buf[:-1]+' ';continue
  logical.append(buf);buf=''
 if buf:logical.append(buf)
 current=None;commands=[];by_target={target:[] for target in targets}
 for line in logical:
  marker=re.search(r": (?:update target|target) '([^']+)'",line)
  if marker:current=marker.group(1);continue
  if not line or line.startswith(('#','make[')):continue
  if current is not None:
   commands.append(dict(target=current,command=line))
   if current in by_target:by_target[current].append(line)
 return dict(exit_code=code,requested_targets=targets,requested_count=len(targets),
  expanded_recipe_counter=dict(collections.Counter(row['command'] for row in commands)),commands=commands,by_target=by_target)

class Blocked(RuntimeError):pass

class Campaign:
 def __init__(self,args):
  self.args=args;self.root=args.repository.resolve();self.commit=args.source_commit
  self.output=args.output.resolve();self.output.mkdir(parents=True,exist_ok=True)
  self.directory=self.output/args.phase;self.directory.mkdir()
  self.build=self.root/'build';self.cache=self.build/'disk-init-runtime'
  self.freeze_path=args.source_freeze.resolve();self.freeze_identity=identity(self.freeze_path)
  self.freeze=json.loads(self.freeze_path.read_bytes());self.start=time.monotonic()
  self.tmp=self.output/'tmp';self.tmp.mkdir(exist_ok=True)
  self.env={**os.environ,'TMPDIR':str(self.tmp)}
  self.summary=dict(schema='heptakernel.fionbio106-ci-phase.v1',phase=args.phase,status='RUNNING',
   execution_environment='github-actions',source_commit=self.commit,source_tree=self.freeze['source_tree'],
   source_kind=self.freeze['source_kind'],full_git_checkout=False,git_metadata_verified=True,
   source_freeze=self.freeze_identity,source_freeze_file_count=self.freeze['staged_file_count'],
   commands=[],blocked=[],original_test_source_modified=False,runtime_qualified_report_field_modified=False,
   original_producer_reports_modified=False,original_test_internal_timeouts_unchanged=True,
   make_workers=args.workers,private_temporary_directory=str(self.tmp),
   full_linux_acceptance='HOLD',full_hia_rewrite_complete=False)

 def progress(self):
  tmp=self.directory/'progress.json.tmp';tmp.write_text(json.dumps(self.summary,indent=2,sort_keys=True)+'\n')
  os.replace(tmp,self.directory/'progress.json')

 def invoke(self,name,argv):
  row=dict(name=name,argv=list(map(str,argv)),cwd=str(self.root),started_unix_ns=time.time_ns())
  create_json(self.directory/(name+'.command.json'),row)
  self.summary['active_command']=name;self.progress();started=time.monotonic()
  print(json.dumps(dict(phase=self.args.phase,command=name,argv=row['argv']),sort_keys=True),flush=True)
  with (self.directory/(name+'.stdout')).open('xb') as out,(self.directory/(name+'.stderr')).open('xb') as err:
   try:code=subprocess.run(row['argv'],cwd=self.root,env=self.env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,check=False).returncode
   except OSError as error:err.write((repr(error)+'\n').encode());code=127
  row.update(exit_code=code,duration_seconds=time.monotonic()-started,finished_unix_ns=time.time_ns(),
   stdout=identity(self.directory/(name+'.stdout')),stderr=identity(self.directory/(name+'.stderr')))
  create_json(self.directory/(name+'.status.json'),row);self.summary['commands'].append(row)
  self.summary.pop('active_command',None);self.progress()
  print(json.dumps(dict(command=name,exit_code=code,duration_seconds=row['duration_seconds'])),flush=True)
  return code

 def required(self,name,argv):
  code=self.invoke(name,argv)
  if code:self.summary['blocked'].append(dict(stage=name,exit_code=code));raise Blocked((name,code))
  return code

 def python(self,path,*args,isolated=True):
  return [sys.executable,*(['-I','-S'] if isolated else []),'-B',str(self.root/path),*map(str,args)]

 def verify_sources(self):
  assert identity(self.freeze_path)==self.freeze_identity
  frozen=self.freeze;assert frozen['schema']=='heptakernel.exact-native-source-freeze.v1'
  assert frozen['source_commit']==self.commit and frozen['source_root']==str(self.root) and not frozen['problems']
  assert frozen['source_kind']=='exact-Git-checkout-source-subset'
  assert frozen['full_git_checkout'] is False and frozen['git_metadata_verified'] is True and frozen['git_source_manifest'] is None
  assert frozen['staged_file_count']==len(frozen['all_files'])>0 and os.environ['GITHUB_SHA']==self.commit
  assert subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD']).decode().strip()==self.commit
  assert subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD^{tree}']).decode().strip()==frozen['source_tree']
  assert identity(self.root/'tools/freeze_disk_init_fionbio_source.py')['git_blob_sha1']==FREEZER_BLOB
  for name,old in frozen['all_files'].items():
   relative=Path(name);assert not relative.is_absolute() and '..' not in relative.parts
   path=self.root/relative;assert path.resolve()==path and path.is_file() and not path.is_symlink()
   actual=identity(path);assert all(actual[key]==old[key] for key in ('bytes','sha256','git_blob_sha1')),name
   assert ('100755' if path.stat().st_mode&0o111 else '100644')==old['mode'] and old['absolute_path']==str(path),name
  return len(frozen['all_files'])

 def contract(self):
  path=self.root/BASELINE;assert identity(path)['git_blob_sha1']==BASELINE_BLOB
  name='Qualify actual boot memory admission and the standalone disk runtime'
  block=workflow_block(path.read_text(),name);original=make_variables(block,'run_runtime_make');targets=targets_in(block)
  assert len(targets)==len(set(targets))==102 and targets[0]=='test-disk-init-runtime-cache'
  assert targets_in(workflow_block((self.root/'.github/workflows/native-ext2-vfs-syscall.yml').read_text(),name))==targets
  mk=(self.root/'tools/disk_init_nonblock_runtime.mk').read_text().split('DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS :=',1)[1].split('\n.PHONY:',1)[0]
  assert [word for word in mk.split() if word.startswith('test-')]==targets[1:]
  assert 'DISK_INIT_FIONBIO_DEFAULT_MATRIX_TARGETS = $(DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS)' in (self.root/'tools/disk_init_fionbio_runtime.mk').read_text()
  assert len(PRODUCERS)==15 and set(PRODUCERS)<=set(original)
  self.variables=dict(original,QEMU=self.args.qemu,QEMU_BINARY=self.args.qemu_binary,
   DISK_INIT_RUNTIME_ENSURER='tools/ensure_disk_init_fionbio_runtime.py');self.targets=targets
  assert self.variables['DISK_INIT_RUNTIME_OUTPUT']=='build/disk-init-runtime'
  self.extra=dict(self.variables,DISK_INIT_FIONBIO_RUNTIME_OUTPUT='build/disk-init-runtime',
   DISK_INIT_FIONBIO_STACK_TEST_OUTPUT='build/disk-init-fionbio-runtime106-stack',
   DISK_INIT_FIONBIO_TRANSPORT_TEST_OUTPUT='build/disk-init-fionbio-runtime106-transport',
   DISK_INIT_FIONBIO_GUEST_TEST_OUTPUT='build/disk-init-fionbio-runtime106-guest',
   DISK_INIT_FIONBIO_LINUX_REFERENCE='build/linux-ofd-nonblock-reference105/report.json',DISK_INIT_FIONBIO_TEST_JOBS=str(self.args.workers))
  assert identity(self.args.qemu_binary,True)['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
  self.summary.update(requested_runtime_targets=targets,original_workflow_identity=identity(path),
   original_make_variables=original,actual_make_variables=self.variables,actual_extra_make_variables=self.extra,
   original15_producer_arguments_unchanged=True)

 def make_argv(self,goals,extra=False,workers=1):
  selected=self.extra if extra else self.variables
  return ['make','--no-print-directory','--output-sync=target','--keep-going','--jobs='+str(workers),*goals,
          *[key+'='+value for key,value in selected.items()]]

 def current_runtime(self):
  names=('report.json','kernel-multiboot.elf','kernel.elf')
  return dict(current=os.readlink(self.cache/'current'),symlinks={n:os.readlink(self.cache/n) for n in names},
   files={n:identity(self.cache/n,True) for n in names},revisions=sorted(p.name for p in (self.cache/'revisions').iterdir()))

 def unchanged_runtime(self):
  actual=self.current_runtime();assert actual==self.summary['initial_runtime'];return actual

 def prior(self,phase,status):
  path=self.output/phase/'summary.json';value=json.loads(path.read_bytes())
  assert value['phase']==phase and value['status']==status and value['source_commit']==self.commit
  assert value['source_tree']==self.freeze['source_tree'] and value['source_freeze']==self.freeze_identity
  assert value['sources_unchanged'] is True
  return path,value

 def verify_tools(self,records):
  for path,row in records.items():assert identity(path)==row
  return len(records)

 def require_runtime(self):
  path,build=self.prior('build','BUILT_AND_INDEPENDENTLY_VERIFIED')
  assert build['exit_code']==0 and build['pinned_tools_unchanged'] is True
  runtime=self.current_runtime();assert runtime==build['runtime']
  report=json.loads((self.cache/'report.json').read_bytes())
  assert report['schema']=='heptakernel.disk-init-fionbio-runtime-build.v1' and report['status']=='BUILT'
  assert report['native_linked_object_count']==report['native']['linked_object_count']==106 and report['runtime_qualified'] is False
  assert len(report['native_call_binding'])==44 and len({r['target_symbol'] for r in report['native_call_binding'].values()})==34
  self.pinned_tools=build['pinned_tools']
  self.summary.update(native_build_summary=identity(path),initial_runtime=runtime,pinned_file_count=self.verify_tools(self.pinned_tools))
  return report

 def require_reference(self):
  path,report=self.prior('reference','FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS')
  assert report['source_inputs_unchanged'] is True
  for key in ('linux_reference','cloexec_reference','consumer_layout'):assert identity(report[key]['path'])==report[key]
  self.summary['reference_summary']=identity(path);return report

 def report(self,path):
  path=Path(path)
  if not path.is_file():return dict(path=str(path),status='NOT_PRODUCED')
  try:value=json.loads(path.read_bytes())
  except (ValueError,OSError) as error:return dict(identity=identity(path),status='UNREADABLE_JSON',error=repr(error))
  result=dict(identity=identity(path),status=value.get('status'),schema=value.get('schema'))
  for key in ('error','guest_boots','actual_syscalls','completed_returns','host_transport_calls','fionbio_guest_qualified',
              'pinned_linux_boots','same_input_pinned_histories','actual_hia_syscalls','runtime_target_count'):
   if key in value:result[key]=value[key]
  return result

 def phase_build(self):
  assert not self.cache.exists() and not self.cache.is_symlink(),'fresh CI requires a new runtime cache'
  arguments=[value for key,flag in PRODUCERS.items() for value in (flag,self.variables[key])]
  assert len(arguments)==30;self.summary['compiler_arguments']=arguments
  code=self.invoke('00-fresh-ensure',self.python('tools/ensure_disk_init_fionbio_runtime.py',
                   *arguments,'--output',self.cache,isolated=False))
  self.summary['exit_code']=code
  if code:raise Blocked(('fresh ensure',code))
  runtime=self.current_runtime();report=json.loads((self.cache/'report.json').read_bytes())
  assert report['schema']=='heptakernel.disk-init-fionbio-runtime-build.v1' and report['status']=='BUILT'
  assert report['native_linked_object_count']==report['native']['linked_object_count']==106
  assert len(report['native_call_binding'])==44 and len({r['target_symbol'] for r in report['native_call_binding'].values()})==34
  assert report['runtime_qualified'] is False
  revision=(self.cache/'current').resolve().parent
  assert revision.is_relative_to(self.cache.resolve()/'revisions')
  assert json.loads((revision/'build.status.json').read_bytes())['exit_code']==0
  assert json.loads((revision/'verify.status.json').read_bytes())['exit_code']==0
  records={}
  for mapping in (report['tools'],report['native']['tools'],report['native']['compiler_identities']):
   for row in mapping.values():
    if isinstance(row,dict) and {'path','bytes','sha256'}<=set(row):
     path=Path(row['path']).resolve();actual=identity(path)
     assert all(actual[key]==row[key] for key in ('bytes','sha256'))
     assert str(path) not in records or records[str(path)]==actual
     records[str(path)]=actual
  assert len(records)>=15
  self.summary.update(runtime=runtime,runtime_report=identity(self.cache/'report.json',True),
   pinned_tools=records,pinned_file_count=len(records),pinned_tools_unchanged=self.verify_tools(records)==len(records),
   native_linked_object_count=106,runtime_call_sites=44,runtime_unique_targets=34,
   original_inner_command_timeout_seconds=7200,
   original_build_attempt={name:identity(revision/name) for name in (
    'request.json','build.command.json','build.status.json','build.stdout','build.stderr',
    'verify.command.json','verify.status.json','verify.stdout','verify.stderr')},
   status='BUILT_AND_INDEPENDENTLY_VERIFIED')

 def phase_reference(self):
  self.require_runtime();kernel=self.build/'nonblock-pinned-linux'
  self.required('00-prepare-pinned-kernel',self.python('tools/prepare_linux_shmem_reference.py','--output',kernel,isolated=False))
  spec=importlib.util.spec_from_file_location('fionbio_ci_pinned_linux',self.root/'tools/build_linux_shmem_reference.py')
  reference=importlib.util.module_from_spec(spec);assert spec.loader is not None
  sys.path.insert(0,str(self.root/'tools'))
  try:
   spec.loader.exec_module(reference);before=reference.validate_reference(kernel)
   assert before['retained_build_artifacts_reread']==15;lock=json.loads(reference.LOCK.read_bytes());copies=[]
   for original,target,key in (('arch/x86/boot/bzImage','bzImage','bzImage_sha256'),('.config','config','configuration_sha256')):
    source,destination=kernel/original,kernel/target;raw=source.read_bytes();digest=hashlib.sha256(raw).hexdigest()
    assert digest==lock[key]==before[key] and not destination.exists() and not destination.is_symlink()
    with destination.open('xb') as stream:stream.write(raw)
    assert destination.read_bytes()==raw
    copies.append(dict(source=str(source),consumer_path=str(destination),bytes=len(raw),sha256=digest))
   assert reference.validate_reference(kernel)==before
  finally:sys.path.pop(0)
  create_json(kernel/'consumer-layout.json',dict(schema='heptakernel.nonblock-reference-layout.v1',
   status='COPIED_AND_REVERIFIED',original_reference=before,byte_identical_consumer_paths=copies,
   original_artifacts_modified=False,new_kernel_builds=0,guest_executions=0,runtime_qualified=False))
  output=self.build/'linux-ofd-nonblock-reference105'
  self.required('01-original604-reference',self.python('tests/linux_ofd_nonblock_reference.py',
   '--repository',self.root,'--kernel-build',kernel,'--qemu',self.args.qemu,
   '--qemu-binary',self.args.qemu_binary,'--output',output,isolated=False))
  self.required('02-original604-saved-readback',self.python('tests/linux_ofd_nonblock_reference.py',
   '--verify-report',output/'report.json',isolated=False))
  cloexec=self.build/'linux-owned-cloexec-reference/report.json'
  self.required('03-original-cloexec-saved-readback',self.python('tests/linux_owned_cloexec_reference.py',
   '--verify-report',cloexec,isolated=False))
  selected=json.loads((output/'report.json').read_bytes())
  assert selected['status']=='PASS' and selected['cases']==604 and selected['tested_calls_per_execution']==1208
  assert json.loads(cloexec.read_bytes())['status']=='PASS'
  self.summary.update(status='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS',linux_reference=identity(output/'report.json'),
   cloexec_reference=identity(cloexec),consumer_layout=identity(kernel/'consumer-layout.json'),source_inputs_unchanged=True,
   final_runtime=self.unchanged_runtime(),pinned_tools_unchanged=self.verify_tools(self.pinned_tools)==len(self.pinned_tools))

 def phase_matrix(self):
  self.summary['schema']=MATRIX_SCHEMA;built=self.require_runtime();self.require_reference()
  self.summary['full_source_entrypoint_identities']={name:identity(self.root/name) for name in (
   'tools/disk_init_fionbio_runtime.mk','tools/disk_init_nonblock_runtime.mk','tests/test_disk_init_fionbio_runtime.py',
   'tests/disk_init_fionbio_runtime_support.py','tools/check_disk_init_fionbio_syscall_exit_stack.py',
   'tests/test_disk_init_build_cache.py','tools/ensure_disk_init_fionbio_runtime.py')}
  self.summary['local_adaptations']=['explicit106 ensurer; all15 originalCI producer arguments unchanged',
   'one106 immutable native cache built and independently verified before the original102 targets',
   'originalCI two make workers by default; unchanged original internal timeouts',
   'additional106 stack/transport/eightHIA/eightpinned use disjoint outputs',
   'no original105 qualification checker or qualification claim on106']
  compiler=self.build/'ext2-syscall-bootcall-compiler/compiler-rebuilt-2';old=built['native']['compiler_identities']['bootcall']
  assert all(identity(compiler,True)[key]==old[key] for key in ('path','bytes','sha256'))
  self.summary['original_ci_bootcall_compiler']=identity(compiler,True)
  argv=self.make_argv([self.targets[0]]);cache_plan=self.plan('00-cache-plan',argv,[self.targets[0]])
  cache_code=self.invoke('01-original-cache',argv);self.unchanged_runtime()
  self.summary['target_reports']=self.target_reports(cache_plan)
  if cache_code:
   self.summary['original102_execution_prerequisites']=dict(cache_exit_code=cache_code)
   self.summary['blocked'].append(dict(stage='original101-and-additional-fionbio',reason='original serial cache prerequisite failed',cache_exit_code=cache_code))
   raise Blocked('original serial cache prerequisite failed')
  cache_dir=self.build/'disk-init-runtime-cache-test'
  create_text(cache_dir/'ci-current-before.txt',os.readlink(self.cache/'current')+'\n')
  raw=''.join(identity(self.cache/name,True)['sha256']+'  build/disk-init-runtime/'+name+'\n'
      for name in ('report.json','kernel-multiboot.elf','kernel.elf'))
  create_text(cache_dir/'ci-runtime-before.sha256',raw)
  argv=self.make_argv(self.targets[1:],workers=self.args.workers)
  matrix_plan=self.plan('02-original101-plan',argv,self.targets[1:])
  matrix_code=self.invoke('03-original101-matrix',argv);self.unchanged_runtime()
  self.summary['target_reports']={**self.target_reports(cache_plan),**self.target_reports(matrix_plan)}
  create_text(cache_dir/'ci-current-after.txt',os.readlink(self.cache/'current')+'\n')
  assert (cache_dir/'ci-current-before.txt').read_bytes()==(cache_dir/'ci-current-after.txt').read_bytes()
  hash_code=self.invoke('04-original102-runtime-hash-check',['sha256sum','--check','--strict',str(cache_dir/'ci-runtime-before.sha256')])
  if hash_code==0:create_text(cache_dir/'ci-runtime-after-check.log',(self.directory/'04-original102-runtime-hash-check.stdout').read_text())
  extras=['test-disk-init-fionbio-stack','test-disk-init-fionbio-transport','test-disk-init-fionbio-runtime']
  argv=self.make_argv(extras,extra=True,workers=min(3,self.args.workers))
  extra_plan=self.plan('05-fionbio-extra-plan',argv,extras)
  extra_code=self.invoke('06-fionbio-stack-transport-eight-hia-eight-pinned',argv);self.unchanged_runtime()
  self.summary['additional_target_reports']=self.target_reports(extra_plan)
  guest=self.report(self.build/'disk-init-fionbio-runtime106-guest/report.json');saved_code=None
  if guest.get('status')=='PASS' and guest.get('fionbio_guest_qualified') is True and guest.get('guest_boots')==8:
   saved_code=self.invoke('07-fionbio-eight-case-saved-readback',self.make_argv(['verify-disk-init-fionbio-runtime'],extra=True))
  else:self.summary['blocked'].append(dict(stage='07-fionbio-eight-case-saved-readback',reason='actual eight-case106 campaign did not save a qualified PASS report',report=guest))
  self.unchanged_runtime()
  pio_code=self.invoke('08-original-pio-providers',self.python('tests/test_disk_init_pio_providers.py',
   '--provider-report',built['native']['usercopy_providers_report']['path'],'--output',self.build/'disk-init-pio-providers-host',isolated=False))
  self.summary.update(original102_execution_prerequisites=dict(cache_exit_code=cache_code,remaining101_exit_code=matrix_code,pio_provider_exit_code=pio_code),
   fionbio_execution_prerequisites=dict(additional_make_exit_code=extra_code,saved_readback_exit_code=saved_code),
   original105_qualification_checkers_executed=False,original105_qualification_fields_claimed=False,
   final_runtime=self.unchanged_runtime(),pinned_tools_unchanged=self.verify_tools(self.pinned_tools)==len(self.pinned_tools),
   final_reports={name:self.report(self.build/name/'report.json') for name in (
    'disk-init-runtime-cache-test','disk-init-pio-providers-host','disk-init-fionbio-runtime106-stack',
    'disk-init-fionbio-runtime106-transport','disk-init-fionbio-runtime106-guest')},
   original102_make_passed=cache_code==matrix_code==0,
   fionbio_eight_case_campaign_passed=extra_code==saved_code==0 and guest.get('status')=='PASS')
  self.summary['status']=MATRIX_PASS if all(row['exit_code']==0 for row in self.summary['commands']) and not self.summary['blocked'] \
   and self.summary['original102_make_passed'] and self.summary['fionbio_eight_case_campaign_passed'] else 'GATES_FAILED'

 def plan(self,name,argv,targets):
  code=self.invoke(name,['/usr/bin/env','LC_ALL=C','make','--dry-run','--trace','--no-print-directory',*[value for value in argv[1:] if value!='--output-sync=target']])
  plan=expanded_recipes((self.directory/(name+'.stdout')).read_text(),targets,code)
  create_json(self.directory/(name+'.expanded-recipes.json'),plan);assert code==0
  return plan

 def target_reports(self,plan):
  result={}
  for target,commands in plan['by_target'].items():
   found=[]
   for command in commands:
    try:words=shlex.split(command)
    except ValueError:continue
    for i,word in enumerate(words[:-1]):
     if word!='--output':continue
     path=Path(words[i+1]);path=path if path.is_absolute() else self.root/path
     path=path if path.suffix=='.json' else path/'report.json'
     if path.is_relative_to(self.build) and str(path) not in [r['path'] for r in found]:
      found.append(dict(path=str(path),observation=self.report(path)))
   result[target]=found
  return result

 def phase_histories(self):
  self.require_runtime();self.require_reference();matrix_path=self.output/'matrix/summary.json'
  matrix=json.loads(matrix_path.read_bytes())
  assert matrix['schema']==MATRIX_SCHEMA and matrix['source_commit']==self.commit
  assert matrix['source_freeze']==self.freeze_identity and matrix['sources_unchanged'] is True
  assert matrix['original102_execution_prerequisites']['cache_exit_code']==0
  assert matrix['initial_runtime']==matrix['final_runtime']==self.summary['initial_runtime']
  self.summary['original102_execution']=identity(matrix_path)
  runtime=self.cache/'report.json';reference=self.build/'linux-ofd-nonblock-reference105/report.json';codes={}
  # The original102 syscall-exit-stack target already executes the full278
  # FIONBIO binding controls. Retain that exact report instead of executing it twice.
  self.summary['original102_binding_report']=self.report(self.build/'disk-init-syscall-exit-stack-host/report.json')
  self.summary['additional_binding_executions']=0
  codes['transport_readback']=self.invoke('01-preserved140-transport-readback',self.python('tests/test_disk_init_nonblock106_transport.py',
   '--runtime-source-root',self.root,'--runtime-report',runtime,'--component-report',self.build/'disk-init-fionbio-runtime106-transport/report.json',
   '--output',self.build/'disk-init-nonblock-runtime106-transport'))
  guest_dir=self.build/'disk-init-nonblock-runtime106-guest'
  codes['nonblock_guest']=self.invoke('02-preserved-four-hia-histories',self.python('tests/test_disk_init_nonblock106_runtime.py',
   '--runtime-report',runtime,'--linux-reference',reference,'--qemu',self.args.qemu,'--qemu-binary',self.args.qemu_binary,'--output',guest_dir))
  codes['nonblock_pinned']=None
  if codes['nonblock_guest']==0 and self.report(guest_dir/'report.json').get('status')=='PASS':
   codes['nonblock_pinned']=self.invoke('03-exact-four-pinned-histories',self.python('tests/test_disk_init_nonblock106_pinned_history.py',
    '--guest-report',guest_dir/'report.json','--qemu',self.args.qemu,'--qemu-binary',self.args.qemu_binary,
    '--output',self.build/'disk-init-nonblock-runtime106-pinned-history'))
  else:self.summary['blocked'].append(dict(stage='03-exact-four-pinned-histories',reason='original four-HIA report did not pass'))
  codes['nonblock_dupfd']=self.invoke('04-preserved-two-dupfd-hia-and-pinned',self.python('tests/test_disk_init_nonblock106_dupfd_runtime.py',
   '--runtime-report',runtime,'--linux-reference',reference,'--qemu',self.args.qemu,'--qemu-binary',self.args.qemu_binary,
   '--output',self.build/'disk-init-nonblock-runtime106-dupfd'))
  self.summary.update(execution_exit_codes=codes,final_runtime=self.unchanged_runtime(),
   pinned_tools_unchanged=self.verify_tools(self.pinned_tools)==len(self.pinned_tools),
   final_reports={name:self.report(self.build/name/'report.json') for name in (
    'disk-init-syscall-exit-stack-host','disk-init-nonblock-runtime106-transport','disk-init-nonblock-runtime106-guest',
    'disk-init-nonblock-runtime106-pinned-history','disk-init-nonblock-runtime106-dupfd')},
   complete_default106_qualification_claimed=False,
   status='NONBLOCK106_ADDITIONAL_HISTORIES_PASS' if all(code==0 for code in codes.values()) and not self.summary['blocked'] else 'GATES_FAILED')

 def phase_collect(self):
  self.require_runtime();self.require_reference();original_output=self.build/'fionbio-default106-receipts'
  first=self.invoke('00-original102-receipts',self.python('tools/check_disk_init_fionbio_default_receipts.py',
   '--runtime-report',self.cache/'report.json','--matrix-output-root',self.build,'--runtime-source-root',self.root,
   '--freeze-manifest',self.freeze_path,'--execution-report',self.output/'matrix/summary.json',
   '--source-commit',self.commit,'--output',original_output))
  inputs=dict(runtime=str(self.cache/'report.json'),original102=str(original_output/'report.json'),
   binding=str(self.build/'disk-init-syscall-exit-stack-host/report.json'),
   transport_component=str(self.build/'disk-init-fionbio-runtime106-transport/report.json'),
   transport_readback=str(self.build/'disk-init-nonblock-runtime106-transport/report.json'),
   nonblock_guest=str(self.build/'disk-init-nonblock-runtime106-guest/report.json'),
   nonblock_pinned=str(self.build/'disk-init-nonblock-runtime106-pinned-history/report.json'),
   nonblock_dupfd=str(self.build/'disk-init-nonblock-runtime106-dupfd/report.json'),
   fionbio_guest=str(self.build/'disk-init-fionbio-runtime106-guest/report.json'),
   fionbio_stack=str(self.build/'disk-init-fionbio-runtime106-stack/report.json'),
   linux_reference=str(self.build/'linux-ofd-nonblock-reference105/report.json'))
  create_json(self.directory/'inputs.json',inputs);final_output=self.build/'fionbio-default106-qualification'
  second=self.invoke('01-complete106-qualification',self.python('tools/check_disk_init_fionbio_full_qualification.py',
   '--inputs',self.directory/'inputs.json','--history-execution-report',self.output/'histories/summary.json',
   '--runtime-source-root',self.root,'--source-commit',self.commit,'--output',final_output))
  self.summary.update(original102_collector_exit_code=first,complete_collector_exit_code=second,
   final_runtime=self.unchanged_runtime(),qualification_report=self.report(final_output/'report.json'))
  if first==second==0:
   final=json.loads((final_output/'report.json').read_bytes())
   assert final['schema']=='heptakernel.fionbio106-complete-default-matrix.v1'
   assert final['candidate_default106_qualified'] is True and final['full_linux_acceptance']=='HOLD'
   self.summary['status']='COMPLETE_DEFAULT106_QUALIFICATION_PASS'
  else:self.summary['status']='GATES_FAILED'

 def run(self):
  try:
   assert not sys.flags.optimize and __debug__
   assert self.verify_sources()==self.freeze['staged_file_count'];self.contract()
   self.summary['disk_before']=dict(zip(('total','used','free'),shutil.disk_usage(self.build)));self.progress()
   getattr(self,'phase_'+self.args.phase)()
   self.summary['sources_unchanged']=self.verify_sources()==self.freeze['staged_file_count']
  except Blocked as error:
   self.summary.update(status='GATES_BLOCKED',error=repr(error));traceback.print_exc()
  except BaseException as error:
   self.summary.update(status='RUNNER_ERROR',error=repr(error));traceback.print_exc()
  finally:
   try:self.summary['sources_unchanged']=self.verify_sources()==self.freeze['staged_file_count']
   except BaseException as error:self.summary.update(status='RUNNER_ERROR',sources_unchanged=False,source_recheck_error=repr(error))
   if 'initial_runtime' in self.summary:
    try:self.summary['final_runtime']=self.unchanged_runtime()
    except BaseException as error:self.summary.update(status='RUNNER_ERROR',runtime_recheck_error=repr(error))
   self.summary['duration_seconds']=time.monotonic()-self.start
   self.summary['disk_after']=dict(zip(('total','used','free'),shutil.disk_usage(self.build)))
   create_json(self.directory/'summary.json',self.summary);self.progress()
   print(json.dumps({key:self.summary[key] for key in ('phase','status','error','blocked','duration_seconds') if key in self.summary},sort_keys=True),flush=True)
  return 0 if self.summary['status'] in ('BUILT_AND_INDEPENDENTLY_VERIFIED','FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS',
   MATRIX_PASS,'NONBLOCK106_ADDITIONAL_HISTORIES_PASS','COMPLETE_DEFAULT106_QUALIFICATION_PASS') else 1

def main():
 if sys.flags.optimize or not __debug__:raise SystemExit('Qualification requires assertions')
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--phase',choices=('build','reference','matrix','histories','collect'),required=True)
 parser.add_argument('--repository',type=Path,required=True);parser.add_argument('--source-commit',required=True)
 parser.add_argument('--source-freeze',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
 parser.add_argument('--qemu',default='/usr/bin/qemu-system-x86_64')
 parser.add_argument('--qemu-binary',default='/usr/bin/qemu-system-x86_64')
 parser.add_argument('--workers',type=int,choices=(1,2,3,4),default=2)
 args=parser.parse_args();assert re.fullmatch('[0-9a-f]{40}',args.source_commit)
 return Campaign(args).run()

if __name__=='__main__':raise SystemExit(main())

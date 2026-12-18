import collections,hashlib,json,os,re,shlex,subprocess,time,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/native106-3d282b5fc6ba')
ROOT=D/'source'
OUT=Path('/data/heptakernel-284970-build/native106-3d282-make-plan-preflight05')
COMMIT='3d282b5fc6bad2127f00188ec6ce27c4be43793a'
TREE='6a8c729a4330614982f5e426e0e82cc92aabe204'
CONFIG=Path('/home/qian-qi/heptakernel-284970-build/runtime103-default-compiler-inputs.json')
QEMU='/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu'
QB='/home/qian-qi/heptakernel-284970-build/qemu/runtime/usr/bin/qemu-system-x86_64'

def identity(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def save(name,value):(OUT/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def variables(block):
 source=block.split('run_runtime_make() {',1)[1].split('\n          }',1)[0];result={}
 for line in source.splitlines():
  line=line.strip().removesuffix('\\').rstrip();match=re.fullmatch(r'([A-Z][A-Z0-9_]*)=(.*)',line)
  if match:
   words=shlex.split(match.group(2));assert len(words)==1 and match.group(1) not in result;result[match.group(1)]=words[0]
 return result
def targets(block):return [word for line in block.splitlines() if line.strip().startswith('run_runtime_make ') for word in line.split() if word.startswith('test-')]
def block(text):return text.split('      - name: Qualify actual boot memory admission and the standalone disk runtime\n',1)[1].split('      - name:',1)[0]
def command(name,argv,requested):
 plan_argv=['/usr/bin/env','LC_ALL=C','make','--dry-run','--trace','--no-print-directory',*[v for v in argv[1:] if v!='--output-sync=target']]
 wrapped=['bwrap','--die-with-parent','--ro-bind','/','/','--bind',str(OUT),str(OUT),'--chdir',str(ROOT),'--',*plan_argv]
 row=dict(name=name,argv=plan_argv,actual_test_argv_unexecuted=argv,namespace_argv=wrapped,cwd=str(ROOT));save(name+'.command.json',row)
 started=time.monotonic()
 with (OUT/(name+'.stdout')).open('xb') as out,(OUT/(name+'.stderr')).open('xb') as err:
  p=subprocess.Popen(wrapped,stdin=subprocess.DEVNULL,stdout=out,stderr=err,env=dict(os.environ,PATH='/usr/sbin:/usr/bin:/sbin:/bin',TMPDIR=str(OUT/'tmp')))
  try:row['exit_code']=p.wait(60)
  except subprocess.TimeoutExpired:p.kill();p.wait();row.update(exit_code=124,timed_out=True)
 row.update(duration_seconds=time.monotonic()-started,stdout=identity(OUT/(name+'.stdout')),stderr=identity(OUT/(name+'.stderr')));save(name+'.status.json',row)
 report['commands'].append(row)
 assert row['exit_code']==0,(name,row['exit_code'])
 logical=[];buf=''
 for line in (OUT/(name+'.stdout')).read_text().splitlines():
  buf+=line
  if buf.endswith('\\'):buf=buf[:-1]+' ';continue
  logical.append(buf);buf=''
 assert not buf
 current=None;commands=[];by_target={t:[] for t in requested}
 for line in logical:
  marker=re.search(r": (?:update target|target) '([^']+)'",line)
  if marker:current=marker.group(1);continue
  if not line or line.startswith(('#','make[')):continue
  assert current is not None,line
  commands.append(dict(target=current,command=line))
  if current in by_target:by_target[current].append(line)
 assert all(by_target.values()),[t for t,items in by_target.items() if not items]
 plan=dict(exit_code=0,requested_targets=requested,requested_count=len(requested),commands=commands,by_target=by_target,expanded_recipe_counter=dict(collections.Counter(x['command'] for x in commands)))
 save(name+'.expanded-recipes.json',plan)
 return plan

OUT.mkdir();(OUT/'tmp').mkdir()
report=dict(schema='heptakernel.native106-readonly-make-plans.v2',status='RUNNING',source_commit=COMMIT,source_tree=TREE,commands=[],native_compilations=0,guest_executions=0,runtime_verifications=0,cache_tests=0,runtime_output_read_or_modified=False)
try:
 freeze_path=D/'evidence/source-freeze-before.json';freeze=json.loads(freeze_path.read_bytes())
 assert freeze['source_commit']==COMMIT and freeze['source_tree']==TREE and not freeze['problems']
 assert freeze['staged_file_count']==len(freeze['all_files'])==3037
 report['freeze_manifest']=identity(freeze_path);report['source_kind']=freeze['source_kind'];source_records={}
 def source(name):
  p=ROOT/name;actual=identity(p);wanted=freeze['all_files'][name]
  assert all(actual[k]==wanted[k] for k in ('bytes','sha256','git_blob_sha1')),name
  assert ('100755' if p.stat().st_mode&0o111 else '100644')==wanted['mode'],name
  source_records[name]=actual;return p.read_text()
 makefiles={name:source(name) for name in freeze['all_files'] if name=='Makefile' or name.endswith('.mk')}
 unsafe=[];includes=[]
 for name,text in makefiles.items():
  for lineno,line in enumerate(text.splitlines(),1):
   if line.lstrip().startswith('#'):continue
   if re.search(r'\$[({](?:shell|file|eval|guile)\b|^\s*load\s|^[A-Za-z0-9_]+\s*!=',line):unsafe.append(dict(path=name,line=lineno,text=line))
   match=re.match(r'^-?include\s+(.+)$',line)
   if match:
    paths=match.group(1).split();assert all(p in makefiles for p in paths),(name,line);includes.extend(paths)
 rules={};recursive=[]
 for name,text in makefiles.items():
  logical=[];buf='';begin=0
  for number,line in enumerate(text.splitlines(),1):
   if not buf:begin=number
   buf+=line
   if buf.endswith('\\'):buf=buf[:-1]+' ';continue
   logical.append((begin,buf));buf=''
  assert not buf,name
  current=[]
  for number,line in logical:
   if not line.strip() or line.lstrip().startswith('#'):continue
   if line.startswith('\t'):
    for target in current:rules[target][-1]['recipes'].append(line)
    if '$'+'(MAKE)' in line or '$'+'{MAKE}' in line or line.lstrip().lstrip('@-').startswith('+'):
     assert current,(name,number)
     recursive.append(dict(path=name,line=number,owners=current.copy(),text=line))
    continue
   current=[]
   match=re.fullmatch(r'([A-Za-z0-9_./%+ -]+):\s*(.*)',line)
   if match and not match.group(2).startswith('=') and not match.group(1).startswith('.'):
    current=match.group(1).split()
    for target in current:rules.setdefault(target,[]).append(dict(path=name,line=number,prerequisites=match.group(2).split(),recipes=[]))
 report.update(makefiles=source_records.copy(),includes=includes,unsafe_expansion_or_recipe_lines=unsafe,
  recursive_recipe_definitions=recursive)

 assert not unsafe,unsafe
 assert not any(k in os.environ for k in ('MAKEFLAGS','MFLAGS','GNUMAKEFLAGS','MAKEFILES'))
 for target in ('Makefile',*includes):
  assert all(not re.search(r'^'+re.escape(target)+r'\s*:',text,re.M) for text in makefiles.values()),target
 workflow='.github/workflows/native-hia-nonblock-default-matrix.yml';text=source(workflow)
 assert source_records[workflow]['git_blob_sha1']=='097f6641004a1118f7b5fda4f977882517a6a463'
 original=variables(block(text));requested=targets(block(text));assert len(requested)==len(set(requested))==102 and requested[0]=='test-disk-init-runtime-cache'
 assert requested==targets(block(source('.github/workflows/native-ext2-vfs-syscall.yml')))
 part=makefiles['tools/disk_init_nonblock_runtime.mk'].split('DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS :=',1)[1].split('\n.PHONY:',1)[0]
 assert [word for word in part.split() if word.startswith('test-')]==requested[1:]
 assert identity(CONFIG)['sha256']=='4abdfd009e75a2b328e4c31fc2e2a8fb954146a5ceb20d885e396ddd0c45afa7'
 args=json.loads(CONFIG.read_bytes())['compiler_arguments'];assert len(args)==30;producer=dict(zip(args[::2],args[1::2],strict=True))
 mapping=dict(HEPTA_COMPILER='--core-compiler',HEPTA_KERNEL_COMPILER_DIR='--kernel-compiler-dir',HEPTA_LINK_VIEWS_COMPILER_DIR='--views-compiler-dir',HEPTA_LINK_SUBVIEWS_COMPILER_DIR='--subviews-compiler-dir',HEPTA_LINK_DISJOINT_COMPILER_DIR='--disjoint-compiler-dir',HEPTA_SYSCALL_CAPTURE_COMPILER_DIR='--capture-compiler-dir',HEPTA_USER_FRAME_COMPILER_DIR='--user-frame-compiler-dir',HEPTA_IRQ_USER_COMPILER_DIR='--irq-compiler-dir',HEPTA_VM_VIEWS_COMPILER_DIR='--vm-views-compiler-dir',HEPTA_USER_VIEWS_COMPILER_DIR='--user-views-compiler-dir',HEPTA_ANONCALL_COMPILER_DIR='--anoncall-compiler-dir',HEPTA_BOOTCALL_COMPILER_DIR='--bootcall-compiler-dir',HEPTA_TLS_SNAPSHOT_COMPILER='--tls-snapshot-compiler',HEPTA_KERNEL_TLS_COMPILER_REPORT='--kernel-tls-compiler-report',HEPTA_TLSCALL_COMPILER_DIR='--tlscall-compiler-dir')
 values=dict(original)
 for key,flag in mapping.items():assert key in values;values[key]=producer[flag]
 values.update(QEMU=QEMU,QEMU_BINARY=QB,DISK_INIT_RUNTIME_ENSURER='tools/ensure_disk_init_fionbio_runtime.py')
 extra=dict(values,DISK_INIT_FIONBIO_RUNTIME_OUTPUT='build/disk-init-runtime',DISK_INIT_FIONBIO_STACK_TEST_OUTPUT='build/disk-init-fionbio-runtime106-stack',DISK_INIT_FIONBIO_TRANSPORT_TEST_OUTPUT='build/disk-init-fionbio-runtime106-transport',DISK_INIT_FIONBIO_GUEST_TEST_OUTPUT='build/disk-init-fionbio-runtime106-guest',DISK_INIT_FIONBIO_LINUX_REFERENCE='build/linux-ofd-nonblock-reference105/report.json',DISK_INIT_FIONBIO_TEST_JOBS='4')
 def make(goals,selected,workers):return ['make','--no-print-directory','--output-sync=target','--keep-going','--jobs='+str(workers),*goals,*[k+'='+v for k,v in selected.items()]]
 extras=['test-disk-init-fionbio-stack','test-disk-init-fionbio-transport','test-disk-init-fionbio-runtime']
 selected={};pending=requested+extras
 while pending:
  name=pending.pop()
  if name in selected:continue
  assert name in rules,('unbound prerequisite',name)
  entries=rules[name];assert len(entries)==1,('ambiguous target',name,entries)
  entry=entries[0];selected[name]=entry
  assert all('$' not in dep and '%' not in dep and dep!='|' for dep in entry['prerequisites']),entry
  for dep in entry['prerequisites']:
   if dep in freeze['all_files']:source(dep)
   else:pending.append(dep)
  assert all('$'+'(MAKE)' not in line and '$'+'{MAKE}' not in line and not line.lstrip().lstrip('@-').startswith('+') for line in entry['recipes']),name
 assert all(not(set(row['owners'])&set(selected)) for row in recursive)
 report['selected_dependency_graph']=selected
 report['unselected_recursive_aggregate_targets']=sorted({name for row in recursive for name in row['owners']})
 plans={}
 for name,goals,selected,workers in (('00-cache-plan',requested[:1],values,1),('02-original101-plan',requested[1:],values,4),('05-fionbio-extra-plan',['test-disk-init-fionbio-stack','test-disk-init-fionbio-transport','test-disk-init-fionbio-runtime'],extra,3)):
  plans[name]=command(name,make(goals,selected,workers),goals)
 report.update(status='PASS',requested_runtime_targets=requested,actual_make_variables=values,actual_extra_make_variables=extra,
  plan_reports={name:identity(OUT/(name+'.expanded-recipes.json')) for name in plans},
  original102_order_preserved=True,actual_make_commands_not_executed=True,no_recursive_recipe_side_effects=True)
except BaseException as error:report.update(status='FAIL',error=repr(error));traceback.print_exc()
finally:
 report['sources_unchanged']=all(identity(ROOT/name)==row for name,row in source_records.items()) if 'source_records' in globals() else False
 report['source_records']=source_records if 'source_records' in globals() else {}
 if not report['sources_unchanged']:report['status']='FAIL'
 save('report.json',report)
 print(json.dumps({**{k:v for k,v in report.items() if k not in ('makefiles','source_records','actual_make_variables','actual_extra_make_variables','requested_runtime_targets','selected_dependency_graph','includes','recursive_recipe_definitions','commands')},'command_summary':[{k:row[k] for k in ('name','exit_code','duration_seconds','stdout','stderr')} for row in report['commands']],'source_record_count':len(report.get('source_records',{})),'selected_target_count':len(report.get('selected_dependency_graph',{}))},sort_keys=True),flush=True)
 raise SystemExit(0 if report['status']=='PASS' else 1)

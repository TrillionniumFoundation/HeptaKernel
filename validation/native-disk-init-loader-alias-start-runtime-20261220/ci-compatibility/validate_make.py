import ast,hashlib,json,re,shlex,subprocess,sys,textwrap,time,traceback
from pathlib import Path
ROOT=Path('/home/qq/heptakernel-a34-loader-alias-runtime100-r1')
STAGE=ROOT/'build/a34-loader-alias-runtime100-r1/ci100-adaptation-r1'
REPORT=STAGE/'ci100-make-dryrun-report.json'
assert not REPORT.exists()
def identity(p):
 p=Path(p).resolve();raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def shell_blocks(text):
 lines=text.splitlines();out=[];i=0
 while i<len(lines):
  if lines[i].strip()=='run: |':
   indent=len(lines[i])-len(lines[i].lstrip());j=i+1
   while j<len(lines) and (not lines[j].strip() or len(lines[j])-len(lines[j].lstrip())>indent):j+=1
   out.append(textwrap.dedent('\n'.join(lines[i+1:j]))+'\n');i=j
  else:i+=1
 return out
started=time.time()
result=dict(schema='heptakernel.runtime100-ci-make-dry-runs.v1',status='RUNNING',
 source_root=str(ROOT),new_compiler_bootstraps=0,new_runtime_builds=0,new_guest_boots=0,
 full_ci_executed=False,actual_runtime100_targeted_execution_pending=True,workflows=[])
try:
 mp=STAGE/'ci100-source-manifest.json'
 assert identity(mp)['sha256']=='d4f39e0913e1db6c3f1fa98574bd2380de00045c71bf976578feb00705558929'
 manifest=json.loads(mp.read_bytes());result['source_manifest']=identity(mp)
 bootstrap=ROOT/'tools/bootstrap_hia_timercall.py'
 tree=ast.parse(bootstrap.read_text())
 main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main')
 names=next(n.value for n in main.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='names' for t in n.targets))
 required={'--'+x for x in ast.literal_eval(names)};assert len(required)==11
 assert (ROOT/'arch/x86_64/disk_init_loader_alias_start_boot.S').is_file()
 assert (ROOT/'tests/disk_init_loader_alias_start_runtime_build_support.py').is_file()
 result['build_support_sources']=[identity(ROOT/p) for p in (
  'Makefile','tools/disk_init_runtime.mk','tools/ensure_disk_init_runtime.py',
  'tools/build_disk_init_runtime.py','tools/bootstrap_hia_timercall.py',
  'arch/x86_64/disk_init_loader_alias_start_boot.S','tests/disk_init_loader_alias_start_runtime_build_support.py')]
 dry=STAGE/'make-dryrun';dry.mkdir(exist_ok=False)
 for item in manifest['files']:
  if not item['path'].endswith('.yml'):continue
  p=ROOT/item['path'];receipt=identity(p)
  assert receipt==dict(path=str(p.resolve()),**{k:v for k,v in item['after'].items() if k!='git_blob_sha'})
  text=p.read_text();logical=[line.strip() for block in shell_blocks(text) for line in block.replace('\\\n',' ').splitlines()]
  bcmds=[shlex.split(line) for line in logical if line.startswith('python3 ') and 'tools/bootstrap_hia_timercall.py' in line]
  assert len(bcmds)==1,item['path']
  cmd=bcmds[0];option_tokens=cmd[cmd.index('tools/bootstrap_hia_timercall.py')+1:]
  assert len(option_tokens)==2*len(required)
  options=dict(zip(option_tokens[::2],option_tokens[1::2],strict=True));assert set(options)==required
  commands=[shlex.split(line) for line in logical if line.startswith('make ') and 'HEPTA_BOOTCALL_COMPILER_DIR=' in line]
  assert len(commands)==1,item['path']
  assignments=[x for x in commands[0][1:] if re.match(r'[A-Z][A-Z0-9_]*=',x)]
  assert assignments.count('HEPTA_TIMERCALL_COMPILER_DIR='+options['--output'])==1
  argv=['/usr/bin/make','-n','disk-init-runtime',*assignments]
  completed=subprocess.run(argv,cwd=ROOT,capture_output=True,text=True,timeout=120)
  log=dry/(p.stem+'.stdout.txt');err=dry/(p.stem+'.stderr.txt')
  log.write_text(completed.stdout);err.write_text(completed.stderr)
  assert completed.returncode==0,(item['path'],completed.returncode,completed.stderr)
  ensure=[shlex.split(line) for line in completed.stdout.replace('\\\n',' ').splitlines() if 'tools/ensure_disk_init_runtime.py' in line]
  assert len(ensure)==1,(item['path'],completed.stdout)
  runtime_args=ensure[0]
  assert runtime_args[runtime_args.index('--timercall-compiler-dir')+1]==options['--output']
  assert runtime_args[runtime_args.index('--bootcall-compiler-dir')+1]==options['--bootcall-compiler-dir']
  before=(STAGE/'before-ci100'/item['path']).read_text()
  assert before.count("observer_transport['normal_host_returns'] == 97")==text.count("observer_transport['normal_host_returns'] == 97")
  assert before.count("paging['rejected_controls']==98")==text.count("paging['rejected_controls']==98")
  result['workflows'].append(dict(path=item['path'],source=receipt,status='PASS_MAKE_DRY_RUN',
   command=argv,exit_code=completed.returncode,stdout=identity(log),stderr=identity(err),
   required_timercall_options=sorted(required),timercall_directory=options['--output'],
   actual_compiler_invocations=0,actual_runtime_builds=0))
 for row in result['workflows']:assert identity(row['source']['path'])==row['source']
 for row in result['build_support_sources']:assert identity(row['path'])==row
 assert len(result['workflows'])==12
 result['status']='PASS_MAKE_DRY_RUNS'
except BaseException as exc:
 result['status']='FAIL_MAKE_DRY_RUNS';result['error']=dict(type=type(exc).__name__,message=str(exc),traceback=traceback.format_exc());raise
finally:
 result['elapsed_seconds']=time.time()-started
 REPORT.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(json.dumps(dict(status=result['status'],report=identity(REPORT),workflows=len(result['workflows']),error=result.get('error')),sort_keys=True),flush=True)

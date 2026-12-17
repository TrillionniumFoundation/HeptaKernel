import datetime,hashlib,json,os,platform,shutil,signal,stat,subprocess,sys,time,traceback
from pathlib import Path
TASK=Path('/tmp/heptakernel-284970-closure8844-macos01').resolve()
REPO=TASK/'repo'
EV=TASK/'evidence'
EXPECTED_COMMIT='8844bb161e7945b840fcf94fe3b805422c9c94a1'
EXPECTED_TREE='aa02a34173aac6bbb099b30f059e3ec0366d1a4c'
EXPECTED_PARENTS=['6f58928dd830eda5ebff096b9b002be19881b591','4e18300830b51ca7d14dc1a7d4dcb5560448897c','cd9632c63b32367b6e5c82be3d6de2f62d5a7b25']
GIT='/usr/bin/git'
URL='https://github.com/TrillionniumFoundation/HeptaKernel.git'
summary=dict(schema='heptakernel.macos-8844-complete-checkout.v1',status='STARTED',expected_commit=EXPECTED_COMMIT,expected_tree=EXPECTED_TREE,
 platform=dict(system=platform.system(),machine=platform.machine(),python=platform.python_version()),
 task_directory=str(TASK),repository=str(REPO),history_depth_requested=1,complete_tracked_tree_required=True,
 commands=[],checker_executions=0,linux_native_executions=0,guest_executions=0,
 desktop_prerequisite_receipt_git_blob='9cd43a825a570669e858b77c098482be520b1d40',
 started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
def ident(p):
 p=Path(p)
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return dict(path=str(p),bytes=p.stat().st_size,sha256=h.hexdigest())
def save():
 (EV/'checkout-summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
def command(label,argv,timeout=60,cwd=None):
 stdout=EV/(label+'.stdout');stderr=EV/(label+'.stderr')
 entry=dict(label=label,argv=argv,cwd=str(cwd or TASK),timeout_seconds=timeout,started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),status='STARTED')
 summary['commands'].append(entry);save()
 env=os.environ.copy();env['GIT_TERMINAL_PROMPT']='0'
 started=time.monotonic()
 with stdout.open('wb') as out,stderr.open('wb') as err:
  p=subprocess.Popen(argv,cwd=str(cwd or TASK),env=env,stdout=out,stderr=err,start_new_session=True)
  try:
   rc=p.wait(timeout=timeout);entry['timed_out']=False
  except subprocess.TimeoutExpired:
   entry['timed_out']=True
   os.killpg(p.pid,signal.SIGTERM)
   try:rc=p.wait(timeout=5)
   except subprocess.TimeoutExpired:
    os.killpg(p.pid,signal.SIGKILL);rc=p.wait()
 entry.update(exit_code=rc,elapsed_seconds=time.monotonic()-started,stdout=ident(stdout),stderr=ident(stderr),status='COMPLETE')
 save()
 print(json.dumps(dict(stage=label,exit_code=rc,timed_out=entry['timed_out'],stdout_bytes=stdout.stat().st_size,stderr_bytes=stderr.stat().st_size)),flush=True)
 if rc or entry['timed_out']:raise RuntimeError(label+' failed; original output preserved')
 return stdout.read_bytes()
TASK.mkdir(mode=0o700)
EV.mkdir()
(EV/'checkout-driver.py').write_text(DRIVER_SOURCE)
(EV/'preflight.json').write_text(PREFLIGHT_TEXT)
save()
rc=1
try:
 assert platform.system()=='Darwin'
 assert shutil.disk_usage(TASK).free>=3826928312
 command('01-git-init',[GIT,'init','--quiet',str(REPO)])
 command('02-git-fetch',[GIT,'-C',str(REPO),'-c','pack.threads=1','fetch','--no-tags','--depth=1',URL,EXPECTED_COMMIT],timeout=1500)
 command('03-git-checkout',[GIT,'-C',str(REPO),'checkout','--detach',EXPECTED_COMMIT],timeout=300)
 head=command('04-head',[GIT,'-C',str(REPO),'rev-parse','HEAD']).decode().strip()
 tree=command('05-tree',[GIT,'-C',str(REPO),'rev-parse','HEAD^{tree}']).decode().strip()
 commit_raw=command('06-commit',[GIT,'-C',str(REPO),'cat-file','commit','HEAD'])
 assert head==EXPECTED_COMMIT and tree==EXPECTED_TREE
 commit_hash=hashlib.sha1(b'commit '+str(len(commit_raw)).encode()+b'\0'+commit_raw).hexdigest()
 assert commit_hash==EXPECTED_COMMIT
 headers=commit_raw.split(b'\n\n',1)[0].decode().splitlines()
 parents=[s.split(' ',1)[1] for s in headers if s.startswith('parent ')]
 assert parents==EXPECTED_PARENTS
 raw=command('07-tree-files',[GIT,'-C',str(REPO),'ls-tree','-r','-l','-z','HEAD'])
 entries=[]
 for line in raw.split(b'\0'):
  if not line:continue
  fields,path=line.split(b'\t',1)
  mode,kind,oid,size=fields.split()
  relative=path.decode('utf-8')
  assert not Path(relative).is_absolute() and '..' not in Path(relative).parts
  assert kind==b'blob'
  entries.append(dict(path=relative,mode=mode.decode(),git_blob=oid.decode(),bytes=int(size)))
 assert len(entries)==6705 and sum(e['bytes'] for e in entries)==1376593244
 assert len({e['path'] for e in entries})==len(entries)
 parents_instructions={}
 for p in [Path('/AGENTS.md'),Path('/private/AGENTS.md'),Path('/private/tmp/AGENTS.md'),TASK/'AGENTS.md']:
  if p.is_file():parents_instructions[str(p)]=p.read_text()
 tracked_instructions=[e for e in entries if Path(e['path']).name=='AGENTS.md']
 summary['parent_instructions']=parents_instructions
 summary['tracked_agent_instruction_paths']=[e['path'] for e in tracked_instructions]
 for e in tracked_instructions:parents_instructions[str(REPO/e['path'])]=(REPO/e['path']).read_text()
 (EV/'applicable-instructions.json').write_text(json.dumps(parents_instructions,sort_keys=True,indent=2)+'\n')
 assert not parents_instructions,'Instructions appeared after preflight; read before any checker execution'
 problems=[];manifest=EV/'tracked-files-before.jsonl'
 with manifest.open('w') as out:
  for e in sorted(entries,key=lambda e:e['path']):
   p=REPO/e['path'];st=p.lstat();mode=e['mode']
   h1=hashlib.sha1(b'blob '+str(e['bytes']).encode()+b'\0');h2=hashlib.sha256();actual_size=0
   if mode=='120000':
    assert stat.S_ISLNK(st.st_mode)
    data=os.fsencode(os.readlink(p));h1.update(data);h2.update(data);actual_size=len(data);actual_mode='120000'
   else:
    assert stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)
    actual_mode='100755' if st.st_mode&0o111 else '100644'
    with p.open('rb') as f:
     for data in iter(lambda:f.read(1048576),b''):
      h1.update(data);h2.update(data);actual_size+=len(data)
    after=p.lstat()
    assert (st.st_ino,st.st_size,st.st_mtime_ns)==(after.st_ino,after.st_size,after.st_mtime_ns)
   row=dict(e,actual_mode=actual_mode,actual_git_blob=h1.hexdigest(),actual_bytes=actual_size,sha256=h2.hexdigest(),permissions=oct(stat.S_IMODE(st.st_mode)))
   row['matched']=(actual_mode==mode and actual_size==e['bytes'] and h1.hexdigest()==e['git_blob'])
   if not row['matched']:problems.append(row)
   out.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')
 summary['tracked_files']=len(entries);summary['tracked_bytes']=sum(e['bytes'] for e in entries)
 summary['tracked_manifest']=ident(manifest);summary['tracked_mismatch_count']=len(problems);summary['tracked_mismatches']=problems
 assert not problems
 clean=command('08-git-status-before',[GIT,'-C',str(REPO),'status','--porcelain=v1','-z','--untracked-files=all'])
 assert clean==b''
 checker=next(e for e in entries if e['path']=='tools/check_closure.py')
 assert checker['git_blob']=='7188be9bc7caa9db6277913461fea51643d784d8'
 summary.update(status='COMPLETE_CHECKOUT_SOURCE_VERIFIED',actual_commit=head,actual_tree=tree,actual_parents=parents,git_clean=True,
 checker=ident(REPO/'tools/check_closure.py'),source_root_verified=True)
 rc=0
except Exception as exc:
 summary.update(status='CHECKOUT_OR_SOURCE_VERIFICATION_FAILED',error_type=type(exc).__name__,error=str(exc))
 traceback.print_exc()
finally:
 summary['ended_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
 summary['driver']=ident(EV/'checkout-driver.py')
 summary['disk_after']=shutil.disk_usage(TASK)._asdict()
 save()
 print(json.dumps(dict(status=summary['status'],summary_path=str(EV/'checkout-summary.json'),summary=ident(EV/'checkout-summary.json'),checker_executions=0)),flush=True)
raise SystemExit(rc)

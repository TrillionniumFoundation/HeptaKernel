import datetime,gzip,hashlib,json,os,platform,shutil,signal,stat,subprocess,sys,time,traceback
from pathlib import Path
TASK=Path('/tmp/heptakernel-284970-closure8844-macos01').resolve()
REPO=TASK/'repo'
EV=TASK/'evidence'
EXPECTED_COMMIT='8844bb161e7945b840fcf94fe3b805422c9c94a1'
EXPECTED_TREE='aa02a34173aac6bbb099b30f059e3ec0366d1a4c'
GIT='/usr/bin/git'
def ident(p):
 p=Path(p);n=p.stat().st_size;h1=hashlib.sha1(b'blob '+str(n).encode()+b'\0');h2=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h1.update(b);h2.update(b)
 return dict(path=str(p),bytes=n,sha256=h2.hexdigest(),git_blob_sha1=h1.hexdigest())
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
summary=dict(schema='heptakernel.macos-8844-original-closure-execution.v1',status='STARTED',
 platform=dict(system=platform.system(),machine=platform.machine(),python_version=platform.python_version()),
 source_commit=EXPECTED_COMMIT,source_tree=EXPECTED_TREE,repository=str(REPO),
 checker_executions_requested=0,checker_exit_code=None,closure_status=None,started_utc=utc(),
 linux_native_executions=0,guest_executions=0,source_modified=False)
def save():(EV/'checker-result.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
def gitread(label,args):
 r=subprocess.run([GIT,'-C',str(REPO)]+args,capture_output=True,timeout=60)
 (EV/(label+'.stdout')).write_bytes(r.stdout);(EV/(label+'.stderr')).write_bytes(r.stderr)
 assert r.returncode==0,(label,r.returncode)
 return r.stdout
def verify_manifest(original,name):
 problems=[];target=EV/name
 with target.open('w') as out:
  for e in original:
   p=REPO/e['path'];st=p.lstat();h1=hashlib.sha1(b'blob '+str(e['bytes']).encode()+b'\0');h2=hashlib.sha256();size=0
   if e['mode']=='120000':
    assert stat.S_ISLNK(st.st_mode)
    data=os.fsencode(os.readlink(p));h1.update(data);h2.update(data);size=len(data);mode='120000'
   else:
    assert stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)
    mode='100755' if st.st_mode&0o111 else '100644'
    with p.open('rb') as f:
     for data in iter(lambda:f.read(1048576),b''):h1.update(data);h2.update(data);size+=len(data)
    after=p.lstat();assert (st.st_ino,st.st_size,st.st_mtime_ns)==(after.st_ino,after.st_size,after.st_mtime_ns)
   row=dict(path=e['path'],mode=e['mode'],git_blob=e['git_blob'],bytes=e['bytes'],actual_mode=mode,actual_git_blob=h1.hexdigest(),actual_bytes=size,sha256=h2.hexdigest(),permissions=oct(stat.S_IMODE(st.st_mode)))
   row['matched']=(mode==e['mode'] and size==e['bytes'] and h1.hexdigest()==e['git_blob'])
   if not row['matched'] or row!=e:problems.append(e['path'])
   out.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')
 assert not problems,problems
 return ident(target)
assert not (EV/'checker-attempt.json').exists(),'Original checker attempt already exists; do not repeat'
assert not (EV/'checker-driver.py').exists(),'Existing driver prevents duplicate attempt'
(EV/'checker-driver.py').write_text(DRIVER_SOURCE)
save()
wrapper_rc=1
try:
 assert platform.system()=='Darwin'
 checkout=json.loads((EV/'checkout-summary.json').read_text())
 assert checkout['status']=='COMPLETE_CHECKOUT_SOURCE_VERIFIED' and checkout['actual_commit']==EXPECTED_COMMIT and checkout['actual_tree']==EXPECTED_TREE
 assert checkout['tracked_mismatch_count']==0 and checkout['tracked_files']==6705 and checkout['tracked_bytes']==1376593244
 assert not json.loads((EV/'applicable-instructions.json').read_text())
 assert gitread('09-head-before-checker',['rev-parse','HEAD']).decode().strip()==EXPECTED_COMMIT
 assert gitread('10-tree-before-checker',['rev-parse','HEAD^{tree}']).decode().strip()==EXPECTED_TREE
 assert gitread('11-status-before-checker',['status','--porcelain=v1','-z','--untracked-files=all'])==b''
 original=[json.loads(line) for line in (EV/'tracked-files-before.jsonl').read_text().splitlines()]
 summary['checkout_manifest']=ident(EV/'tracked-files-before.jsonl')
 summary['manifest_at_checker_start']=verify_manifest(original,'tracked-files-at-checker-start.jsonl')
 assert summary['manifest_at_checker_start']['sha256']==summary['checkout_manifest']['sha256']
 assert summary['manifest_at_checker_start']['bytes']==summary['checkout_manifest']['bytes']
 summary['checker_source']=ident(REPO/'tools/check_closure.py')
 assert summary['checker_source']['git_blob_sha1']=='7188be9bc7caa9db6277913461fea51643d784d8'
 assert shutil.which('git')==GIT
 summary['tools']=dict(python=ident(Path(sys.executable).resolve()),python_requested='/usr/bin/python3',git=ident(Path(GIT).resolve()))
 argv=['/usr/bin/python3','-I','-S','-B',str(REPO/'tools/check_closure.py'),'--root',str(REPO)]
 attempt=dict(schema='heptakernel.original-checker-attempt.v1',source_commit=EXPECTED_COMMIT,source_tree=EXPECTED_TREE,argv=argv,
 cwd=str(REPO),started_utc=utc(),execution_count=1,completed=False,exit_code=None,timeout_seconds=600)
 with (EV/'checker-attempt.json').open('x') as f:json.dump(attempt,f,sort_keys=True,indent=2);f.write('\n')
 summary['checker_executions_requested']=1;summary['checker_argv']=argv;save()
 stdout=EV/'check-closure.stdout';stderr=EV/'check-closure.stderr'
 env=os.environ.copy();env['GIT_TERMINAL_PROMPT']='0'
 started=time.monotonic()
 with stdout.open('wb') as out,stderr.open('wb') as err:
  p=subprocess.Popen(argv,cwd=str(REPO),env=env,stdout=out,stderr=err,start_new_session=True)
  try:rc=p.wait(timeout=600);timed_out=False
  except subprocess.TimeoutExpired:
   timed_out=True;os.killpg(p.pid,signal.SIGTERM)
   try:rc=p.wait(timeout=5)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);rc=p.wait()
 attempt.update(completed=True,exit_code=rc,timed_out=timed_out,elapsed_seconds=time.monotonic()-started,ended_utc=utc(),stdout=ident(stdout),stderr=ident(stderr))
 (EV/'checker-attempt.json').write_text(json.dumps(attempt,sort_keys=True,indent=2)+'\n')
 summary.update(checker_exit_code=rc,checker_timed_out=timed_out,checker_attempt=ident(EV/'checker-attempt.json'),stdout=ident(stdout),stderr=ident(stderr))
 report=json.loads(stdout.read_text())
 summary['closure_status']=report.get('status')
 summary['original_report']=report
 summary['exit_contract_matches']=((rc==2 and report.get('status')=='HOLD') or (rc==1 and report.get('status')=='INVALID_MANIFEST') or (rc==0 and report.get('status')=='MANIFEST_READY_FOR_INDEPENDENT_REVIEW'))
 assert not timed_out and summary['exit_contract_matches']
 summary['manifest_after_checker']=verify_manifest(original,'tracked-files-after-checker.jsonl')
 assert summary['manifest_after_checker']['sha256']==summary['checkout_manifest']['sha256']
 assert summary['manifest_after_checker']['bytes']==summary['checkout_manifest']['bytes']
 assert gitread('12-head-after-checker',['rev-parse','HEAD']).decode().strip()==EXPECTED_COMMIT
 assert gitread('13-tree-after-checker',['rev-parse','HEAD^{tree}']).decode().strip()==EXPECTED_TREE
 assert gitread('14-status-after-checker',['status','--porcelain=v1','-z','--untracked-files=all'])==b''
 compressed=EV/'tracked-files-exact.jsonl.gz'
 with compressed.open('wb') as f:
  with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z:
   with (EV/'tracked-files-before.jsonl').open('rb') as source:shutil.copyfileobj(source,z)
 with gzip.open(compressed,'rb') as z:
  decompressed=z.read()
 assert hashlib.sha256(decompressed).hexdigest()==summary['checkout_manifest']['sha256']
 summary.update(status='ORIGINAL_CHECKER_COMPLETED_'+str(report['status']),tracked_files=6705,tracked_bytes=1376593244,
 tracked_manifest_before_after_identical=True,git_clean_before_after=True,compressed_manifest=ident(compressed),
 distinction='This is a macOS source/manifest checker execution. No Linux target binaries, HIA compiler, native test or guest were executed. HOLD is exit 2 and INVALID_MANIFEST is exit 1. No whole-Linux qualification is asserted.')
 wrapper_rc=rc
except Exception as exc:
 summary.update(status='CHECKER_EXECUTION_OR_PROVENANCE_ERROR',error_type=type(exc).__name__,error=str(exc))
 traceback.print_exc()
finally:
 summary['ended_utc']=utc();summary['driver']=ident(EV/'checker-driver.py');summary['wrapper_exit_code']=wrapper_rc
 save()
 print(json.dumps(dict(status=summary['status'],checker_exit_code=summary['checker_exit_code'],closure_status=summary['closure_status'],
 result=ident(EV/'checker-result.json'),raw_stdout=summary.get('stdout'),raw_stderr=summary.get('stderr'),
 checker_executions_requested=summary['checker_executions_requested'])),flush=True)
raise SystemExit(wrapper_rc)

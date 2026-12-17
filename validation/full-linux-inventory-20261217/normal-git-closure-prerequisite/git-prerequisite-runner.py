#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,os,subprocess,sys,time,traceback
DEST=Path('/tmp/heptakernel-284970-closure0f-checkout01')
EVIDENCE=Path('/tmp/heptakernel-284970-closure0f-evidence01')
COMMIT='0f8724a1b858f11abe4d11bbb8e6fd4d2482ca77'
URL='https://github.com/TrillionniumFoundation/HeptaKernel.git'
assert not DEST.exists() and not EVIDENCE.exists()
EVIDENCE.mkdir()
report=dict(schema='heptakernel.full-checkout-closure-prerequisite.v1',status='RUNNING',
 target_commit=COMMIT,repository_url=URL,checkout_directory=str(DEST),evidence_directory=str(EVIDENCE),
 started_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),commands=[],
 network_configuration_changed=False,tls_verification_disabled=False,ca_changed=False,proxy_changed=False,
 permissions_changed=False,other_workspaces_modified=False,closure_checker_executions=0,
 compiler_executions=0,native_executions=0,guest_executions=0)
def identity(p):
 b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def save():(EVIDENCE/'checkout-prerequisite-report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
def run(name,argv,timeout=300,cwd=None):
 stdout=EVIDENCE/(name+'.stdout');stderr=EVIDENCE/(name+'.stderr')
 row=dict(name=name,argv=argv,cwd=str(cwd) if cwd else None,timeout_seconds=timeout,status='RUNNING')
 report['commands'].append(row);save();print('START '+name,flush=True)
 env=dict(os.environ);env['GIT_TERMINAL_PROMPT']='0'
 t=time.monotonic()
 try:
  with stdout.open('wb') as out,stderr.open('wb') as err:
   result=subprocess.run(argv,cwd=cwd,env=env,stdout=out,stderr=err,timeout=timeout)
  row['exit_code']=result.returncode;row['status']='PASS' if result.returncode==0 else 'FAIL'
 except subprocess.TimeoutExpired as error:
  row.update(status='TIMEOUT',error=repr(error))
 except BaseException as error:
  row.update(status='ERROR',error=repr(error),traceback=traceback.format_exc())
 finally:
  row['duration_seconds']=time.monotonic()-t
  row['stdout']=identity(stdout);row['stderr']=identity(stderr);save()
 print('END '+name+' '+str(row.get('exit_code',row['status'])),flush=True)
 return row
try:
 init=run('git-init',['git','init','--quiet',str(DEST)],timeout=30)
 assert init['status']=='PASS','git init failed'
 fetch=run('git-fetch-exact-commit',['git','fetch','--no-tags','--depth=1',URL,COMMIT],cwd=DEST)
 if fetch['status']!='PASS':
  report.update(status='GIT_ACCESS_FAILED_CHECKER_NOT_RUN',failed_phase='git-fetch-exact-commit',
   complete_checkout_obtained=False,partial_source_used_for_full_closure=False,
   stop_reason='The normal Git fetch failed; no TLS/CA/proxy changes, alternate access path or incomplete source fallback was attempted.')
 else:
  checkout=run('git-checkout-exact-commit',['git','checkout','--detach',COMMIT],timeout=120,cwd=DEST)
  if checkout['status']!='PASS':
   report.update(status='CHECKOUT_FAILED_CHECKER_NOT_RUN',failed_phase='git-checkout-exact-commit',
    complete_checkout_obtained=False,partial_source_used_for_full_closure=False)
  else:
   head=run('git-source-identity',['git','show','-s','--format=%H%n%T','HEAD'],timeout=30,cwd=DEST)
   assert head['status']=='PASS'
   lines=(EVIDENCE/'git-source-identity.stdout').read_text().splitlines()
   assert len(lines)==2 and lines[0]==COMMIT
   status=run('git-status-before-checker',['git','status','--porcelain=v1','--untracked-files=all'],timeout=30,cwd=DEST)
   assert status['status']=='PASS' and not (EVIDENCE/'git-status-before-checker.stdout').read_bytes()
   report.update(status='CHECKOUT_READY_FOR_INSTRUCTIONS',complete_checkout_obtained=True,
    checkout_commit=lines[0],checkout_tree=lines[1],history_depth=1,source_tree_materialized_without_sparse_or_blob_filter=True,
    closure_checker_executions=0)
except BaseException as error:
 report.update(status='PREREQUISITE_ERROR_CHECKER_NOT_RUN',error=repr(error),traceback=traceback.format_exc())
finally:
 report['completed_utc']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime());save()
 print(json.dumps(report,sort_keys=True),flush=True)
sys.exit(0 if report['status']=='CHECKOUT_READY_FOR_INSTRUCTIONS' else 1)

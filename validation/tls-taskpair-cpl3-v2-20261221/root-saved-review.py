from pathlib import Path
import hashlib,json,os,subprocess,sys,time
os.umask(0o077)
base=Path('/home/qq/heptakernel-2a79-20261221/tls-taskpair-v2');src=base/'source';out=base/'root-pair-saved-review-r1';out.mkdir();tmp=out/'tmp';tmp.mkdir()
def identity(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
decoder=Path('/home/qq/heptakernel-2a79-20261221/tls-legacy/binutils244/root/usr/bin/x86_64-linux-gnu-objdump')
env=dict(os.environ,PATH=str(decoder.parent)+':/usr/bin:/bin',LD_LIBRARY_PATH='/home/qq/heptakernel-2a79-20261221/tls-legacy/binutils244/root/usr/lib/x86_64-linux-gnu',TMPDIR=str(tmp),PYTHONDONTWRITEBYTECODE='1')
paths=['default-authority-native-r1/report.json','default-authority-host-r3/report.json','transport-native-r1/report.json','pair-guest-r2/report.json','qualification-pair-r1/report.json']
before={name:identity(base/name) for name in paths}
commands=[
['tools/author_default_task_tls_authority_v2.py','--check'],
['tests/default_task_tls_authority_v2_build_support.py','--verify',str(base/paths[0])],
['tests/test_default_task_tls_authority_v2_host.py','--verify',str(base/paths[1])],
['tests/tls_taskpair_transport_v2_build_support.py','--verify',str(base/paths[2])],
['tests/test_tls_taskpair_v2.py','--verify',str(base/paths[3])]]
report=dict(schema='heptakernel.tls-taskpair-v2-root-saved-review.v1',status='FAIL',reports=before,new_subject_calls=0,new_guest_executions=0,default_runtime_connected=False,full_linux_acceptance='HOLD',commands=[],decoder=identity(decoder),verification_environment={k:env[k] for k in ('PATH','LD_LIBRARY_PATH','TMPDIR','PYTHONDONTWRITEBYTECODE')},started_unix=time.time())
try:
 assert identity(decoder)['sha256']=='96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f'
 for i,args in enumerate(commands):
  command=[sys.executable,'-I','-S','-B',str(src/args[0]),*args[1:]]
  r=subprocess.run(command,cwd=src,env=env,capture_output=True,timeout=600)
  so,se=out/f'check-{i}.stdout',out/f'check-{i}.stderr';so.write_bytes(r.stdout);se.write_bytes(r.stderr)
  report['commands'].append(dict(command=command,returncode=r.returncode,stdout=identity(so),stderr=identity(se)))
  assert r.returncode==0,(command,r.stderr.decode()[-3000:])
 assert {name:identity(base/name) for name in paths}==before
 native=json.loads((base/paths[0]).read_bytes());host=json.loads((base/paths[1]).read_bytes());guest=json.loads((base/paths[3]).read_bytes())
 report.update(status='PASS',original_checks_completed=5,original_reports_unchanged=True,native_graph=native['linked']['graph'],host_observations=host['observations'],guest_totals=guest['totals'],guest_stack_required_bytes=guest['guest_stack']['required_stack_bytes'],guest_saved_negative_controls=guest['controls']['negative_controls'])
except BaseException as exc:report['error']=repr(exc);raise
finally:
 report['finished_unix']=time.time();(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k not in ('commands','reports')},sort_keys=True))

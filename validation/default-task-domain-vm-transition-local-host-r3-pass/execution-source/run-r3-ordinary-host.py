import datetime,hashlib,json,pathlib,subprocess,sys,time
ROOT=pathlib.Path('/tmp/heptakernel-r3-source')
OUT=pathlib.Path('/tmp/heptakernel-r3-host')
COMMAND=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace/r3-host-command')
COMMAND.mkdir(exist_ok=False)
args=[sys.executable,'-I','-S','-B',str(ROOT/'tests/test_default_task_domain_vm_transition.py'),'--native-report','/tmp/heptakernel-r3-native/report.json','--prepared','/tmp/heptakernel-r3-prepared','--output',str(OUT)]
record=dict(schema='heptakernel.r3-complete-ordinary-host-command.v1',source_candidate='1b4c0c01c7c626411206e245446e22f4215ce418',independent_peer='9a09ab8e7b4abf7ada2db80546d51e3a138c4ff8',actual_static_evidence_commit='1cea4afb2078463a9e3cde470b0308fb569ccca8',command=args,cwd=str(ROOT),started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),status='RUNNING',scope='Complete reviewed ordinary allocated-buffer campaign; no protected, inaccessible, deliberately faulting, privileged, or modified-code entry.',distinct_full_execution=True)
def save():
 (COMMAND/'command.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
save();start=time.monotonic();code=None
try:
 with (COMMAND/'stdout.txt').open('wb') as out,(COMMAND/'stderr.txt').open('wb') as err:
  result=subprocess.run(args,cwd=ROOT,stdout=out,stderr=err,timeout=2700,check=False)
 code=result.returncode;record.update(status='PASS' if code==0 else 'FAIL',returncode=code)
except BaseException as error:
 record.update(status='ERROR',error=repr(error));raise
finally:
 record.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),elapsed_seconds=time.monotonic()-start)
 for name in ('stdout.txt','stderr.txt'):
  p=COMMAND/name
  if p.exists():
   b=p.read_bytes();record[name]=dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
 save()
if (OUT/'report.json').is_file():
 r=json.loads((OUT/'report.json').read_bytes())
 print(json.dumps(dict(command_status=record['status'],exit_code=code,elapsed_seconds=record['elapsed_seconds'],report_status=r.get('status'),host_qualified=r.get('host_qualified'),attempted_subject_calls=r.get('attempted_subject_calls'),actual_subject_calls=r.get('actual_subject_calls'),error=r.get('error')),sort_keys=True),flush=True)
sys.exit(code if code is not None else 1)

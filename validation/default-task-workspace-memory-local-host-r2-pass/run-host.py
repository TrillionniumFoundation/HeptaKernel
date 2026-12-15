import datetime,hashlib,json,pathlib,subprocess,sys,time,traceback
ROOT=pathlib.Path('/tmp/heptakernel-ram-source-complete')
OUT=pathlib.Path('/tmp/heptakernel-ram-host-r2')
COMMAND=pathlib.Path('/tmp/heptakernel-ram-host-command-r2')
COMMAND.mkdir(exist_ok=False)
args=[sys.executable,'-I','-S','-B',str(ROOT/'tests/test_default_task_workspace_memory.py'),'--native-report','/tmp/heptakernel-ram-native/report.json','--prepared','/tmp/heptakernel-ram-prepared-r2','--output',str(OUT)]
record=dict(schema='heptakernel.workspace-ram-complete-ordinary-command.v1',source_candidate='32b7b55f0fd7b96668c02fc1b6ea99e44662ed72',model_peer='d1d427f7a0f5109f3dfec52166f6c88357bc89bc',host_peer='6e2f782bed440ecc17ab2bdb8781bc5fd206a8e0',actual_static_evidence_commit='5aa88f2e7bc62535a4417d01729c9884495e2412',command=args,cwd=str(ROOT),started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),status='RUNNING',scope='Complete ordinary allocated-buffer campaign of two reviewed RAM exports; no protected/inaccessible pointers, deliberate faults, privileged actions, modified code or guest.')
def save():(COMMAND/'command.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
save();start=time.monotonic();code=None
try:
 with (COMMAND/'stdout.txt').open('wb') as out,(COMMAND/'stderr.txt').open('wb') as err:
  result=subprocess.run(args,cwd=ROOT,stdout=out,stderr=err,timeout=2700,check=False)
 code=result.returncode;record.update(status='PASS' if code==0 else 'FAIL',returncode=code)
except BaseException as error:
 record.update(status='ERROR',error=repr(error));(COMMAND/'exception.txt').write_text(traceback.format_exc());raise
finally:
 record.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),elapsed_seconds=time.monotonic()-start)
 for name in ('stdout.txt','stderr.txt','exception.txt'):
  p=COMMAND/name
  if p.exists():
   b=p.read_bytes();record[name]=dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
 save()
r=json.loads((OUT/'report.json').read_bytes())
print(json.dumps(dict(command_status=record['status'],exit_code=code,elapsed_seconds=record['elapsed_seconds'],status=r['status'],host_qualified=r['host_qualified'],actual_subject_calls=r['actual_subject_calls'],attempted_subject_calls=r['attempted_subject_calls'],complete_readback=r.get('complete_readback'),error=r.get('error')),sort_keys=True),flush=True)
sys.exit(code if code is not None else 1)

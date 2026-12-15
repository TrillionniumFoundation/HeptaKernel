import datetime,json,pathlib,subprocess,sys,time
ROOT=pathlib.Path('/tmp/heptakernel-r3-source')
OUT=pathlib.Path('/tmp/heptakernel-r3-prepared')
COMMAND=pathlib.Path('/tmp/heptakernel-r3-prepare-command')
COMMAND.mkdir(exist_ok=False)
args=[sys.executable,'-I','-S','-B',str(ROOT/'tests/test_default_task_domain_vm_transition.py'),'--prepare-only','--output',str(OUT)]
record=dict(schema='heptakernel.r3-pure-model-preparation-command.v1',source_candidate='1b4c0c01c7c626411206e245446e22f4215ce418',command=args,cwd=str(ROOT),started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),status='RUNNING',subject_calls=0,guest_calls=0)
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
 record.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),elapsed_seconds=time.monotonic()-start);save()
if (OUT/'report.json').is_file():
 report=json.loads((OUT/'report.json').read_bytes());print(json.dumps(dict(command_status=record['status'],exit_code=code,elapsed_seconds=record['elapsed_seconds'],report_status=report.get('status'),subject_calls=report.get('actual_subject_calls'),inventory=report.get('model_only_inventory'),error=report.get('error')),sort_keys=True),flush=True)
sys.exit(code if code is not None else 1)

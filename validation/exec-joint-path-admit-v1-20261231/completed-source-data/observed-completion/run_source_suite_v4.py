from pathlib import Path
import hashlib,json,subprocess,sys,time,traceback
BASE=Path('/tmp/HeptaKernel-joint-admit-532aafcf-v2');ROOT=BASE/'source'
mode=sys.argv[1];assert mode in ('smoke','full')
process=BASE/('process-'+mode+'-v4');process.mkdir(exist_ok=False)
out=BASE/('attempt-01-smoke' if mode=='smoke' else 'attempt-01-data')
script=ROOT/'tests/test_disk_init_exec_joint_path_admit_source_v1.py'
argv=[sys.executable,'-I','-S','-B',str(script),'--output',str(out)]+(['--smoke'] if mode=='smoke' else [])
sha=lambda b:hashlib.sha256(b).hexdigest()
record=dict(argv=argv,cwd=str(ROOT),timeout_seconds=1200,source_sha256=sha(script.read_bytes()),source_bytes=script.stat().st_size,
            output=str(out),status='PENDING',previous_attempt_status='INTERRUPTED_TERMINAL_UNKNOWN',previous_attempt_git='5f1352cf4abb983ea21ba6fe0708f022033f4106',native_subject_executions=0,guest_executions=0)
def save():(process/'command.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
save()
try:
 with (process/'stdout').open('xb') as stdout,(process/'stderr').open('xb') as stderr:
  result=subprocess.run(argv,cwd=ROOT,stdout=stdout,stderr=stderr,timeout=1200)
 record.update(status='COMPLETED',returncode=result.returncode)
except BaseException as error:
 record.update(status='EXCEPTION',error_type=type(error).__name__,error=str(error))
 (process/'supervisor.traceback').write_text(traceback.format_exc());raise
finally:
 record['streams']={name:dict(bytes=(process/name).stat().st_size,sha256=sha((process/name).read_bytes())) for name in ('stdout','stderr') if (process/name).exists()}
 save()
print(json.dumps(record,sort_keys=True),flush=True)
if result.returncode:
 print((process/'stderr').read_text(),file=sys.stderr)
 raise SystemExit(result.returncode)
print((process/'stdout').read_text().splitlines()[-1],flush=True)

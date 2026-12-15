python3 -I -S -B - <<'PYCODE'
import datetime,hashlib,json,subprocess,sys
from pathlib import Path
output=Path('build/default-task-domain-vm-transition-behavior-commands')
command=[sys.executable,'-I','-S','-B','tests/test_default_task_domain_vm_transition.py',
    '--native-report','build/default-task-domain-vm-transition-native/report.json',
    '--prepared','build/default-task-domain-vm-transition-prepared',
    '--output','build/default-task-domain-vm-transition-host']
stdout=output/'02-host.stdout';stderr=output/'02-host.stderr'
row=dict(command=command,status='RUNNING',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
record=output/'02-host.json';record.write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
try:
    with stdout.open('xb') as out,stderr.open('xb') as err:
        result=subprocess.run(command,stdout=out,stderr=err,timeout=1200)
    row.update(returncode=result.returncode,status='PASS' if result.returncode==0 else 'FAIL')
except BaseException as error:
    row.update(status='FAIL',error=repr(error));raise
finally:
    row.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    for name,path in (('stdout',stdout),('stderr',stderr)):
        if path.is_file():
            raw=path.read_bytes();row[name]=dict(path=str(path.resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            print(raw.decode('utf-8',errors='replace'),end='',flush=True)
    record.write_text(json.dumps(row,indent=2,sort_keys=True)+'\n');print(json.dumps(row,sort_keys=True),flush=True)
if result.returncode:raise SystemExit(1)
PYCODE

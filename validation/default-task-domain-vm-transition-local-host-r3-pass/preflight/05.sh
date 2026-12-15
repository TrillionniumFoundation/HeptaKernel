python3 -I -S -B - <<'PYCODE'
import datetime,hashlib,json,subprocess,sys
from pathlib import Path
output=Path('build/default-task-domain-vm-transition-commands')
command=[sys.executable,'-I','-S','-B','tests/default_task_domain_vm_transition_build_support.py',
    '--core-compiler','build/core-compiler/native-compiler',
    '--disjoint-compiler-dir','build/link-disjoint-compiler',
    '--views-compiler-dir','build/link-views-compiler',
    '--output','build/default-task-domain-vm-transition-native']
stdout=output/'06-component.stdout';stderr=output/'06-component.stderr'
row=dict(command=command,status='RUNNING',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
record=output/'06-component.json';record.write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
try:
    with stdout.open('xb') as out,stderr.open('xb') as err:
        result=subprocess.run(command,stdout=out,stderr=err,timeout=900)
    row.update(returncode=result.returncode,status='PASS' if result.returncode==0 else 'FAIL')
except BaseException as error:
    row.update(status='FAIL',error=repr(error));raise
finally:
    row.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    for name,path in (('stdout',stdout),('stderr',stderr)):
        if path.is_file():
            raw=path.read_bytes()
            row[name]=dict(path=str(path.resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            print(raw.decode('utf-8',errors='replace'),end='',flush=True)
    record.write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
    print(json.dumps(row,sort_keys=True),flush=True)
if result.returncode:raise SystemExit(1)
PYCODE

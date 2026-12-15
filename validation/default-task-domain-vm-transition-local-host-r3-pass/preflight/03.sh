python3 -I -S -B - <<'PYCODE'
import datetime,hashlib,json,subprocess,sys
from pathlib import Path
output=Path('build/default-task-domain-vm-transition-behavior-commands');output.mkdir(parents=True,exist_ok=True)
command=[sys.executable,'-I','-S','-B','tests/test_default_task_domain_vm_transition.py',
    '--prepare-only','--output','build/default-task-domain-vm-transition-prepared']
stdout=output/'01-prepare.stdout';stderr=output/'01-prepare.stderr'
row=dict(command=command,status='RUNNING',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
record=output/'01-prepare.json';record.write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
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
            raw=path.read_bytes();row[name]=dict(path=str(path.resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            print(raw.decode('utf-8',errors='replace'),end='',flush=True)
    record.write_text(json.dumps(row,indent=2,sort_keys=True)+'\n');print(json.dumps(row,sort_keys=True),flush=True)
if result.returncode:raise SystemExit(1)
report=json.loads(Path('build/default-task-domain-vm-transition-prepared/report.json').read_bytes())
assert report['schema']=='heptakernel.default-task-domain-vm-transition-prepared.v1' and report['status']=='PREPARED'
assert report['design']['planned_subject_entries']==6136 and report['design']['planned_root_reuses']==4308
assert report['design']['planned_distinct_allocations']==14100
assert report['design']['planned_root_arguments']==18408
assert report['design']['planned_lifetimes']==4684
assert report['design']['planned_retired_nonargument_roots']==48
assert report['design']['planned_lifetimes_with_nonargument_retirement']==32
assert report['model_only_inventory']['retired_nonargument_roots']==48
assert report['model_only_inventory']['lifetimes_with_nonargument_retirement']==32
assert report['host_qualified'] is report['runtime_qualified'] is False
assert report['design']['planned_by_entry']==dict(prepare=1444,validate=4692)
assert len(report['design']['planned_categories'])==26
assert (report['design']['planned_max_live_roots'],report['design']['planned_max_live_payload_bytes'])==(5,1294672)
assert report['subject_library_loaded'] is False and report['model_inventory_is_not_actual_call_count'] is True
assert report['storage_protocol']=='heptakernel.ordinary-retained-lifetime-stream.v1'
assert all(report[name]==0 for name in ('actual_subject_calls','compiler_executions',
    'guest_executions','privileged_subject_calls','source_control_compilations'))
PYCODE

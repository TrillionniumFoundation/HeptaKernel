python3 -I -S -B - <<'PYCODE'
import datetime,hashlib,json,subprocess,sys
from pathlib import Path
output=Path('build/default-task-workspace-mapping-behavior-commands');output.mkdir(parents=True,exist_ok=True)
command=[sys.executable,'-I','-S','-B','tests/test_default_task_workspace_mapping.py',
    '--prepare-only','--output','build/default-task-workspace-mapping-prepared']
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
report=json.loads(Path('build/default-task-workspace-mapping-prepared/report.json').read_bytes())
assert report['schema']=='heptakernel.default-task-workspace-mapping-prepared.v1' and report['status']=='PREPARED'
assert report['design']['designed_calls']==7940
assert report['design']['designed_entries']==dict(prepare=690,check=7250)
assert len(report['design']['designed_categories'])==26
assert report['design']['designed_root_reuses']==528
assert report['design']['designed_allocations']==23292
assert report['design']['designed_lifetimes']==7748
assert report['design']['designed_argument_payload_bytes']==4108346662
assert report['design']['dormant_retirement_lifetimes']==48
assert report['design']['dormant_root_retirements']==48
assert (report['design']['max_live_roots'],report['design']['max_live_payload_bytes'])==(4,788544)
assert report['model_only_inventory']['complete_entries']==7940
assert report['model_only_inventory']['root_arguments']==23820
assert report['model_only_inventory']['retired_nonargument_roots']==48
assert report['model_only_inventory']['lifetimes_with_nonargument_retirement']==48
assert report['actual_completed_model_inventory_rows']==7940
assert report['design_is_authored_descriptor_not_execution_receipt'] is True
assert report['host_qualified'] is report['runtime_qualified'] is False
assert report['subject_library_loaded'] is False and report['model_inventory_is_not_actual_call_count'] is True
assert report['storage_protocol']=='retained-lifetime-v1'
assert all(report[name]==0 for name in ('actual_subject_calls','compiler_executions',
    'guest_executions','privileged_subject_calls','source_control_compilations'))
PYCODE

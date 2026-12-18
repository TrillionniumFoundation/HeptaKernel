#!/usr/bin/env python3
"""Archive only completed106 originals; no project verifier or image is executed."""
import hashlib,importlib.util,json,os,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
CONFIG=json.loads((TASK/'archive-config.json').read_bytes())
assert str(TASK)==CONFIG['task']
def identity(path):
    path=Path(path);data=path.read_bytes()
    return dict(path=str(path),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest())
def save(path,value):
    with Path(path).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
def links():
    result={}
    for name,target in CONFIG['expected_links'].items():
        assert Path(name).is_symlink()
        result[name]=os.readlink(name)
        assert result[name]==target
    return result
started=time.monotonic()
report=dict(schema='heptakernel.completed106-original-evidence-archive-execution.v1',
 status='FAILED',source_commit=CONFIG['source_commit'],source_tree=CONFIG['source_tree'],
 original_job=CONFIG['original_job'],original_revision=CONFIG['original_revision'],
 project_verifier_executions=0,new_native_executions=0,new_guest_executions=0,new_linux_executions=0,
 original_jobs_restarted=False,full_linux_acceptance='HOLD',runtime_qualified_changed=False,
 selected_scopes=CONFIG['engine']['selections'],excluded_active_scopes=CONFIG['excluded_active_scopes'])
try:
    assert sys.executable=='/usr/bin/python3.12' and not sys.flags.optimize
    python=identity(Path(sys.executable).resolve())
    assert python['sha256']==CONFIG['python_sha256']
    engine_path=TASK/'archive_engine.py'
    engine_id=identity(engine_path)
    assert engine_id['sha256']==CONFIG['engine_sha256'] and engine_id['git_blob_sha1']==CONFIG['engine_blob']
    before_links=links()
    scopes=[Path(row['path']) for row in CONFIG['engine']['selections']]
    for name in CONFIG['excluded_active_scopes']:
        excluded=Path(name)
        assert all(not path.is_relative_to(excluded) and not excluded.is_relative_to(path) for path in scopes)
    assert Path(CONFIG['original_revision']) in scopes
    assert len(scopes)==30
    spec=importlib.util.spec_from_file_location('completed106_archive_engine',engine_path)
    engine=importlib.util.module_from_spec(spec);spec.loader.exec_module(engine)
    result=engine.run(CONFIG['engine'],TASK)
    assert result['status']=='PASS'
    assert result['final_original_paths_types_metadata_and_bytes_unchanged'] is True
    assert result['every_archive_member_reopened_and_verified'] is True
    assert result['every_raw_volume_reopened_and_verified'] is True
    assert links()==before_links and identity(engine_path)==engine_id
    report.update(status='PASS',engine=engine_id,python=python,original_symlinks_unchanged=before_links,
        archive=result,selected_originals_read_only=True,
        original_runtime_source_and_matrix_not_written=True)
except BaseException as error:
    report.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc())
    traceback.print_exc()
    raise
finally:
    report['duration_seconds']=time.monotonic()-started
    save(TASK/'archive-execution-report.json',report)
    print(json.dumps({key:report[key] for key in ('status','error','duration_seconds') if key in report},sort_keys=True),flush=True)

import json,hashlib,subprocess,sys,time,datetime
from pathlib import Path
root=Path('/home/qq/heptakernel-workspace-951e7f116f9f')
producers=Path('/home/qq/heptakernel-runtime98-951e7f116f9f/.toolchain')
previous=root/'build/task-workspace-memory-ai395-20261219'
output=root/'build/task-workspace-memory-ai395-r2-20261219'
candidate='0f7fb4295ce5a4aaccddbc85e6dfe90dab7b11bc'
def git(*args): return subprocess.check_output(['git','-C',str(root),*args],text=True).strip()
def stamp(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def identity(path):
    raw=Path(path).read_bytes()
    return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,data): path.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
assert git('rev-parse','HEAD')==candidate and git('status','--porcelain','--untracked-files=all')==''
assert not output.exists()
output.mkdir(parents=True)
checkout=json.loads((previous/'checkout.json').read_bytes())
save(output/'checkout.json',checkout)
for item in checkout['files']:
    actual=identity(root/item['path'])
    assert (actual['bytes'],actual['sha256'])==(item['bytes'],item['sha256'])
assert not (output/'native').exists() and not (output/'host').exists()
sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import default_task_workspace_memory_build_support as native
core=producers/'core-compiler/native-compiler'
lock=json.loads((root/'compatibility/hia-toolchain-lock.json').read_bytes())
assert identity(core)['sha256']==lock['compiler_sha256']
start=stamp(); tick=time.monotonic()
qualification=dict(core=identity(core),views=native.views.validate_compiler(producers/'views-compiler'),disjoint=native.disjoint.validate_compiler(producers/'disjoint-compiler'),started_utc=start,finished_utc=stamp(),elapsed_seconds=time.monotonic()-tick,subject_calls=0)
save(output/'independent-producer-validation.json',qualification)
print(json.dumps(dict(stage='producer-validation',status='PASS',elapsed_seconds=qualification['elapsed_seconds'])),flush=True)
commands=[]
def run(name,args):
    started=stamp(); tick=time.monotonic()
    with (output/(name+'.stdout')).open('xb') as out,(output/(name+'.stderr')).open('xb') as err:
        result=subprocess.run(args,cwd=root,stdout=out,stderr=err)
    receipt=dict(command=args,cwd=str(root),started_utc=started,finished_utc=stamp(),elapsed_seconds=time.monotonic()-tick,exit_code=result.returncode)
    save(output/(name+'-command.json'),receipt)
    commands.append(dict(stage=name,**receipt))
    print(json.dumps(commands[-1]),flush=True)
    if result.returncode: raise SystemExit(result.returncode)
run('prepare',['/usr/bin/python3','-I','-S','-B','tests/test_default_task_workspace_memory.py','--prepare-only','--output',str(output/'prepared')])
assert json.loads((output/'prepared/report.json').read_bytes())['status']=='PREPARED'
run('native',['/usr/bin/python3','-I','-S','-B','tests/default_task_workspace_memory_build_support.py','--core-compiler',str(core),'--views-compiler-dir',str(producers/'views-compiler'),'--disjoint-compiler-dir',str(producers/'disjoint-compiler'),'--output',str(output/'native')])
built=json.loads((output/'native/report.json').read_bytes())
assert built['status']=='COMPILED' and built['subject_entry_calls']==0 and built['guest_executions']==0
run('host',['/usr/bin/python3','-I','-S','-B','tests/test_default_task_workspace_memory.py','--native-report',str(output/'native/report.json'),'--prepared',str(output/'prepared'),'--output',str(output/'host')])
report=json.loads((output/'host/report.json').read_bytes())
assert report['status']=='PASS' and report['host_qualified'] is True
assert report['actual_subject_calls']==report['attempted_subject_calls']==5209
assert report['runtime_qualified'] is False and report['guest_executions']==0
run('replay',['/usr/bin/python3','-I','-S','-B','tests/test_default_task_workspace_memory.py','--replay-only','--output',str(output/'host')])
replayed=json.loads((output/'replay.stdout').read_bytes())
assert replayed==report
assert git('rev-parse','HEAD')==candidate and git('status','--porcelain','--untracked-files=all')==''
for item in checkout['files']:
    actual=identity(root/item['path'])
    assert (actual['bytes'],actual['sha256'])==(item['bytes'],item['sha256'])
summary=dict(schema='heptakernel.workspace-memory-ai395-qualification.v1',status='PASS',prior_launch_unknown_job='1a290cce1a2-774e-a410',prior_future_launch_fenced=True,prior_historical_execution='unknown',candidate=candidate,parent=checkout['parent'],tree=checkout['tree'],same_head_and_clean_tree=True,actual_subject_calls=5209,attempted_subject_calls=5209,host_qualified=True,runtime_qualified=False,guest_executions=0,standalone_saved_replay_exit_code=0,saved_replay_additional_subject_calls=0,commands=commands,prepared_report=identity(output/'prepared/report.json'),native_report=identity(output/'native/report.json'),host_report=identity(output/'host/report.json'),saved_replay_stdout=identity(output/'replay.stdout'),object_sha256=built['graph']['object_sha256'],stack=built['stack'],complete_readback=report['complete_readback'],continuity=report['execution']['continuity'])
save(output/'qualification-summary.json',summary)
print(json.dumps({k:summary[k] for k in ['status','candidate','actual_subject_calls','attempted_subject_calls','host_qualified','runtime_qualified','guest_executions','standalone_saved_replay_exit_code','same_head_and_clean_tree']}),flush=True)

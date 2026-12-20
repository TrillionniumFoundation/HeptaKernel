import json,hashlib,subprocess,sys,time,datetime
from pathlib import Path
source=Path('/home/qq/heptakernel-runtime98-951e7f116f9f')
root=Path('/home/qq/heptakernel-workspace-mapping-951e7f116f9f')
audit=Path('/home/qq/heptakernel-workspace-mapping-checkout-951e7f116f9f')
producers=source/'.toolchain'
candidate='a8a5c1a0f796799ab2f12b5bb58fc8ae662a581a'
parent='8fe520a1fef47ea555f0f1c2eceb84519ceb63ef'
expected=json.loads("[{\"path\":\".github/workflows/native-default-task-workspace-mapping-behavior.yml\",\"bytes\":75742,\"sha256\":\"1a89966222329de306c6b29f3c056e84afc1cd5c0a341a8166e2c47ef3f730ee\",\"git_blob\":\"4f89aab4464172622a50e18c37f105f93d038712\"},{\"path\":\".github/workflows/native-default-task-workspace-mapping-compile.yml\",\"bytes\":41942,\"sha256\":\"db65fed429e61a6a582586ac0ee2d6553dc6483b007e1f3f5ceffb462e0a7cac\",\"git_blob\":\"91713ffb2d12cf4b5ff091cba60747a11560fede\"},{\"path\":\"compatibility/default-task-workspace-mapping-abi.json\",\"bytes\":44219,\"sha256\":\"3fb3598a80648fdce88519ae29df0ae470145096f31c3fc9641d991cd3b1045f\",\"git_blob\":\"bd941a21d4e0f199534832d107bea08aaf756c91\"},{\"path\":\"docs/native-default-task-workspace-mapping-compile.md\",\"bytes\":19094,\"sha256\":\"b665175c18173f83e705e482a40730ee45877b71cff1c74276ca03e6387e946f\",\"git_blob\":\"86ca5b35174e28b956fd13575ad216408a6e5ef7\"},{\"path\":\"docs/native-default-task-workspace-mapping-host.md\",\"bytes\":27772,\"sha256\":\"8d9b69f09895ea74a1315eafd0d5ad91d64830c01c5b23125b68fd9f84401c42\",\"git_blob\":\"31e3e6baac7b501700cecd0c6658297518cb1c1c\"},{\"path\":\"docs/native-default-task-workspace-mapping-model.md\",\"bytes\":19146,\"sha256\":\"f181c35c3272df6947179e23a2c0b1e0d55cb010beb20a3435d5ee6a5f88e460\",\"git_blob\":\"2011c4017bc440d597eefff887be563bd7505b80\"},{\"path\":\"docs/native-default-task-workspace-mapping.md\",\"bytes\":21068,\"sha256\":\"56ee80c8fb10fd6fa5e623c160737e20a9ae2ac1e608c558c1a32714b1c9bd3c\",\"git_blob\":\"0f72edd91513f94162155a557cd5a0a68d0f69da\"},{\"path\":\"src/default_task_workspace_mapping.hepta\",\"bytes\":28913,\"sha256\":\"26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476\",\"git_blob\":\"fd5d4bb9abd5ccb248ef6234b72709ed4fbb819b\"},{\"path\":\"tests/default_task_workspace_mapping_boot_binding.py\",\"bytes\":17700,\"sha256\":\"ba425c6f3b4e2ef2fdc2eb7ec39da1b617b64c115dfdb376fa818c376245894d\",\"git_blob\":\"fd4cb203faaed40dc4f90641434875f01e3d3927\"},{\"path\":\"tests/default_task_workspace_mapping_build_support.py\",\"bytes\":76144,\"sha256\":\"2e0436595bf40800cb504d2929a7d5010ecf6903bf8d719adde66e37d844e55a\",\"git_blob\":\"6e93e695d1a4987734207330f98bba2fadedf0a7\"},{\"path\":\"tests/default_task_workspace_mapping_cases.py\",\"bytes\":38269,\"sha256\":\"3be4761c110caac27fe46d5baec1b719223fad06172c1af2824cc6629350bf23\",\"git_blob\":\"2e8983876da81e8c069a6de7896eafb26006ca99\"},{\"path\":\"tests/default_task_workspace_mapping_oracle.py\",\"bytes\":18665,\"sha256\":\"dd626ca35aea94afbd8ce52a681cfe53ba3f4f43ebbbcac02b36fb60bf70ef98\",\"git_blob\":\"9bbabcb19549c16c04adfc25269e4f7b25c5cc8b\"},{\"path\":\"tests/fixtures/default_task_workspace_mapping_legacy_boot.S\",\"bytes\":21429,\"sha256\":\"f65c92ab3953bc1b79fc6daf5ae822bac283bac23f2e61ee19ecbfb11b757f38\",\"git_blob\":\"7dcfd793a41b2e38124c90465fe9b33c8c6fb9e6\"},{\"path\":\"tests/test_default_task_workspace_mapping.py\",\"bytes\":60209,\"sha256\":\"abc0d1031cad1710fa8dc51bb8a78a93f1def78ea9e84b953f7c1db77b39bbf5\",\"git_blob\":\"6dbe755ab896e774a879b429278e9c4bd96d5421\"}]")
def stamp(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def save(path,data): path.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def git(*args): return subprocess.check_output(['git','-C',str(root),*args],text=True).strip()
commands=[]
def run(name,args,cwd,logs):
    started=stamp(); tick=time.monotonic()
    with (logs/(name+'.stdout')).open('xb') as out,(logs/(name+'.stderr')).open('xb') as err:
        result=subprocess.run(args,cwd=cwd,stdout=out,stderr=err)
    receipt=dict(command=args,cwd=str(cwd),started_utc=started,finished_utc=stamp(),elapsed_seconds=time.monotonic()-tick,exit_code=result.returncode)
    save(logs/(name+'-command.json'),receipt)
    commands.append(dict(stage=name,**receipt))
    print(json.dumps(dict(stage=name,exit_code=result.returncode,elapsed_seconds=receipt['elapsed_seconds'],finished_utc=receipt['finished_utc'])),flush=True)
    if result.returncode: raise SystemExit(result.returncode)
assert source.is_dir() and not root.exists() and not audit.exists()
audit.mkdir()
run('fetch',['git','-C',str(source),'fetch','--no-write-fetch-head','--no-tags','https://github.com/TrillionniumFoundation/HeptaKernel.git',candidate],source,audit)
run('worktree',['git','-C',str(source),'worktree','add','--detach',str(root),candidate],source,audit)
assert git('rev-parse','HEAD')==candidate and git('rev-parse','HEAD^')==parent
assert git('status','--porcelain','--untracked-files=all')==''
assert sorted(git('diff','--name-only','HEAD^','HEAD').splitlines())==sorted(row['path'] for row in expected)
for item in expected:
    raw=(root/item['path']).read_bytes()
    assert len(raw)==item['bytes'] and hashlib.sha256(raw).hexdigest()==item['sha256']
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==item['git_blob']
output=root/'build/task-workspace-mapping-ai395-r1-20261219'
output.mkdir(parents=True,exist_ok=False)
checkout=dict(candidate=candidate,parent=parent,tree=git('rev-parse','HEAD^{tree}'),files=expected,tracked_tree_clean=True,exact_candidate_verified=True)
save(output/'checkout.json',checkout)
sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import default_task_workspace_mapping_build_support as native
core=producers/'core-compiler/native-compiler'
lock=json.loads((root/'compatibility/hia-toolchain-lock.json').read_bytes())
assert identity(core)['sha256']==lock['compiler_sha256']
start=stamp();tick=time.monotonic()
qualification=dict(core=identity(core),views=native.views.validate_compiler(producers/'views-compiler'),disjoint=native.disjoint.validate_compiler(producers/'disjoint-compiler'),started_utc=start,finished_utc=stamp(),elapsed_seconds=time.monotonic()-tick,subject_calls=0)
save(output/'independent-producer-validation.json',qualification)
print(json.dumps(dict(stage='producer-validation',status='PASS',elapsed_seconds=qualification['elapsed_seconds'])),flush=True)
run('prepare',['/usr/bin/python3','-I','-S','-B','tests/test_default_task_workspace_mapping.py','--prepare-only','--output',str(output/'prepared')],root,output)
prepared=json.loads((output/'prepared/report.json').read_bytes())
assert prepared['status']=='PREPARED' and prepared['actual_subject_calls']==0
assert prepared['actual_completed_model_inventory_rows']==7940
run('native',['/usr/bin/python3','-I','-S','-B','tests/default_task_workspace_mapping_build_support.py','--core-compiler',str(core),'--views-compiler-dir',str(producers/'views-compiler'),'--disjoint-compiler-dir',str(producers/'disjoint-compiler'),'--output',str(output/'native')],root,output)
built=json.loads((output/'native/report.json').read_bytes())
assert built['status']=='COMPILED' and built['subject_entry_calls']==0 and built['guest_executions']==0
assert built['total_subject_object_compiles']==28 and built['original_native_gate_calls_with_subject_inputs']==6
assert built['ordinary_export_count']==11 and built['native_object_count']==6
assert built['stack']['required_stack_bytes']==65200
assert built['boot_layout']['status']=='PASS' and built['boot_layout']['host_assembler_invocations']==2
run('host',['/usr/bin/python3','-I','-S','-B','tests/test_default_task_workspace_mapping.py','--native-report',str(output/'native/report.json'),'--prepared',str(output/'prepared'),'--output',str(output/'host')],root,output)
report=json.loads((output/'host/report.json').read_bytes())
assert report['status']=='PASS' and report['host_qualified'] is True
assert report['actual_subject_calls']==report['attempted_subject_calls']==7940
assert report['runtime_qualified'] is False and report['guest_executions']==0
run('replay',['/usr/bin/python3','-I','-S','-B','tests/test_default_task_workspace_mapping.py','--replay-only','--output',str(output/'host')],root,output)
assert json.loads((output/'replay.stdout').read_bytes())==report
assert git('rev-parse','HEAD')==candidate and git('status','--porcelain','--untracked-files=all')==''
for item in expected:
    actual=identity(root/item['path'])
    assert (actual['bytes'],actual['sha256'])==(item['bytes'],item['sha256'])
summary=dict(schema='heptakernel.workspace-mapping-ai395-qualification.v1',status='PASS',candidate=candidate,parent=parent,tree=checkout['tree'],same_head_and_clean_tree=True,actual_subject_calls=7940,attempted_subject_calls=7940,host_qualified=True,runtime_qualified=False,guest_executions=0,standalone_saved_replay_exit_code=0,saved_replay_additional_subject_calls=0,commands=commands,prepared_report=identity(output/'prepared/report.json'),native_report=identity(output/'native/report.json'),host_report=identity(output/'host/report.json'),saved_replay_stdout=identity(output/'replay.stdout'),boot_layout_report=identity(output/'native/boot-layout/report.json'),object_sha256=built['graph']['object_sha256'],stack=built['stack'],complete_readback=report['complete_readback'],continuity=report['execution']['continuity'],source_closure=dict(prepared=len(prepared['source_inputs']),native=len(built['source_inputs']),host=len(report['source_inputs'])),host_assembler_invocations=2,hia_subject_object_compiles=28,original_native_gate_calls=6)
save(output/'qualification-summary.json',summary)
print(json.dumps({key:summary[key] for key in ('status','candidate','actual_subject_calls','attempted_subject_calls','host_qualified','runtime_qualified','guest_executions','standalone_saved_replay_exit_code','same_head_and_clean_tree')}),flush=True)

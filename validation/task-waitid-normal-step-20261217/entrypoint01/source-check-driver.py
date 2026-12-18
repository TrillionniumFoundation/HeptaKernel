#!/usr/bin/env python3
"""One source-only validation of normal-step Make/CI entrypoints."""
import ast, hashlib, json, os, platform, re, shlex, subprocess, sys, time, traceback
from pathlib import Path
import yaml

ROOT=Path('/tmp/heptakernel-waitid-normal-step-entry-d70c17/review01')
SOURCE=ROOT/'source'
REPORT=ROOT/'source-syntax-report.json'
PACKET=ROOT/'packet.json'
def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())
def save():
    REPORT.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
def run(argv,*,cwd,input=None):
    row=dict(argv=list(map(str,argv)),cwd=str(cwd),execution_kind='source syntax or Make -n only')
    result['subprocesses'].append(row);save()
    try:
        p=subprocess.run(row['argv'],cwd=cwd,input=input,text=True,capture_output=True,
            timeout=20,env={'PATH':os.environ['PATH'],'LC_ALL':'C.UTF-8'})
        row.update(returncode=p.returncode,stdout=p.stdout,stderr=p.stderr)
    except BaseException as e:
        row.update(error=repr(e));save();raise
    save();assert p.returncode==0,row
    return p
started=time.monotonic()
result=dict(schema='heptakernel.task-waitid-normal-step-entry-source-syntax.v1',status='FAIL',
    source_only=True,python=sys.version,platform=platform.platform(),yaml_version=yaml.__version__,
    baseline_commit='d70c17f87fb607762a072ddfd1e06b8bbfc1c8d9',
    subprocesses=[],files=[],workflow_run_blocks=[],inline_python=[],
    make_dry_runs=[],yaml_parses=0,bash_syntax_checks=0,python_ast_parses=0,
    python_bytecode_compiles=0,make_dry_run_count=0,project_imports=0,
    source_author_invocations=0,model_prepare_invocations=0,compiler_invocations=0,
    component_native_entries=0,linux_wait_syscalls=0,guest_executions=0,h_invocations=0,
    git_workflow_dispatches=0,git_ref_updates=0,old_make_include_parses=0,
    original_six_component_files_modified=False,native_qualification_claim=False)
save()
try:
    raw_packet=PACKET.read_bytes()
    assert len(raw_packet)==314007
    assert hashlib.sha256(raw_packet).hexdigest()=='d328e7a419dd9fe6038a2c5d6adf8c0c37fdd21fafbb81714b477a701b36d0f4'
    packet=json.loads(raw_packet);result['packet_identity']=identity(raw_packet)
    assert packet['baseline_commit']==result['baseline_commit']
    SOURCE.mkdir(exist_ok=False)
    names=set()
    for row in packet['files']:
        name=row['path'];assert name not in names and not Path(name).is_absolute() and '..' not in Path(name).parts
        names.add(name);raw=row['content'].encode('utf-8')
        assert identity(raw)=={key:row[key] for key in ('bytes','sha256','git_blob')}
        target=SOURCE/name;target.parent.mkdir(parents=True,exist_ok=True)
        with target.open('xb') as f:assert f.write(raw)==len(raw)
        assert target.read_bytes()==raw;target.chmod(0o400)
        result['files'].append(dict(path=name,**identity(raw),mode=oct(target.stat().st_mode&0o777)))
    assert names=={'Makefile','tools/task_waitid_normal_step.mk',
        '.github/workflows/native-hia-task-waitid-normal-step.yml','docs/native-task-waitid-normal-step-host.md'}
    appended=packet['append'].encode();new=(SOURCE/'Makefile').read_bytes()
    assert new.endswith(appended) and len(appended)==42
    old=new[:-len(appended)]
    assert identity(old)==packet['baseline_make']
    before=ROOT/'baseline'/'Makefile';before.parent.mkdir(exist_ok=False)
    with before.open('xb') as f:assert f.write(old)==len(old)
    before.chmod(0o400);assert before.read_bytes()==old
    assert old.count(b'include tools/task_waitid_normal_step.mk')==0
    assert new.count(b'include tools/task_waitid_normal_step.mk')==1
    old_includes=re.findall(rb'^include .+$',old,re.M)
    assert len(old_includes)==129
    assert re.findall(rb'^include .+$',new,re.M)==old_includes+[b'include tools/task_waitid_normal_step.mk']
    assert re.findall(rb'^\.DEFAULT_GOAL.*$',old,re.M)==re.findall(rb'^\.DEFAULT_GOAL.*$',new,re.M)
    assert re.findall(rb'^all:.*$',old,re.M)==re.findall(rb'^all:.*$',new,re.M)
    result['main_make_delta']=dict(before=identity(old),after=identity(new),appended_utf8=appended.decode(),
        appended_bytes=42,old_prefix_byte_identical=True,old_129_includes_byte_identical=True,
        old_default_and_all_target_unchanged=True,old_include_files_not_loaded_or_executed=True)
    mk=(SOURCE/'tools/task_waitid_normal_step.mk').read_text()
    assert not re.search(r'(?m)^\s*(?:-?include|sinclude)\b',mk)
    assert not re.search(r'\$\(\s*(?:shell|file|eval|MAKE)\b',mk)
    assert not re.search(r'(?m)^\t\s*\+',mk)
    target_names=['prepare-task-waitid-normal-step','build-task-waitid-normal-step-native',
        'test-task-waitid-normal-step-host','verify-task-waitid-normal-step-saved']
    actual_targets=re.findall(r'(?m)^([a-z][a-z0-9-]*):\s*$',mk)
    assert actual_targets==target_names,actual_targets
    assert len(re.findall(r'(?m)^\t\$\(PYTHON\)',mk))==4
    assert re.findall(r'\$\(([^)]+)\)',mk)==[
        'TASK_WAITID_NORMAL_STEP_NATIVE_OUTPUT','TASK_WAITID_NORMAL_STEP_HOST_OUTPUT','PYTHON',
        'TASK_WAITID_NORMAL_STEP_PREPARED_OUTPUT','PYTHON','TASK_WAITID_NORMAL_STEP_CORE_COMPILER',
        'TASK_WAITID_NORMAL_STEP_DISJOINT_COMPILER_DIR','TASK_WAITID_NORMAL_STEP_NATIVE_OUTPUT',
        'PYTHON','TASK_WAITID_NORMAL_STEP_NATIVE_REPORT','TASK_WAITID_NORMAL_STEP_HOST_OUTPUT',
        'PYTHON','TASK_WAITID_NORMAL_STEP_SAVED_REPORT']
    result['make_safety']=dict(standalone_fragment_only=True,recipe_commands_can_only_be_printed=True,
        no_recursive_make_or_parse_time_execution=True,independent_targets=target_names,
        old_targets_and_default_not_evaluated=True)
    wfpath=SOURCE/'.github/workflows/native-hia-task-waitid-normal-step.yml'
    workflow=yaml.load(wfpath.read_text(),Loader=yaml.BaseLoader);result['yaml_parses']+=1
    assert set(workflow['on'])=={'workflow_dispatch','push','pull_request'}
    assert workflow['permissions']=={'contents':'read'}
    assert workflow['concurrency']['cancel-in-progress']=='false'
    jobs=workflow['jobs'];assert len(jobs)==1
    job=jobs['native-hia-task-waitid-normal-step']
    assert (job['runs-on'],job['container'],job['timeout-minutes'])==('ubuntu-24.04','debian:trixie-slim','45')
    steps=job['steps'];runs=[(i,step) for i,step in enumerate(steps) if 'run' in step]
    assert len(runs)==13,len(runs)
    outdir=ROOT/'syntax-inputs';outdir.mkdir()
    python_bodies=[]
    for count,(i,step) in enumerate(runs,1):
        body=step['run']
        path=outdir/f'run-{count:02}.sh';path.write_text(body);path.chmod(0o400)
        p=run(['bash','-n',str(path)],cwd=SOURCE)
        result['bash_syntax_checks']+=1
        result['workflow_run_blocks'].append(dict(step_index=i,name=step.get('name'),body=body,
            identity=identity(body.encode()),command=['bash','-n',str(path)],returncode=p.returncode))
        parts=body.splitlines()
        for at,line in enumerate(parts):
            if "<<'PYCODE'" not in line:continue
            end=next(j for j in range(at+1,len(parts)) if parts[j]=='PYCODE')
            code='\n'.join(parts[at+1:end])+'\n'
            filename=f'{wfpath}:{i+1}:inline-{len(python_bodies)+1}'
            tree=ast.parse(code,filename=filename);result['python_ast_parses']+=1
            compile(tree,filename,'exec');result['python_bytecode_compiles']+=1
            python_bodies.append((code,tree))
            result['inline_python'].append(dict(step_index=i,name=step.get('name'),source=code,
                identity=identity(code.encode()),ast_parse='PASS',bytecode_compile='PASS',executed=False))
    assert len(python_bodies)==3
    gate_tree=python_bodies[1][1];final_tree=python_bodies[2][1]
    assignments={target.id:node.value for node in gate_tree.body if isinstance(node,ast.Assign)
        for target in node.targets if isinstance(target,ast.Name)}
    expected=ast.literal_eval(assignments['expected'])
    assert expected=={r['path']:(r['bytes'],r['sha256']) for r in packet['frozen_six']}
    assert len(expected)==6
    entrypoints=ast.literal_eval(assignments['entrypoints'])
    assert set(entrypoints)==names
    final_assignment=next(node.value for node in final_tree.body if isinstance(node,ast.Assign)
        and any(isinstance(t,ast.Name) and t.id=='expected_source_names' for t in node.targets))
    assert isinstance(final_assignment,ast.Call) and isinstance(final_assignment.func,ast.Name) and final_assignment.func.id=='set'
    assert set(ast.literal_eval(final_assignment.args[0]))==names|set(expected)
    result['frozen_six_unmodified']=packet['frozen_six']
    result['source_gate']=dict(frozen_exact_identities=6,current_entrypoint_identities=4,
        total_exact_name_set=10,python_assertions=sum(isinstance(n,ast.Assert) for _,tree in python_bodies for n in ast.walk(tree)),
        original_six_not_edited_or_imported_by_this_check=True)
    artifact=steps[-1]
    assert artifact['if']=='always()'
    assert artifact['uses']=='actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02'
    assert artifact['with']['include-hidden-files']=='true'
    assert artifact['with']['if-no-files-found']=='error'
    keep=set(artifact['with']['path'].splitlines())
    assert names|set(expected)<=keep
    expected_dirs={'build/core-compiler/','build/kernel-compiler/','build/link-disjoint-compiler/',
        'build/task-waitid-normal-step-source-state/','build/task-waitid-normal-step-commands/',
        'build/task-waitid-normal-step-prepared/','build/task-waitid-normal-step-native/',
        'build/task-waitid-normal-step-host/','build/task-waitid-normal-step-ci/'}
    assert expected_dirs<=keep
    result['always_artifact_paths']=sorted(keep)
    phase_runs=[step['run'] for _,step in runs if step['run'].startswith('set +e\n')]
    assert len(phase_runs)==8
    result['phase_commands']=[]
    for body in phase_runs:
        parts=body.splitlines()
        assert parts[2]=='step_status=$?' and parts[3]=='set -e' and parts[-1]=='exit "$step_status"'
        assert ".exit" in parts[4] and parts[5].startswith('cat ') and parts[6].startswith('cat ') and parts[6].endswith(' >&2')
        assert " > build/task-waitid-normal-step-commands/" in parts[1] and " 2> build/task-waitid-normal-step-commands/" in parts[1]
        command=parts[1].split(' > ',1)[0]
        result['phase_commands'].append(command)
        if command.startswith('make '):
            assert command.startswith('make --no-print-directory --silent -f tools/task_waitid_normal_step.mk ')
    assert result['phase_commands'][2:5]==[
        'python3 -I -S -B tools/bootstrap_hia.py --root .toolchain/hepta-core --output build/core-compiler',
        'python3 -I -S -B tools/bootstrap_hia_kernel.py --root .toolchain/hepta-kernel --output build/kernel-compiler',
        'python3 -I -S -B tools/bootstrap_hia_link_disjoint.py --root .toolchain/hepta-core --kernel-compiler-dir build/kernel-compiler --output build/link-disjoint-compiler']
    default_argv=[
        ['python3','-I','-S','-B','tests/test_task_waitid_normal_step.py','--prepare-only','--output','build/task-waitid-normal-step-prepared'],
        ['python3','-I','-S','-B','tests/task_waitid_normal_step_build_support.py','--core-compiler','build/core-compiler/native-compiler','--disjoint-compiler-dir','build/link-disjoint-compiler','--output','build/task-waitid-normal-step-native'],
        ['python3','-I','-S','-B','tests/test_task_waitid_normal_step.py','--native-report','build/task-waitid-normal-step-native/report.json','--output','build/task-waitid-normal-step-host'],
        ['python3','-I','-S','-B','tests/test_task_waitid_normal_step.py','--verify-only','build/task-waitid-normal-step-host/report.json']]
    overrides={'PYTHON':'python-observer','TASK_WAITID_NORMAL_STEP_CORE_COMPILER':'/tmp/core compiler',
        'TASK_WAITID_NORMAL_STEP_DISJOINT_COMPILER_DIR':'/tmp/disjoint compiler',
        'TASK_WAITID_NORMAL_STEP_PREPARED_OUTPUT':'/tmp/prepared output',
        'TASK_WAITID_NORMAL_STEP_NATIVE_OUTPUT':'/tmp/native output',
        'TASK_WAITID_NORMAL_STEP_NATIVE_REPORT':'/tmp/native report/report.json',
        'TASK_WAITID_NORMAL_STEP_HOST_OUTPUT':'/tmp/host output',
        'TASK_WAITID_NORMAL_STEP_SAVED_REPORT':'/tmp/saved report/report.json'}
    override_argv=[
        ['python-observer','-I','-S','-B','tests/test_task_waitid_normal_step.py','--prepare-only','--output','/tmp/prepared output'],
        ['python-observer','-I','-S','-B','tests/task_waitid_normal_step_build_support.py','--core-compiler','/tmp/core compiler','--disjoint-compiler-dir','/tmp/disjoint compiler','--output','/tmp/native output'],
        ['python-observer','-I','-S','-B','tests/test_task_waitid_normal_step.py','--native-report','/tmp/native report/report.json','--output','/tmp/host output'],
        ['python-observer','-I','-S','-B','tests/test_task_waitid_normal_step.py','--verify-only','/tmp/saved report/report.json']]
    for kind,extra,wanted in [('defaults',[],default_argv),('path overrides with spaces',[f'{k}={v}' for k,v in overrides.items()],override_argv)]:
        for target,expected_argv in zip(target_names,wanted,strict=True):
            argv=['make','-n','--no-print-directory','-f','tools/task_waitid_normal_step.mk',target,*extra]
            p=run(argv,cwd=SOURCE)
            parsed=shlex.split(p.stdout.replace('\\\n',' '))
            assert parsed==expected_argv,(parsed,expected_argv)
            result['make_dry_runs'].append(dict(kind=kind,target=target,argv=argv,stdout=p.stdout,stderr=p.stderr,
                returncode=p.returncode,printed_recipe_argv=parsed,expected_recipe_argv=expected_argv,
                recipe_executed=False))
            result['make_dry_run_count']+=1
    assert result['make_dry_run_count']==8
    for row in result['files']:
        target=SOURCE/row['path']
        assert identity(target.read_bytes())=={k:row[k] for k in ('bytes','sha256','git_blob')}
        assert target.stat().st_mode&0o777==0o400
    result.update(status='SOURCE_SYNTAX_AND_MAKE_DRY_RUN_PASS',sources_unchanged=True,
        observations='One actual YAML parse, all 13 shell syntax checks, three inline AST/bytecode checks, and eight safe standalone Make -n runs. No workflow script or printed recipe was executed.',
        runtime_qualified=False,default_waitid_qualified=False,full_linux_acceptance='HOLD')
except BaseException as e:
    result.update(error=repr(e),traceback=traceback.format_exc())
    raise
finally:
    result['elapsed_seconds']=time.monotonic()-started
    result['driver_identity']=identity(Path(__file__).read_bytes())
    save()
print(json.dumps({k:result[k] for k in ('status','yaml_parses','bash_syntax_checks','python_ast_parses',
    'python_bytecode_compiles','make_dry_run_count','project_imports','compiler_invocations',
    'component_native_entries','guest_executions','git_ref_updates')},sort_keys=True))

import ast,hashlib,json,os,re,shlex,subprocess,sys
from pathlib import Path
import yaml

ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/'source'
OUT=ROOT/'evidence/preflight01';OUT.mkdir(parents=True,exist_ok=False)

def identity(path):
    raw=Path(path).read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def run(name,argv,*,cwd=SOURCE,env=None):
    output=OUT/name;output.mkdir(parents=True,exist_ok=False)
    (output/'command.json').write_text(json.dumps(argv,indent=2)+'\n')
    with (output/'stdout').open('xb') as stdout,(output/'stderr').open('xb') as stderr:
        result=subprocess.run(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=30)
    row=dict(argv=argv,cwd=str(cwd),exit_code=result.returncode,
        stdout=identity(output/'stdout'),stderr=identity(output/'stderr'))
    (output/'report.json').write_text(json.dumps(row,indent=2)+'\n')
    return row,(output/'stdout').read_text(),(output/'stderr').read_text()

def snapshot():
    return {str(p.relative_to(SOURCE)):identity(p) for p in SOURCE.rglob('*') if p.is_file()}

before=snapshot()
report=dict(schema='heptakernel.task-waitid-admit-entry-preflight.v1',status='FAIL',
    base_commit='9897b16752c9b4cd4f0d79e602548e51ae4a5d84',
    source_kind='Exact Git source subset with complete top-level Make include closure; not a Git checkout',
    source_inputs=before,component_module_imports=0,component_cli_executions=0,
    compiler_executions=0,native_entry_calls=0,linux_waitid_syscalls=0,guest_executions=0,
    runtime_qualified=False,full_linux_acceptance='HOLD')
try:
    base_make=(ROOT/'baseline/Makefile').read_bytes()
    assert (SOURCE/'Makefile').read_bytes()==base_make+b'include tools/task_waitid_admit.mk\n'
    expected={r['path']:r for r in json.loads((ROOT/'base-selected-tree-final.json').read_bytes())}
    for name in ('src/task_waitid_admit.hepta','tests/task_waitid_admit_build_support.py',
        'tests/test_task_waitid_admit.py','compatibility/task-waitid-admit-abi.json','docs/native-task-waitid-admit.md'):
        assert before[name]['git_blob_sha1']==expected[name]['sha']
    includes=set();pending=['Makefile']
    while pending:
        name=pending.pop()
        if name in includes:continue
        includes.add(name);text=(SOURCE/name).read_text()
        assert not re.search(r'\$[({](?:shell|eval|file)\b',text),name
        for line in text.splitlines():
            if re.match(r'^(?:-?include|sinclude)\s',line):
                values=line.split()[1:];assert all('$' not in v and '%' not in v for v in values)
                pending.extend(values)
        if name not in ('Makefile','tools/task_waitid_admit.mk'):
            assert before[name]['git_blob_sha1']==expected[name]['sha'],name
    new_make=(SOURCE/'tools/task_waitid_admit.mk').read_text()
    assert '$(MAKE)' not in new_make and not re.search(r'^\t\s*\+',new_make,re.M)
    path=SOURCE/'.github/workflows/native-hia-task-waitid-admit.yml'
    workflow=yaml.load(path.read_text(),Loader=yaml.BaseLoader)
    assert set(workflow['on'])=={'workflow_dispatch','push','pull_request'}
    assert workflow['permissions']=={'contents':'read'}
    assert workflow['concurrency']['cancel-in-progress']=='false'
    job=workflow['jobs']['native-hia-task-waitid-admit']
    assert job['timeout-minutes']=='45' and job['runs-on']=='ubuntu-24.04' and job['container']=='debian:trixie-slim'
    steps=job['steps'];checkouts=[r for r in steps if r.get('uses','').startswith('actions/checkout@')]
    assert len(checkouts)==3 and {r['uses'] for r in checkouts}=={'actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803'}
    assert checkouts[0]['with']=={'ref':'${{ github.sha }}','persist-credentials':'false'}
    assert [r['with']['ref'] for r in checkouts[1:]]==['f33d8da316de8fdf27b504371f1a5310997ff548','565ee9bb13c06e6aaf748611747617379b76c4c2']
    old=yaml.load((ROOT/'baseline/.github/workflows/native-hia-task-terminal-wait.yml').read_text(),Loader=yaml.BaseLoader)
    old_steps=old['jobs']['native-hia-task-terminal-wait']['steps']
    assert checkouts[1:]==[r for r in old_steps if r.get('uses','').startswith('actions/checkout@')][1:]
    bootstrap=[line.strip() for step in steps for line in step.get('run','').splitlines()
        if line.strip().startswith('python3 -I -S -B tools/bootstrap_hia')]
    assert bootstrap==[
        'python3 -I -S -B tools/bootstrap_hia.py --root .toolchain/hepta-core --output build/core-compiler',
        'python3 -I -S -B tools/bootstrap_hia_kernel.py --root .toolchain/hepta-kernel --output build/kernel-compiler',
        'python3 -I -S -B tools/bootstrap_hia_link_disjoint.py --root .toolchain/hepta-core --kernel-compiler-dir build/kernel-compiler --output build/link-disjoint-compiler']
    targets=['prepare-task-waitid-admit','native-task-waitid-admit','test-native-task-waitid-admit','verify-native-task-waitid-admit']
    scripts={};syntax=[];inline=[];make_invocations=[]
    for index,step in enumerate(steps):
        if 'run' not in step:continue
        directory=OUT/f'step-{index:02}';directory.mkdir()
        shell=directory/'run.sh';shell.write_text(step['run'])
        row,stdout,stderr=run(f'bash-syntax-{index:02}',['bash','-n',str(shell)])
        assert row['exit_code']==0,(step['name'],stderr);syntax.append(row)
        marker="python3 -I -S -B - <<'PYCODE'\n"
        if step['run'].startswith(marker):
            code=step['run'][len(marker):];assert code.endswith('PYCODE\n')
            code=code[:-len('PYCODE\n')];tree=ast.parse(code);compile(tree,step['name'],'exec')
            script=directory/'inline.py';script.write_text(code);scripts[step['name']]=script
            inline.append(dict(name=step['name'],script=identity(script),assertions=sum(isinstance(n,ast.Assert) for n in ast.walk(tree))))
            for node in tree.body:
                if isinstance(node,ast.Assign) and any(isinstance(n,ast.Name) and n.id=='command' for n in node.targets):
                    try:command=ast.literal_eval(node.value)
                    except (ValueError,TypeError):continue
                    if command[0]=='make':make_invocations.append(command)
    wanted=[['make','--no-print-directory',target,'PYTHON=python3',
        'HEPTA_COMPILER=build/core-compiler/native-compiler','HEPTA_LINK_DISJOINT_COMPILER_DIR=build/link-disjoint-compiler'] for target in targets]
    assert make_invocations==wanted
    upload=steps[-1];assert upload['if']=='always()' and upload['with']['include-hidden-files']=='true'
    artifacts=upload['with']['path'].splitlines()
    for name in ('Makefile','tools/task_waitid_admit.mk','.github/workflows/native-hia-task-waitid-admit.yml',
        'tests/task_waitid_admit_build_support.py','tests/test_task_waitid_admit.py',
        'build/task-waitid-admit-native/','build/task-waitid-admit-host/','build/task-waitid-admit-execution/'):
        assert name in artifacts,name
    dry_runs=[]
    for variant,core,disjoint,prepared,native,host in (
        ('default','build/core-compiler/native-compiler','build/link-disjoint-compiler','build/task-waitid-admit-prepared','build/task-waitid-admit-native','build/task-waitid-admit-host'),
        ('space-paths','toolchain with spaces/core','toolchain with spaces/disjoint','results with spaces/prepared','results with spaces/native','results with spaces/host')):
        assignments=['PYTHON=python3','HEPTA_COMPILER='+core,'HEPTA_LINK_DISJOINT_COMPILER_DIR='+disjoint,
            'TASK_WAITID_ADMIT_PREPARED_OUTPUT='+prepared,'TASK_WAITID_ADMIT_NATIVE_OUTPUT='+native,'TASK_WAITID_ADMIT_HOST_OUTPUT='+host]
        expected_commands=[
            [['python3','-I','-S','-B','tests/test_task_waitid_admit.py','--prepare-only','--output',prepared]],
            [['python3','-I','-S','-B','tests/task_waitid_admit_build_support.py','--core-compiler',core,'--disjoint-compiler-dir',disjoint,'--output',native]],
            [['python3','-I','-S','-B','tests/test_task_waitid_admit.py','--native-report',native+'/report.json','--output',host]],
            [['python3','-I','-S','-B','tests/task_waitid_admit_build_support.py','--verify-only',native+'/report.json'],
             ['python3','-I','-S','-B','tests/test_task_waitid_admit.py','--verify-only',host+'/report.json']]]
        for target,expected_argv in zip(targets,expected_commands,strict=True):
            env=dict(os.environ,LC_ALL='C');env.pop('MAKEFLAGS',None);env.pop('MFLAGS',None)
            row,stdout,stderr=run('dry-run-'+variant+'-'+target,['make','-n','--no-print-directory',target,*assignments],env=env)
            assert row['exit_code']==0 and not stderr,(target,row,stderr)
            commands=[shlex.split(line) for line in stdout.replace('\\\n','').splitlines() if line.strip()]
            assert commands==expected_argv,(target,commands)
            row['expanded_argv']=commands;dry_runs.append(row)
    source_gates=[]
    before_script=scripts['Require an exact clean complete candidate checkout']
    after_script=scripts['Require unchanged complete candidate Git state']
    for variant in ('clean','wrong-head','dirty-tracked','staged','untracked','sparse','skip-worktree','assume-unchanged','deleted'):
        fixture=OUT/'source-gate-fixtures'/variant;fixture.mkdir(parents=True)
        def g(*args):return subprocess.run(['git',*args],cwd=fixture,check=True,capture_output=True,timeout=15).stdout
        g('init','--quiet');(fixture/'.gitignore').write_text('/build/\n');(fixture/'fixture.txt').write_text('original\n')
        g('add','.gitignore','fixture.txt')
        g('-c','user.name=HeptaKernel source-gate fixture','-c','user.email=fixture@example.invalid','-c','commit.gpgsign=false','commit','--quiet','-m','source gate fixture')
        head=g('rev-parse','HEAD').decode().strip();env=dict(os.environ,GITHUB_SHA=head)
        if variant=='wrong-head':env['GITHUB_SHA']='0'*40
        elif variant=='dirty-tracked':(fixture/'fixture.txt').write_text('changed\n')
        elif variant=='staged':(fixture/'fixture.txt').write_text('changed\n');g('add','fixture.txt')
        elif variant=='untracked':(fixture/'unexpected.txt').write_text('untracked\n')
        elif variant=='sparse':g('config','core.sparseCheckout','true')
        elif variant=='skip-worktree':g('update-index','--skip-worktree','fixture.txt')
        elif variant=='assume-unchanged':g('update-index','--assume-unchanged','fixture.txt')
        elif variant=='deleted':(fixture/'fixture.txt').unlink()
        row,stdout,stderr=run('source-before-'+variant,[sys.executable,'-I','-S','-B',str(before_script)],cwd=fixture,env=env)
        actual=json.loads((fixture/'build/task-waitid-admit-source-state/before.json').read_bytes())
        if variant=='clean':
            assert row['exit_code']==0 and actual['status']=='CLEAN'
            after,_,err=run('source-after-clean',[sys.executable,'-I','-S','-B',str(after_script)],cwd=fixture,env=env)
            assert after['exit_code']==0 and not err;source_gates.append(dict(variant='clean-after',execution=after))
        else:assert row['exit_code']!=0 and actual['status']=='FAIL',variant
        source_gates.append(dict(variant=variant,execution=row,saved_result=actual))
    after=snapshot();assert before==after
    report.update(status='WIRING_PREFLIGHT_PASS',original_make_include_files=len(includes)-2,
        parsed_workflow=identity(path),shell_syntax=syntax,inline_python=inline,
        make_dry_runs=dry_runs,source_gate_fixtures=source_gates,
        original_component_sources_unchanged=True,all_staged_sources_unchanged=True,
        clean_git_source_positive_checks=2,source_refusal_checks=8,
        exact_workflow_make_commands=make_invocations,released_bootstrap_commands=bootstrap)
except BaseException as error:
    report['error']=repr(error);raise
finally:
    (OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:report[k] for k in ('status','original_make_include_files','clean_git_source_positive_checks','source_refusal_checks','compiler_executions','native_entry_calls','guest_executions','full_linux_acceptance')}))

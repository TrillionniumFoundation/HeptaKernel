#!/usr/bin/env python3
"""Source-only review of formatter entry sources; no project import or execution."""
import ast
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import yaml

BASE=Path(__file__).resolve().parent
SOURCE=BASE/'source'
PUBLISHED=BASE.parent/'wait-family-100/publication105/files'
FRAGMENT='tools/task_waitid_siginfo_normal.mk'
WORKFLOW='.github/workflows/native-hia-task-waitid-siginfo-normal.yml'
DOC='docs/native-task-waitid-siginfo-normal-host.md'
CHECKOUT='actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803'
UPLOAD='actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02'
CORE='f33d8da316de8fdf27b504371f1a5310997ff548'
KERNEL='565ee9bb13c06e6aaf748611747617379b76c4c2'
EVIDENCE=BASE/'source-check-evidence'
EVIDENCE.mkdir(parents=True,exist_ok=True)

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())

def raw_identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())

def literal_assignment(path,name):
    tree=ast.parse(Path(path).read_bytes(),filename=str(path))
    nodes=[node.value for node in tree.body if isinstance(node,ast.Assign)
        and any(isinstance(target,ast.Name) and target.id==name for target in node.targets)]
    assert len(nodes)==1,(path,name)
    return ast.literal_eval(nodes[0])

def run_static(label,argv,*,stdin=None):
    assert argv[0] in ('bash','make'),argv
    if argv[0]=='bash':assert argv==['bash','-n']
    else:assert '-n' in argv and '-f' in argv
    completed=subprocess.run(argv,input=stdin,cwd=SOURCE,capture_output=True,timeout=30)
    row=dict(argv=argv,returncode=completed.returncode)
    for suffix,raw in (('stdout',completed.stdout),('stderr',completed.stderr)):
        path=EVIDENCE/(label+'.'+suffix);path.write_bytes(raw);row[suffix]=identity(path)
    (EVIDENCE/(label+'.exit')).write_text(str(completed.returncode)+'\n')
    row['exit']=identity(EVIDENCE/(label+'.exit'))
    assert completed.returncode==0,row
    assert completed.stderr==b'',row
    return row,completed.stdout

class StrictLoader(yaml.SafeLoader):pass
def construct_mapping(loader,node,deep=False):
    keys=[loader.construct_object(key,deep=deep) for key,value in node.value]
    assert len(keys)==len(set(keys)),'duplicate YAML keys'
    return yaml.SafeLoader.construct_mapping(loader,node,deep=deep)
StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,construct_mapping)

report=dict(schema='heptakernel.task-waitid-siginfo-normal-entry-source-check.v1',status='FAIL',
    source_only=True,project_modules_imported=0,HIA_interpreter_executions=0,
    HIA_compiler_executions=0,C_compiler_executions=0,native_entries=0,CI_executions=0,
    Linux_reference_executions=0,h_calls=0,Git_calls=0,guest_executions=0,
    full_linux_acceptance='HOLD')
try:
    sources={name:identity(SOURCE/name) for name in (FRAGMENT,WORKFLOW,DOC)}
    report['source_files_before']=sources
    expected=literal_assignment(BASE/'embedded/source-gate.py','EXPECTED')
    assert len(expected)==6
    frozen={name:identity(PUBLISHED/name) for name in expected}
    for name,wanted in expected.items():
        row=frozen[name];assert (row['bytes'],row['sha256'],row['git_blob'])==wanted,name
    assert literal_assignment(BASE/'embedded/source-gate.py','TOOLCHAIN_REFS')=={
        '.toolchain/hepta-core':CORE,'.toolchain/hepta-kernel':KERNEL}
    report['frozen_six_sources_before']=frozen

    workflow=yaml.load((SOURCE/WORKFLOW).read_bytes(),Loader=StrictLoader)
    assert 'on' in workflow and True not in workflow
    assert set(workflow['on'])=={'workflow_dispatch','push','pull_request'}
    assert workflow['permissions']=={'contents':'read'}
    assert workflow['concurrency']['cancel-in-progress'] is False
    assert set(workflow['jobs'])=={'native-hia-task-waitid-siginfo-normal'}
    job=workflow['jobs']['native-hia-task-waitid-siginfo-normal']
    assert job['runs-on']=='ubuntu-24.04' and job['container']=='ubuntu:24.04'
    assert job['timeout-minutes']==360 and job['defaults']['run']['shell']=='bash'
    steps=job['steps'];assert len(steps)==19
    assert all(type(row['timeout-minutes']) is int and 0<row['timeout-minutes']<=360 for row in steps)
    checkouts=[row for row in steps if row.get('uses')==CHECKOUT]
    assert len(checkouts)==3 and [row['with'].get('ref') for row in checkouts]==[None,CORE,KERNEL]
    assert all(row['with']['persist-credentials'] is False and row['timeout-minutes']==2 for row in checkouts)
    old=yaml.load((PUBLISHED/'.github/workflows/native-hia-task-waitid-normal-linux-reference.yml').read_bytes(),Loader=StrictLoader)
    old_steps=old['jobs']['native-hia-task-waitid-normal-linux-reference']['steps']
    old_checkouts=[row for row in old_steps if row.get('uses')==CHECKOUT][:3]
    assert [row['with'] for row in checkouts]==[row['with'] for row in old_checkouts]
    materialized=next(row for row in steps if row.get('name')=='Materialize the original pinned bootstrap support files')
    prior_materialized=next(row['run'] for row in old_steps if row.get('name')=='Materialize explicit pinned bootstrap support files')
    assert materialized['run']==prior_materialized.replace('python3 -I -S -B - ','python3.12 -I -S -B - ',1)
    assert materialized['timeout-minutes']==3
    uploads=[row for row in steps if row.get('uses')==UPLOAD]
    assert len(uploads)==1 and uploads[0]['if']=='always()' and uploads[0]['timeout-minutes']==10
    assert uploads[0]['with']['include-hidden-files'] is True
    assert uploads[0]['with']['if-no-files-found']=='error'
    upload_paths=set(uploads[0]['with']['path'].splitlines())
    assert set(expected)|{FRAGMENT,WORKFLOW,DOC,'Makefile'}<=upload_paths
    assert {'build/task-waitid-siginfo-normal-source-state/','build/task-waitid-siginfo-normal-commands/',
        'build/task-waitid-siginfo-normal-prepared/','build/task-waitid-siginfo-normal-native/',
        'build/task-waitid-siginfo-normal-host/','build/task-waitid-siginfo-normal-ci/',
        'build/core-compiler/','build/kernel-compiler/','build/link-disjoint-compiler/'}<=upload_paths

    shell_results=[];python_syntax=[];embedded=[];command_limits={};make_targets=[]
    for index,row in enumerate(steps):
        if 'run' not in row:continue
        script=row['run'];assert '--normal-linux-comparison-report' not in script
        assert not re.search(r'\bpython3\s',script)
        receipt,stdout=run_static('bash-'+str(index),['bash','-n'],stdin=script.encode())
        assert stdout==b'';shell_results.append(receipt)
        for ordinal,code in enumerate(re.findall(r"<<'PYCODE'[^\n]*\n(.*?)\nPYCODE(?:\n|$)",script,re.S)):
            code+='\n';name=f'workflow-step-{index}-python-{ordinal}'
            ast.parse(code,filename=name);compile(code,name,'exec')
            python_syntax.append(dict(name=name,identity=raw_identity(code.encode()),executed=False))
            embedded.append(code)
        durations=re.findall(r'^timeout --signal=TERM --kill-after=30s ([0-9]+)s ',script,re.M)
        if durations:
            assert len(durations)==1
            label=re.search(r'/([a-z-]+)\.started\n',script).group(1)
            assert label not in command_limits
            command_limits[label]=dict(seconds=int(durations[0]),step_minutes=row['timeout-minutes'])
            assert '$?' in script and 'set +e\n' in script and 'set -e\n' in script
            assert f'/{label}.stdout' in script and f'/{label}.stderr' in script and f'/{label}.exit' in script
        for line in script.splitlines():
            if line.startswith('timeout ') and ' -f '+FRAGMENT+' ' in line:
                words=shlex.split(line)
                at=words.index(FRAGMENT)
                make_targets.append(words[at+1])
                assert words[at+2]=='TASK_WAITID_SIGINFO_NORMAL_PYTHON=python3.12'
    assert len(shell_results)==15 and len(embedded)==4
    for name in ('source-gate.py','finalize.py','acceptance.py'):
        raw=(BASE/'embedded'/name).read_text();assert embedded.count(raw)==1,name
    assert set(command_limits)=={'source','author','prepare','core','kernel','disjoint',
        'native','native-saved','host','saved','finalize','acceptance'}
    assert command_limits['host']==dict(seconds=10800,step_minutes=185)
    assert command_limits['saved']==dict(seconds=1800,step_minutes=31)
    assert command_limits['core']['seconds']==command_limits['kernel']['seconds']==900
    assert command_limits['disjoint']['seconds']==1800
    assert sum(row['seconds'] for row in command_limits.values())==19140
    assert sum(row['timeout-minutes'] for row in steps)==363
    assert steps[0]['timeout-minutes']==8
    assert next(row for row in steps if row.get('name')=='Trust checked out sources for exact Git receipts')['timeout-minutes']==1
    assert 319+6+8+6+1+3+10==353 and 360-353==7
    assert next(row for row in steps if row.get('name')=='Preserve actual progress and compare all original source bytes')['if']=='always()'
    assert not any(row.get('continue-on-error',False) for row in steps)
    report['workflow']=dict(steps=len(steps),shell_blocks=len(shell_results),embedded_python_blocks=len(embedded),
        job_minutes=360,individual_step_minutes_total=363,command_seconds_total=19140,
        termination_grace_seconds_total=360,installation_minutes=8,checkout_minutes_total=6,
        git_trust_minutes=1,support_materialization_minutes=3,artifact_minutes=10,
        nominal_budget_minutes=353,arithmetic_headroom_minutes=7,absolute_deadline_guarantees_all_step_maxima=False,
        command_limits=command_limits,all_operations_source_only=True)
    report['bash_syntax_checks']=shell_results

    for path in sorted((BASE/'embedded').glob('*.py'))+[BASE/'generate-workflow.py',Path(__file__).resolve()]:
        raw=path.read_bytes();ast.parse(raw,filename=str(path));compile(raw,str(path),'exec')
        python_syntax.append(dict(name=str(path),identity=identity(path),executed=False))
    report['python_syntax_checks']=python_syntax
    report['python_AST_parses_and_syntax_compiles']=len(python_syntax)
    report['embedded_CI_code_executions']=0

    prefix='TASK_WAITID_SIGINFO_NORMAL_'
    values=dict(PYTHON='python3.12',CORE_COMPILER='build/core-compiler/native-compiler',
        DISJOINT_COMPILER_DIR='build/link-disjoint-compiler',PREPARED_OUTPUT='build/task-waitid-siginfo-normal-prepared',
        NATIVE_OUTPUT='build/task-waitid-siginfo-normal-native',HOST_OUTPUT='build/task-waitid-siginfo-normal-host')
    def commands(v):
        py=[v['PYTHON'],'-I','-S','-B'];native_report=v['NATIVE_OUTPUT']+'/report.json';host_report=v['HOST_OUTPUT']+'/report.json'
        return {
            'check-task-waitid-siginfo-normal-source':py+['tools/author_task_waitid_siginfo_normal.py','--check','src/task_waitid_siginfo_normal.hepta'],
            'prepare-task-waitid-siginfo-normal':py+['tests/test_task_waitid_siginfo_normal.py','--prepare-only','--output',v['PREPARED_OUTPUT']],
            'build-task-waitid-siginfo-normal-native':py+['tests/task_waitid_siginfo_normal_build_support.py','--core-compiler',v['CORE_COMPILER'],
                '--disjoint-compiler-dir',v['DISJOINT_COMPILER_DIR'],'--output',v['NATIVE_OUTPUT']],
            'verify-task-waitid-siginfo-normal-native':py+['tests/task_waitid_siginfo_normal_build_support.py','--verify-only',native_report],
            'test-task-waitid-siginfo-normal':py+['tests/test_task_waitid_siginfo_normal.py','--native-report',native_report,'--output',v['HOST_OUTPUT']],
            'verify-task-waitid-siginfo-normal-saved':py+['tests/test_task_waitid_siginfo_normal.py','--verify-only',host_report]}
    fragment=(SOURCE/FRAGMENT).read_text();targets=commands(values)
    target_lines=re.findall(r'^([a-z][a-z0-9-]*):(.*)$',fragment,re.M)
    assert [name for name,tail in target_lines]==list(targets)
    assert all(tail=='' for name,tail in target_lines)
    phony=re.findall(r'^\.PHONY: (.*)$',fragment,re.M)
    assert len(phony)==1 and phony[0].split()==list(targets)
    assert make_targets==list(targets)
    assert not any(token in fragment for token in ('$(shell ','include ','--normal-linux-comparison-report'))
    dryruns=[]
    for mode,v in (('default',values),('spaces',{name:'/workspace/owned inputs/'+name.lower().replace('_',' ') for name in values})):
        assignments=[] if mode=='default' else [prefix+key+'='+value for key,value in v.items()]
        for index,(target,wanted) in enumerate(commands(v).items()):
            argv=['make','-n','--silent','--no-print-directory','-f',FRAGMENT,target]+assignments
            receipt,stdout=run_static('make-'+mode+'-'+str(index),argv)
            unfolded=stdout.decode().replace('\\\n',' ')
            assert len([line for line in unfolded.splitlines() if line.strip()])==1
            actual=shlex.split(unfolded);assert actual==wanted,(mode,target,actual,wanted)
            receipt.update(mode=mode,target=target,planned_argv=actual,commands_executed=0)
            dryruns.append(receipt)
    assert len(dryruns)==12;report['make_dry_runs']=dryruns

    variants=json.loads((BASE/'Makefile-variants.json').read_bytes())
    assert set(variants)=={'owner','integration'}
    suffix=b'\ninclude tools/task_waitid_siginfo_normal.mk\n';assert len(suffix)==45
    for role,row in variants.items():
        original=Path(row['base_path']).read_bytes();candidate=Path(row['candidate_path']).read_bytes()
        assert raw_identity(original)==row['base'] and raw_identity(candidate)==row['candidate']
        assert candidate==original+suffix and row['old_bytes_preserved'] is True
        assert candidate.count(b'include tools/task_waitid_siginfo_normal.mk\n')==1
        assert candidate.count(b'include tools/task_waitid_normal_step.mk\n')==1
        assert candidate.count(b'include tools/task_waitid_normal_linux_reference.mk\n')==1
        assert candidate.count(b'include tools/task_waitid_admit.mk\n')==int(role=='integration')
        patch=''.join(difflib.unified_diff(original.decode().splitlines(keepends=True),candidate.decode().splitlines(keepends=True),
            fromfile='a/Makefile',tofile='b/Makefile',n=4)).encode()
        assert Path(row['patch_path']).read_bytes()==patch and raw_identity(patch)==row['patch']
        assert row['appended_bytes']==45 and row['admission_include_count']==int(role=='integration')
    assert variants['owner']['base']['git_blob']=='09c744b4b73b820d483898f9dcb5b794a8615c31'
    assert variants['integration']['base']['git_blob']=='f8d24e45d1d622f60b27d0c9b3a462ff41797402'
    report['Makefile_variants']=variants

    for name,row in sources.items():assert identity(SOURCE/name)==row,name
    for name,row in frozen.items():assert identity(PUBLISHED/name)==row,name
    report.update(status='SOURCE_ONLY_PASS',source_files_after={name:identity(SOURCE/name) for name in sources},
        frozen_six_sources_after={name:identity(PUBLISHED/name) for name in frozen},
        frozen_six_sources_unchanged=True,common_sources_unchanged=True,
        make_dry_run_count=12,bash_syntax_check_count=15,workflow_runs=0,
        validation_python=dict(version=sys.version,executable=identity(sys.executable)),
        validation_host_uname=dict(zip(('sysname','nodename','release','version','machine'),os.uname())))
finally:
    destination=BASE/'source-check-report.json'
    destination.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],report=identity(destination),source_files=report.get('source_files_after'),
    make_dry_runs=report.get('make_dry_run_count'),bash_syntax_checks=report.get('bash_syntax_check_count'),
    python_syntax_checks=report.get('python_AST_parses_and_syntax_compiles'),native_entries=0,CI_executions=0,h_calls=0,Git_calls=0),sort_keys=True))

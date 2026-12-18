import ast
import hashlib
import json
import re
import shlex
import subprocess
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'source'
original_make = (ROOT.parent / 'ci-local/integration-merged-Makefile').read_bytes()
include = b'\ninclude tools/task_waitid_normal_linux_reference.mk\n'
assert original_make.count(b'include tools/task_waitid_normal_step.mk\n') == 1
assert original_make.count(b'include tools/task_waitid_admit.mk\n') == 1
assert b'include tools/task_waitid_normal_linux_reference.mk' not in original_make
(SOURCE / 'Makefile').write_bytes(original_make + include)

def identity(path):
    raw=Path(path).read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        calculated_git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),
        uploaded=False)

report=dict(schema='heptakernel.waitid-normal-linux-entry-source-validation.v1',
    status='STARTED',project_imports=0,author_executions=0,compiler_executions=0,
    native_entries=0,linux_waitid_calls=0,forks=0,guest_executions=0,h_calls=0,
    workflow_runs=0,Git_API_calls=0,shell_syntax=[],embedded_python=[],make_dry_runs=[])
workflow_path=SOURCE/'.github/workflows/native-hia-task-waitid-normal-linux-reference.yml'
workflow=yaml.safe_load(workflow_path.read_text())
assert 'on' in workflow and True not in workflow
assert set(workflow['on'])=={'workflow_dispatch','push','pull_request'}
assert 'codex/hia-nonblock-default-integration-*' in workflow['on']['push']['branches']
assert workflow['permissions']==dict(contents='read')
assert workflow['concurrency']['cancel-in-progress'] is False
job=workflow['jobs']['native-hia-task-waitid-normal-linux-reference']
assert job['timeout-minutes']==90 and job['container']=='debian:trixie-slim'
steps=job['steps'];assert len(steps)==20
checkouts=[row for row in steps if row.get('uses','').startswith('actions/checkout@')]
assert len(checkouts)==4
assert all(row['uses']=='actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803' for row in checkouts)
assert all(row['with']['persist-credentials'] is False for row in checkouts)
assert [row['with'].get('ref') for row in checkouts]==[None,
    'f33d8da316de8fdf27b504371f1a5310997ff548',
    '565ee9bb13c06e6aaf748611747617379b76c4c2',
    '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d']
assert steps[-1]['if']=='always()'
assert steps[-1]['uses']=='actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02'
assert steps[-1]['with']['include-hidden-files'] is True
assert steps[-1]['with']['if-no-files-found']=='error'
required_artifacts=('build/core-compiler/','build/kernel-compiler/','build/link-disjoint-compiler/',
    'build/task-waitid-normal-step-native/','build/task-waitid-normal-linux-source-state/',
    'build/task-waitid-normal-linux-commands/','build/task-waitid-normal-linux-observations/',
    'build/task-waitid-normal-linux-prepared/','build/task-waitid-normal-linux-comparison/',
    'build/task-waitid-normal-linux-ci/')
assert all(x in steps[-1]['with']['path'].splitlines() for x in required_artifacts)
embedded=[]
for index,row in enumerate(steps):
    if 'run' not in row:continue
    script=ROOT/f'step-{index:02d}.sh';script.write_text(row['run'])
    result=subprocess.run(['bash','-n',str(script)],capture_output=True,text=True,check=False)
    report['shell_syntax'].append(dict(step=index,name=row['name'],argv=['bash','-n',str(script)],
        exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr))
    assert result.returncode==0,row['name']
    for ordinal,code in enumerate(re.findall(r"<<'PYCODE'\n(.*?)\nPYCODE",row['run'],re.S)):
        tree=ast.parse(code,filename=f'workflow-step-{index}-{ordinal}')
        compile(tree,f'workflow-step-{index}-{ordinal}','exec')
        report['embedded_python'].append(dict(step=index,block=ordinal,AST=True,compile_source_only=True,
            sha256=hashlib.sha256(code.encode()).hexdigest()))
        embedded.append((index,code,tree))
assert len(report['shell_syntax'])==15 and len(embedded)==3
gate=next(tree for _,code,tree in embedded if 'EXPECTED=' in code)
values={node.targets[0].id:ast.literal_eval(node.value) for node in gate.body
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)
    and node.targets[0].id in ('EXPECTED','PRIMARY','ENTRYPOINTS')}
assert len(values['EXPECTED'])==10 and len(values['PRIMARY'])==3 and len(values['ENTRYPOINTS'])==5
reference_packet=json.loads((ROOT.parent/'linux-reference104/source-packet.json').read_bytes())
normal_packet=json.loads((ROOT.parent/'normal-source-packet.json').read_bytes())
available={row['path']:row['content'].encode() for packet in (normal_packet,reference_packet) for row in packet['files']}
for name,pair in values['EXPECTED'].items():
    raw=available[name];assert (len(raw),hashlib.sha256(raw).hexdigest())==pair,name
for row in reference_packet['linux_files']:
    assert values['PRIMARY'][row['path']]==(row['bytes'],row['sha256'],row['git_blob'])
targets={
    'record-task-waitid-normal-linux':'tests/linux_waitid_normal_reference.py',
    'prepare-task-waitid-normal-linux-reference':'tests/test_task_waitid_normal_linux_reference.py',
    'test-task-waitid-normal-linux-reference':'tests/test_task_waitid_normal_linux_reference.py',
    'verify-task-waitid-normal-linux-saved':'tests/linux_waitid_normal_reference.py',
    'verify-task-waitid-normal-linux-reference-saved':'tests/test_task_waitid_normal_linux_reference.py'}
fragment=SOURCE/'tools/task_waitid_normal_linux_reference.mk'
assert set(re.findall(r'^([\w-]+):\s*$',fragment.read_text(),re.M))==set(targets)
override={
    'TASK_WAITID_NORMAL_LINUX_CC':'/tmp/cc with spaces/gcc',
    'TASK_WAITID_NORMAL_LINUX_SOURCE_ROOT':'/tmp/primary with spaces',
    'TASK_WAITID_NORMAL_LINUX_COMPONENT_ROOT':'/tmp/component with spaces',
    'TASK_WAITID_NORMAL_LINUX_NATIVE_REPORT':'/tmp/native with spaces/report.json',
    'TASK_WAITID_NORMAL_LINUX_REFERENCE_OUTPUT':'/tmp/reference output',
    'TASK_WAITID_NORMAL_LINUX_REFERENCE_REPORT':'/tmp/reference saved/report.json',
    'TASK_WAITID_NORMAL_LINUX_PREPARED_OUTPUT':'/tmp/prepared output',
    'TASK_WAITID_NORMAL_LINUX_COMPARISON_OUTPUT':'/tmp/comparison output',
    'TASK_WAITID_NORMAL_LINUX_COMPARISON_REPORT':'/tmp/comparison saved/report.json'}
for variant in ('default','space-overrides'):
    for target,script in targets.items():
        argv=['make','--no-print-directory','--silent','-n','-f',str(fragment),target]
        if variant=='space-overrides':argv.extend(k+'='+v for k,v in override.items())
        result=subprocess.run(argv,cwd=SOURCE,capture_output=True,text=True,check=False)
        report['make_dry_runs'].append(dict(variant=variant,target=target,argv=argv,
            exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr))
        assert result.returncode==0
        args=shlex.split(result.stdout.replace('\\\n',''))
        assert args[0:5]==['python3','-I','-S','-B',script]
        if target.startswith('verify-'):
            assert args[5]=='--verify-only' and len(args)==7
        if variant=='space-overrides':
            for switch,key in (('--cc','TASK_WAITID_NORMAL_LINUX_CC'),
                    ('--linux-source-root','TASK_WAITID_NORMAL_LINUX_SOURCE_ROOT'),
                    ('--component-source-root','TASK_WAITID_NORMAL_LINUX_COMPONENT_ROOT'),
                    ('--native-report','TASK_WAITID_NORMAL_LINUX_NATIVE_REPORT'),
                    ('--linux-reference-report','TASK_WAITID_NORMAL_LINUX_REFERENCE_REPORT')):
                if switch in args:assert args[args.index(switch)+1]==override[key]
            if '--verify-only' in args:
                key='TASK_WAITID_NORMAL_LINUX_REFERENCE_REPORT' if target=='verify-task-waitid-normal-linux-saved' else 'TASK_WAITID_NORMAL_LINUX_COMPARISON_REPORT'
                assert args[-1]==override[key]
            if '--output' in args:
                key=('TASK_WAITID_NORMAL_LINUX_REFERENCE_OUTPUT' if target=='record-task-waitid-normal-linux'
                    else 'TASK_WAITID_NORMAL_LINUX_PREPARED_OUTPUT' if target=='prepare-task-waitid-normal-linux-reference'
                    else 'TASK_WAITID_NORMAL_LINUX_COMPARISON_OUTPUT')
                assert args[args.index('--output')+1]==override[key]
report.update(status='SOURCE_ONLY_PASS',YAML_parses=1,bash_syntax_checks=len(report['shell_syntax']),
    AST_parses=len(embedded),compile_source_checks=len(embedded),make_dry_run_commands=10,
    source_pin_complete_hash_matches=10,primary_source_pin_complete_matches=3,
    old_Makefile_bytes_preserved=True,base_Makefile=identity(ROOT.parent/'ci-local/integration-merged-Makefile'),
    files=[identity(p) for p in sorted(SOURCE.rglob('*')) if p.is_file()],
    runtime_qualified=False,default_waitid_qualified=False,full_linux_acceptance='HOLD')
(ROOT/'source-check-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({key:report[key] for key in ('status','YAML_parses','bash_syntax_checks','AST_parses',
    'compile_source_checks','make_dry_run_commands','source_pin_complete_hash_matches','primary_source_pin_complete_matches',
    'compiler_executions','native_entries','linux_waitid_calls','h_calls','Git_API_calls')}))

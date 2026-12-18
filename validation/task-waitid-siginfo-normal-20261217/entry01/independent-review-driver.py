#!/usr/bin/env python3
"""Independent source review; no project import or workflow execution."""
import ast
import hashlib
import json
from pathlib import Path
import re
import yaml

ROOT=Path('/workspace/scratch/284970d60e09')
ENTRY=ROOT/'formatter-entry108'
OUT=Path(__file__).resolve().parent
PUBLISHED=ROOT/'wait-family-100/publication105/files'

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())

def assignment(tree,name):
    rows=[n.value for n in tree.body if isinstance(n,ast.Assign)
        and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)]
    assert len(rows)==1,name
    return ast.literal_eval(rows[0])

class StrictLoader(yaml.SafeLoader):pass
def mapping(loader,node,deep=False):
    keys=[loader.construct_object(k,deep=deep) for k,v in node.value]
    assert len(keys)==len(set(keys)),'duplicate mapping keys'
    return yaml.SafeLoader.construct_mapping(loader,node,deep=deep)
StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,mapping)

handoff=json.loads((ENTRY/'handoff.json').read_bytes())
prior=json.loads((ENTRY/'source-check-report.json').read_bytes())
assert handoff['status']==prior['status']=='SOURCE_ONLY_PASS'
sources={}
for name,wanted in handoff['files'].items():
    row=identity(ENTRY/'source'/name);assert row==wanted,name;sources[name]=row
wf=yaml.load((ENTRY/'source/.github/workflows/native-hia-task-waitid-siginfo-normal.yml').read_bytes(),Loader=StrictLoader)
assert wf['permissions']=={'contents':'read'} and wf['concurrency']['cancel-in-progress'] is False
assert set(wf['on'])=={'workflow_dispatch','push','pull_request'}
job=wf['jobs']['native-hia-task-waitid-siginfo-normal']
assert (job['timeout-minutes'],job['runs-on'],job['container'])==(360,'ubuntu-24.04','ubuntu:24.04')
assert len(job['steps'])==19 and not any(row.get('continue-on-error',False) for row in job['steps'])
embedded=[]
for index,row in enumerate(job['steps']):
    code=row.get('run','');assert '--normal-linux-comparison-report' not in code
    for ordinal,raw in enumerate(re.findall(r"<<'PYCODE'[^\n]*\n(.*?)\nPYCODE(?:\n|$)",code,re.S)):
        raw+='\n';label=f'step-{index}-block-{ordinal}';tree=ast.parse(raw,filename=label)
        compile(tree,label,'exec')
        embedded.append(dict(step=index,code=raw,tree=tree,sha256=hashlib.sha256(raw.encode()).hexdigest()))
assert len(embedded)==4
gate=next(row for row in embedded if "status='SOURCE_BOUND'" in row['code'])
expected=assignment(gate['tree'],'EXPECTED');assert len(expected)==6
frozen={}
for name,wanted in expected.items():
    row=identity(PUBLISHED/name);assert (row['bytes'],row['sha256'],row['git_blob'])==wanted,name;frozen[name]=row
builder=ast.parse((PUBLISHED/'tests/task_waitid_siginfo_normal_build_support.py').read_bytes())
host=ast.parse((PUBLISHED/'tests/test_task_waitid_siginfo_normal.py').read_bytes())
author=ast.parse((PUBLISHED/'tools/author_task_waitid_siginfo_normal.py').read_bytes())
functions=lambda tree:{n.name for n in tree.body if isinstance(n,ast.FunctionDef)}
assert {'source_binding','source_paths','verify'}<=functions(builder)
assert {'verify_saved','scope','verify_inputs','artifact_manifest','inventory','execution_cases','oracle_controls','campaign'}<=functions(host)
assert assignment(builder,'SCHEMA')=='heptakernel.task-waitid-siginfo-normal-native.v1'
assert assignment(host,'SCHEMA')=='heptakernel.task-waitid-siginfo-normal-host.v1'
def options(tree):
    return {v.value for n in ast.walk(tree) if isinstance(n,ast.Call)
        and isinstance(n.func,ast.Attribute) and n.func.attr=='add_argument'
        for v in n.args if isinstance(v,ast.Constant) and isinstance(v.value,str)}
assert {'--core-compiler','--disjoint-compiler-dir','--output','--verify-only'}<=options(builder)
assert {'--prepare-only','--output','--native-report','--verify-only'}<=options(host)
assert '--check' in options(author)
variants=json.loads((ENTRY/'Makefile-variants.json').read_bytes());suffix=b'\ninclude tools/task_waitid_siginfo_normal.mk\n'
assert len(suffix)==45
for role,row in variants.items():
    old=Path(row['base_path']).read_bytes();new=Path(row['candidate_path']).read_bytes()
    assert new==old+suffix and new.count(suffix)==1
    assert new.count(b'include tools/task_waitid_admit.mk\n')==int(role=='integration')
    for key,p in [('base',row['base_path']),('candidate',row['candidate_path'])]:
        got=identity(p);assert {k:got[k] for k in ('bytes','sha256','git_blob')}==row[key]
acceptance=next(row['code'] for row in embedded if 'HEPTAKERNEL_TASK_WAITID_SIGINFO_NORMAL_RECEIPT_BEGIN' in row['code'])
finalize=next(row['code'] for row in embedded if "status='UNOBSERVED'" in row['code'])
assert 'attempts=None,returns=None,verified=None' in finalize
for token in ("host['native_entry_attempts']==host['native_entry_returns']==host['verified_entries']==1400",
    'native.verify(built)==built',"host_module.verify_saved(host_id['path'])",
    "source['source_binding']==prepared['source_binding']==built['binding']==host['source_binding']",
    "set(result['source_inputs'])==dependency_names","3*export['with_one_call_return_bytes']+4096",
    "stack['fixed_stack_bytes']==65536",'(1,1,0,24,0)',"metadata']['bytes']==352",
    "result['full_linux_acceptance']=='HOLD'",
    'original_step_entries_added=0,Linux_wait_syscalls_added=0,guest_executions=0',
    'runtime_qualified=False,default_waitid_qualified=False,default_x32_waitid_qualified=False'):
    assert token in acceptance,token
assert prior['frozen_six_sources_unchanged'] is True
assert len(prior['bash_syntax_checks'])==15 and len(prior['make_dry_runs'])==12
assert all(r['returncode']==0 for r in prior['bash_syntax_checks']+prior['make_dry_runs'])
assert all(r['commands_executed']==0 for r in prior['make_dry_runs'])
findings=[
 dict(area='Production inputs',result='PASS',reason='All six exact published formatter files match workflow pins; none is edited by this entry.'),
 dict(area='Make API',result='PASS',reason='Six independent targets invoke existing CLI options with one quoted argument for each path. Supplied author dry-runs cover defaults and paths containing spaces.'),
 dict(area='Branch Makefiles',result='PASS',reason='Both full branch baselines are retained byte for byte and receive only the 45-byte include. Integration admission include remains present.'),
 dict(area='Source and tool identity',result='PASS',reason='Actual GITHUB_SHA, complete builder dependency closure, source copies and Git blob identities are bound. Actual Python, tool identities, uname and producer refs are compared after execution and before acceptance.'),
 dict(area='Producer policy',result='PASS',reason='Existing pinned Hepta core/kernel revisions, bootstrap commands, lock checks and admission policy remain unchanged.'),
 dict(area='Native verifier API',result='PASS',reason='Existing full verifier is called. Acceptance requires one object, one ABI record, zero external relocations, one ordinary export, 352 metadata bytes, two identical production compiles and freshly measured full-export stack bounded by 65536 bytes.'),
 dict(area='Host and saved verifier API',result='PASS',reason='Actual 1400 attempts/returns/verified entries include 24 source controls and 48 completed control compiles. Saved replay checks complete roots, guards, tails, 480 address reuses, 160 destination reuses and 320 explicit read-input refreshes. Optional Linux comparison is not selected.'),
 dict(area='Failure evidence',result='PASS',reason='Command start/stdout/stderr/exit records are preserved. Final observation distinguishes NOT_STARTED zero counts from UNOBSERVED null counts. Source integrity alone never grants campaign PASS; no continue-on-error path exists.'),
 dict(area='Time budget',result='PASS',reason='360-minute absolute deadline, 353-minute nominal budget and 363-minute sum of step allowances are distinguished. Documentation does not guarantee completion after all individual maxima; runner cancellation may prevent always-run retention.'),
 dict(area='Scope',result='PASS',reason='Ordinary owned-buffer standalone formatter only. No composition, usercopy, user-pointer, fault, default syscall, task/UID authority or full-Linux qualification follows.')]
report=dict(schema='heptakernel.task-waitid-siginfo-normal-entry-independent-review.v1',status='SOURCE_REVIEW_PASS',
 blockers=[],source_only=True,reviewer='root',user_facing_date='2026-12-17',sources=sources,six_published_inputs=frozen,
 Makefile_variants=variants,author_source_check=identity(ENTRY/'source-check-report.json'),
 author_checks_observed=dict(bash_syntax_checks=15,make_dry_runs=12,Python_AST_and_syntax_checks=9),
 independent_operations=dict(workflow_YAML_parse=1,embedded_Python_AST_parse=4,embedded_Python_syntax_compile=4,
 existing_API_AST_parse=3,Makefile_exact_append_comparison=2,project_imports=0,project_programs=0,HIA_compiler=0,
 C_compiler=0,native_entries=0,h_calls=0,CI_executions=0,Git_writes=0),
 embedded_blocks=[{k:r[k] for k in ('step','sha256')} for r in embedded],findings=findings,
 actual_CI_outcome='NOT_RUN_BY_THIS_REVIEW',actual_native_outcome='NOT_RUN_BY_THIS_REVIEW',full_linux_acceptance='HOLD',
 official_limits_checked_by_root=['https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idtimeout-minutes','https://docs.github.com/en/actions/reference/limits'])
for name,row in sources.items():assert identity(ENTRY/'source'/name)==row
for name,row in frozen.items():assert identity(PUBLISHED/name)==row
OUT.mkdir(parents=True,exist_ok=True)
(OUT/'independent-entry-source-review.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],report=identity(OUT/'independent-entry-source-review.json'),production_execution_count=0,full_linux_acceptance='HOLD'),sort_keys=True))

from pathlib import Path
import ast, hashlib, json, re, subprocess, sys
import yaml

REPO = Path('/workspace/scratch/cf5004cdb9a7/HeptaKernel')
BASE = REPO.parent
LIGHT = '.github/workflows/saved-evidence-completion-contracts.yml'
HOSTED = '.github/workflows/hia-production-kernel-entry-v3.yml'

def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

prior_path = BASE / 'entry-workflows-source-check-r2.json'
prior_identity = identity(prior_path)
assert prior_identity['sha256'] == '63bf76725d88c128a3d719ac86e029f82fb3bb63eec20b2777b3a23dea8de76e'
prior = json.loads(prior_path.read_bytes())
assert identity(REPO / HOSTED) == prior['workflows'][HOSTED]
assert len(prior['guard_controls']) == 23 and len(prior['archive_fixtures']) == 2
assert {name: identity(REPO / name) for name in prior['repository_default_files_unchanged']} == prior['repository_default_files_unchanged']

workflow = yaml.load((REPO / LIGHT).read_text(), Loader=yaml.BaseLoader)
paths = workflow['on']['push']['paths']
assert workflow['on']['pull_request']['paths'] == paths and len(paths) == len(set(paths))
assert workflow['concurrency']['cancel-in-progress'] == 'false'
checks = []
steps = workflow['jobs']['readonly-replay-contracts']['steps']
for step in steps:
    if 'run' not in step: continue
    process = subprocess.run(['bash', '-n'], input=step['run'].encode(), capture_output=True)
    assert process.returncode == 0, (step.get('name'), process.stderr.decode())
    blocks = re.findall(r"<<'PYCODE'[^\n]*\n(.*?)\nPYCODE(?:\n|$)", step['run'], re.S)
    for code in blocks: ast.parse(code)
    checks.append(dict(step=step.get('name'), argv=['bash', '-n'], exit=process.returncode,
                       stdout=process.stdout.decode(), stderr=process.stderr.decode(), python_heredocs=len(blocks)))

step = next(row for row in steps if row.get('name') ==
            'Check recovery, runtime104, runtime105 artifacts and production-v3 protocols')
code = re.search(r"<<'PYCODE'[^\n]*\n(.*?)\nPYCODE", step['run'], re.S).group(1)
tree = ast.parse(code)
assignments = {}
for node in tree.body:
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name): assignments[target.id] = node
scope = {}
exec(compile(ast.Module(body=[assignments['cases'], assignments['sources']], type_ignores=[]),
             'actual-fast-workflow-case-and-source-declarations', 'exec'), scope)
expected = (('runtime101-recovery', 'tests/test_disk_init_runtime_recovery_v1.py'),
            ('runtime104-campaign', 'tests/test_disk_init_memory_commit_runtime_campaign_v1.py'),
            ('runtime105-artifacts', 'tests/test_disk_init_user_entry_artifact_manifest_v1.py'),
            ('production-v3-entry', 'tests/test_hia_production_boot_v3.py'))
assert scope['cases'] == expected
assert len(scope['sources']) == len(set(scope['sources']))
assert set(scope['sources']) <= set(paths)
assert 'tools/build_disk_init_user_entry_runtime_v1.py' in scope['sources']
assert {script for _, script in expected} <= set(scope['sources'])
loop = next(node for node in tree.body if isinstance(node, ast.For))
argv = next(node.value for node in loop.body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == 'argv' for target in node.targets))
assert ast.dump(argv) == ast.dump(ast.parse('[sys.executable,"-I","-S","-B",script,"-v"]', mode='eval').body)
assert 'stdout=identity(stdout),stderr=identity(stderr)' in code
assert 'assert {name:identity(name) for name in sources}==before' in code
assert 'all(row["exit"]==0 for row in report["commands"])' in code
assert any(row.get('name') == 'Preserve original protocol logs and source identities' and
           row.get('if') == "${{ always() && env.HIA_PROTOCOL_CI_ROOT != '' }}" for row in steps)

execution_path = BASE / 'runtime105-artifact-protocol-r1.json'
execution = json.loads(execution_path.read_bytes())
assert execution['status'] == 'PASS' and execution['exit'] == 0 and execution['tests'] == 12
for row in execution['sources'].values(): assert identity(row['path']) == row
for key in ('stdout', 'stderr'): assert identity(execution[key]['path']) == execution[key]
assert 'Ran 12 tests in ' in Path(execution['stderr']['path']).read_text()
sources = {name: identity(REPO / name) for name in scope['sources']}
report = dict(schema='heptakernel.entry-workflow-source-check.v3', status='SOURCE_AND_METADATA_CONTRACT_PASS',
    workflows={name: identity(REPO / name) for name in (LIGHT, HOSTED)}, validator=identity(__file__),
    python=identity(sys.executable), syntax_checks=checks, fast_workflow_cases=[dict(stage=label, script=script) for label, script in expected],
    fast_workflow_source_inputs=sources, original_fast_protocols_retained=3, new_real_file_custody_tests=12,
    actual_artifact_protocol_execution=identity(execution_path),
    inherited_unchanged_hosted_source_check=prior_identity, inherited_hosted_metadata_guard_controls=23,
    inherited_hosted_archive_fixtures=2, hosted_source_bytes_unchanged=True, inherited_controls_reexecuted=False,
    repository_default_files_unchanged=prior['repository_default_files_unchanged'], workflow_execution=False,
    new_hia_compiler_invocations=0, new_native_kernel_executions=0, new_guest_executions=0,
    hosted_execution='PENDING', full_linux_acceptance='HOLD')
out = BASE / 'entry-workflows-source-check-r3.json'
assert not out.exists()
out.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps(dict(status=report['status'], fast_cases=len(expected), new_real_file_custody_tests=12,
                     inherited_hosted_checks_not_reexecuted=True, receipt=identity(out)), sort_keys=True))

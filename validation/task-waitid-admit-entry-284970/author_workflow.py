import textwrap
from pathlib import Path

ROOT=Path(__file__).resolve().parent
old=(ROOT/'baseline/.github/workflows/native-hia-task-terminal-wait.yml').read_text()
prefix=old[:old.index('      - name: Check syntax and prepare')]
prefix=prefix.replace('Native HIA normal terminal-event and wait plan','Native HIA waitid scalar admission')
prefix=prefix.replace('task-terminal-wait','task-waitid-admit').replace('task_terminal_wait','task_waitid_admit')
prefix=prefix.replace('docs/native-task-waitid-admit-host.md','docs/native-task-waitid-admit-ci.md')
prefix=prefix.replace('      - src/task_waitid_admit.hepta','      - Makefile\n      - tools/task_waitid_admit.mk\n      - src/task_waitid_admit.hepta')
prefix=prefix.replace('        with:\n          persist-credentials: false',
    '        with:\n          ref: ${{ github.sha }}\n          persist-credentials: false',1)

def python_step(name,code,always=False):
    lines='      - name: '+name+'\n'
    if always:lines+='        if: always()\n'
    return lines+"        run: |\n          python3 -I -S -B - <<'PYCODE'\n"+textwrap.indent(code.strip()+'\n','          ')+"          PYCODE\n"

def source_gate(stage):
    return '''import hashlib,json,os,re,subprocess
from pathlib import Path
stage=STAGE
root=Path.cwd().resolve();output=root/'build/task-waitid-admit-source-state';output.mkdir(parents=True,exist_ok=True)
result=dict(schema='heptakernel.task-waitid-admit-source-state.v1',status='FAIL',stage=stage)
def git(*args):return subprocess.run(['git',*args],check=True,capture_output=True).stdout
try:
    commit=git('rev-parse','HEAD').decode().strip();tree=git('rev-parse','HEAD^{tree}').decode().strip()
    assert re.fullmatch(r'[0-9a-f]{40}',commit) and commit==os.environ['GITHUB_SHA']
    sparse=subprocess.run(['git','config','--bool','core.sparseCheckout'],capture_output=True)
    assert sparse.returncode in (0,1) and sparse.stdout.strip() in (b'',b'false')
    flags=git('ls-files','-v','-z').split(b'\\0');assert all(row.startswith(b'H ') for row in flags if row)
    index=git('ls-files','--stage','-z');rows=[row for row in index.split(b'\\0') if row]
    assert rows and all(row.split(b'\\t',1)[0].split()[-1]==b'0' for row in rows)
    assert all(row.split(b' ',1)[0] in (b'100644',b'100755',b'120000') for row in rows)
    git('diff','--exit-code');git('diff','--cached','--exit-code')
    status=git('status','--porcelain=v1','--untracked-files=all')
    (output/(stage+'.git-status.txt')).write_bytes(status);assert not status
    (output/(stage+'.tracked-index.bin')).write_bytes(index)
    result.update(source_commit=commit,source_tree=tree,source_root=str(root),
        full_git_checkout=True,git_metadata_verified=True,tracked_files=len(rows),
        tracked_index_sha256=hashlib.sha256(index).hexdigest(),all_tracked_inputs_materialized=True)
    if stage=='after':
        previous=json.loads((output/'before.json').read_bytes())
        assert previous['status']=='CLEAN'
        for key in ('source_commit','source_tree','source_root','tracked_files','tracked_index_sha256'):
            assert result[key]==previous[key],key
    result['status']='CLEAN'
except BaseException as error:
    result['error']=repr(error);raise
finally:
    (output/(stage+'.json')).write_text(json.dumps(result,indent=2,sort_keys=True)+'\\n')
print(json.dumps(result,sort_keys=True))'''.replace('stage=STAGE','stage='+repr(stage))

anchor='      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803\n        with:\n          repository:'
at=prefix.index(anchor)
candidate_trust='''      - name: Trust the candidate checkout for its exact Git receipt
        run: git config --global --add safe.directory "$GITHUB_WORKSPACE"
'''
prefix=prefix[:at]+candidate_trust+python_step('Require an exact clean complete candidate checkout',source_gate('before'))+prefix[at:]

syntax='''import ast
from pathlib import Path
for name in ('tests/task_waitid_admit_build_support.py','tests/test_task_waitid_admit.py'):
    ast.parse(Path(name).read_bytes(),filename=name)'''
workflow=prefix+python_step('Check the existing component CLI syntax',syntax)
workflow+='''      - name: Reproduce the released Core and required kernel producer locks
        run: |
          python3 -I -S -B tools/bootstrap_hia.py --root .toolchain/hepta-core --output build/core-compiler
          python3 -I -S -B tools/bootstrap_hia_kernel.py --root .toolchain/hepta-kernel --output build/kernel-compiler
      - name: Reproduce only the required released disjoint compiler
        run: |
          python3 -I -S -B tools/bootstrap_hia_link_disjoint.py --root .toolchain/hepta-core --kernel-compiler-dir build/kernel-compiler --output build/link-disjoint-compiler
'''
targets=[('01-prepare','prepare-task-waitid-admit'),('02-native','native-task-waitid-admit'),
    ('03-host','test-native-task-waitid-admit'),('04-saved-replay','verify-native-task-waitid-admit')]
for phase,target in targets:
    code='''import json,subprocess,sys
from pathlib import Path
output=Path('build/task-waitid-admit-execution');output.mkdir(parents=True,exist_ok=True)
phase=PHASE
command=['make','--no-print-directory',TARGET,'PYTHON=python3',
    'HEPTA_COMPILER=build/core-compiler/native-compiler',
    'HEPTA_LINK_DISJOINT_COMPILER_DIR=build/link-disjoint-compiler']
(output/(phase+'.command.json')).write_text(json.dumps(command,indent=2)+'\\n')
with (output/(phase+'.stdout')).open('xb') as stdout,(output/(phase+'.stderr')).open('xb') as stderr:
    result=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,check=False)
(output/(phase+'.status.json')).write_text(json.dumps({'exit_code':result.returncode})+'\\n')
sys.stdout.buffer.write((output/(phase+'.stdout')).read_bytes())
sys.stderr.buffer.write((output/(phase+'.stderr')).read_bytes())
raise SystemExit(result.returncode)'''.replace('phase=PHASE','phase='+repr(phase)).replace('TARGET',repr(target))
    workflow+=python_step('Run '+phase+' with original Make arguments and saved streams',code)
workflow+=python_step('Require unchanged complete candidate Git state',source_gate('after'),always=True)
receipt='''import json,os,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import task_waitid_admit_build_support as native
import test_task_waitid_admit as host_test
prepared_path=Path('build/task-waitid-admit-prepared/report.json')
native_path=Path('build/task-waitid-admit-native/report.json')
host_path=Path('build/task-waitid-admit-host/report.json')
prepared=json.loads(prepared_path.read_bytes());built=json.loads(native_path.read_bytes())
host=host_test.verify_saved(host_path);native.verify(built)
assert prepared==dict(status='PREPARED',cases=1073,native_entries=0,linux_waitid_syscalls=0)
assert json.loads(prepared_path.with_name('cases.json').read_bytes())==host_test.cases()
assert built['schema']==native.SCHEMA and built['status']=='COMPILED'
assert host['schema']==host_test.SCHEMA and host['status']=='PASS'
assert host['native_report']==native.identity(native_path)
assert host['attempted_native_entries']==host['completed_native_entries']==1073
assert (built['native_object_count'],built['ordinary_export_count'],built['external_provider_count'])==(1,1,0)
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
assert built['caller']['empty_PATH_identical_compiles']==2
assert built['native_text_binding']['sole_export_bound_to_complete_object'] is True
assert built['native_text_binding']['metadata']['bytes']==352
assert built['native_text_binding']['metadata']['exact_complete_section'] is True
assert built['native_text_binding']['relocations']==[]
assert set(built['compilers'])=={'core','disjoint'}
stack=built['stack']
assert (stack['fixed_stack_bytes'],stack['minimum_capacity_multiple'],stack['additional_reserve_bytes'])==(65536,3,4096)
assert stack['standalone_only'] is stack['complete_export_graph_analyzed'] is True
assert stack['full_runtime_callback_stack_proof_required'] is stack['actual_syscall_stack_not_proved_here'] is True
assert set(stack['exports'])=={native.EXPORT} and 0<stack['required_stack_bytes']<=65536
reference_path=host_path.with_name('linux-reference.json');reference=json.loads(reference_path.read_bytes())
assert reference['schema']=='heptakernel.waitid-scalar-host-linux-reference.v1' and reference['status']=='PASS'
assert reference['pinned_kernel_executed'] is False and reference['new_children_created']==0
assert reference['actual_waitid_syscalls']==host['host_linux_waitid_syscalls']==len(host_test.reference_cases())>0
for report in (built,host):
    assert report['runtime_qualified'] is report['default_waitid_route_changed'] is False
    assert report['privileged_operations_executed']==report['guest_executions']==0
    assert report['full_linux_acceptance']=='HOLD'
assert built['component_entry_calls']==built['actual_wait_syscalls']==0
source_root=Path('build/task-waitid-admit-source-state')
before=json.loads((source_root/'before.json').read_bytes());after=json.loads((source_root/'after.json').read_bytes())
assert before['status']==after['status']=='CLEAN'
assert before['source_commit']==after['source_commit']==os.environ['GITHUB_SHA']
for key in ('source_tree','source_root','tracked_files','tracked_index_sha256'):
    assert before[key]==after[key],key
assert before['full_git_checkout'] is after['full_git_checkout'] is True
execution=Path('build/task-waitid-admit-execution');commands={}
for phase,target in TARGETS:
    command=json.loads((execution/(phase+'.command.json')).read_bytes())
    assert command==['make','--no-print-directory',target,'PYTHON=python3',
        'HEPTA_COMPILER=build/core-compiler/native-compiler',
        'HEPTA_LINK_DISJOINT_COMPILER_DIR=build/link-disjoint-compiler']
    assert json.loads((execution/(phase+'.status.json')).read_bytes())=={'exit_code':0}
    commands[phase]={suffix:native.identity(execution/(phase+suffix)) for suffix in
        ('.command.json','.status.json','.stdout','.stderr')}
entry_paths=('Makefile','tools/task_waitid_admit.mk','.github/workflows/native-hia-task-waitid-admit.yml',
    'src/task_waitid_admit.hepta','compatibility/task-waitid-admit-abi.json',
    'tests/task_waitid_admit_build_support.py','tests/test_task_waitid_admit.py',
    'docs/native-task-waitid-admit.md','docs/native-task-waitid-admit-ci.md')
summary=dict(schema='heptakernel.task-waitid-admit-ci.v1',status='COMPONENT_RECEIPTS_VERIFIED',
    source_commit=os.environ['GITHUB_SHA'],source_tree=after['source_tree'],
    entry_sources={p:native.identity(p) for p in entry_paths},commands=commands,
    source_before=native.identity(source_root/'before.json'),source_after=native.identity(source_root/'after.json'),
    prepared_report=native.identity(prepared_path),native_report=native.identity(native_path),host_report=native.identity(host_path),
    host_linux_reference=native.identity(reference_path),host_linux_kernel=reference['kernel'],
    native_object_count=1,ordinary_export_count=1,external_provider_count=0,standalone_stack=stack,
    native_entry_calls=host['completed_native_entries'],host_linux_waitid_syscalls=host['host_linux_waitid_syscalls'],
    all_saved_receipts_reverified=True,pinned_linux_image_executed=False,guest_executions=0,
    privileged_operations_executed=0,runtime_qualified=False,default_waitid_route_changed=False,
    default_syscall_247=False,default_x32_syscall_529=False,full_linux_acceptance='HOLD')
output=Path('build/task-waitid-admit-ci');output.mkdir(exist_ok=False)
(output/'report.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\\n')
print('HEPTAKERNEL_TASK_WAITID_ADMIT_RECEIPT_BEGIN')
print(json.dumps(summary,sort_keys=True))
print('HEPTAKERNEL_TASK_WAITID_ADMIT_RECEIPT_END')'''.replace('TARGETS',repr(targets))
workflow+=python_step('Bind complete component receipts while retaining full Linux HOLD',receipt)
workflow+='''      - name: Preserve complete compiler, ordinary component and source evidence
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: native-task-waitid-admit-${{ github.sha }}
          path: |
            build/core-compiler/
            build/kernel-compiler/
            build/link-disjoint-compiler/
            build/task-waitid-admit-prepared/
            build/task-waitid-admit-native/
            build/task-waitid-admit-host/
            build/task-waitid-admit-execution/
            build/task-waitid-admit-source-state/
            build/task-waitid-admit-ci/
            Makefile
            tools/task_waitid_admit.mk
            .github/workflows/native-hia-task-waitid-admit.yml
            src/task_waitid_admit.hepta
            compatibility/task-waitid-admit-abi.json
            tests/task_waitid_admit_build_support.py
            tests/test_task_waitid_admit.py
            docs/native-task-waitid-admit.md
            docs/native-task-waitid-admit-ci.md
          include-hidden-files: true
          if-no-files-found: error
          retention-days: 7
'''
path=ROOT/'source/.github/workflows/native-hia-task-waitid-admit.yml'
path.parent.mkdir(parents=True,exist_ok=True);path.write_text(workflow)
print(path,len(workflow.encode()))

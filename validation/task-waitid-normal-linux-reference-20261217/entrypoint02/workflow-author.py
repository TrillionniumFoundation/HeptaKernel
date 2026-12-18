import ast
import copy
import hashlib
import json
from pathlib import Path
import yaml

BASE = Path('/tmp/heptakernel-waitid-normal-step-entry-d70c17/review01/source')
ROOT = Path(__file__).resolve().parent / 'source'
FAMILY = 'task-waitid-normal-linux-reference'
STATE = 'build/task-waitid-normal-linux-source-state'
COMMANDS = 'build/task-waitid-normal-linux-commands'
original = yaml.safe_load((BASE / '.github/workflows/native-hia-task-waitid-normal-step.yml').read_text())
old_steps = original['jobs']['native-hia-task-waitid-normal-step']['steps']
steps = copy.deepcopy(old_steps[:6])
steps.insert(4, dict(name='Read the pinned Linux primary sources',
    uses='actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803',
    **{'with': dict(repository='gregkh/linux',
        ref='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
        path='.toolchain/linux-waitid-primary',
        **{'persist-credentials': False, 'sparse-checkout-cone-mode': False,
           'sparse-checkout': '/kernel/exit.c\n/include/uapi/linux/wait.h\n/include/uapi/asm-generic/siginfo.h\n'})}))
trust = next(row for row in steps if row.get('name') == 'Trust checked out sources for exact Git receipts')
trust['run'] += 'git config --global --add safe.directory "$GITHUB_WORKSPACE/.toolchain/linux-waitid-primary"\n'

gate_ast = ast.parse(old_steps[6]['run'].split("<<'PYCODE'\n", 1)[1].rsplit('\nPYCODE', 1)[0])
expected = ast.literal_eval(next(node.value for node in gate_ast.body
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'expected' for t in node.targets)))
packet = json.loads((ROOT.parent.parent / 'linux-reference104/source-packet.json').read_bytes())
for row in packet['files']:
    assert len(row['content'].encode()) == row['bytes']
    assert hashlib.sha256(row['content'].encode()).hexdigest() == row['sha256']
    expected[row['path']] = (row['bytes'], row['sha256'])
assert len(expected) == 10
primary = {row['path']: (row['bytes'], row['sha256'], row['git_blob']) for row in packet['linux_files']}
assert len(primary) == 3
entrypoints = ('Makefile', 'tools/task_waitid_normal_step.mk',
    'tools/task_waitid_normal_linux_reference.mk',
    '.github/workflows/native-hia-task-waitid-normal-linux-reference.yml',
    'docs/native-task-waitid-normal-linux-reference-host.md')

gate = '''import ast,hashlib,json,os,subprocess
from pathlib import Path
state=Path('build/task-waitid-normal-linux-source-state')
state.mkdir(parents=True,exist_ok=False)
Path('build/task-waitid-normal-linux-commands').mkdir(parents=True,exist_ok=False)
EXPECTED=__EXPECTED__
PRIMARY=__PRIMARY__
ENTRYPOINTS=__ENTRYPOINTS__
def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())
report=dict(schema='heptakernel.task-waitid-normal-linux-source-gate.v1',status='FAIL',
    source_files={},linux_primary_sources={},project_imports=0,compiler_executions=0,
    native_entries=0,linux_waitid_calls=0,guest_executions=0)
try:
    commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    assert commit==os.environ['GITHUB_SHA']
    subprocess.run(['git','diff','--exit-code'],check=True)
    status=subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],text=True)
    assert status==''
    (state/'git-status-before.txt').write_text(status)
    (state/'source-commit.txt').write_text(commit+'\\n')
    for name in (*EXPECTED,*ENTRYPOINTS):
        raw=Path(name).read_bytes();row=identity(raw)
        if name in EXPECTED:assert (row['bytes'],row['sha256'])==EXPECTED[name],name
        assert subprocess.check_output(['git','rev-parse','HEAD:'+name],text=True).strip()==row['git_blob'],name
        target=state/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw);assert target.read_bytes()==raw
        report['source_files'][name]=row
        if name.endswith('.py'):ast.parse(raw,filename=name)
    linux=Path('.toolchain/linux-waitid-primary')
    linux_commit=subprocess.check_output(['git','-C',str(linux),'rev-parse','HEAD'],text=True).strip()
    assert linux_commit=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    subprocess.run(['git','-C',str(linux),'diff','--exit-code'],check=True)
    for name,expected in PRIMARY.items():
        raw=(linux/name).read_bytes();row=identity(raw)
        assert (row['bytes'],row['sha256'],row['git_blob'])==expected,name
        assert subprocess.check_output(['git','-C',str(linux),'rev-parse','HEAD:'+name],text=True).strip()==row['git_blob']
        target=state/'linux-primary'/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw);assert target.read_bytes()==raw
        report['linux_primary_sources'][name]=row
    report.update(status='SOURCE_BOUND',source_commit=commit,linux_primary_commit=linux_commit,
        pinned_kernel_executed=False,linux_primary_is_source_comparison_only=True)
finally:
    (state/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\\n')
print(json.dumps(report,sort_keys=True))
'''.replace('__EXPECTED__', repr(expected)).replace('__PRIMARY__', repr(primary)).replace('__ENTRYPOINTS__', repr(entrypoints))
steps.append(dict(name='Bind the original component, reference and primary source bytes',
    run="python3 -I -S -B - <<'PYCODE'\n"+gate+'PYCODE\n'))

def command(label, title, argv):
    steps.append(dict(name=title, run=(
        'set +e\n'+argv+' > '+COMMANDS+'/'+label+'.stdout 2> '+COMMANDS+'/'+label+'.stderr\n'
        'step_status=$?\nset -e\nprintf \'%s\\n\' "$step_status" > '+COMMANDS+'/'+label+'.exit\n'
        'cat '+COMMANDS+'/'+label+'.stdout\ncat '+COMMANDS+'/'+label+'.stderr >&2\nexit "$step_status"\n')))

command('author','Reproduce the unchanged ordinary caller source',
    'python3 -I -S -B tools/author_task_waitid_normal_step.py --check src/task_waitid_normal_step.hepta')
command('core','Reproduce the original Core producer lock',
    'python3 -I -S -B tools/bootstrap_hia.py --root .toolchain/hepta-core --output build/core-compiler')
command('kernel','Reproduce the original kernel producer lock',
    'python3 -I -S -B tools/bootstrap_hia_kernel.py --root .toolchain/hepta-kernel --output build/kernel-compiler')
command('disjoint','Reproduce the released disjoint compiler lock',
    'python3 -I -S -B tools/bootstrap_hia_link_disjoint.py --root .toolchain/hepta-core --kernel-compiler-dir build/kernel-compiler --output build/link-disjoint-compiler')
command('native','Build all three original complete ordinary objects',
    'make --no-print-directory --silent -f tools/task_waitid_normal_step.mk build-task-waitid-normal-step-native')
for label,title,target in (
    ('linux','Record normal Linux histories of self-owned children','record-task-waitid-normal-linux'),
    ('prepare','Prepare the complete comparison without HIA entries','prepare-task-waitid-normal-linux-reference'),
    ('compare','Compare original HIA object results with the Linux histories','test-task-waitid-normal-linux-reference'),
    ('linux-saved','Reverify saved Linux observations without new waits','verify-task-waitid-normal-linux-saved'),
    ('comparison-saved','Reverify saved HIA comparisons without new entries','verify-task-waitid-normal-linux-reference-saved')):
    command(label,title,'make --no-print-directory --silent -f tools/task_waitid_normal_linux_reference.mk '+target)

accept = '''import hashlib,json,os,subprocess,sys
from pathlib import Path
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import test_task_waitid_normal_linux_reference as comparison
comparison.configure(Path.cwd())
native=comparison.native
reference=comparison.reference
def read(path,schema,status):
    path=Path(path).resolve();value=json.loads(path.read_bytes())
    assert value['schema']==schema and value['status']==status
    return value,native.identity(path)
state=Path('build/task-waitid-normal-linux-source-state')
source,source_id=read(state/'report.json','heptakernel.task-waitid-normal-linux-source-gate.v1','SOURCE_BOUND')
built,built_id=read('build/task-waitid-normal-step-native/report.json','heptakernel.task-waitid-normal-step-native.v1','COMPILED')
linux,linux_id=read('build/task-waitid-normal-linux-observations/report.json',reference.SCHEMA,'PASS')
prepared,prepared_id=read('build/task-waitid-normal-linux-prepared/report.json',comparison.SCHEMA+'.prepared','PREPARED')
host,host_id=read('build/task-waitid-normal-linux-comparison/report.json',comparison.SCHEMA,'PASS')
native.verify(built)
linux_replay=reference.verify_saved(linux_id['path'])
host_replay=comparison.verify_saved(host_id['path'])
assert linux_replay==linux['complete_readback']==host['linux_reference_readback']==prepared['linux_reference_readback']
assert host_replay==host['complete_readback']
assert prepared['source_binding']==built['binding']==host['source_binding']
assert prepared['linux_reference_report']==host['linux_reference_report']==linux_id
assert host['native_report']==built_id
assert host['original_graph']==built['graph'] and host['original_native_stack']==built['stack']
assert host['original_native_text_binding']==built['native_text_binding']
for value in (prepared,host):
    for key,wanted in comparison.scope().items():assert value[key]==wanted,key
    comparison.verify_sources(value['source_inputs'])
    assert value['component_source_root']==value['additional_source_root']==str(Path.cwd().resolve())
assert prepared['artifacts']==comparison.artifact_manifest(Path(prepared['output']))
assert prepared['planned_entries']==288 and prepared['planned_entry_counts']==dict(publish=32,step=256)
assert prepared['planned_actual_root_reuses']==512
assert prepared['preparation_is_not_native_execution'] is True
assert prepared['native_entry_attempts']==prepared['native_entry_returns']==prepared['compiler_invocations_added']==0
# The two phases have independently random seeds. Compare logical inventories,
# not accidental equality of their seeds, source-preservation paths or raw IDs.
for value in (prepared,host):
    seed=(Path(value['output'])/'seed.bin').read_bytes()
    observed=reference.decode(Path(linux['raw']['path']).read_bytes())
    plan=comparison.inventory(comparison.campaign(observed,seed))
    assert json.loads((Path(value['output'])/'case-inventory.json').read_bytes())==plan
    assert plan['entries_total']==288 and plan['entry_counts']==dict(publish=32,step=256)
    assert plan['root_reuses_without_host_reset']==512 and plan['distinct_allocations']==352
    assert plan['payload_bytes']==210272 and plan['guard_bytes']==110592
assert linux['actual_forks']==linux['actual_children']==linux['consumed_children']==32
assert linux['actual_waitid_attempts']==linux['actual_waitid_returns']==256
assert linux['owned_children_remaining']==linux['cleanup_waits']==linux['cleanup_kills']==0
assert linux['hia_entries']==linux['guest_executions']==0
assert linux['pinned_kernel_executed'] is False
assert linux['linux_primary_is_source_comparison_only'] is True
assert linux['linux_primary_commit']==source['linux_primary_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
assert linux['actual_uname']==host['actual_linux_uname']==prepared['actual_linux_uname']
assert host['native_entry_attempts']==host['native_entry_returns']==host['verified_entries']==288
assert host['attempted_entry_counts']==host['returned_entry_counts']==host['verified_entry_counts']==dict(publish=32,step=256)
assert host['compiler_invocations_added']==host['source_control_entries_added']==0
assert host['normal_linux_projection_qualified'] is True
assert host_replay['actual_root_reuses_without_host_reset']==512
assert host_replay['complete_entries']==288 and host_replay['complete_payload_bytes']==210272
assert host_replay['complete_before_and_after_payload_bytes']==420544 and host_replay['complete_guard_bytes']==110592
assert linux_replay['full_raw_bytes']==178790 and linux_replay['waitid_records']==256
assert linux_replay['fork_calls_added']==linux_replay['waitid_calls_added']==linux_replay['hia_entries_added']==0
assert host_replay['native_entries_added']==host_replay['linux_waitid_calls_added']==0
gate=built['graph']['prelink']
assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,11,4,24,0)
assert built['native_object_count']==3 and built['ordinary_export_count']==7
assert built['caller']['object_sha256']=='8c507ccdae1b596fda78219b6fa447748fe7d35cccda10c287a93177a5ce773e'
assert built['caller']['text_sha256']=='d913102086126a7688adb427dede1e956ece6a569d2564c7221ef097bf64c2c3'
assert built['caller']['text_bytes']==12159
assert built['native_text_binding']['metadata']['bytes']==3616
assert built['native_text_binding']['metadata']['record_counts']==[5,1,5]
assert built['stack']['required_stack_bytes']==42496 and built['stack']['fixed_stack_bytes']==65536
for value in (built,linux,prepared,host):assert value['full_linux_acceptance']=='HOLD'
commands=Path('build/task-waitid-normal-linux-commands');receipts={}
for label in ('author','core','kernel','disjoint','native','linux','prepare','compare','linux-saved','comparison-saved'):
    assert (commands/(label+'.exit')).read_text()=='0\\n'
    receipts[label]={ext:native.identity(commands/(label+'.'+ext)) for ext in ('stdout','stderr','exit')}
author=json.loads((commands/'author.stdout').read_bytes())
assert author['status']=='SOURCE_REPRODUCTION_MATCH' and author['source_sha256']==native.SOURCE_SHA256
assert json.loads((commands/'linux-saved.stdout').read_bytes())==linux_replay
assert json.loads((commands/'comparison-saved.stdout').read_bytes())==host_replay
assert set(source['source_files'])==set(__SOURCE_NAMES__)
for name,row in source['source_files'].items():
    raw=Path(name).read_bytes()
    assert (len(raw),hashlib.sha256(raw).hexdigest())==(row['bytes'],row['sha256'])
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()==row['git_blob']
    assert (state/'inputs'/name).read_bytes()==raw
    assert subprocess.check_output(['git','rev-parse','HEAD:'+name],text=True).strip()==row['git_blob']
for name,row in source['linux_primary_sources'].items():
    raw=(Path('.toolchain/linux-waitid-primary')/name).read_bytes()
    assert (len(raw),hashlib.sha256(raw).hexdigest())==(row['bytes'],row['sha256'])
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()==row['git_blob']
    assert (state/'linux-primary'/name).read_bytes()==raw
for row in (source_id,built_id,linux_id,prepared_id,host_id):assert native.identity(row['path'])==row
commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
assert commit==os.environ['GITHUB_SHA']==source['source_commit']
assert (state/'source-commit.txt').read_text()==commit+'\\n'
subprocess.run(['git','diff','--exit-code'],check=True)
status=subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],text=True)
(state/'git-status-after.txt').write_text(status);assert status==''
summary=dict(schema='heptakernel.task-waitid-normal-linux-reference-ci.v1',status='PASS',
    execution_origin='this workflow',source_commit=commit,source_gate=source_id,
    native_report=built_id,linux_reference_report=linux_id,prepared_report=prepared_id,
    comparison_report=host_id,command_receipts=receipts,
    linux_reference_readback=linux_replay,comparison_readback=host_replay,
    actual_linux_children=32,actual_linux_waitid_attempts=256,actual_linux_waitid_returns=256,
    native_entry_attempts=288,native_entry_returns=288,owner_publish_entries=32,
    normal_step_entries=256,actual_root_reuses_without_host_reset=512,
    actual_linux_uname=linux['actual_uname'],normal_linux_projection_qualified=True,
    runtime_qualified=False,default_waitid_qualified=False,default_x32_waitid_qualified=False,
    pinned_kernel_executed=False,guest_executions=0,full_linux_acceptance='HOLD')
out=Path('build/task-waitid-normal-linux-ci');out.mkdir(parents=True,exist_ok=False)
(out/'report.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\\n')
print('HEPTAKERNEL_TASK_WAITID_NORMAL_LINUX_RECEIPT_BEGIN')
print(json.dumps(summary,sort_keys=True))
print('HEPTAKERNEL_TASK_WAITID_NORMAL_LINUX_RECEIPT_END')
'''.replace('__SOURCE_NAMES__', repr(list(expected)+list(entrypoints)))
steps.append(dict(name='Require original Linux and HIA receipts with complete saved replay',
    run="python3 -I -S -B - <<'PYCODE'\n"+accept+'PYCODE\n'))
steps.append(dict(name='Retain all sources, tools, own-child observations and HIA evidence',
    **{'if':'always()'},uses='actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',
    **{'with':dict(name='native-hia-task-waitid-normal-linux-reference-${{ github.sha }}',
        path='\n'.join(['build/core-compiler/','build/kernel-compiler/','build/link-disjoint-compiler/',
            'build/task-waitid-normal-step-native/',STATE+'/',COMMANDS+'/',
            'build/task-waitid-normal-linux-observations/','build/task-waitid-normal-linux-prepared/',
            'build/task-waitid-normal-linux-comparison/','build/task-waitid-normal-linux-ci/',
            *expected,*entrypoints])+'\n',
        **{'include-hidden-files':True,'if-no-files-found':'error','retention-days':7})}))
paths=['Makefile','.github/workflows/native-hia-task-waitid-normal-linux-reference.yml',
    'src/task_waitid_normal_step.hepta','src/task_waitid_admit.hepta','src/task_terminal_wait.hepta',
    'compatibility/**','tools/**','tests/**','docs/native-task-waitid-normal*.md']
workflow=dict(name='Native HIA waitid normal Linux reference',
    **{'on':dict(workflow_dispatch=None,push=dict(branches=['main','codex/hia-task-waitid-*',
        'codex/hia-task-wait-observe-*','codex/hia-nonblock-default-integration-*'],paths=paths),
        pull_request=dict(paths=paths))},permissions=dict(contents='read'),
    concurrency=dict(group='native-hia-task-waitid-normal-linux-reference-${{ github.ref }}',
        **{'cancel-in-progress':False}),jobs={
        'native-hia-task-waitid-normal-linux-reference':dict(**{'runs-on':'ubuntu-24.04'},
            container='debian:trixie-slim',**{'timeout-minutes':90},steps=steps)})
class Literal(str): pass
class Dumper(yaml.SafeDumper): pass
Dumper.add_representer(Literal,lambda dumper,value:dumper.represent_scalar('tag:yaml.org,2002:str',value,style='|'))
def literals(value):
    if isinstance(value,str) and '\n' in value:return Literal(value)
    if isinstance(value,list):return [literals(x) for x in value]
    if isinstance(value,dict):return {k:literals(v) for k,v in value.items()}
    return value
destination=ROOT/'.github/workflows/native-hia-task-waitid-normal-linux-reference.yml'
destination.parent.mkdir(parents=True,exist_ok=True)
destination.write_text(yaml.dump(literals(workflow),Dumper=Dumper,sort_keys=False,width=110))
print(json.dumps(dict(workflow=str(destination),bytes=destination.stat().st_size,
    steps=len(steps),frozen_component_and_reference_files=len(expected),
    primary_linux_files=len(primary),command_steps=10)))

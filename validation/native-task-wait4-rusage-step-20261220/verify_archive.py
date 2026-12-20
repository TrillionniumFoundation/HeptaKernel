#!/usr/bin/env python3
"""Preserve and replay original evidence without compiler or subject execution."""
import argparse,hashlib,json,lzma,os,subprocess,sys,tarfile,tempfile
from pathlib import Path,PurePosixPath
HERE=Path(__file__).resolve().parent
ARCHIVE_SHA='20241b04db753a945c6f00d226e7b3359379f388e7bec57fd1162416c7fa091e'
BASE='/tmp/heptakernel-8a1b-wait4-rusage/'
PREFIX='wait4-rusage-native-20261220/'
COMMIT='ca0588dd8649cfbbf30f92f57f8eb9445c7e56b3'
TREE='ed7c5d8794293656f97ed18bb5801ef7c2a2d68a'
PUBLIC='6f86ea0d0634414f148a0f3b921b337b2a48580e'
COUNTS={'production':1926,'planner-high':10,'consume-high':10,'merge-high':4,'snapshot-high':4,'consume-original-refusal':4}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def matches(raw,row):assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
def safe(name):
    path=PurePosixPath(name)
    assert not path.is_absolute() and '..' not in path.parts and str(path)==name
    return path
def verify():
    if not __debug__ or sys.flags.optimize:
        raise SystemExit('Archive preservation checks require assertions')
    receipt=json.loads((HERE/'archive-receipt.json').read_bytes())
    packed=HERE/'wait4-rusage-native-complete.tar.xz';raw=packed.read_bytes()
    assert sha(raw)==ARCHIVE_SHA;matches(raw,receipt['archive'])
    digest=hashlib.sha256();size=0
    with lzma.open(packed,'rb') as source:
        while chunk:=source.read(1024*1024):digest.update(chunk);size+=len(chunk)
    assert dict(bytes=size,sha256=digest.hexdigest())==receipt['decompressed_tar']
    files={};directories=[];seen=set()
    with tarfile.open(packed,'r:xz') as bundle:
        for item in bundle:
            safe(item.name);assert item.name not in seen;seen.add(item.name)
            assert item.isdir() or item.isfile()
            if item.isdir():
                assert item.name==PREFIX[:-1] or item.name.startswith(PREFIX)
                directories.append(item.name);continue
            assert item.name.startswith(PREFIX)
            data=bundle.extractfile(item).read();assert len(data)==item.size
            files[item.name[len(PREFIX):]]=data
    read=lambda name:json.loads(files[name])
    manifest=read('archive-manifest.json')
    assert manifest['complete_output_file_inventory'] is True
    assert manifest['source_commit']==COMMIT and manifest['source_tree']==TREE and manifest['public_commit']==PUBLIC
    assert set(files)==set(manifest['members'])|{'archive-manifest.json'}
    assert set(directories)=={PREFIX[:-1]}|{PREFIX+name for name in manifest['directories']}
    for name,row in manifest['members'].items():safe(name);matches(files[name],row)
    assert len(files)==receipt['total_files'] and len(directories)==receipt['directories']
    assert len(manifest['members'])==receipt['payload_files']
    assert files['archive-manifest.json']==(HERE/'archive-manifest.json').read_bytes()
    matches(files['archive-manifest.json'],receipt['manifest'])
    terminal=read('pipeline-r2/terminal-report.json')
    assert terminal['status']=='PASS' and terminal['subject_entry_calls']==1958
    assert terminal['source_commit']==COMMIT and terminal['source_tree']==TREE
    assert terminal['full_linux_acceptance']=='HOLD'
    assert terminal['actual_wait4_calls']==terminal['actual_getrusage_calls']==terminal['guest_executions']==0
    assert len(terminal['commands'])==7
    for command in terminal['commands']:
        assert command['exit_code']==0 and not command.get('timed_out',False)
        for stream in ('stdout','stderr'):
            row=command[stream];assert row['path'].startswith(BASE)
            matches(files[row['path'][len(BASE):]],row)
        assert files['pipeline-r2/'+command['name']+'.stderr']==b''
    assert {row['name']:row['timeout_seconds'] for row in terminal['commands']}==dict(
        **{'accounting-gate':300,'source':300,'prepare':300,'native':2400,'native-verify':600,'host':9000,'saved':1800})
    before=read('pipeline-r2/source-before.json');after=read('pipeline-r2/source-after.json')
    assert before==after and files['pipeline-r2/source-before.json']==files['pipeline-r2/source-after.json']
    assert before['commit']==COMMIT and before['tree']==TREE and before['source_count']==len(before['files'])==194
    for name,row in before['files'].items():
        safe(name);data=files['pipeline-r2/host/inputs/'+name];matches(data,row)
        assert hashlib.sha1(('blob '+str(len(data))).encode()+b'\0'+data).hexdigest()==row['git_blob']
    providers=read('pipeline-r2/producer-before.json')
    assert providers==read('pipeline-r2/producer-after.json') and len(providers['files'])==8
    for name,row in providers['files'].items():matches(files['producers/'+name],row)
    gate=read('pipeline-r2/accounting-source-gate.json')
    assert gate['status']=='PASS' and gate['exact_checkout_bound'] is True and gate['observed_head']==COMMIT
    assert gate['complete_source_closure']==97 and gate['additional_subject_entries']==0
    host=read('pipeline-r2/host/report.json');counters=read('pipeline-r2/host/counters.json')
    assert host['status']=='PASS' and host['subject_entry_calls']==1958
    assert host['host_runtime_qualified'] is host['native_library_loaded'] is True
    assert host['source_check']['source_count']==194 and set(host['source_inputs'])==set(before['files'])
    assert host['totals']['by_operation']==COUNTS
    assert host['totals']['entry_source_checks']==3916 and host['totals']['journal_records']==7832
    assert counters['status']=='PASS' and counters['phase']=='DONE'
    assert all(counters[name]==1958 for name in ('planned_entries','attempts','returns','raw_records','verified'))
    assert counters['verified_by_operation']==COUNTS and counters['entry_source_checks']==3916
    assert host['actual_wait4_calls']==host['actual_getrusage_calls']==host['guest_executions']==0
    assert host['full_linux_acceptance']=='HOLD' and host['default_syscalls_qualified'] is False
    def artifact_inventory(result):
        prefix=result['output'][len(BASE):]+'/'
        assert result['output'].startswith(BASE)
        names={name[len(prefix):] for name in files if name.startswith(prefix) and name!=prefix+'report.json'}
        if result['schema'].endswith('-native.v1'):names={name for name in names if not name.startswith('inputs/')}
        assert names==set(result['all_artifacts'])
        for name,row in result['all_artifacts'].items():
            assert row['path']==BASE+prefix+name;matches(files[prefix+name],row)
        for name,row in result['source_inputs'].items():
            matches(files[prefix+'inputs/'+name],row)
            assert files[prefix+'inputs/'+name]==files['pipeline-r2/host/inputs/'+name]
    artifact_inventory(host)
    assert set(host['native_reports'])==set(host['native_saved_reports'])==set(host['loaded'])==set(COUNTS)
    stacks={}
    for operation,row in host['native_reports'].items():
        assert row['path'].startswith(BASE);original=files[row['path'][len(BASE):]];matches(original,row)
        saved=files['pipeline-r2/host/native-report-'+operation+'.original.json'];assert saved==original
        built=json.loads(original);artifact_inventory(built)
        assert built['status']=='COMPILED' and built['control']==(None if operation=='production' else operation)
        assert (built['object_count'],built['record_count'],built['export_count'],built['external_relocations'],built['metadata_bytes'])==(4,14,9,5,4608)
        assert built['stack']['fixed_stack_bytes']==65536 and len(built['stack']['exports'])==9
        assert built['stack']['minimum_capacity_multiple']==3 and built['stack']['additional_reserve_bytes']==4096
        for bound in built['stack']['exports'].values():
            assert bound['required_stack_bytes']==3*(bound['export_stack_bytes']+8)+4096<=65536
        stacks[operation]=built['stack']['required_stack_bytes']
        old_name='native-r1/report.json' if operation=='production' else 'host-campaign-r1/host/controlled-native/'+operation+'/report.json'
        old=read(old_name);assert old['compiled_source_sha256']==built['compiled_source_sha256']
        assert {k:v['object_sha256'] for k,v in old['objects'].items()}=={k:v['object_sha256'] for k,v in built['objects'].items()}
    assert stacks['production']==40336
    saved=json.loads(files['pipeline-r2/saved.stdout'].decode().splitlines()[-1])
    assert saved['status']=='PASS' and saved['subject_entry_calls']==1958 and saved['new_subject_entry_calls']==0
    interrupted=read('host-campaign-r1/operator-interrupt.json')
    assert interrupted['status']=='INCOMPLETE' and interrupted['observed_exec_exit_code']==130
    assert interrupted['complete_1958_acceptance'] is False and interrupted['actual_total_known'] is False
    assert all(interrupted['last_counters'][key]==18 for key in ('attempts','returns','raw_records','verified'))
    for name,row in interrupted['original_records'].items():matches(files['host-campaign-r1/'+name],row)
    assert files['host-campaign-r1/source-before.json']==files['host-campaign-r1/source-after-operator-interrupt.json']
    assert read('host-campaign-r1/producer-before.json')==read('host-campaign-r1/producer-after-operator-interrupt.json')
    for name in ('prepared-r1/campaign.json','host-campaign-r1/host/campaign.json','pipeline-r2/prepared/campaign.json'):
        assert files[name]==files['pipeline-r2/host/campaign.json']
    cache=read('source-cache-r2/report.json')
    assert cache['status']=='PASS' and cache['source_count']==194 and cache['local_candidate_count']==1152
    assert cache['complete_rebuilt_closures_equal'] is True
    assert list(cache['mutation_controls'].values()).count('REFUSED')==7
    assert cache['subject_entries']==cache['compiler_executions']==0
    publication=read('publication-equivalence.json')['revisions'][1]
    assert publication==dict(local_execution_commit=COMMIT,public_commit=PUBLIC,entire_tree=TREE,
                            execution='Fresh full pipeline-r2 with the fixed 1958-entry campaign')
    refusal=read('short-sha-source-gate-refusal.json')
    assert refusal['exit_code']==1 and refusal['subject_entries']==0 and refusal['source_gate_or_policy_modified'] is False
    for name in ('terminal-report.json','source-before.json','source-after.json','producer-before.json','producer-after.json'):
        assert (HERE/name).read_bytes()==files['pipeline-r2/'+name]
    # Replay only the frozen pure campaign and guarded-record checker. Source
    # files have already passed full manifest, SHA-256 and Git-blob checks.
    # No compiler executable or subject shared library is copied or executed.
    with tempfile.TemporaryDirectory(prefix='heptakernel-wait4-rusage-replay-') as temporary:
        temporary=Path(temporary);source=temporary/'source';records=temporary/'records';records.mkdir()
        for name in before['files']:
            target=source.joinpath(*safe(name).parts);target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(files['pipeline-r2/host/inputs/'+name])
        for name in ('campaign.json','allocations.json','observations.jsonl','journal.jsonl','counters.json','final-roots.json','report.json'):
            (records/name).write_bytes(files['pipeline-r2/host/'+name])
        program='''import json,sys
from pathlib import Path
source,records=map(Path,sys.argv[1:]);sys.path[:0]=[str(source/'tests'),str(source/'tools')]
import test_task_wait4_rusage_step as original
read=lambda name:json.loads((records/name).read_bytes())
plan=read('campaign.json');assert plan==original.campaign()
host=read('report.json')
result=original.verify_records(plan,read('allocations.json'),original.read_lines(records/'observations.jsonl'),
    original.read_lines(records/'journal.jsonl'),read('counters.json'),host['source_check'],host['loaded'],read('final-roots.json'))
assert result==host['verification']
print(json.dumps(dict(status='PASS',entries=result['entries'],journal_records=result['journal_records'],
    new_subject_entries=0,compiler_executions=0),sort_keys=True))
'''
        process=subprocess.run([sys.executable,'-I','-S','-B','-c',program,str(source),str(records)],
            cwd=temporary,env=dict(os.environ,PATH='',PYTHONDONTWRITEBYTECODE='1'),capture_output=True,timeout=300)
        assert process.returncode==0,(process.returncode,process.stdout.decode(),process.stderr.decode())
        assert process.stderr==b''
        replay=json.loads(process.stdout)
        assert replay==dict(status='PASS',entries=1958,journal_records=7832,new_subject_entries=0,compiler_executions=0)
    return dict(schema='heptakernel.wait4-rusage-archive-verification.v1',status='PASS',
        source_commit=COMMIT,public_commit=PUBLIC,source_tree=TREE,archive_sha256=ARCHIVE_SHA,
        complete_files=len(files),complete_directories=len(directories),source_files=194,producer_files=8,
        qualified_entries=1958,production_entries=1926,controlled_entries=32,source_checks=3916,
        complete_journal_records=7832,retained_allocations=host['totals']['allocations'],
        interrupted_original_verified_prefix=18,original_setup_gate_refusals=1,
        fixed_case_plan_unchanged=True,complete_graph_count=6,stack_requirements=stacks,
        original_commands_exit_zero=7,independent_frozen_model_replay=replay,
        additional_subject_entries=0,additional_compiler_executions=0,guest_executions=0,
        default_syscalls_qualified=False,full_linux_acceptance='HOLD')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path)
    args=parser.parse_args();result=verify()
    if args.report:
        with args.report.open('x') as stream:json.dump(result,stream,sort_keys=True,indent=2);stream.write('\n')
    print(json.dumps(result,sort_keys=True))

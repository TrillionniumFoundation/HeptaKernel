#!/usr/bin/env python3
"""Freeze exact source and review bytes without importing project modules or invoking Git."""
import argparse,hashlib,json
from pathlib import Path
BASE=Path(__file__).resolve().parent
WORK=BASE.parent

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def original(path):
    path=Path(path);record=identity(path);record['original_content']=path.read_text();return record

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host-peer',type=Path,required=True)
    args=parser.parse_args()
    output=BASE/'candidate-two-source-packet.json';assert not output.exists()
    expected={
        'tests/task_waitid_normal_siginfo_step_build_support.py':(28537,'122f982e4f74c85578b8e482ff3dfcc535c5567d69d636c9d415a7344ee34547','8a18d10e2efa1ae34642293da5fcc99ab4e0b192'),
        'tests/test_task_waitid_normal_siginfo_step.py':(63054,'b1c8267d609013045e7d24de9f0d540c288aa5e4872daee5e83285bf611530e9','24a9280ba760ed67047bfdde21bb43f9bdb0f616')}
    files={}
    for name,(size,digest,git) in expected.items():
        path=BASE/'source'/name;row=identity(path)
        assert (row['bytes'],row['sha256'],row['git_blob'])==(size,digest,git)
        files[name]=dict(path=name,local_source=row['path'],bytes=size,sha256=digest,git_blob=git,content=path.read_text())
    builder_peer=WORK/'composition-builder-peer111/independent-builder-source-review.json'
    for path,digest in ((builder_peer,expected['tests/task_waitid_normal_siginfo_step_build_support.py'][1]),
                        (args.host_peer,expected['tests/test_task_waitid_normal_siginfo_step.py'][1])):
        data=json.loads(path.read_bytes())
        assert data['status']=='SOURCE_REVIEW_PASS',path
        assert digest in path.read_text(),path
    reports=dict(builder_peer=original(builder_peer),host_peer=original(args.host_peer),
        source_model=original(BASE/'source-only-checks-revision2/source-model-check-report.json'),
        phase_counters=original(BASE/'phase-counter-revision2-report.json'))
    model=json.loads(reports['source_model']['original_content'])
    phases=json.loads(reports['phase_counters']['original_content'])
    assert model['status']=='SOURCE_MODEL_PASS_NOT_NATIVE'
    assert phases['status']=='SOURCE_FRAGMENT_MODEL_PASS_NOT_NATIVE'
    for name in ('project_imports','HIA_compiler_calls','C_compiler_calls','component_native_calls','h_calls','git_writes'):
        assert model['counts'][name]==0 and phases[name]==0
    assert phases['source']['sha256']==expected['tests/test_task_waitid_normal_siginfo_step.py'][1]
    component_packet_raw=(WORK/'waitid-composition107/source-packet.json').read_bytes()
    assert len(component_packet_raw)==67054
    assert hashlib.sha256(component_packet_raw).hexdigest()=='af7bf9f2deb746b23823c9314668b531e46d208c11043035391ac9d910680424'
    source_packet=json.loads(component_packet_raw)
    inputs={}
    for name,row in source_packet['files'].items():
        raw=row['content'].encode();actual=hashlib.sha256(raw).hexdigest()
        assert actual==row['sha256']
        inputs[name]=dict(bytes=len(raw),sha256=actual,git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
    packet=dict(schema='heptakernel.task-waitid-normal-siginfo-step-support-source-packet.v1',
        status='SOURCE_ONLY_REVIEWED_NOT_NATIVE',revision=2,files=files,
        unchanged_composition_inputs=inputs,independent_review_originals=reports,
        planned_host_metrics=model['planned_metrics'],
        source_only_evidence=dict(independent_normal_model_comparisons=model['independent_normal_model_cross_checks'],
            independent_formatter_model_comparisons=model['independent_formatter_model_cross_checks'],
            rejected_comparator_mutations=model['comparator_negative_controls_rejected'],
            rejected_reuse_or_early_commit_mutations=model['continuity_and_commit_negative_controls_rejected'],
            journal_failure_counter_cases=phases['rejected_journal_error_paths'],
            synthetic_model_records=model['synthetic_model_comparator_cases'],
            synthetic_saved_readback_records=model['synthetic_saved_readback_cases'],
            synthetic_records_are_not_native=True),
        graph_expectations=dict(objects=5,abi_records=15,external_relocations=6,complete_exports=9,
            metadata_bytes=4960,measured=False),
        actual_component_source_compilations=0,actual_component_native_entries=0,
        actual_h_requests_by_this_agent=0,actual_git_writes_by_this_agent=0,
        old_native_reports_rebased=False,old_component_sources_changed=False,
        native_graph_qualified=False,native_stack_qualified=False,native_host_qualified=False,
        default_runtime_qualified=False,full_tree_execution=False,full_linux_acceptance='HOLD',
        handoff=original(BASE/'HANDOFF.md'),
        scripts=[identity(BASE/name) for name in ('check-source-model-revision2.py',
            'check-phase-counters-revision2.py','freeze-two-source-packet.py')])
    raw=(json.dumps(packet,indent=2,sort_keys=True)+'\n').encode();output.write_bytes(raw)
    assert json.loads(output.read_bytes())==packet and output.read_bytes()==raw
    freeze=BASE/'revisions/revision2';freeze.mkdir(parents=True,exist_ok=False)
    for name,row in files.items():
        path=freeze/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(row['content'])
        assert path.read_bytes()==(BASE/'source'/name).read_bytes()
    (freeze/'candidate-two-source-packet.json').write_bytes(raw)
    receipt=dict(schema='heptakernel.waitid-composition-support-freeze.v1',status=packet['status'],
        packet=identity(output),files={name:identity(BASE/'source'/name) for name in files},
        h_requests=0,Git_writes=0,component_native_calls=0)
    (BASE/'freeze-receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(receipt,sort_keys=True))

if __name__=='__main__':main()

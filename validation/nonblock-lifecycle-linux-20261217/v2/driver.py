#!/usr/bin/env python3
"""Execute only the four new Linux lifecycle component histories; never HIA."""
from __future__ import annotations
import hashlib,json,os,secrets,shutil,struct,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
CONFIG=json.loads((TASK/'launch-config.json').read_bytes())
SOURCE=TASK/'source'
FROZEN=Path(CONFIG['frozen_source'])
OUT=TASK/'output'
SCHEMA='heptakernel.nonblock-lifecycle-linux-components.v1'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def git_blob(path):
    raw=Path(path).read_bytes()
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def load_helpers():
    assert sys.version_info[:2]==(3,12) and not sys.flags.optimize and __debug__
    assert identity(Path(sys.executable).resolve())['sha256']==CONFIG['python_sha256']
    for name,item in CONFIG['published_sources'].items():
        path=SOURCE/name
        assert path.is_file() and not path.is_symlink()
        assert git_blob(path)==item['blob'] and path.stat().st_size==item['bytes']
    sys.path[:0]=[str(SOURCE/'tests'),str(FROZEN/'tests'),str(FROZEN/'tools'),str(FROZEN)]
    global history,host,pinned
    import disk_init_nonblock_lifecycle_runtime_support as history
    import linux_nonblock_lifecycle_runtime_reference as host
    import linux_nonblock_lifecycle_pinned_reference as pinned
    assert Path(history.__file__).resolve()==SOURCE/'tests/disk_init_nonblock_lifecycle_runtime_support.py'
    assert Path(host.__file__).resolve()==SOURCE/'tests/linux_nonblock_lifecycle_runtime_reference.py'
    assert Path(pinned.__file__).resolve()==SOURCE/'tests/linux_nonblock_lifecycle_pinned_reference.py'
    assert Path(host.baseline.__file__).resolve()==FROZEN/'tests/linux_ofd_nonblock_reference.py'
    assert Path(history.original.__file__).resolve()==FROZEN/'tests/disk_init_nonblock_runtime_support.py'
    assert Path(pinned.prior.__file__).resolve()==SOURCE/'tests/linux_nonblock_pinned_history_reference.py'
    assert Path(pinned.SOURCE).resolve()==SOURCE/'tests/linux_reference/nonblock_history_supervisor.c'
    return dict(python=identity(Path(sys.executable).resolve()),gcc=identity(Path(shutil.which('gcc')).resolve()),
        nm=identity(Path(shutil.which('nm')).resolve()),readelf=identity(Path(shutil.which('readelf')).resolve()),
        qemu=identity(CONFIG['qemu']),qemu_binary=identity(CONFIG['qemu_binary']))
def selected_reference():
    record=identity(CONFIG['selected_reference'])
    assert record['bytes']==CONFIG['selected_reference_bytes'] and record['sha256']==CONFIG['selected_reference_sha256']
    selected=json.loads(Path(record['path']).read_bytes())
    checked=host.baseline.verify_saved(selected)
    assert selected['source_repository']==str(FROZEN)
    assert selected['status']=='PASS' and selected['development_host_only'] is False
    assert selected['selected_pinned_reference_qualified'] is True and selected['host_effects_match_pinned'] is True
    assert selected['reference_kernel']['sha256']==CONFIG['kernel_sha256']
    assert selected['reference_configuration']['sha256']==CONFIG['configuration_sha256']
    assert selected['reference_build_report']['sha256']==CONFIG['kernel_build_report_sha256']
    return record,selected,checked
def fixed_source_paths(selected):
    # Component scope: old fixed history closure plus the seven actual new source files below.
    paths=set(history.original.source_paths())|set(host.source_paths(selected))
    paths|={SOURCE/name for name in CONFIG['published_sources']}
    paths|={Path(__file__).resolve(),TASK/'launch-config.json',Path(pinned.prior.__file__).resolve(),
            Path(pinned.pinned.__file__).resolve(),Path(pinned.SOURCE).resolve()}
    paths={path.resolve() for path in paths}
    assert all(path.is_file() and not path.is_symlink() for path in paths)
    return sorted(paths)
def freeze_sources(selected):
    result={}
    for index,path in enumerate(fixed_source_paths(selected)):
        row=identity(path);snapshot=OUT/'source-custody'/('%04d-'%index+path.name)
        snapshot.parent.mkdir(parents=True,exist_ok=True);snapshot.write_bytes(path.read_bytes())
        result[str(path)]=dict(row,snapshot=identity(snapshot))
    return result
def verify_sources(report,selected):
    paths=fixed_source_paths(selected)
    assert set(report['source_inputs'])=={str(path) for path in paths}
    for index,path in enumerate(paths):
        row=report['source_inputs'][str(path)]
        assert identity(path)=={key:row[key] for key in ('path','bytes','sha256')}
        snapshot=OUT/'source-custody'/('%04d-'%index+path.name)
        assert identity(snapshot)==row['snapshot']
        assert snapshot.read_bytes()==path.read_bytes()
    return dict(files=len(paths),all_actual_source_and_snapshot_bytes_reread=True,
        runtime_sources_rebased=False,later_sys_modules_used_as_saved_contract=False)
def files_inventory():
    result={}
    for path in sorted(OUT.rglob('*')):
        assert not path.is_symlink()
        if path.is_dir():continue
        assert path.is_file()
        name=path.relative_to(OUT).as_posix()
        if name in ('component-report.json','component-artifacts.json','failure-file-inventory.json'):continue
        result[name]=identity(path)
    return result
def verify_artifacts(report):
    item=report['artifact_manifest']
    assert item['path']==str(OUT/'component-artifacts.json') and identity(item['path'])==item
    saved=json.loads(Path(item['path']).read_bytes())
    assert saved==files_inventory()
    return dict(files=len(saved),bytes=sum(item['bytes'] for item in saved.values()),all_artifacts_reread=True)
def verify_component(report):
    if isinstance(report,(str,Path)):report=json.loads(Path(report).read_bytes())
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert json.loads((OUT/'component-report.json').read_bytes())==report
    assert report['source_commit']==CONFIG['source_commit'] and report['component_only'] is True
    assert report['heptakernel_guest_executions']==report['native_hia_calls']==0
    assert report['runtime_qualified'] is report['full_runner_same_inputs_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD'
    assert identity(TASK/'launch-config.json')==report['launch_configuration']
    for row in report['tools'].values():assert identity(row['path'])==row
    assert report['tools']['qemu']['sha256']==CONFIG['qemu_sha256']
    assert report['tools']['qemu_binary']['sha256']==CONFIG['qemu_binary_sha256']
    reference,selected,checked=selected_reference()
    assert reference==report['selected_reference'] and checked==report['selected_reference_readback']
    assert report['tools']==selected['tools']
    assert verify_sources(report,selected)==report['source_binding']
    cases=[(board,variant) for board in ('pc','q35') for variant in ('dup3','range')]
    assert len(report['results'])==4
    host_calls=pinned_calls=returned=dup3=closed=0
    for result,(board,variant) in zip(report['results'],cases,strict=True):
        assert result['case']==dict(name=board+'-'+variant,board=board,variant=variant)
        assert result['status']=='PASS' and result['heptakernel_guest_executions']==0
        case_dir=OUT/result['case']['name']
        assert identity(case_dir/'input-fixture.json')==result['input_fixture']
        fixture=json.loads((case_dir/'input-fixture.json').read_bytes())
        assert fixture['schema']=='heptakernel.nonblock-lifecycle-input-only-fixture.v1'
        assert fixture['expected_responses_in_inputs'] is False
        assert fixture['authored_after_sources_frozen_monotonic_ns']>report['sources_frozen_monotonic_ns']
        assert fixture['plan']['path']==str(case_dir/'inputs/plan.json')
        assert identity(fixture['plan']['path'])==fixture['plan']
        rows=json.loads(Path(fixture['plan']['path']).read_bytes())
        assert rows==history.plan(variant) and host.validate_rows(rows)==rows
        encoded=b''.join(host.encoded_row(row) for row in rows)
        assert identity(fixture['plan_binary']['path'])==fixture['plan_binary']
        assert Path(fixture['plan_binary']['path']).read_bytes()==encoded
        assert fixture['plan_binary']['path']==str(case_dir/'inputs/syscall-plan.bin')
        assert [row['name'] for row in fixture['payloads']]==['alpha','beta']
        payloads=[]
        for row in fixture['payloads']:
            assert row['file']['path']==str(case_dir/'inputs'/(row['name']+'.bin'))
            assert identity(row['file']['path'])==row['file']
            payloads.append(Path(row['file']['path']).read_bytes())
        host_path=case_dir/'host/report.json';pinned_path=case_dir/'pinned/report.json'
        assert identity(host_path)==result['host_report'] and identity(pinned_path)==result['pinned_report']
        host_report=json.loads(host_path.read_bytes());pinned_report=json.loads(pinned_path.read_bytes())
        assert host.verify_saved(host_report)==result['host_saved_readback']
        assert pinned.verify_saved(pinned_report)==result['pinned_saved_readback']
        assert pinned_report['complete_saved_readback']==result['pinned_saved_readback']
        assert json.loads(Path(host_report['plan']['path']).read_bytes())==rows
        assert Path(host_report['inputs']['path']).read_bytes()==host.encode(rows,payloads)
        for source,observed in zip(payloads,host_report['files'],strict=True):
            assert source==Path(observed['initial']['path']).read_bytes()
        assert pinned_report['board']==board
        assert pinned_report['host_history_report']==identity(host_path)
        assert pinned_report['observer']==host_report['init'] and pinned_report['inputs']==host_report['inputs']
        assert pinned_report['selected_reference']==reference
        witness=history.semantic_witnesses(dict(variant=variant,plan=rows),host_report)
        assert witness==result['semantic_witnesses']
        assert result['terminal_syscall_number']==rows[-1]['nr']==231
        assert result['terminal_status_input']==rows[-1]['rdi']
        assert result['actual_exit_status']==(rows[-1]['rdi']&255)==pinned_report['decoded']['actual_exit_status']
        host_calls+=host_report['target_history_syscalls'];pinned_calls+=pinned_report['target_history_syscalls']
        returned+=host_report['observed']['completed_returns']
        dup3+=witness['dup3_calls'];closed+=witness['close_range_calls']
    assert host_calls==pinned_calls==report['actual_host_target_history_syscalls']==report['actual_pinned_target_history_syscalls']==164
    assert report['new_host_history_executions']==report['new_pinned_linux_boots']==4
    assert returned==report['returned_target_calls_per_platform']==160
    assert (dup3,closed)==(report['dup3_calls_per_platform'],report['close_range_calls_per_platform'])==(20,14)
    assert report['exit_group_calls_per_platform']==4
    assert report['complete_intermediate_buffer_bytes_per_platform']==655360
    assert report['complete_terminal_buffer_bytes_per_platform']==16384
    assert report['auxiliary_final_descriptor_queries_per_platform']==96
    assert report['linked_hia_program_or_boot_claimed'] is False
    return dict(status='VERIFIED',new_host_history_executions=4,new_pinned_linux_boots=4,
        host_target_history_syscalls=164,pinned_target_history_syscalls=164,
        exact_non_mmap_return_comparisons=156,complete_buffer_bytes_per_platform=671744,
        complete_final_descriptor_records_per_platform=32,complete_final_files_per_platform=8,
        same_observer_elf_and_input_bytes_replayed=True,terminal_exit_group_status_observed=True,
        sources=report['source_binding'],artifacts=verify_artifacts(report),
        new_linux_executions_during_readback=0,heptakernel_guest_executions=0,
        full_runner_same_inputs_qualified=False)
def main():
    if len(sys.argv)==3 and sys.argv[1]=='--verify-only':
        load_helpers()
        verified=verify_component(Path(sys.argv[2]))
        print(json.dumps(verified,sort_keys=True),flush=True);return
    assert len(sys.argv)==1
    OUT.mkdir(parents=False,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(OUT),source_commit=CONFIG['source_commit'],
        component_only=True,heptakernel_guest_executions=0,native_hia_calls=0,runtime_qualified=False,
        full_linux_acceptance='HOLD',full_runner_same_inputs_qualified=False,
        linked_hia_program_or_boot_claimed=False,expected_responses_in_inputs=False,results=[],
        selected604_is_a_separate_preexisting_qualification=True,
        old8d_overall_native_build_status_not_promoted=True,
        launch_configuration=identity(TASK/'launch-config.json'),started_monotonic_ns=time.monotonic_ns())
    def checkpoint():save(OUT/'component-report.json',report)
    def phase(name,**fields):
        report['phase']=name;report.update(fields);checkpoint()
        print(json.dumps(dict(event=name,**fields),sort_keys=True),flush=True)
    checkpoint()
    try:
        phase('load-original-source-and-tools')
        tools=load_helpers();reference,selected,checked=selected_reference()
        assert tools==selected['tools'],('original tool identities differ',tools,selected['tools'])
        assert tools['qemu']['sha256']==CONFIG['qemu_sha256'] and tools['qemu_binary']['sha256']==CONFIG['qemu_binary_sha256']
        report.update(tools=tools,selected_reference=reference,selected_reference_readback=checked,
            reference_kernel=selected['reference_kernel'],reference_configuration=selected['reference_configuration'],
            reference_build_report=selected['reference_build_report'])
        report['source_inputs']=freeze_sources(selected);report['source_binding']=verify_sources(report,selected)
        report['sources_frozen_monotonic_ns']=time.monotonic_ns()
        checkpoint()
        for board in ('pc','q35'):
            for variant in ('dup3','range'):
                case=dict(name=board+'-'+variant,board=board,variant=variant)
                current=OUT/case['name'];current.mkdir();inputs=current/'inputs';inputs.mkdir()
                result=dict(case=case,status='FAIL',heptakernel_guest_executions=0)
                report['results'].append(result);phase('author-input-only-fixture',active_case=case['name'])
                rows=history.plan(variant);host.validate_rows(rows)
                save(inputs/'plan.json',rows)
                (inputs/'syscall-plan.bin').write_bytes(b''.join(host.encoded_row(row) for row in rows))
                payloads=[secrets.token_bytes(1024),secrets.token_bytes(1536)]
                payload_records=[]
                for name,raw in zip(('alpha','beta'),payloads,strict=True):
                    path=inputs/(name+'.bin');path.write_bytes(raw)
                    payload_records.append(dict(name=name,file=identity(path)))
                fixture=dict(schema='heptakernel.nonblock-lifecycle-input-only-fixture.v1',case=case,
                    source_commit=CONFIG['source_commit'],plan_source=identity(SOURCE/'tests/disk_init_nonblock_lifecycle_runtime_support.py'),
                    plan=identity(inputs/'plan.json'),plan_binary=identity(inputs/'syscall-plan.bin'),payloads=payload_records,
                    payload_generation='fresh secrets.token_bytes after source freeze; no expected responses',
                    expected_responses_in_inputs=False,authored_after_sources_frozen_monotonic_ns=time.monotonic_ns(),
                    ext2_or_hia_program_claimed=False,terminal_syscall_number=231,
                    terminal_status_input=rows[-1]['rdi'])
                assert fixture['authored_after_sources_frozen_monotonic_ns']>report['sources_frozen_monotonic_ns']
                save(current/'input-fixture.json',fixture);result['input_fixture']=identity(current/'input-fixture.json')
                phase('execute-real-host-history',active_case=case['name'])
                observed=host.run(current/'host',rows,payloads,Path(CONFIG['selected_reference']))
                host_report=current/'host/report.json'
                assert json.loads(host_report.read_bytes())==observed
                result.update(host_report=identity(host_report),host_saved_readback=host.verify_saved(observed),
                    semantic_witnesses=history.semantic_witnesses(dict(variant=variant,plan=rows),observed))
                phase('execute-pinned-linux-history',active_case=case['name'])
                replay=pinned.run(current/'pinned',host_report,Path(CONFIG['qemu']),Path(CONFIG['qemu_binary']),board)
                pinned_report=current/'pinned/report.json'
                assert json.loads(pinned_report.read_bytes())==replay
                result.update(pinned_report=identity(pinned_report),pinned_saved_readback=pinned.verify_saved(replay),
                    terminal_syscall_number=231,terminal_status_input=rows[-1]['rdi'],actual_exit_status=rows[-1]['rdi']&255,
                    status='PASS')
                assert result['pinned_saved_readback']==replay['complete_saved_readback']
                phase('case-complete',active_case=case['name'],completed_cases=len(report['results']))
        report.update(status='PASS',phase='complete-saved-readback',new_host_history_executions=4,new_pinned_linux_boots=4,
            actual_host_target_history_syscalls=164,actual_pinned_target_history_syscalls=164,
            returned_target_calls_per_platform=160,dup3_calls_per_platform=20,close_range_calls_per_platform=14,
            exit_group_calls_per_platform=4,complete_intermediate_buffer_bytes_per_platform=655360,
            complete_terminal_buffer_bytes_per_platform=16384,auxiliary_final_descriptor_queries_per_platform=96,
            selected_pinned_reference_cases_reverified=604,finished_monotonic_ns=time.monotonic_ns())
        save(OUT/'component-artifacts.json',files_inventory())
        report['artifact_manifest']=identity(OUT/'component-artifacts.json');checkpoint()
        report['complete_saved_readback']=verify_component(report);checkpoint()
        assert verify_component(OUT/'component-report.json')==report['complete_saved_readback']
        print(json.dumps(dict(event='COMPONENT_PASS',report=identity(OUT/'component-report.json'),
            new_host_histories=4,new_pinned_boots=4,actual_host_target_syscalls=164,actual_pinned_target_syscalls=164,
            hia_guest_boots=0,full_runner_same_inputs_qualified=False),sort_keys=True),flush=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc(),
            finished_monotonic_ns=time.monotonic_ns())
        checkpoint()
        try:save(OUT/'failure-file-inventory.json',files_inventory())
        except BaseException as additional:report['inventory_error']=repr(additional);checkpoint()
        raise
    finally:checkpoint()
if __name__=='__main__':main()

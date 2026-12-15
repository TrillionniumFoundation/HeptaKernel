#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the original normal capture with original and RF-aware pure oracles."""
from __future__ import annotations
import argparse,hashlib,importlib,importlib.util,json,os,re,struct,sys,zipfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
READER=ROOT/'tools/diagnose_task_pair_trace_artifact.py'
assert hashlib.sha256(READER.read_bytes()).hexdigest()=='ba18a3903e62e38451a61b51b65e6605010aaff0c30503f8224734222628a8ba'
import diagnose_task_pair_trace_artifact as retained
SCHEMA='heptakernel.task-pair-original-irq-history-replay.v1'
CANDIDATE_SOURCE_COMMIT='0d2bfab6680ffd6ead834a34ab52d7b2b9bf704e'
SOURCE_CHANGES={
    "tests/task_pair_normal_oracle.py": {
        "original_sha256": "fbcfa8e1498c32477d479450f3e6c1af56ab287b6914793b75976760dce6f2eb",
        "candidate_sha256": "7702e04a14b91ef31197c9745caf345802f735b89dc69b64517260159fbdaa4b",
        "original_bytes": 26306,
        "candidate_bytes": 27107
    },
    "tests/test_task_pair_tr_cache.py": {
        "original_sha256": "e43186713ea5321928d0010e818614088a54a30b1d3d0429983fcb0d42a35a88",
        "candidate_sha256": "ef113d445f950ae1fc0fe268bd88840059a39665ccf21ba5c04e5025c0233339",
        "original_bytes": 13115,
        "candidate_bytes": 18190
    },
    ".github/workflows/native-task-pair-normal.yml": {
        "original_sha256": "eb52cf62ff169c0e463ee8fbe26ff6db32632977cf71aa252e229ca12ee1fabd",
        "candidate_sha256": "d198bc6c099efb716977dd65dbe88206a1f8b759717bea4dc47083aeb7867e70",
        "original_bytes": 28150,
        "candidate_bytes": 28376
    },
    "docs/native-task-pair-normal-guest-observation.md": {
        "original_sha256": "2f1026df21d0c575f91469b86c5e2d9436b77cd299db50eb3ca8136af29fe072",
        "candidate_sha256": "2c2cc69232af7aed8512db2b19dcab57c50e3f41955b4d644cfce7055c275f86",
        "original_bytes": 20954,
        "candidate_bytes": 25066
    }
}
HELPERS=('tests/task_pair_normal_oracle.py','tools/check_disk_init_boot_stack.py','tests/virtio_blk_legacy_support.py')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def own_sources():
    names=('tools/replay_task_pair_irq_history.py','tools/diagnose_task_pair_trace_artifact.py',
        '.github/workflows/task-pair-irq-history-replay.yml','docs/task-pair-irq-history-replay.md')
    return {name:identity(ROOT/name) for name in names}
def source_binding(archive,infos,output,selected,guest,built,prepared,original_root):
    rows=prepared['source_inputs'];assert len(rows)==208 and guest['source_inputs']==rows
    assert len(built['source_inputs'])==203 and set(built['source_inputs'])<=set(rows)
    assert set(SOURCE_CHANGES)<=set(rows)
    bound={}
    for name,original in sorted(rows.items()):
        retained.safe_relative(name);assert original['path']==retained.ORIGINAL_ROOT+name
        raw,saved=retained.selected_member(archive,infos,'build/task-pair-normal-prepared/inputs/'+name,output)
        selected.append(saved)
        assert len(raw)==original['bytes'] and sha(raw)==original['sha256']
        current=(ROOT/name).read_bytes()
        if name in SOURCE_CHANGES:
            expected=SOURCE_CHANGES[name]
            assert (len(raw),sha(raw))==(expected['original_bytes'],expected['original_sha256'])
            assert (len(current),sha(current))==(expected['candidate_bytes'],expected['candidate_sha256'])
        else:assert current==raw,('undeclared original-source change',name)
        if name in built['source_inputs']:
            assert built['source_inputs'][name]==original and name not in SOURCE_CHANGES
            image_source,saved=retained.selected_member(archive,infos,'build/task-pair-normal-images/inputs/'+name,output)
            selected.append(saved);assert image_source==raw
        if name in HELPERS:
            assert (original_root/name).read_bytes()==raw,('original sparse checkout differs',name)
        bound[name]=dict(original=original,candidate=identity(ROOT/name),
            original_snapshot='build/task-pair-normal-prepared/inputs/'+name,
            declared_change=name in SOURCE_CHANGES)
    assert sum(row['declared_change'] for row in bound.values())==4
    write_json(output/'source-binding.json',bound)
    return bound
def module_at(name,path):
    spec=importlib.util.spec_from_file_location(name,path);assert spec and spec.loader
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module)
    return module
def reread(binding,output,own,original_root):
    for name,row in binding.items():
        assert identity(ROOT/name)==row['candidate']
        original=(output/'selected-members'/row['original_snapshot']).read_bytes()
        assert len(original)==row['original']['bytes'] and sha(original)==row['original']['sha256']
        if name in HELPERS:assert (original_root/name).read_bytes()==original
    assert own_sources()==own
    for name in own:assert (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
def run(output,original_root,objdump):
    assert os.environ.get('GITHUB_REPOSITORY')==retained.REPOSITORY
    token=os.environ.get('GH_TOKEN');assert token and '\n' not in token and '\r' not in token
    output=Path(output).resolve();original_root=Path(original_root).resolve();objdump=Path(objdump).resolve()
    assert output.is_relative_to(ROOT/'build')
    assert original_root==ROOT/'.toolchain/task-pair-original'
    output.mkdir(parents=True,exist_ok=False);own=own_sources()
    for name in own:
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes((ROOT/name).read_bytes())
    subprocess_rows=[];history_calls=[];selected=[]
    result=dict(schema=SCHEMA,status='STARTED',source_commit=os.environ['GITHUB_SHA'],
        candidate_model_source_commit=CANDIDATE_SOURCE_COMMIT,original_source_commit=retained.HEAD,
        original_run_id=retained.RUN,original_job_id=retained.JOB,original_artifact_id=retained.ARTIFACT,
        new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0,
        new_fault_executions=0,new_protected_memory_probes=0,new_modified_machine_code_executions=0,
        runtime_qualified=False,bounded_task_pair_runtime_qualified=False,default_wait4_qualified=False,
        full_linux_acceptance='HOLD',source_inputs=own)
    write_json(output/'report.json',result)
    try:
        run_api=retained.metadata(f'/repos/{retained.REPOSITORY}/actions/runs/{retained.RUN}',token,output/'api-original-run.json')
        job=retained.metadata(f'/repos/{retained.REPOSITORY}/actions/jobs/{retained.JOB}',token,output/'api-original-job.json')
        artifact=retained.metadata(f'/repos/{retained.REPOSITORY}/actions/artifacts/{retained.ARTIFACT}',token,output/'api-original-artifact.json')
        assert run_api['id']==retained.RUN and run_api['head_sha']==retained.HEAD and run_api['conclusion']=='failure'
        assert job['id']==retained.JOB and job['run_id']==retained.RUN and job['conclusion']=='failure'
        assert artifact['id']==retained.ARTIFACT and not artifact['expired']
        assert artifact['size_in_bytes']==retained.ARCHIVE_BYTES and artifact['digest']=='sha256:'+retained.ARCHIVE_SHA256
        assert artifact['workflow_run']['id']==retained.RUN and artifact['workflow_run']['head_sha']==retained.HEAD
        archive_path=output/'original-artifact.zip';retained.download(token,archive_path)
        with zipfile.ZipFile(archive_path) as archive:
            infos,inventory=retained.checked_members(archive);write_json(output/'zip-member-inventory.json',inventory)
            def read(name,expected_sha=None,expected_bytes=None):
                raw,row=retained.selected_member(archive,infos,name,output);selected.append(row)
                if expected_sha is not None:assert sha(raw)==expected_sha
                if expected_bytes is not None:assert len(raw)==expected_bytes
                return raw
            guest=json.loads(read('build/task-pair-normal-guests/report.json'))
            assert guest['status']=='FAIL' and guest['actual_owner_entry_calls'] is None
            assert guest['guest_executions']==1 and guest['partial_owner_entry_count_unknown'] is True
            built=json.loads(read('build/task-pair-normal-images/report.json',retained.IMAGE_SHA256,4592302))
            prepared=json.loads(read('build/task-pair-normal-prepared/report.json',retained.PREPARED_SHA256,114084))
            assert built['status']=='STATIC_PROVED' and len(built['images'])==8
            assert prepared['status']=='PREPARED' and prepared['actual_owner_entry_calls']==prepared['guest_executions']==0
            assert guest['image_report']==prepared['image_report']
            assert guest['image_report']['sha256']==retained.IMAGE_SHA256
            binding=source_binding(archive,infos,output,selected,guest,built,prepared,original_root)
            tool_before=identity(objdump);assert tool_before==built['tools']['objdump']
            case=[row for row in built['images'] if row['case']['name']=='p0-s0-e60']
            assert len(case)==1;image=case[0]
            directory='build/task-pair-normal-guests/guests/pc/p0-s0-e60'
            attempt=json.loads(read(directory+'/attempt.json'))
            assert attempt['case']==image['case'] and attempt['board']=='pc'
            assert attempt['status']=='CAPTURED' and attempt['guest_executions']==1 and attempt['owner_entries_observed'] is None
            assert attempt['linked']==image['executable_binding']['linked']
            linked,linked_row=retained.checked_original_file(archive,infos,attempt['linked'],output,selected)
            assert attempt['image']==image['executable_binding']['image']
            converted,converted_row=retained.checked_original_file(archive,infos,attempt['image'],output,selected)
            dumps={}
            for name in ('kernel','parent','child','user'):
                dumps[name]=read(directory+'/'+name+'.bin',attempt['dumps'][name]['file']['sha256'],attempt['dumps'][name]['bytes'])
            cpu=read(directory+'/cpu.txt').decode('utf-8')
            interrupt=read(directory+'/interrupt.log').decode('utf-8')
            qmp=[json.loads(line) for line in read(directory+'/qmp.jsonl').decode('utf-8').splitlines()]
            requests=[row['value'] for row in qmp if row['kind']=='request']
            stop=next(i for i,row in enumerate(requests) if row['execute']=='stop')
            final=[row for row in requests[stop+1:] if row['execute']=='human-monitor-command'
                and row['arguments']['command-line']=='info registers']
            assert len(final)==1
            response=[row['value'] for row in qmp if row['kind']=='response' and row['value'].get('id')==final[0]['id']]
            assert len(response)==1 and response[0]['return']==cpu
            serial=read(directory+'/serial.log')
            assert serial.count(b'HIA TASK PAIR NORMAL EXIT WAIT PASS\r\n')==1 and b'FAIL' not in serial
            import virtio_blk_legacy_support as elf_support
            parsed=elf_support.elf(linked);other=elf_support.elf(converted)
            assert (parsed['bits'],parsed['kind'],other['bits'],other['kind'])==(64,2,32,2)
            symbols={name:row['value'] for name,row in parsed['symbols'].items()}
            assert attempt['dumps']['kernel']['address']==symbols['__kernel_start']
            low=symbols['task_pair_trace']-symbols['__kernel_start']
            trace=dumps['kernel'][low:low+11136*16]
            assert len(trace)==11136*16 and sha(trace)=='f6925d38c4d07d5757d55e5812f04427e507d92e3cabb28eb3cbfb7093d84b2d'
            (output/'original-complete-trace.bin').write_bytes(trace)
            user=elf_support.section_bytes_at(parsed,symbols['pit_cpl3_user_a'],symbols['pit_cpl3_user_end']-symbols['pit_cpl3_user_a'])
            assert user==dumps['user'] and sha(user)=='80c40e0be8e83b274b4f0aef92e1272d08601dbb2553b1aedab4bac617ce99c6'

            allowed_prefix=[str(objdump),'-D','-z','-w','-b','binary','-m','i386:x86-64',
                '-M','intel','--insn-width=16','--adjust-vma=4194304']
            spawn_tokens=[];spawn_rows=[]
            def audit(event,args):
                if event=='subprocess.Popen':
                    assert not spawn_tokens, 'unconsumed disassembler authorization'
                    executable,arguments,cwd,environment=args
                    assert Path(executable).resolve()==objdump and list(arguments[:-1])==allowed_prefix
                    assert cwd is None and environment is None and identity(objdump)==tool_before
                    source=Path(arguments[-1])
                    assert source.name=='text.bin' and source.parent.name.startswith('hepta-boot-stack-')
                    assert source.read_bytes()==user
                    # CPython 3.13.5 forwards this same None env to its internal
                    # os.posix_spawn audit event. Keep values private in memory.
                    spawn_tokens.append((executable,tuple(arguments),environment,dict(os.environ)))
                    subprocess_rows.append(dict(arguments=list(arguments),tool=tool_before,
                        input_bytes=len(user),input_sha256=sha(user),immutable_user_bytes_only=True))
                    write_json(output/'readonly-disassembler-attempts.json',subprocess_rows)
                elif event=='os.posix_spawn':
                    assert len(spawn_tokens)==1, 'unpaired disassembler spawn'
                    permitted=spawn_tokens.pop()  # consume exactly once, also on refusal
                    executable,arguments,environment=args
                    assert (executable,tuple(arguments),environment)==permitted[:3], 'spawn differs from Popen'
                    assert environment is None and dict(os.environ)==permitted[3], 'spawn environment changed'
                    assert Path(executable).resolve()==objdump and identity(objdump)==tool_before
                    assert list(arguments[:-1])==allowed_prefix
                    source=Path(arguments[-1])
                    assert source.name=='text.bin' and source.parent.name.startswith('hepta-boot-stack-')
                    assert source.read_bytes()==user
                    spawn_rows.append(dict(popen_ordinal=len(subprocess_rows),tool=tool_before,
                        arguments=list(arguments),input_bytes=len(user),input_sha256=sha(user),
                        inherited_environment_unchanged=True,environment_values_recorded=False,
                        single_use_authorization_consumed=True))
                    write_json(output/'paired-posix-spawn-authorizations.json',spawn_rows)
                elif event in ('os.system','os.exec','os.fork','os.forkpty','os.putenv','os.unsetenv',
                               'ctypes.dlopen','ctypes.dlsym'):
                    raise AssertionError(('subject execution forbidden',event))
            sys.addaudithook(audit)
            candidate=importlib.import_module('task_pair_normal_oracle')
            original=module_at('task_pair_original_oracle',original_root/'tests/task_pair_normal_oracle.py')
            assert sha(Path(candidate.__file__).read_bytes())==SOURCE_CHANGES['tests/task_pair_normal_oracle.py']['candidate_sha256']
            assert sha(Path(original.__file__).read_bytes())==SOURCE_CHANGES['tests/task_pair_normal_oracle.py']['original_sha256']
            assert sha(Path(candidate.decode_engine.__file__).read_bytes())==binding['tools/check_disk_init_boot_stack.py']['original']['sha256']
            assert sha(Path(elf_support.__file__).read_bytes())==binding['tests/virtio_blk_legacy_support.py']['original']['sha256']
            expected_failure=('complete trace mismatch','p0-s0-e60',1,'irq')
            history_calls.append(dict(model='original',purpose='reproduce original fourth failure'))
            try:original.history(parsed,image['case'],objdump,trace=trace)
            except AssertionError as error:
                assert error.args==(expected_failure,),('different original failure',error.args)
                result['original_failure_reproduced']=repr(error)
                write_json(output/'original-history-failure.json',dict(error=repr(error),arguments=error.args))
            else:raise AssertionError('original failing observer unexpectedly accepted')
            user_bytes,code,sites=candidate.user_program(parsed,objdump)
            assert user_bytes==user
            write_json(output/'original-user-disassembly.json',dict(
                user_bytes=len(user),sha256=sha(user),base='0x400000',
                sites={name:f'0x{value:x}' for name,value in sites.items()},
                instructions=[dict(address=f'0x{ins.address:x}',bytes=ins.raw.hex(),
                    operation=ins.operation,operands=ins.operands) for ins in code.values()]))
            history_calls.append(dict(model='candidate',purpose='complete original six-row history'))
            answer=candidate.history(parsed,image['case'],objdump,trace=trace)
            assert answer['trace_rows']==6 and answer['owner_entries']==7 and answer['observed'] is True
            assert answer['trace_bytes_compared']==11136*16
            write_json(output/'candidate-full-history.json',{name:(value.hex() if isinstance(value,bytes) else value)
                for name,value in answer.items()})
            result['complete_original_history_passed']=True
            result['replayed_trace_rows']=6
            history_calls.append(dict(model='candidate',purpose='complete original post-halt observation'))
            observation=candidate.observe(parsed,image['case'],objdump,dumps,cpu,interrupt)
            assert observation['status']=='PASS' and observation['complete_trace_rows']==6
            assert observation['owner_entry_calls']==7 and observation['complete_trace_bytes_compared']==11136*16
            assert observation['ignored_RF_bits']==0 and observation['logical_AF_is_only_undefined_flag_observation'] is True
            write_json(output/'candidate-full-observation.json',observation)
            controls=[]
            for name,offsets in (('RF-clear-in-all-three-captured-views',(202,5738,6218)),
                                 ('RF-clear-only-in-raw-after',(5738,)),
                                 ('RF-clear-only-in-saved-parent-frame',(6218,))):
                bad=bytearray(trace)
                for at in offsets:
                    absolute=11136+at;assert bad[absolute]==1;bad[absolute]=0
                history_calls.append(dict(model='candidate',purpose='data-only refusal '+name))
                try:candidate.history(parsed,image['case'],objdump,trace=bytes(bad))
                except AssertionError as error:
                    assert error.args==(expected_failure,),(name,error.args)
                    controls.append(dict(name=name,changed_row_offsets=list(offsets),rejection=repr(error),
                        changed_trace_sha256=sha(bad),no_machine_bytes_changed=True,no_subject_execution=True))
                else:raise AssertionError(('missing required saved RF admitted',name))
                assert sha(trace)=='f6925d38c4d07d5757d55e5812f04427e507d92e3cabb28eb3cbfb7093d84b2d'
            assert len(controls)==3 and len(history_calls)==6 and len(subprocess_rows)==7
            assert len(spawn_rows)==7 and not spawn_tokens
            assert [row['popen_ordinal'] for row in spawn_rows]==list(range(1,8))
            write_json(output/'RF-data-refusals.json',controls)
            assert identity(objdump)==tool_before
            assert sha(linked)==attempt['linked']['sha256'] and sha(converted)==attempt['image']['sha256']
            assert (output/'original-complete-trace.bin').read_bytes()==trace
            reread(binding,output,own,original_root)
        assert identity(archive_path)['sha256']==retained.ARCHIVE_SHA256
        assert len({row['member'] for row in selected})==len(selected)
        for row in selected:
            raw=(output/'selected-members'/row['member']).read_bytes()
            assert len(raw)==row['original_bytes'] and sha(raw)==row['original_sha256']
            assert identity(output/'selected-members'/row['member'])==row['file']
        write_json(output/'selected-member-manifest.json',selected)
        write_json(output/'history-invocations.json',history_calls)
        result.update(status='PASS',scope='read-only replay of one existing normal capture, not a new guest or complete matrix',
            original_archive=identity(archive_path),source_binding_files=208,
            original_unchanged_source_files=204,exact_declared_source_changes=SOURCE_CHANGES,
            preserved_image_source_files=203,original_started_guests=1,
            original_report_actual_owner_entry_calls=None,original_report_status='FAIL',
            original_complete_trace_sha256=sha(trace),original_complete_trace_bytes=len(trace),
            complete_original_history_passed=True,complete_original_posthalt_observation_passed=True,
            replayed_trace_rows=6,replayed_owner_entry_calls=7,replayed_completed_syscall_returns=3,
            pure_history_invocations=6,readonly_disassembler_invocations=7,
            readonly_spawn_authorizations=7,unpaired_or_duplicate_spawns_allowed=False,
            RF_data_refusal_controls=3,ignored_RF_bits=0,
            logical_AF_is_only_undefined_flag_observation=True,
            strict_full_history_comparison_unchanged=True,original_input_files_unchanged=True,
            original_owner_counts_not_rewritten=True,
            actual_GDT_TSS_IDT_page_tables_loaded_sections_and_final_roots_checked=True,
            selected_original_members=len(selected),
            original_objdump=tool_before,original_linked_elf=linked_row,original_multiboot_elf=converted_row)
        assert observation['completed_syscall_returns']==3
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        write_json(output/'report.json',result)
        print('TASK_PAIR_IRQ_HISTORY_REPLAY_RECEIPT_BEGIN')
        print(json.dumps({name:result[name] for name in (
            'schema','status','source_commit','candidate_model_source_commit','original_source_commit',
            'original_run_id','original_job_id','original_artifact_id','original_archive',
            'source_binding_files','original_unchanged_source_files','preserved_image_source_files',
            'original_started_guests','original_report_actual_owner_entry_calls','original_report_status',
            'original_failure_reproduced','complete_original_history_passed',
            'complete_original_posthalt_observation_passed','replayed_trace_rows',
            'replayed_owner_entry_calls','replayed_completed_syscall_returns',
            'pure_history_invocations','readonly_disassembler_invocations','readonly_spawn_authorizations','RF_data_refusal_controls',
            'ignored_RF_bits','logical_AF_is_only_undefined_flag_observation',
            'original_input_files_unchanged','actual_GDT_TSS_IDT_page_tables_loaded_sections_and_final_roots_checked',
            'new_compiler_invocations','new_native_subject_entries','new_guest_executions',
            'runtime_qualified','bounded_task_pair_runtime_qualified','default_wait4_qualified')},sort_keys=True))
        print('TASK_PAIR_IRQ_HISTORY_REPLAY_RECEIPT_END')
        return result
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),pure_history_invocations=len(history_calls),
            readonly_disassembler_attempts=len(subprocess_rows),
            readonly_spawn_authorizations=len(spawn_rows) if 'spawn_rows' in locals() else 0)
        write_json(output/'history-invocations.json',history_calls)
        write_json(output/'report.json',result)
        raise
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--original-source-root',required=True,type=Path)
    parser.add_argument('--objdump',required=True,type=Path)
    args=parser.parse_args();run(args.output,args.original_source_root,args.objdump)
if __name__=='__main__':main()

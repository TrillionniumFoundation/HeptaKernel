#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write a heap-plan CI receipt only after native qualification and full replay."""
import json,os,subprocess,sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Heap-plan CI receipt requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_brk_plan_build_support as component
import test_disk_init_brk_plan as host_test


def main():
    native_path=ROOT/'build/brk-plan-native/report.json'
    host_path=ROOT/'build/brk-plan-host/report.json'
    native=component.verify(json.loads(native_path.read_bytes()))
    host=json.loads(host_path.read_bytes())
    assert host['schema']=='heptakernel.disk-init-brk-plan-host.v1' and host['status']=='PASS'
    assert host['native_report']==component.identity(native_path)
    assert host['standalone_stack_receipt']==native['stack']
    output=Path(host['output']).resolve()
    assert output==host_path.parent.resolve()
    gate=native['graph']['prelink']
    assert tuple(gate[k] for k in ('objects','records','relocations','object_capacity','code'))==(1,2,0,24,0)
    replay=host_test.verify_saved(Path(host['output']))
    assert replay==host['independent_trace_readback']
    assert replay['native_calls_added']==replay['physical_backend_calls_added']==0
    assert replay['linux_brk_calls_added']==replay['guest_executions_added']==0
    original=replay['original_campaign_calls']+replay['original_control_witness_calls']
    controls=replay['compiled_control_calls']
    assert host['attempted_original_calls']==host['actual_original_calls']==original==len(host['cases'])
    assert host['unmodified_component_calls']==original
    assert host['original_campaign_calls']==replay['original_campaign_calls']
    assert host['original_control_witness_calls']==replay['original_control_witness_calls']
    assert controls==len(host_test.CONTROL_SPECS)==len(host['compiled_controls'])==38
    assert host['attempted_compiled_control_calls']==host['actual_compiled_control_calls']==controls
    assert host['compiled_source_variants']==host['compiled_normal_return_calls']==controls
    assert host['total_native_component_calls']==replay['normal_return_calls']==original+controls
    assert host['original_entry_calls']==dict(sorted(Counter(row['role'] for row in host['cases']).items()))
    assert host['unmodified_exact_shape_returns']==sum(row['exact_shape'] for row in host['cases'])
    assert host['unmodified_shape_refusals']==sum(not row['exact_shape'] for row in host['cases'])
    assert host['original_campaign_categories']==replay['campaign_categories']
    assert host['planned_decisions']==replay['planned_decisions']
    assert set(host['planned_decisions'])=={'query','same_page','grow','shrink','refused'}
    assert (replay['same_allocation_groups'],host['repeated_same_allocation_calls'],
        replay['same_allocation_calls'])==(2,22,22)
    assert (host['logical_root_bytes_per_admitted_call'],host['guard_bytes_per_call'],
        host['complete_state_preserved_by_plan'],host['complete_plan_preserved_by_finish'],
        host['state_bytes_preserved_on_changed_success'])==(192,256,64,128,48)
    assert replay['complete_owned_payload_bytes_replayed']>=192*(original+controls)
    assert replay['complete_guard_bytes_replayed']==256*(original+controls)
    for row in host['compiled_controls']:
        assert row['native']['empty_PATH_identical_compiles']==2
        assert row['observation']['normal_return'] is True
        assert row['observation']['difference_observed'] is True
        assert row['observation']['guards_unchanged'] is True
        assert row['original_witness']['difference_observed'] is False
    for key in ('complete_16_word_plan_freshness_verified','all_64_request_bits_preserved',
        'full_u64_backend_failures_preserve_logical_state','byte_limit_checked_before_page_alignment',
        'epoch_exhaustion_refuses_changes','same_page_break_updates_observed',
        'query_and_refusal_preserve_state','full_declared_buffer_extents_allocated',
        'host_observes_only_terminal_state','arithmetic_addresses_not_dereferenced',
        'all_sources_tools_objects_loaded_text_and_saved_roots_reread',
        'standalone_stack_is_not_runtime_stack_proof'):
        assert host[key] is True,key
    for key in ('physical_backend_calls','linux_brk_calls','privileged_host_executions',
        'guest_executions','deliberate_memory_faults','invalid_memory_probes',
        'protected_memory_probes','machine_code_mutations'):
        assert host[key]==0,key
    for key in ('runtime_qualified','physical_ownership_qualified','physical_commit_qualified',
        'syscall_12_qualified','full_runtime_stack_qualified','intermediate_publication_order_observed',
        'field_updates_are_atomic','backend_outcome_is_a_commit_receipt',
        'host_payload_read_order_observed','compiler_or_native_gate_replacement'):
        assert host[key] is False,key
    assert host['full_linux_acceptance']=='HOLD'
    assert native['stack']['required_stack_bytes']<=native['stack']['fixed_stack_bytes']==65536
    # Independently bind every current/saved input and output, not just flags.
    expected_inputs={str(path.relative_to(ROOT)):component.identity(path)
                     for path in host_test.source_paths()}
    assert host['source_inputs']==expected_inputs
    for name,row in expected_inputs.items():
        assert component.identity(ROOT/name)==row
        saved=(output/'inputs'/name).read_bytes()
        assert (len(saved),component.sha(saved))==(row['bytes'],row['sha256'])
    assert set(host['tools'])=={'ld','nm','python'}
    for row in host['tools'].values():
        assert component.identity(row['path'])==row
    for row in host['commands']:
        assert row['returncode']==0
        assert row['argv'][0] in {host['tools']['ld']['path'],host['tools']['nm']['path']}
        for key in ('stdout','stderr'):
            assert component.identity(row[key]['path'])==row[key]
        assert Path(row['stderr']['path']).read_bytes()==b''
    for field,name in (('seed','seed.bin'),('case_inventory','case-inventory.json'),
                       ('trace','calls.jsonl.gz'),('attempts','attempts.jsonl'),
                       ('artifact_manifest','artifacts.json')):
        assert component.identity(output/name)==host[field]
    artifacts=json.loads((output/'artifacts.json').read_bytes())
    actual_files={str(path.relative_to(output)) for path in output.rglob('*')
                  if path.is_file() and path not in {output/'report.json',output/'artifacts.json'}}
    assert set(artifacts)==actual_files
    for name,row in artifacts.items():
        assert isinstance(name,str) and not name.startswith('/') and '..' not in Path(name).parts
        assert component.identity(output/name)==row
    source=component.SOURCE.read_bytes()
    for spec,row in zip(host_test.CONTROL_SPECS,host['compiled_controls'],strict=True):
        assert row['name']==spec['name']
        assert row['source_change']==dict(before=spec['old'],after=spec['new'])
        old,new=spec['old'].encode(),spec['new'].encode()
        assert source.count(old)==1 and old!=new
        compiled=row['native'];path=Path(compiled['path'])
        raw=path.read_bytes();component.inspect_caller(compiled)
        assert component.sha(raw)==compiled['object_sha256']
        assert compiled['compiler_sha256']==native['compilers']['disjoint']['sha256']
        assert compiled['abi']==native['caller']['abi']==component.abi_records(path)
        changed=path.with_suffix('.hepta').read_bytes()
        assert changed==source.replace(old,new,1) and component.sha(changed)==compiled['source_sha256']
        for generation in range(2):
            assert path.with_name(f'control.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'control.compile-{generation}.stderr').read_bytes()==b''
        linked=row['linked'];library=Path(linked['library']['path'])
        assert component.identity(library)==linked['library']
        assert component.text_binding(compiled,library)==linked['text_binding']
        assert component.elf(library.read_bytes())['sections']['.hia.abi']['data']==component.elf(raw)['sections']['.hia.abi']['data']
    assert component.SOURCE.read_bytes()==source
    assert component.identity(native_path)==host['native_report']
    assert component.identity(host_path)['sha256']==component.sha(host_path.read_bytes())
    contract=native['binding']['contract']
    assert contract['x86_64_four_level_task_size_max']==0x7ffffffff000
    assert contract['maximum_arena_pages']==64 and contract['exact_root_bytes']==[64,128]
    assert contract['transaction']['outcome_scalar_is_not_a_commit_receipt'] is True
    assert contract['transaction']['trusted_coordinator_must_commit_matching_backend_before_outcome_zero'] is True
    assert contract['baseline']['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert len(native['binding']['primary_sources'])==2
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    assert head==os.environ['GITHUB_SHA']
    out=ROOT/'build/brk-plan-ci';out.mkdir()
    git_status=subprocess.run(['git','status','--porcelain'],cwd=ROOT,capture_output=True,check=False)
    (out/'git-status.stdout').write_bytes(git_status.stdout)
    (out/'git-status.stderr').write_bytes(git_status.stderr)
    (out/'git-status.returncode').write_text(str(git_status.returncode)+'\n')
    print('HEPTAKERNEL_BRK_PLAN_GIT_STATUS_BEGIN',flush=True)
    print(json.dumps(dict(returncode=git_status.returncode,
        stdout=git_status.stdout.decode('utf-8',errors='backslashreplace'),
        stderr=git_status.stderr.decode('utf-8',errors='backslashreplace')),sort_keys=True),flush=True)
    print('HEPTAKERNEL_BRK_PLAN_GIT_STATUS_END',flush=True)
    assert git_status.returncode==0 and git_status.stdout==b''
    receipt=dict(schema='heptakernel.disk-init-brk-plan-host-ci.v1',status='PASS',
        source_commit=head,source=native['binding']['source'],contract=native['binding']['abi'],
        primary_sources=native['binding']['primary_sources'],baseline_lock=native['binding']['baseline_lock'],
        workflow=component.identity(ROOT/'.github/workflows/native-hia-brk-plan.yml'),
        recorder=component.identity(Path(__file__)),
        git_status=dict(returncode=git_status.returncode,
            stdout=component.identity(out/'git-status.stdout'),stderr=component.identity(out/'git-status.stderr')),
        strict_clean_git_tree=True,
        native_report=component.identity(native_path),host_report=component.identity(host_path),
        native_graph={key:gate[key] for key in ('objects','records','relocations','object_capacity','code')},
        standalone_stack=native['stack'],independent_trace_readback=replay,
        actual_original_calls=original,actual_compiled_control_calls=controls,
        total_native_component_calls=original+controls,original_entry_calls=host['original_entry_calls'],
        original_campaign_categories=host['original_campaign_categories'],
        unmodified_shape_refusals=host['unmodified_shape_refusals'],
        counts_derived_from_complete_return_journal=True,
        complete_source_tool_object_and_loaded_text_readback=True,
        independently_reread_current_host_inputs_and_saved_copies=True,
        independently_reread_tools_commands_controls_and_artifact_inventory=True,
        artifact_manifest=host['artifact_manifest'],source_input_count=len(expected_inputs),
        artifact_count=len(artifacts),
        compiler_or_native_gate_replacement=False,physical_backend_calls=0,linux_brk_calls=0,
        privileged_host_executions=0,guest_executions=0,deliberate_memory_faults=0,
        protected_memory_probes=0,invalid_memory_probes=0,machine_code_mutations=0,
        runtime_qualified=False,physical_ownership_qualified=False,physical_commit_qualified=False,
        syscall_12_qualified=False,backend_outcome_is_a_commit_receipt=False,
        standalone_stack_is_not_runtime_stack_proof=True,full_linux_acceptance='HOLD')
    component.write_json(out/'report.json',receipt)
    print('HEPTAKERNEL_BRK_PLAN_RECEIPT_BEGIN')
    print(json.dumps(receipt,sort_keys=True))
    print('HEPTAKERNEL_BRK_PLAN_RECEIPT_END')


if __name__=='__main__':main()

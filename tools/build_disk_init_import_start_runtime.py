#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the explicit 101-object import-start image and its 100-object baseline."""
from __future__ import annotations
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start image verification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as retained
import disk_init_import_start_runtime_build_support as native
import disk_init_import_start_transport_binding as transport
import disk_init_import_start_layout as layout
from build_disk_init_runtime import (
    artifact_manifest, command, executable, write_json, check_assembly_disassembly,
    resource_layout, boot_stack, fault_stack, syscall_exit_stack, callback_finish_stack,
    fault_publish_binding, exit_publish_binding, callback_observe_binding,
    callback_finish_binding, exec_start_binding, paging_binding, paging_start_binding,
    pic_binding, stop_report_binding, activation_start_binding, paging_activate_binding,
    descriptor_start_binding, device_prepare_binding, boot_observe_binding,
    boot_policy_binding, stack_binding, context_start_binding, pages_start_binding,
    pages_start_alias_binding, timer_binding, memory_admit_binding, memory_start_binding,
    pmm_binding, user_memory_claim_binding, loader_alias_retire_binding,
    anonymous_binding, anon_start_binding)

sha, identity, elf = native.sha, native.identity, native.image_elf
BOOT = ROOT / 'arch/x86_64/disk_init_import_start_boot.S'
LINKER = retained.LINKER
RETAINED_SOURCE_SHA256 = '9701c046cefad66fecf01bf8b0a575ca7d72d24f501a63c28b68b3aa28e991c4'
COMPILERS = retained.COMPILERS + ('compact-compiler-dir',)
CALLS = dict(retained.CALLS)
assert CALLS.pop('import_prepare') == native.EXPORTS['import_prepare']
assert CALLS.pop('import') == native.EXPORTS['importer']
CALLS['import_start'] = native.EXPORTS['import_start']
assert len(CALLS) == 33 and len(Counter(CALLS.values())) == 27
assert Counter(CALLS.values())[native.EXPORTS['boot_progress']] == 3
assert Counter(CALLS.values())[native.EXPORTS['boot_observe']] == 5
assert all(count == 1 for name, count in Counter(CALLS.values()).items()
           if name not in (native.EXPORTS['boot_progress'], native.EXPORTS['boot_observe']))


def source_contract():
    assert sha(Path(retained.__file__).read_bytes()) == RETAINED_SOURCE_SHA256
    assert retained.native.frame_owner is native.frame_owner
    assert all(native.EXPORTS[name] == symbol for name, symbol in retained.native.EXPORTS.items())
    original, proposed = retained.BOOT.read_bytes(), BOOT.read_bytes()
    assert layout.restore(proposed) == original and layout.derive(original) == proposed
    return dict(schema='heptakernel.import-start-image-source-contract.v1',
        retained_runtime=identity(Path(retained.__file__)), original_assembly=identity(retained.BOOT),
        proposed_assembly=identity(BOOT), linker=identity(LINKER),
        integration=native.integration_binding(), transport=transport.source_binding(),
        prior_gap_contracts=layout.prior_gap_contracts(),
        original_assembly_calls=34, current_assembly_calls=33,
        original_native_objects=100, current_native_objects=101,
        original_resident_inventory_retained=True, additional_request_authority_bytes=107,
        original_four_stack_provers_retained=True, runtime_qualified=False)


def runtime_source_paths():
    # Saved verification may load extra guest observers. Keep this required
    # proof closure static; native.verify_build checks the captured native set.
    proof_python = native.component.python_closure(
        [Path(__file__).resolve(), Path(transport.__file__).resolve()])
    return (set(retained.runtime_source_paths()) | proof_python |
        {Path(__file__).resolve(), BOOT, Path(layout.__file__).resolve(),
         ROOT / 'docs/native-disk-init-import-start-image.md'})


def source_paths():
    return sorted(set(native.source_paths()) | runtime_source_paths())


def build_comparison(output, built):
    """Relink the same-build original 100 objects with the original assembly."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    previous = native.read_preserved_runtime(built)
    observer = output / 'runtime-original.o'
    commands = []
    command(output, 'assemble', ['cc', '-m64', '-c', '-nostdlib', '-fno-pie',
        retained.BOOT, '-o', observer], commands)
    linked = native.base.link_native(output, observer, LINKER, previous)
    physical = retained.physical_binding(linked['linked']['path'])
    calls = retained.call_binding(linked['linked']['path'], linked['image']['path'], physical['symbols'])
    assert len(calls) == 34 and len(previous['object_paths']) == 100
    result = dict(executable=linked, physical_binding=physical, native_call_binding=calls,
        assembly_source=identity(retained.BOOT), assembly_commands=commands,
        native_report=built['preserved_boot_observe_runtime_report'], native_objects=100,
        purpose='same-native-build-final-address-comparison', runtime_qualification_claimed=False)
    verify_comparison(built, result)
    write_json(output / 'comparison-report.json', result)
    return result


def verify_comparison(built, comparison):
    previous = native.read_preserved_runtime(built)
    assert comparison['native_report'] == built['preserved_boot_observe_runtime_report']
    assert comparison['native_objects'] == 100
    assert comparison['purpose'] == 'same-native-build-final-address-comparison'
    assert comparison['runtime_qualification_claimed'] is False
    assert comparison['assembly_source'] == identity(retained.BOOT)
    linked = comparison['executable']
    for key in ('linked', 'image', 'observer', 'linker'):
        assert identity(linked[key]['path']) == linked[key]
    assert identity(LINKER) == linked['linker']
    old64, old32 = linked['linked']['path'], linked['image']['path']
    assert native.base.linked_binding(previous, old64, old32) == linked['executable_binding']
    assert retained.physical_binding(old64) == comparison['physical_binding']
    assert retained.call_binding(old64, old32, comparison['physical_binding']['symbols']) == comparison['native_call_binding']
    assert len(comparison['native_call_binding']) == 34
    return comparison


def physical_binding(linked, image, comparison):
    proof = retained.physical_binding(linked)
    original = comparison['executable']
    views = transport.physical_views(proof['symbols'], proof['allocated_load_segments'],
        proof['resident_roots'], linked, converted_image=image,
        original_images=(original['linked']['path'], original['image']['path']),
        original_resident_roots=comparison['physical_binding']['resident_roots'])
    assert views['original_final_image_comparison']['present'] is True
    assert views['full_runtime_address_comparison_available'] is True
    # These old provider views are a retained projection; the actual coordinator
    # receives the explicit 619-byte authority described by the new proof.
    proof['historical_import_prepare_views'] = proof.pop('native_import_prepare_views')
    proof['historical_import_prepare_containment'] = proof.pop('native_import_prepare_containment')
    proof['native_import_start_views'] = views['views']
    proof['native_import_start_containment'] = views
    return proof


def import_start_binding(linked, image, symbols):
    return transport.binding(linked, image, symbols, native.EXPORTS)


def boot_progress_binding(linked, image, symbols):
    return transport.boot_progress_binding(linked, image, symbols)


def input_native_build(output, args, report):
    if args.native_report is None:
        built = native.build(output / 'native', args)
        report['native_input_mode'] = 'fresh-build'
        report['supplied_native_report'] = None
        return built
    original = Path(args.native_report).resolve()
    before = identity(original)
    raw = original.read_bytes()
    assert sha(raw) == before['sha256']
    built = json.loads(raw)
    native.verify_build(built)
    copied = output / 'supplied-native-report.json'
    copied.write_bytes(raw)
    assert identity(original) == before
    report['native_input_mode'] = 'verified-preserved-report'
    report['supplied_native_report'] = dict(original=before, copied=identity(copied),
        new_native_compilations_claimed=False, new_native_gate_calls_claimed=False)
    return built


def verify_native_input(report):
    mode, receipt = report['native_input_mode'], report['supplied_native_report']
    if mode == 'fresh-build':
        assert receipt is None
        assert Path(report['native']['output']).resolve() == (Path(report['output']) / 'native').resolve()
        return
    assert mode == 'verified-preserved-report'
    assert receipt['new_native_compilations_claimed'] is receipt['new_native_gate_calls_claimed'] is False
    for name in ('original', 'copied'):
        row = receipt[name]
        assert identity(row['path']) == row
        assert json.loads(Path(row['path']).read_bytes()) == report['native']
    assert Path(receipt['original']['path']).read_bytes() == Path(receipt['copied']['path']).read_bytes()
    assert Path(receipt['copied']['path']).resolve() == (Path(report['output']) / 'supplied-native-report.json').resolve()


def call_binding(linked,boot,symbols):
    rows={}
    for name,target in CALLS.items():
        site,end=symbols[name+'_call_site'],symbols[name+'_call_return'];assert end==site+5
        actual=[]
        for path in (linked,boot):
            parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
            at=site-section['address'];code=section['data'][at:at+5]
            assert len(code)==5 and code[0]==0xe8 and end+struct.unpack_from('<i',code,1)[0]==symbols[target]
            actual.append(code)
        assert actual[0]==actual[1]
        rows[name]=dict(call_site=site,return_site=end,target=symbols[target],target_symbol=target,bytes_hex=actual[0].hex(),sha256=sha(actual[0]))
    return rows

def verify_runtime(report_or_path):
    """Read-only exact verification; stable report symlinks resolve to a revision."""
    if isinstance(report_or_path,(str,Path)):
        path=Path(report_or_path).resolve();report=json.loads(path.read_bytes())
        assert path.parent==Path(report['output']).resolve()
    else:report=report_or_path
    assert report['schema']=='heptakernel.disk-init-import-start-runtime-build.v1'
    assert report['status'] in ('BUILDING','BUILT') and report['runtime_qualified'] is False
    native.verify_build(report['native'])
    verify_native_input(report)
    assert report['source_contract'] == source_contract()
    verify_comparison(report['native'], report['comparison_predecessor'])
    assert report['import_coordination_owned_by_hia'] is True
    assert report['assembly_direct_import_provider_calls'] == 0
    assert report['production_assembly_call_sites'] == len(report['native_call_binding']) == 33
    assert report['import_start_control_bytes'] == 619 and report['import_start_new_request_authority_bytes'] == 107
    assert report['resource_layout']==resource_layout.binding()
    assert report['native']['resource_profile']==resource_layout.terminal_binding(resource_layout.ARENA_PROFILE)
    assert report['native_linked_object_count']==report['native']['linked_object_count']==101
    assert report['closed_ordinary_graphs']==report['native']['ordinary_graph_sizes'], \
        'ordinary closed-graph inventory differs from verified native closures'
    assert report['init_fetch_and_elf_preparation_coordination_owned_by_hia'] is True and report['assembly_direct_fetch_prepare_calls']==0
    assert report['init_acquisition_owned_by_hia'] is True and report['assembly_parser_adapter_calls']==0
    assert report['elf_preparation_owned_by_hia'] is True and report['assembly_load_layout_calls']==0
    assert report['pmm_first_claim_coordination_owned_by_hia'] is True and report['assembly_pmm_claim_calls']==0
    assert report['initial_stack_coordination_owned_by_hia'] is True and report['assembly_stack_provider_calls']==0
    assert report['initial_context_coordination_owned_by_hia'] is True and report['assembly_context_provider_calls']==0
    assert report['initial_pages_coordination_owned_by_hia'] is True and report['assembly_pages_provider_calls']==0
    assert report['initial_anon_coordination_owned_by_hia'] is True and report['assembly_anon_provider_calls']==0
    assert report['initial_anon_coordinator_profile']=='hepta.hia.program.anoncall.v1'
    assert report['initial_paging_coordination_owned_by_hia'] is True and report['assembly_paging_provider_calls']==0
    assert report['fault_record_publication_owned_by_hia'] is True
    assert report['assembly_fault_record_publication'] is False
    assert report['fault_capture_and_control_reads_remain_in_assembly'] is True
    assert report['callback_observations_owned_by_hia'] is True
    assert report['callback_completion_owned_by_hia'] is True
    assert report['callback_dispatch_owned_by_hia'] is True
    assert report['boot_observe_owned_by_hia'] is True
    assert report['boot_observe_production_call_sites']==5
    assert report['assembly_boot_observation_publications'] is False
    assert report['boot_observe_descriptor_owner']==native.EXPORTS['descriptor_start']
    assert report['boot_observe_descriptor_added_calls']==0
    assert report['boot_progress_owned_by_hia'] is True
    assert report['boot_progress_production_events']==[2,11,14]
    assert report['boot_progress_production_call_sites']==3
    assert report['assembly_boot_progress_publications'] is False
    assert report['boot_progress_phase4_owner']==native.EXPORTS['import_prepare']
    assert report['boot_progress_phase4_added_calls']==0
    assert report['assembly_callback_result_classification'] is False
    assert report['assembly_callback_completion_publications'] is False
    assert report['assembly_callback_observation_publications'] is False
    assert report['device_preparation_owned_by_hia'] is True
    assert report['assembly_device_context_zeroing'] is False
    assert report['assembly_device_prepare_publications'] is False
    assert report['device_prepare_compiler_profile']=='hepta.hia.program.disjoint.v1'
    assert report['import_preparation_owned_by_hia'] is True
    assert report['assembly_import_prepare_publications'] is False
    assert report['import_prepare_compiler_profile']=='hepta.hia.program.disjoint.v1'
    assert report['descriptor_observations_owned_by_hia'] is True
    assert report['assembly_descriptor_observation_publications'] is False
    assert report['assembly_descriptor_provider_calls']==0
    assert report['descriptor_start_compiler_profile']=='hepta.hia.program.disjoint.v1'
    assert report['descriptor_activation_coordination_owned_by_hia'] is True
    assert report['assembly_activation_observation_publications'] is False
    assert report['assembly_direct_activation_terminal_calls']==0
    assert report['activation_coordinator_profile']=='hepta.hia.program.bootcall.v1'
    assert report['paging_activation_coordination_owned_by_hia'] is True
    assert report['assembly_paging_activation_observation_publications'] is False
    assert report['assembly_direct_paging_activation_terminal_calls']==0
    assert report['paging_activation_coordinator_profile']=='hepta.hia.program.bootcall.v1'
    assert report['stop_coordination_owned_by_hia'] is True
    assert report['assembly_fatal_status_publications'] is False
    assert report['assembly_stop_report_observation_publications'] is False
    assert report['assembly_direct_stop_report_calls']==0
    assert report['stop_coordinator_profile']=='hepta.hia.program.bootcall.v1'
    assert report['fault_path_kind']=='hia-stop-start-v1'
    assert report['process_exit_publication_owned_by_hia'] is True
    assert report['assembly_process_exit_publication'] is False
    assert report['syscall_exit_stack_bytes']==262144 and report['syscall_exit_stack_proof_required'] is True
    assert report['fault_stack_bytes']==16384 and report['fault_stack_first_entry_bound_required'] is True
    assert report['owned_usercopy_syscalls']==[0,1,2,4,5,6,16,17,18,19,20,257,262,295,296,327,328] and report['owned_usercopy_compiler_profile']=='hepta.hia.program.userviews.v1'
    assert report['owned_usercopy_sequential_syscalls']==[0,1] and report['owned_usercopy_metadata_syscalls']==[4,5,6,262]
    contract=report['native']['usercopy_frame']['binding']['contract']
    assert report['owned_usercopy_vectored_syscalls']==contract['vectored_syscalls']==[19,20,295,296,327,328]
    assert report['owned_usercopy_sequential_vectored_syscalls']==contract['sequential_vectored_syscalls']==[19,20]
    assert report['owned_usercopy_positional_vectored_syscalls']==contract['positional_vectored_syscalls']==[295,296]
    assert report['owned_usercopy_vectored_contract']==contract['vectored']
    assert report['owned_usercopy_positional_vectored_contract']==contract['positional_vectored']
    assert report['owned_usercopy_rwf_vectored_syscalls']==contract['rwf_vectored_syscalls']==[327,328]
    assert report['owned_usercopy_rwf_vectored_contract']==contract['rwf_vectored']
    assert report['owned_usercopy_vectored_regions']=={name:row for name,row in contract['regions'].items() if name in native.frame_owner.author.iovec.REGIONS}
    assert report['owned_usercopy_outer_context_bytes']==contract['root_bytes'][2]==122880
    assert report['owned_usercopy_legacy_vm_prefix_bytes']==contract['vectored']['legacy_vm_prefix_bytes']==81920
    assert report['owned_usercopy_vectored_transport_qualified'] is False
    assert report['owned_ioctl_syscalls']==contract['owned_ioctl_syscalls']==[16]
    assert report['owned_ioctl_commands']==contract['owned_ioctl_commands']==[21531,21584,21585]
    assert report['owned_fionread_contract']==contract['fionread']
    assert report['owned_ioctl_cloexec_contract']==contract['descriptor_cloexec']
    assert report['owned_usercopy_metadata_syscalls']==contract['owned_metadata_syscalls']
    pathname=contract['pathname_metadata']
    assert report['owned_usercopy_path_metadata_syscalls']==pathname['syscalls']==[4,6,262]
    assert report['owned_usercopy_path_metadata_legacy_snapshot_bytes']==pathname['full_legacy_page_snapshot_bytes']==4096
    assert report['owned_usercopy_path_metadata_packet_restored']==pathname['complete_packet_restored_before_planner'] is True
    assert report['owned_usercopy_pathname_transport_qualified']==pathname['owned_pathname_copy_qualified'] is False
    path_input=contract['pathname_input']
    assert report['owned_usercopy_pathname_input_implemented'] is True
    assert report['owned_usercopy_pathname_input_syscalls']==path_input['syscalls']==[2,4,6,257,262]
    assert report['owned_usercopy_pathname_capture_bytes']==path_input['maximum_capture_bytes']==64
    assert report['owned_usercopy_pathname_owned_windows']==path_input['owned_start_windows']==[[0x40000000,0x40008000],[0x40200000,0x40240000]]
    assert path_input['direction']==0 and path_input['full_width_start_admission'] is True
    assert path_input['independent_input_request_and_plan'] and path_input['metadata_errors_retain_prior_output_plan']
    assert path_input['capture_before_packet_normalization'] and path_input['nul_scan_only_copied_prefix']
    assert path_input['planned_prefix_bound_checked_before_terminal'] and path_input['terminal_must_equal_planned_prefix']
    assert path_input['normalize_on_nul_in_prefix_or_full_64'] and path_input['incomplete_unterminated_prefix_retains_original_pathname']
    assert path_input['legacy_output_only_complete_record_copied'] and path_input['legacy_output_other_bytes_preserved']
    assert path_input['legacy_output_bounds_checked_after_metadata'] and path_input['source_output_alias_captured_before_metadata']
    assert path_input['additional_providers']==2
    opening=contract['owned_open']
    assert report['owned_usercopy_open_syscalls']==contract['owned_open_syscalls']==opening['syscalls']==[2,257]
    assert report['owned_usercopy_open_original_providers_unchanged']==opening['original_provider_bodies_unchanged'] is True
    assert report['owned_usercopy_open_packet_restored']==opening['private_number_and_path_restored'] is True
    assert report['owned_usercopy_open_errno_sign_extended']==opening['full_u32_errno_sign_extension'] is True
    assert opening['owned_start_required'] and opening['other_pathnames_delegate']
    assert opening['owner_controls_descriptor_allocation_and_error_order'] and opening['additional_unique_runtime_objects']==0
    assert report['owned_usercopy_positional_syscalls']==contract['positional_syscalls']==[17,18]
    assert report['owned_usercopy_positional_cursor_unchanged']==contract['positional']['shared_cursor_unchanged'] is True
    assert report['owned_usercopy_positional_offset_preserved']==contract['positional']['original_offset_preserved'] is True
    metadata=report['native']['usercopy_frame']['binding']['contract']['fstat']
    assert report['owned_usercopy_fstat_record_bytes']==metadata['record_bytes']==144
    assert report['owned_usercopy_fstat_complete_result']==metadata['full_copy_result']==0
    assert report['owned_usercopy_fstat_partial_or_zero_result']==metadata['partial_or_zero_copy_result']==-14
    assert report['owned_usercopy_fstat_no_vfs_commit']==metadata['no_vfs_commit'] is True
    assert report['owned_usercopy_frame_owned_by_hia'] and report['original_vm_frame_retained']
    assert not report['owned_usercopy_general_linux_semantics_qualified']
    # Native helpers also discover imported observer modules. A guest verifier
    # may import more observers than the build process; require this fixed
    # runtime/proof set without mistaking those later imports for build inputs.
    assert {str(path.relative_to(ROOT)) for path in runtime_source_paths()}<=set(report['source_inputs'])
    for name,row in report['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(report['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in report['tools'].values():assert identity(row['path'])==row
    for key in ('linked','image','observer','linker'):
        row=report['executable'][key];assert identity(row['path'])==row
    linked,image=report['executable']['linked']['path'],report['executable']['image']['path']
    assert native.linked_binding(report['native'],linked,image)==report['executable']['executable_binding']
    assert physical_binding(linked,image,report['comparison_predecessor'])==report['physical_binding']
    assert layout.bind_storage_objects(Path(report['comparison_predecessor']['executable']['observer']['path']).read_bytes(),
        Path(report['executable']['observer']['path']).read_bytes()) == report['assembly_layout']
    assert call_binding(linked,image,report['physical_binding']['symbols'])==report['native_call_binding']
    assert fault_publish_binding(linked,image,report['physical_binding']['symbols'])==report['native_fault_publish_binding']
    assert exit_publish_binding(linked,image,report['physical_binding']['symbols'])==report['native_exit_publish_binding']
    assert callback_observe_binding(linked,image,report['physical_binding']['symbols'])==report['native_callback_observe_binding']
    assert callback_finish_binding(linked,image,report['physical_binding']['symbols'])==report['native_callback_finish_binding']
    assert exec_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_exec_start_binding']
    assert paging_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_binding']
    assert paging_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_start_binding']
    assert pic_binding(linked,image,report['physical_binding']['symbols'])==report['native_pic_mask_binding']
    assert stop_report_binding(linked,image,report['physical_binding']['symbols'])==report['native_stop_report_binding']
    assert activation_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_activation_start_binding']
    assert paging_activate_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_activate_binding']
    assert descriptor_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_descriptor_start_binding']
    assert device_prepare_binding(linked,image,report['physical_binding']['symbols'])==report['native_device_prepare_binding']
    assert import_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_import_start_binding']
    assert boot_progress_binding(linked,image,report['physical_binding']['symbols'])==report['native_boot_progress_binding']
    assert boot_observe_binding(linked,image,report['physical_binding']['symbols'])==report['native_boot_observe_binding']
    assert boot_policy_binding(linked,image,report['physical_binding']['symbols'])==report['native_boot_policy_binding']
    assert stack_binding(linked,image,report['physical_binding']['symbols'])==report['native_stack_binding']
    assert context_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_context_start_binding']
    assert pages_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_pages_start_binding']
    assert pages_start_alias_binding(linked,image,report['physical_binding']['symbols'])==report['native_pages_start_alias_binding']
    assert timer_binding(linked,image,report['physical_binding']['symbols'])==report['native_timer_binding']
    assert memory_admit_binding(linked,image,report['physical_binding']['symbols'])==report['native_memory_admit_binding']
    assert memory_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_memory_start_binding']
    assert pmm_binding(linked,image,report['physical_binding']['symbols'])==report['native_pmm_binding']
    assert user_memory_claim_binding(linked,image,report['physical_binding']['symbols'])==report['native_user_memory_claim_binding']
    assert loader_alias_retire_binding(linked,image,report['physical_binding']['symbols'])==report['native_loader_alias_retire_binding']
    assert anonymous_binding(linked,image,report['physical_binding']['symbols'])==report['native_anonymous_binding']
    assert anon_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_anon_start_binding']
    assert report['boot_stack_bytes']==65536 and report['boot_stack_synchronous_bound_required'] is True
    assert boot_stack.prove(report['executable'],report['physical_binding']['symbols'])==report['boot_stack_proof']
    assert report['boot_stack_proof']['candidate_only'] is False
    assert fault_stack.prove(report['executable'],report['physical_binding'],
        expected_capture_kind='hia-fault-publish-v1')==report['fault_stack_proof']
    assert report['fault_stack_proof']['fatal_path_kind']==report['fault_path_kind']=='hia-stop-start-v1'
    assert syscall_exit_stack.prove(report['executable'],report['physical_binding'],
        expected_exit_kind='hia-exit-publish-v1',expected_callback_kind='hia-callback-observe-v1')==report['syscall_exit_stack_proof']
    assert callback_finish_stack.prove(report['executable'],report['physical_binding'])==report['callback_finish_stack_proof']
    proof_file=Path(report['output'])/'callback_finish_stack_proof.json'
    assert identity(proof_file)==report['callback_finish_stack_proof_file']
    assert json.loads(proof_file.read_bytes())==report['callback_finish_stack_proof']
    if 'artifact_manifest' in report:
        manifest=Path(report['artifact_manifest']['path']);raw=manifest.read_bytes()
        assert sha(raw)==report['artifact_manifest']['sha256']
        rows=json.loads(raw);assert len(rows)==report['artifact_manifest']['files']
        for name,row in rows.items():
            data=(Path(report['output'])/name).read_bytes();assert row==dict(bytes=len(data),sha256=sha(data))
    return report

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-import-start-runtime-build.v1',status='BUILDING',output=str(output),
      runtime_qualified=False,full_linux_acceptance='HOLD',one_bsp_fixed_process=True,
      boot_stack_bytes=65536,boot_stack_synchronous_bound_required=True,
      fault_stack_bytes=16384,fault_stack_first_entry_bound_required=True,
      fault_record_publication_owned_by_hia=True,assembly_fault_record_publication=False,
      fault_capture_and_control_reads_remain_in_assembly=True,
      callback_observations_owned_by_hia=True,callback_completion_owned_by_hia=True,callback_dispatch_owned_by_hia=True,assembly_callback_result_classification=False,
      assembly_callback_completion_publications=False,assembly_callback_observation_publications=False,
      process_exit_publication_owned_by_hia=True,assembly_process_exit_publication=False,
      syscall_exit_stack_bytes=262144,syscall_exit_stack_proof_required=True,
      default_kernel_replacement=False,user_program_embedded=False,syscall_call_limit=False,
      runtime_test_result_oracle=False,user_completion_gate=False,debug_exit_port=False,
      linux_exit_qualified=False,native_single_process_exit=True,execve_qualified=False,scheduling_qualified=False,
      unified_mixed_profile_gate_claimed=False,
      init_acquisition_owned_by_hia=True,assembly_parser_adapter_calls=0,
      init_fetch_and_elf_preparation_coordination_owned_by_hia=True,assembly_direct_fetch_prepare_calls=0,
      elf_preparation_owned_by_hia=True,assembly_load_layout_calls=0,
      fixed_page_placement_in_assembly=False,elf_layout_policy_owned_by_hia=True,
      descriptor_table_construction_owned_by_hia=True,descriptor_activation_in_assembly=False,
      device_preparation_owned_by_hia=True,assembly_device_context_zeroing=False,
      assembly_device_prepare_publications=False,device_prepare_compiler_profile='hepta.hia.program.disjoint.v1',
      import_preparation_owned_by_hia=True,assembly_import_prepare_publications=False,
      import_prepare_compiler_profile='hepta.hia.program.disjoint.v1',
      descriptor_observations_owned_by_hia=True,assembly_descriptor_observation_publications=False,
      assembly_descriptor_provider_calls=0,descriptor_start_compiler_profile='hepta.hia.program.disjoint.v1',
      descriptor_activation_owned_by_hia=True,user_context_owned_by_hia=True,
      descriptor_activation_coordination_owned_by_hia=True,assembly_activation_observation_publications=False,
      assembly_direct_activation_terminal_calls=0,activation_coordinator_profile='hepta.hia.program.bootcall.v1',
      initial_gs_and_frame_publication_in_assembly=False,
      elf_page_coordination_owned_by_hia=True,assembly_plan_fill_calls=0,
      page_table_policy_owned_by_hia=True,late_user_mapping_installation_in_assembly=False,
      late_cr3_reload_owned_by_hia=True,late_cr3_reload_in_assembly=False,
      pic_mask_owned_by_hia=True,pic_mask_in_assembly=False,
      paging_activation_coordination_owned_by_hia=True,assembly_paging_activation_observation_publications=False,
      assembly_direct_paging_activation_terminal_calls=0,paging_activation_coordinator_profile='hepta.hia.program.bootcall.v1',
      stop_report_owned_by_hia=True,stop_formatting_in_assembly=False,
      stop_coordination_owned_by_hia=True,assembly_fatal_status_publications=False,
      assembly_stop_report_observation_publications=False,assembly_direct_stop_report_calls=0,
      stop_coordinator_profile='hepta.hia.program.bootcall.v1',fault_path_kind='hia-stop-start-v1',
      native_at_phdr_and_stack_request=True,native_entry_and_stack_receipt_used=True,
      stack_page_initialization_owned_by_hia=True,stack_page_initialization_in_assembly=False,
      initial_stack_coordination_owned_by_hia=True,assembly_stack_provider_calls=0,
      initial_context_coordination_owned_by_hia=True,assembly_context_provider_calls=0,
      initial_pages_coordination_owned_by_hia=True,assembly_pages_provider_calls=0,
      initial_anon_coordination_owned_by_hia=True,assembly_anon_provider_calls=0,
      initial_anon_coordinator_profile='hepta.hia.program.anoncall.v1',
      initial_paging_coordination_owned_by_hia=True,assembly_paging_provider_calls=0,
      timer_irq_owned_by_hia=True,timer_setup_and_eoi_in_assembly=False,
      pmm_initialization_owned_by_hia=True,runtime_objects_allocated_from_pmm=True,
      pmm_first_claim_coordination_owned_by_hia=True,assembly_pmm_claim_calls=0,
      pmm_consumers=['initial-user-stack','initial-user-code','initial-user-data0','initial-user-data1','initial-user-data2','initial-user-data3','bounded-anonymous-book'],pmm_claimed_pages=6,pmm_runtime_reclamation=True,
      user_memory_claim_owned_by_hia=True,static_user_stack_backing=False,static_user_code_or_data_backings=False,
      supervisor_elf_loader_alias=0x610000,physical_user_pages_may_be_noncontiguous=True,
      loader_alias_retirement_owned_by_hia=True,loader_alias_retirement_after_native_elf_fill=True,
      frame_sequence_owned_by_hia=True,assembly_frame_adapter_calls=0,native_linked_object_count=101,
      boot_observe_owned_by_hia=True,boot_observe_production_call_sites=5,assembly_boot_observation_publications=False,
      boot_observe_descriptor_owner=native.EXPORTS['descriptor_start'],boot_observe_descriptor_added_calls=0,
      boot_progress_owned_by_hia=True,boot_progress_production_events=[2,11,14],boot_progress_production_call_sites=3,
      assembly_boot_progress_publications=False,boot_progress_phase4_owner=native.EXPORTS['import_prepare'],
      boot_progress_phase4_added_calls=0,
      owned_usercopy_syscalls=[0,1,2,4,5,6,16,17,18,19,20,257,262,295,296,327,328],owned_usercopy_compiler_profile='hepta.hia.program.userviews.v1',
      owned_usercopy_vectored_syscalls=[19,20,295,296,327,328],
      owned_usercopy_sequential_vectored_syscalls=[19,20],owned_usercopy_positional_vectored_syscalls=[295,296],
      owned_usercopy_vectored_contract=native.frame_owner.source_binding()['contract']['vectored'],
      owned_usercopy_positional_vectored_contract=native.frame_owner.source_binding()['contract']['positional_vectored'],
      owned_usercopy_rwf_vectored_syscalls=[327,328],
      owned_usercopy_rwf_vectored_contract=native.frame_owner.source_binding()['contract']['rwf_vectored'],
      owned_usercopy_vectored_regions=native.frame_owner.author.iovec.REGIONS,
      owned_usercopy_outer_context_bytes=122880,owned_usercopy_legacy_vm_prefix_bytes=81920,
      owned_usercopy_vectored_transport_qualified=False,
      owned_ioctl_syscalls=[16],owned_ioctl_commands=[21531,21584,21585],
      owned_fionread_contract=native.frame_owner.source_binding()['contract']['fionread'],
      owned_ioctl_cloexec_contract=native.frame_owner.source_binding()['contract']['descriptor_cloexec'],
      owned_usercopy_sequential_syscalls=[0,1],owned_usercopy_metadata_syscalls=[4,5,6,262],
      owned_usercopy_path_metadata_syscalls=[4,6,262],owned_usercopy_path_metadata_legacy_snapshot_bytes=4096,
      owned_usercopy_path_metadata_packet_restored=True,owned_usercopy_pathname_transport_qualified=False,
      owned_usercopy_pathname_input_implemented=True,owned_usercopy_pathname_input_syscalls=[2,4,6,257,262],
      owned_usercopy_open_syscalls=[2,257],owned_usercopy_open_original_providers_unchanged=True,
      owned_usercopy_open_packet_restored=True,owned_usercopy_open_errno_sign_extended=True,
      owned_usercopy_pathname_capture_bytes=64,
      owned_usercopy_pathname_owned_windows=[[0x40000000,0x40008000],[0x40200000,0x40240000]],
      owned_usercopy_positional_syscalls=[17,18],owned_usercopy_positional_cursor_unchanged=True,
      owned_usercopy_positional_offset_preserved=True,
      owned_usercopy_fstat_record_bytes=144,owned_usercopy_fstat_complete_result=0,
      owned_usercopy_fstat_partial_or_zero_result=-14,owned_usercopy_fstat_no_vfs_commit=True,
      owned_usercopy_frame_owned_by_hia=True,original_vm_frame_retained=True,
      owned_usercopy_legacy_window=[0x600000,0x601000],
      owned_usercopy_initial_window=[0x40000000,0x40008000],
      owned_usercopy_anonymous_window=[0x40200000,0x40240000],
      owned_usercopy_general_linux_semantics_qualified=False,
      anonymous_transactions_owned_by_hia=True,anonymous_syscall_numbers=[9,10,11],
      anonymous_virtual_window=[0x40200000,0x40240000],anonymous_slots=64,
      anonymous_compiler_profile='hepta.hia.program.vmviews.v1',
      anonymous_zero_before_publication=True,anonymous_release_after_tlb_retirement=True,
      anonymous_mprotect_protections=[0,1,2,3],anonymous_mprotect_all_nx=True,
      anonymous_mprotect_preserves_owners_and_free_count=True,
      anonymous_mprotect_positive_prefix_enomem_published=True,
      anonymous_mprotect_general_linux_semantics_qualified=False,
      pending_device_resources_retained_forever_on_fail_stop=True,
      preconditions=['trusted readable low Multiboot info/map metadata, disjoint from bootstrap PT_LOAD; native E820 admits separate extra metadata window before reading it',
        'bootloader has loaded the complete ELF image and established exclusive ownership of its PT_LOAD extent',
        'one BSP; no scheduling, nested callbacks or concurrent mutation of resident roots',
        'owned-usercopy transfer requires IF/DF clear, stable original owner generation, selected mappings and complete admitted plan; physical identity aliases retain surrounding word byte values',
        'all actors exclude modified low/high aliases throughout bytewise page publication and successful CR3 reload; active code, stack and roots use unaffected identity mappings below6MiB',
        'fixed two-segment ET_EXEC code4KiB/data16KiB and stack virtual addresses; six independently allocated physical frames remain owned for this boot and a supervisor-only contiguous loader alias exists before ELF fill',
        'native Multiboot/E820/reservation admission must succeed before all fixed device or DMA writes'])
    def save():write_json(output/'report.json',report)
    try:
        report.update(source_contract=source_contract(), import_coordination_owned_by_hia=True,
            assembly_direct_import_provider_calls=0, production_assembly_call_sites=33,
            import_start_control_bytes=619, import_start_new_request_authority_bytes=107)
        paths=source_paths();sources={str(p.relative_to(ROOT)):identity(p) for p in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        tools={name:identity(executable(name)) for name in ('cc','ld','nm','objcopy','objdump')}
        tools['python']=identity(Path(sys.executable).resolve())
        report.update(source_inputs=sources,tools=tools);save()
        built=input_native_build(output,args,report)
        comparison=build_comparison(output/'comparison-predecessor',built)
        observer=output/'runtime.o';commands=[]
        command(output,'assemble',['cc','-m64','-c','-nostdlib','-fno-pie',BOOT,'-o',observer],commands)
        dis=command(output,'disassembly',['objdump','-dr',observer],commands).decode()
        undefined=command(output,'undefined',['nm','-u',observer],commands)
        wanted=set(CALLS.values())|{'native_syscall_capture','native_disk_init_irq_user','native_disk_init_timer_irq','__kernel_start','__kernel_end'}
        assert {line.split()[-1].decode() for line in undefined.splitlines()}==wanted
        check_assembly_disassembly(dis,observer)
        for target,expected_count in Counter(CALLS.values()).items():
            assert len(re.findall(r'\bR_X86_64_PLT32\s+'+re.escape(target)+r'-',dis))==expected_count,target
        assert all(word not in BOOT.read_text() for word in ('SCENARIO','CALL_COUNT','isa-debug-exit','.incbin'))
        linked=native.link_native(output,observer,LINKER,built)
        physical=physical_binding(linked['linked']['path'],linked['image']['path'],comparison)
        storage=layout.bind_storage_objects(Path(comparison['executable']['observer']['path']).read_bytes(),observer.read_bytes())
        calls=call_binding(linked['linked']['path'],linked['image']['path'],physical['symbols'])
        assert len(built['object_paths'])==101 and len(calls)==33
        assert 'native_vfs_syscall_frame' not in dis and 'adapt_frame' not in BOOT.read_text()
        report.update(native=built,closed_ordinary_graphs=list(built['ordinary_graph_sizes']),
                      comparison_predecessor=comparison,assembly_layout=storage,
                      executable=linked,physical_binding=physical,native_call_binding=calls,
                      native_fault_publish_binding=fault_publish_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_exit_publish_binding=exit_publish_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_callback_observe_binding=callback_observe_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_callback_finish_binding=callback_finish_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_exec_start_binding=exec_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      resource_layout=resource_layout.binding(),
                      native_stop_report_binding=stop_report_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_activation_start_binding=activation_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_activate_binding=paging_activate_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_descriptor_start_binding=descriptor_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_device_prepare_binding=device_prepare_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_import_start_binding=import_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_boot_progress_binding=boot_progress_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_boot_observe_binding=boot_observe_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pic_mask_binding=pic_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_binding=paging_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_start_binding=paging_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_boot_policy_binding=boot_policy_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_stack_binding=stack_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_context_start_binding=context_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pages_start_binding=pages_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pages_start_alias_binding=pages_start_alias_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_timer_binding=timer_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_memory_admit_binding=memory_admit_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_memory_start_binding=memory_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pmm_binding=pmm_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_user_memory_claim_binding=user_memory_claim_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_loader_alias_retire_binding=loader_alias_retire_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_anonymous_binding=anonymous_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_anon_start_binding=anon_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      boot_stack_proof=boot_stack.prove(linked,physical['symbols']),
                      fault_stack_proof=fault_stack.prove(linked,physical,expected_capture_kind='hia-fault-publish-v1'),
                      syscall_exit_stack_proof=syscall_exit_stack.prove(linked,physical,expected_exit_kind='hia-exit-publish-v1',expected_callback_kind='hia-callback-observe-v1'),
                      callback_finish_stack_proof=callback_finish_stack.prove(linked,physical),
                      assembly_commands=commands,image_frozen_monotonic_ns=time.monotonic_ns())
        proof_file=output/'callback_finish_stack_proof.json'
        write_json(proof_file,report['callback_finish_stack_proof'])
        report['callback_finish_stack_proof_file']=identity(proof_file)
        verify_runtime(report)
        report.update(status='BUILT',all_sources_and_tools_reread=True,artifact_manifest=artifact_manifest(output))
        verify_runtime(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save()
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--native-report', type=Path,
        help='verify and use an unchanged preserved 101-object native report; claims no new native compilation')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    supplied = [name for name in COMPILERS if getattr(args, name.replace('-', '_')) is not None]
    if args.verify_only is not None:
        if args.output is not None or args.native_report is not None or supplied:
            parser.error('--verify-only cannot be combined with build inputs')
        report = verify_runtime(args.verify_only.resolve())
        print(json.dumps(dict(status='VERIFIED', runtime_qualified=False, image=report['executable']['image'])))
        return
    if args.output is None:
        parser.error('building requires a fresh --output directory')
    if args.native_report is not None:
        if supplied:
            parser.error('--native-report cannot be combined with compiler arguments')
    elif len(supplied) != len(COMPILERS):
        parser.error('building requires all thirteen compiler arguments or --native-report')
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    report = build(args.output, args)
    print(json.dumps(dict(status=report['status'], runtime_qualified=False, image=report['executable']['image'])))


if __name__ == '__main__':
    main()

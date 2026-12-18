#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate every original102 constraint on an explicitly authenticated106 image.

The original1432 step30 assertions remain in their original order. Every
current106 or historical-prefix mapping is recorded by an independent AST
comparison. Additional NONBLOCK and FIONBIO histories remain required;
this receipt alone does not grant default106 or full Linux qualification.
"""
from __future__ import annotations
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Complete default-runtime receipts require Python assertions")


def main():
    import hashlib
    import json
    import os
    from pathlib import Path
    # NONBLOCK105 ADDITION BEGIN imports
    from collections import Counter
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','matrix-output-root','runtime-source-root','freeze-manifest','execution-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--source-commit',required=True)
    args = parser.parse_args()
    _nb_root = args.runtime_source_root.resolve()
    _fi_tool_root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(_fi_tool_root/'tools'),str(_fi_tool_root/'tests'),str(_nb_root/'tools'),str(_nb_root/'tests')]
    import build_disk_init_runtime as _nb_facade
    import build_disk_init_fionbio_runtime as _nb_runtime
    import disk_init_fionbio_receipt_support as _fi_support
    _fi_context = _fi_support.Context(args)
    def _fi_output_path(value):
        candidate=Path(value)
        if candidate.is_absolute(): return candidate
        parts=candidate.parts
        assert parts and parts[0]=='build' and '..' not in parts
        return args.matrix_output_root.resolve().joinpath(*parts[1:])
    # NONBLOCK105 ADDITION END imports
    def identity(path):
        path = Path(path).resolve()
        raw = path.read_bytes()
        return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    def passed_report(path):
        path = _fi_output_path(path).resolve()
        raw = path.read_bytes()
        report = json.loads(raw)
        assert report['status'] == 'PASS'
        return report, dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    path = args.runtime_report.resolve()
    raw = path.read_bytes()
    built = json.loads(raw)
    image = built['executable']['image']
    image_bytes = Path(image['path']).read_bytes()
    assert len(image_bytes) == image['bytes']
    assert hashlib.sha256(image_bytes).hexdigest() == image['sha256']
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    native = built['native']
    runtime_identity = identity(path)
    # NONBLOCK105 ADDITION BEGIN complete_current_native
    _nb_checker_identity = identity(Path(__file__))
    _nb_runtime_path = path.resolve()
    _nb_runtime_bytes = _nb_runtime_path.read_bytes()
    assert runtime_identity == identity(_nb_runtime_path)
    assert built['schema'] == 'heptakernel.disk-init-fionbio-runtime-build.v1'
    assert _nb_facade.profile(built) is _nb_runtime
    assert _nb_runtime.NATIVE_OBJECT_COUNT == 106
    assert _nb_runtime.verify_runtime(_nb_runtime_path) == built
    _fi_frozen_sources = _fi_context.verify_sources(built)
    _fi_prefix105_receipt = native['preserved_fionbio_runtime_report']
    assert identity(_fi_prefix105_receipt['path']) == _fi_prefix105_receipt
    _fi_prefix105 = _nb_runtime.native.read_preserved_runtime(native)
    assert json.loads(Path(_fi_prefix105_receipt['path']).read_bytes()) == _fi_prefix105
    _fi_component = native['fionbio']
    _fi_caller = _fi_component['native']
    assert built['native_nonblock_runtime_kind'] == 'hia-nonblock-frame-v1'
    assert built['native_nonblock_root_bytes'] == [160,122880]
    assert built['native_nonblock_sidecar'] == [119040,160]
    assert built['native_nonblock_original_owner_unchanged'] is True
    assert built['native_nonblock_original_fifteen_providers_unchanged'] is True
    assert built['nonblock_guest_qualified'] is built['runtime_qualified'] is False
    assert native['nonblock_predecessor_storage'] == 'sha256-bound-json-report'
    get_prefix104_receipt = native['preserved_nonblock_runtime_report']
    assert identity(get_prefix104_receipt['path']) == get_prefix104_receipt
    get_prefix104 = json.loads(Path(get_prefix104_receipt['path']).read_bytes())
    assert get_prefix104 == _nb_runtime.native.base.read_preserved_runtime(_fi_prefix105)
    assert get_prefix104['schema'] == 'heptakernel.disk-init-tls-get-runtime-native-build.v1'
    assert get_prefix104['status'] == 'COMPILED' and get_prefix104['linked_object_count'] == 104
    assert len(get_prefix104['object_paths']) == len(get_prefix104['object_sha256']) == 104
    _nb_owner_receipt = native['nonblock_report']
    assert identity(_nb_owner_receipt['path']) == _nb_owner_receipt
    _nb_owner = json.loads(Path(_nb_owner_receipt['path']).read_bytes())
    assert _nb_owner == native['nonblock']
    assert _nb_owner['schema'] == 'heptakernel.disk-init-nonblock-native.v1'
    assert _nb_owner['status'] == 'COMPILED'
    assert (_nb_owner['native_object_count'],_nb_owner['external_provider_count']) == (1,0)
    _nb_caller = _nb_owner['caller']
    assert identity(_nb_caller['path'])['sha256'] == _nb_caller['object_sha256']
    assert _fi_prefix105['object_paths'] == get_prefix104['object_paths'] + [_nb_caller['path']]
    assert _fi_prefix105['object_sha256'] == get_prefix104['object_sha256'] + [_nb_caller['object_sha256']]
    assert len(native['object_paths']) == len(set(native['object_paths'])) == 106
    assert native['ordinary_graph_sizes'] == get_prefix104['ordinary_graph_sizes'] + [1]
    assert built['closed_ordinary_graphs'] == native['ordinary_graph_sizes']
    assert (native['base_native_object_count'],native['new_native_object_count']) == (105,1)
    assert native['new_object_paths'] == [_fi_caller['path']]
    assert native['new_object_sha256'] == [_fi_caller['object_sha256']]
    assert native['compiler_identities'] == get_prefix104['compiler_identities']
    assert native['toolchains'] == get_prefix104['toolchains']
    assert native['nonblock_retained_current_prefix_objects'] == native['nonblock_owner_object_index'] == 104
    _nb_exports = ['native_disk_init_nonblock_begin','native_disk_init_nonblock_end']
    assert native['nonblock_entry_exports'] == _nb_exports
    assert native['nonblock_root_bytes'] == [160,122880] and native['nonblock_sidecar'] == [119040,119200]
    assert (native['nonblock_bridge_status_bits'],native['nonblock_syscall_result_bits']) == (32,64)
    for _nb_field in ('nonblock_flags_and_lifecycle_owned_by_hia',
            'nonblock_original_fifteen_provider_sources_unchanged','nonblock_original_owner_source_unchanged',
            'nonblock_full_callback_proof_separately_required'):
        assert native[_nb_field] is True
    assert native['nonblock_whole_runtime_gate_claimed'] is native['runtime_qualified'] is False
    assert native['guest_executions'] == 0 and native['full_linux_acceptance'] == 'HOLD'
    _nb_source = _nb_owner['binding']['source']
    _nb_abi = _nb_owner['binding']['abi']
    assert _nb_source == identity(_nb_root / 'src/disk_init_nonblock.hepta')
    assert _nb_abi == identity(_nb_root / 'compatibility/disk-init-nonblock-abi.json')
    assert _nb_source['sha256'] == 'bda4e5cb5830e7e21c17599a4376cfd06a9bcdd274fc98c7857caf35551d96e6'
    assert _nb_abi['sha256'] == '6b3fa385517027ab67932e12a89e5fd561a4e0ea9ae6def0e19deac77290baac'
    _nb_contract = json.loads(Path(_nb_abi['path']).read_bytes())
    assert _nb_contract == _nb_owner['binding']['contract']
    assert _nb_contract['exports'] == {
        _nb_exports[0]:dict(parameters=['mutbuf','mutbuf'],result='u64',machine_argument_words=4),
        _nb_exports[1]:dict(parameters=['mutbuf','mutbuf','u32'],result='u64',machine_argument_words=5)}
    assert _nb_contract['exact_root_bytes'] == [160,122880]
    assert _nb_contract['closed_graph'] == dict(objects=1,abi_records=2,rel32_calls=0,native_gate_capacity=24)
    _nb_providers = _nb_owner['binding']['preserved_provider_sources']
    assert len(_nb_providers) == 15 and set(_nb_providers) == set(_nb_contract['provider_sources'])
    for _nb_name,_nb_identity in _nb_providers.items():
        assert identity(_nb_root / _nb_name) == _nb_identity
        assert _nb_identity['sha256'] == _nb_contract['provider_sources'][_nb_name]
    _nb_calls = built['native_call_binding']
    assert set(_nb_calls) == set(_nb_runtime.CALLS) and len(_nb_calls) == 44
    _nb_call_counts = Counter(_nb_row['target_symbol'] for _nb_row in _nb_calls.values())
    assert _nb_call_counts == Counter(_nb_runtime.CALLS.values()) and len(_nb_call_counts) == 34
    assert {name for name,row in _nb_calls.items() if row['target_symbol']=='native_disk_init_tls_get_copyout'} == {'tls_get_legacy','tls_get_owned'}
    assert _nb_call_counts['native_disk_init_tls_get_copyout'] == 2
    assert _nb_call_counts['native_disk_init_boot_progress'] == 4
    assert _nb_call_counts['native_disk_init_boot_observe'] == 7
    assert all(count==1 for name,count in _nb_call_counts.items() if name not in {
        'native_disk_init_tls_get_copyout','native_disk_init_boot_progress','native_disk_init_boot_observe'})
    assert [_nb_calls[name]['target_symbol'] for name in ('nonblock_begin','nonblock_end')] == _nb_exports
    _nb_exec = built['executable']['executable_binding']
    assert (_nb_exec['base_native_object_count'],_nb_exec['new_native_object_count'],_nb_exec['total_native_object_count']) == (105,1,106)
    assert _nb_exec['nonblock_retained_current_prefix_objects'] == 104
    assert _nb_exec['nonblock_complete_added_text_bound'] is _nb_exec['nonblock_complete_added_metadata_bound'] is True
    assert _nb_exec['nonblock_whole_runtime_gate_claimed'] is False
    assert len(_nb_exec['images']) == 2 and {entry['bits'] for entry in _nb_exec['images']} == {32,64}
    for _nb_image_binding in _nb_exec['images']:
        assert len(_nb_image_binding['native']) == 106
        assert [row['path'] for row in _nb_image_binding['native']] == native['object_paths']
        assert [row['object_sha256'] for row in _nb_image_binding['native']] == native['object_sha256']
        assert _nb_image_binding['native'][104] == _nb_exec['nonblock_owner_native_text']
    _nb_inventory_input = built['executable']['fionbio_metadata_inventory']
    assert identity(_nb_inventory_input['path']) == _nb_inventory_input
    assert _nb_runtime.native.read_metadata_inventory(_nb_inventory_input['path']) == _nb_runtime.native.metadata_inventory(native)
    _nb_full_metadata = _nb_exec['fionbio_complete_metadata_inventory']
    assert _nb_full_metadata['schema'] == 'heptakernel.disk-init-complete-runtime-metadata.v1'
    assert _nb_full_metadata['kind'] == 'disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-fionbio-v1'
    assert _nb_full_metadata['native_object_count'] == 106 and _nb_full_metadata['all_complete_sections_bound'] is True
    assert _nb_full_metadata == _nb_exec['tls_complete_metadata_inventory'] == _nb_exec['tls_get_complete_metadata_inventory']
    assert _nb_full_metadata == _nb_exec['bootcall_metadata_inventory']['complete_runtime_metadata_inventory']
    _nb_owner_binding = _nb_exec['nonblock_binding']
    assert _nb_owner_binding['object'] == _nb_exec['nonblock_owner_native_text']
    assert _nb_owner_binding['object_index'] == _nb_owner_binding['original_prefix_objects'] == 104
    assert (_nb_owner_binding['added_native_objects'],_nb_owner_binding['added_ordinary_records'],_nb_owner_binding['added_external_relocations']) == (1,2,0)
    assert _nb_owner_binding['source'] == _nb_source and _nb_owner_binding['abi'] == _nb_abi
    assert set(_nb_owner_binding['object']['exports']) == set(_nb_exports)
    assert _nb_owner_binding['object']['relocations'] == []
    _nb_member = _nb_owner_binding['metadata_member']
    assert _nb_member == _nb_full_metadata['sections']['.hia.abi']['members'][-1]
    assert _nb_member['object_index'] == 104 and _nb_member['path'] == _nb_caller['path'] and _nb_member['bytes'] == 672
    assert _nb_member['offset']+672 == _nb_full_metadata['sections']['.hia.abi']['bytes']
    assert [_nb_row['object_index'] for _nb_row in _nb_full_metadata['sections']['.hia.abi']['members'] if _nb_row['object_index']>=97] == [98,99,104]
    for _nb_key in ('only_declared_ordinary_suffix','full105_metadata_and_export_ledger_required','ordinary_subgraph_gate_separately_required'):
        assert _nb_owner_binding[_nb_key] is True
    assert _nb_owner_binding['whole_runtime_gate_claimed'] is False
    for _nb_section in _nb_full_metadata['sections'].values():
        assert _nb_section['complete_ordered_raw_concatenation'] is _nb_section['unknown_tail_rejected'] is True
    _nb_symbols = built['physical_binding']['symbols']
    _nb_transport = built['native_fionbio_callback_binding']
    assert _nb_transport['kind'] == 'hia-fionbio-nonblock-frame-v2'
    assert _nb_transport['begin_root_bytes'] == [160,122880]
    assert _nb_transport['provider_roots'] == [160,8192,122880]
    assert _nb_transport['original_provider_roots'] == [160,4096,122880]
    assert (_nb_transport['begin_machine_words'],_nb_transport['end_machine_words']) == (4,5)
    assert (_nb_transport['begin_status_bits'],_nb_transport['provider_status_bits'],_nb_transport['end_status_bits']) == (64,32,64)
    assert _nb_transport['bytes'] == 172 and _nb_transport['private_decline_u32'] == 0xffffffa1
    assert _nb_transport['added_stack_saves'] == 0
    assert [len(bytes.fromhex(row['bytes_hex'])) for row in _nb_transport['parts']] == [24,5,9,37,5,5,35,5,27,5,15]
    assert _nb_transport['parts'][0]['address'] == _nb_symbols['nonblock_begin_arguments_site']
    assert _nb_symbols['nonblock_begin_guard_return'] == _nb_symbols['fionbio_arguments_site']
    assert _nb_symbols['fionbio_decline_return'] == _nb_symbols['bridge_arguments_site']
    assert _nb_symbols['bridge_call_return'] == _nb_symbols['nonblock_end_arguments_site']
    assert _nb_symbols['nonblock_end_call_return']+15 == _nb_symbols['callback_finish_arguments_site']
    for _nb_key in ('all_provider_returns_reconciled_before_selection',
            'original_provider_only_after_private_decline','request_decisions_in_hia'):
        assert _nb_transport[_nb_key] is True
    assert built['native_tls_frame_binding']['delegated_next_export'] == _nb_exports[0]
    _nb_exit = built['native_exit_publish_binding']
    assert _nb_exit['terminal_bridge_status_bits'] == 32 and _nb_exit['terminal_bridge_return'] == _nb_symbols['bridge_call_return']
    assert _nb_exit['terminal_selection_return'] == _nb_symbols['nonblock_end_call_return']
    assert _nb_exit['terminal_selection_status_bits'] == 64 and _nb_exit['terminal_selection_after_nonblock_reconciliation'] is True
    _nb_physical = built['physical_binding']['native_nonblock_containment']
    assert (_nb_physical['sidecar_offset'],_nb_physical['sidecar_bytes'],_nb_physical['persistent_bytes'],_nb_physical['transaction_bytes']) == (119040,160,64,96)
    assert _nb_physical['system_context_bytes'] == 122880
    assert _nb_physical['sidecar_address'] == _nb_symbols['system_context']+119040 == _nb_symbols['nonblock_state']
    assert _nb_symbols['nonblock_state_end'] == _nb_symbols['nonblock_state']+160
    assert built['physical_binding']['native_nonblock_views'] == [
        dict(name='raw',address_source='captured_frame',derived_capture_address=_nb_symbols['syscall_top']-160,bytes=160),
        dict(name='context',address=_nb_symbols['system_context'],bytes=122880)]
    for _nb_key in ('root_views_disjoint','raw_frame_inside_capture','original_usercopy_regions_disjoint',
            'initial_sidecar_zero','no_new_reservation','exclusive_single_bsp_required'):
        assert _nb_physical[_nb_key] is True
    _fi_native = _fi_support.verify_fionbio_native(built,_fi_prefix105,_nb_root)
    # NONBLOCK105 ADDITION END complete_current_native
    assert native['schema'] == 'heptakernel.disk-init-fionbio-runtime-native-build.v1'
    assert built['native_linked_object_count'] == native['linked_object_count'] == 106
    tls_prefix_receipt = native['preserved_tls_frame_runtime_report']
    assert identity(tls_prefix_receipt['path']) == tls_prefix_receipt
    tls_prefix = json.loads(Path(tls_prefix_receipt['path']).read_bytes())
    assert tls_prefix['schema'] == 'heptakernel.disk-init-tls-frame-runtime-native-build.v1'
    assert tls_prefix['status'] == 'COMPILED' and tls_prefix['linked_object_count'] == 103
    assert (tls_prefix['base_native_object_count'],tls_prefix['new_native_object_count']) == (97,6)
    assert native['object_paths'][:103] == tls_prefix['object_paths']
    assert native['object_sha256'][:103] == tls_prefix['object_sha256']
    assert native['tls_get_predecessor_storage'] == 'sha256-bound-json-report'
    assert native['tls_get_predecessor_source'] == 'current-source-build'
    assert native['tls_get_original_103_object_identity_claimed'] is False
    assert native['tls_get_retained_current_prefix_objects'] == 103
    assert (native['tls_get_coordinator_role_index'],native['tls_get_copyout_role_index']) == (97,103)
    assert native['tls_get_native_subgraph_gate_required'] is True and native['tls_get_whole_runtime_gate_claimed'] is False
    boot_observe_layer_receipt = native['preserved_boot_observe_runtime_report']
    assert identity(boot_observe_layer_receipt['path']) == boot_observe_layer_receipt
    boot_observe_layer = json.loads(Path(boot_observe_layer_receipt['path']).read_bytes())
    assert boot_observe_layer['schema'] == 'heptakernel.disk-init-boot-observe-runtime-native-build.v1'
    assert boot_observe_layer['status'] == 'COMPILED' and boot_observe_layer['linked_object_count'] == 97
    assert native['object_paths'][:97] == boot_observe_layer['object_paths']
    assert native['object_sha256'][:97] == boot_observe_layer['object_sha256']
    assert get_prefix104['ordinary_graph_sizes'] == boot_observe_layer['ordinary_graph_sizes']
    assert native['compiler_identities'] == boot_observe_layer['compiler_identities']
    assert native['toolchains'] == boot_observe_layer['toolchains']
    assert native['tls_frame_added_object_count'] == 6 and native['tls_frame_existing_objects_unchanged'] == 97
    assert get_prefix104['base_native_object_count'] == 103 and get_prefix104['new_native_object_count'] == 1
    assert native['tls_frame_mixed_graph_object_count'] == 5 and native['tls_frame_independent_scalar_leaf_count'] == 1
    assert native['tls_frame_subgraph_native_prelink_gate_required'] is True
    assert native['tls_frame_whole_runtime_prelink_gate_claimed'] is False
    assert native['tls_set_syscall_owned_by_hia'] is built['tls_set_syscall_owned_by_hia'] is True
    assert native['tls_active_gs_sample_owned_by_hia'] is native['tls_user_snapshot_acceptance_owned_by_hia'] is True
    assert native['tls_set_syscall_number'] == built['tls_set_syscall_number'] == 158
    assert native['tls_set_options'] == built['tls_set_options'] == [4097,4098]
    assert native['tls_get_options_not_integrated'] == []
    assert native['tls_get_options'] == built['tls_get_options'] == [4099,4100]
    assert native['tls_get_syscall_owned_by_hia'] is built['tls_get_syscall_owned_by_hia'] is True
    assert native['tls_get_copyout_bytes'] == built['tls_get_copyout_bytes'] == 8
    assert native['tls_get_one_shot_mode_required'] is built['tls_get_one_shot_mode_required'] is True
    assert native['tls_get_complete_range_admission_before_write'] is built['tls_get_complete_range_admission_before_write'] is True
    assert native['tls_get_legacy_window'] == built['tls_get_legacy_window'] == [0x600000,0x602000]
    assert native['tls_context_bytes'] == built['tls_context_bytes'] == 1024
    assert native['boot_observe_existing_objects_unchanged'] == 96
    paging_layer_receipt = native['preserved_paging_activate_runtime_report']
    assert identity(paging_layer_receipt['path']) == paging_layer_receipt
    paging_layer = json.loads(Path(paging_layer_receipt['path']).read_bytes())
    assert paging_layer['schema'] == 'heptakernel.disk-init-paging-activate-runtime-native-build.v1'
    assert paging_layer['status'] == 'COMPILED' and paging_layer['linked_object_count'] == 96
    assert native['object_paths'][:96] == paging_layer['object_paths']
    assert native['object_sha256'][:96] == paging_layer['object_sha256']
    assert get_prefix104['ordinary_graph_sizes'] == paging_layer['ordinary_graph_sizes'] + [1]
    assert native['compiler_identities'] == paging_layer['compiler_identities']
    assert native['toolchains'] == paging_layer['toolchains']
    assert native['paging_activate_report'] == paging_layer['paging_activate_report']
    assert native['boot_observe_added_object_count'] == native['boot_observe_ordinary_graphs_added'] == 1
    assert native['boot_observe_new_closed_ordinary_graph'] is True
    assert native['boot_observe_mixed_native_prelink_gate_claimed'] is False
    assert native['boot_observation_publication_owned_by_hia'] is built['boot_observation_publication_owned_by_hia'] is True
    assert native['assembly_boot_observation_publications'] is built['assembly_boot_observation_publications'] is False
    assert native['paging_activate_existing_objects_unchanged'] == 95
    activation_layer_receipt = native['preserved_activation_start_runtime_report']
    assert identity(activation_layer_receipt['path']) == activation_layer_receipt
    activation_layer = json.loads(Path(activation_layer_receipt['path']).read_bytes())
    assert activation_layer['schema'] == 'heptakernel.disk-init-activation-start-runtime-native-build.v1'
    assert activation_layer['status'] == 'COMPILED' and activation_layer['linked_object_count'] == 95
    assert activation_layer['activation_start_existing_objects_unchanged'] == 94
    assert native['object_paths'][:95] == activation_layer['object_paths']
    assert native['object_sha256'][:95] == activation_layer['object_sha256']
    assert get_prefix104['ordinary_graph_sizes'] == activation_layer['ordinary_graph_sizes'] + [1]
    assert native['compiler_identities'] == activation_layer['compiler_identities']
    assert native['toolchains'] == activation_layer['toolchains']
    assert native['activation_start_report'] == activation_layer['activation_start_report']
    assert native['paging_activate_added_object_count'] == 1 and native['paging_activate_ordinary_graphs_added'] == 0
    assert native['paging_activate_new_closed_ordinary_graph'] is native['paging_activate_mixed_native_prelink_gate_claimed'] is False
    assert native['paging_activate_original_providers_reused'] is True and native['paging_activate_original_provider_instances'] == 2
    assert native['paging_activate_owned_by_hia'] is True and native['assembly_paging_activation_state_publications'] is False
    assert native['activation_start_existing_objects_unchanged'] == 94
    stop_layer_receipt = native['preserved_stop_start_runtime_report']
    assert identity(stop_layer_receipt['path']) == stop_layer_receipt
    stop_layer = json.loads(Path(stop_layer_receipt['path']).read_bytes())
    assert stop_layer['schema'] == 'heptakernel.disk-init-stop-start-runtime-native-build.v1'
    assert stop_layer['status'] == 'COMPILED' and stop_layer['linked_object_count'] == 94
    assert stop_layer['stop_start_existing_objects_unchanged'] == 93
    assert native['object_paths'][:94] == stop_layer['object_paths']
    assert native['object_sha256'][:94] == stop_layer['object_sha256']
    assert get_prefix104['ordinary_graph_sizes'] == stop_layer['ordinary_graph_sizes'] + [1]
    assert native['stop_start_report'] == stop_layer['stop_start_report']
    assert native['activation_start_added_object_count'] == 1
    assert native['activation_start_ordinary_graphs_added'] == 0
    assert native['activation_start_new_closed_ordinary_graph'] is False
    assert native['activation_start_mixed_native_prelink_gate_claimed'] is False
    assert native['activation_start_original_providers_reused'] is True
    assert native['activation_start_original_provider_instances'] == 2
    assert native['activation_start_owned_by_hia'] is True and native['assembly_activation_state_publications'] is False
    assert native['compiler_identities'] == stop_layer['compiler_identities']
    assert native['toolchains'] == stop_layer['toolchains']
    assert native['stop_start_existing_objects_unchanged'] == 93
    progress_layer_receipt = native['preserved_boot_progress_runtime_report']
    assert identity(progress_layer_receipt['path']) == progress_layer_receipt
    progress_layer = json.loads(Path(progress_layer_receipt['path']).read_bytes())
    assert progress_layer['schema'] == 'heptakernel.disk-init-boot-progress-runtime-native-build.v1'
    assert progress_layer['status'] == 'COMPILED' and progress_layer['linked_object_count'] == 93
    assert progress_layer['boot_progress_existing_objects_unchanged'] == 92
    assert native['object_paths'][:93] == progress_layer['object_paths']
    assert native['object_sha256'][:93] == progress_layer['object_sha256']
    assert get_prefix104['ordinary_graph_sizes'] == progress_layer['ordinary_graph_sizes'] + [1]
    assert native['boot_progress_report'] == progress_layer['boot_progress_report']
    assert native['stop_start_added_object_count'] == 1
    assert native['stop_start_ordinary_graphs_added'] == 0
    assert native['stop_start_new_closed_ordinary_graph'] is False
    assert native['stop_start_mixed_native_prelink_gate_claimed'] is False
    assert native['stop_start_original_reporter_reused'] is True
    assert native['stop_start_original_reporter_instances'] == 1
    assert native['stop_start_owned_by_hia'] is True and native['assembly_stop_state_publications'] is False
    assert native['compiler_identities'] == {**progress_layer['compiler_identities'], 'bootcall':native['stop_start']['compiler']}
    assert native['toolchains'] == {**progress_layer['toolchains'], 'bootcall':native['stop_start']['compiler_qualification']}
    assert native['boot_progress_existing_objects_unchanged'] == 92
    storage_layer_receipt = native['preserved_storage_prepare_runtime_report']
    assert identity(storage_layer_receipt['path']) == storage_layer_receipt
    storage_layer = json.loads(Path(storage_layer_receipt['path']).read_bytes())
    assert storage_layer['schema'] == 'heptakernel.disk-init-storage-prepare-runtime-native-build.v1'
    assert storage_layer['status'] == 'COMPILED' and storage_layer['linked_object_count'] == 92
    assert storage_layer['storage_prepare_existing_objects_unchanged'] == 91
    assert native['object_paths'][:92] == storage_layer['object_paths']
    assert native['object_sha256'][:92] == storage_layer['object_sha256']
    assert get_prefix104['ordinary_graph_sizes'] == storage_layer['ordinary_graph_sizes'] + [1,1]
    assert native['storage_prepare_report'] == storage_layer['storage_prepare_report']
    assert native['storage_prepare_existing_objects_unchanged'] == 91
    finish_layer_receipt = native['preserved_callback_finish_runtime_report']
    assert identity(finish_layer_receipt['path']) == finish_layer_receipt
    finish_layer = json.loads(Path(finish_layer_receipt['path']).read_bytes())
    assert finish_layer['schema'] == 'heptakernel.disk-init-callback-finish-runtime-native-build.v1'
    assert finish_layer['status'] == 'COMPILED' and finish_layer['linked_object_count'] == 91
    assert finish_layer['callback_finish_existing_objects_unchanged'] == 90
    assert native['object_paths'][:91] == finish_layer['object_paths']
    assert native['object_sha256'][:91] == finish_layer['object_sha256']
    assert storage_layer['ordinary_graph_sizes'] == finish_layer['ordinary_graph_sizes'] + [1]
    assert native['callback_finish_report'] == finish_layer['callback_finish_report']
    assert native['callback_finish_existing_objects_unchanged'] == 90
    observer_layer_receipt = native['preserved_callback_observe_runtime_report']
    assert identity(observer_layer_receipt['path']) == observer_layer_receipt
    observer_layer = json.loads(Path(observer_layer_receipt['path']).read_bytes())
    assert observer_layer['linked_object_count'] == 90
    assert observer_layer['callback_observe_existing_objects_unchanged'] == 89
    assert native['object_paths'][:90] == observer_layer['object_paths']
    assert native['object_sha256'][:90] == observer_layer['object_sha256']
    assert native['callback_observe_report'] == observer_layer['callback_observe_report']
    assert native['callback_observe_existing_objects_unchanged'] == 89
    exit_layer_receipt = native['preserved_exit_publish_runtime_report']
    assert identity(exit_layer_receipt['path']) == exit_layer_receipt
    exit_layer = json.loads(Path(exit_layer_receipt['path']).read_bytes())
    assert exit_layer['linked_object_count'] == 89
    assert exit_layer['exit_publish_existing_objects_unchanged'] == 88
    assert native['object_paths'][:89] == exit_layer['object_paths']
    assert native['object_sha256'][:89] == exit_layer['object_sha256']
    assert native['exit_publish_report'] == exit_layer['exit_publish_report']
    assert native['exit_publish_existing_objects_unchanged'] == 88
    assert native['fault_publish_existing_objects_unchanged'] == 87
    fault_layer_receipt = native['preserved_fault_publish_runtime_report']
    assert identity(fault_layer_receipt['path']) == fault_layer_receipt
    fault_layer = json.loads(Path(fault_layer_receipt['path']).read_bytes())
    assert fault_layer['linked_object_count'] == 88
    assert fault_layer['fault_publish_existing_objects_unchanged'] == 87
    assert native['object_paths'][:88] == fault_layer['object_paths']
    assert native['object_sha256'][:88] == fault_layer['object_sha256']
    assert native['fault_publish_report'] == fault_layer['fault_publish_report']
    host = json.loads(_fi_output_path('build/disk-init-anon-start-host/report.json').read_bytes())
    binding = json.loads(_fi_output_path('build/disk-init-anon-start-binding/report.json').read_bytes())
    assert host['status'] == binding['status'] == 'PASS'
    paging_host = json.loads(_fi_output_path('build/disk-init-paging-start-host/report.json').read_bytes())
    paging_binding = json.loads(_fi_output_path('build/disk-init-paging-start-binding/report.json').read_bytes())
    assert paging_host['status'] == paging_binding['status'] == 'PASS'
    exit_host, exit_host_receipt = passed_report('build/disk-init-exit-publish-host/report.json')
    exit_transport, exit_transport_receipt = passed_report('build/disk-init-exit-publish-transport/report.json')
    exit_binding, exit_binding_receipt = passed_report('build/disk-init-exit-publish-binding/report.json')
    syscall_controls, syscall_controls_receipt = passed_report('build/disk-init-syscall-exit-stack-host/report.json')
    assert exit_host['schema'] == 'heptakernel.disk-init-exit-publish-host.v1'
    assert exit_transport['schema'] == 'heptakernel.disk-init-exit-publish-transport.v1'
    assert exit_binding['schema'] == 'heptakernel.disk-init-exit-publish-runtime-binding.v1'
    assert syscall_controls['schema'] == 'heptakernel.disk-init-fionbio-runtime-binding-controls.v1'
    exit_component = native['exit_publish_report']
    assert identity(exit_component['path']) == exit_component
    assert exit_host['native_report'] == exit_transport['native_report'] == exit_component
    assert exit_host['unmodified_coordinator_entries'] == 240
    assert exit_host['unmodified_normal_returns'] == 238
    assert exit_host['unmodified_fault_observation_entries'] == 2
    assert exit_host['compiled_normal_return_controls'] == 22
    assert exit_host['compiled_order_fault_controls'] == 3
    assert exit_host['compiled_variant_entries'] == 25
    assert exit_host['total_native_coordinator_calls'] == 265
    assert exit_host['guest_executions'] == 0 and exit_host['privileged_operations'] is False
    assert exit_transport['native_entries'] == exit_transport['normal_host_returns'] == 227
    assert exit_transport['ordinary_transport_calls'] == 216 and exit_transport['shape_refusal_calls'] == 11
    assert exit_transport['native_entries'] == exit_transport['ordinary_transport_calls'] + exit_transport['shape_refusal_calls']
    assert exit_binding['runtime_report'] == syscall_controls['runtime_report'] == runtime_identity
    assert exit_binding['component_report'] == exit_component
    assert exit_binding['native_object_count'] == 89 and exit_binding['preserved_predecessor_objects'] == 88
    assert exit_binding['current_native_object_count'] == 106
    assert exit_binding['rejected_controls'] == 53
    assert syscall_controls['rejection_controls'] == len(syscall_controls['controls']) == 278
    assert syscall_controls['preserved_rejection_controls'] == 80
    assert syscall_controls['preserved_pre_tls_rejection_controls'] == 93
    assert syscall_controls['tls_argument_authority_dispatch_physical_and_native_controls'] == 41
    assert syscall_controls['get_dispatch_work_guard_and_shared_graph_controls'] == 45
    assert syscall_controls['stop_argument_alignment_restore_controls'] == 13
    assert syscall_controls['actual_tls_kind'] == syscall_controls['expected_tls_kind'] == 'hia-tls-get-frame-v1'
    assert syscall_controls['expected_stop_kind'] == syscall_controls['fatal_path_kind'] == 'hia-stop-start-v1'
    assert syscall_controls['actual_exit_kind'] == 'hia-exit-publish-v1'
    assert syscall_controls['actual_callback_kind'] == syscall_controls['expected_callback_kind'] == 'hia-callback-observe-v1'
    assert syscall_controls['actual_finish_kind'] == syscall_controls['expected_finish_kind'] == 'hia-callback-finish-v1'
    assert identity(syscall_controls['proof']['path']) == syscall_controls['proof']
    syscall_proof = json.loads(Path(syscall_controls['proof']['path']).read_bytes())
    assert syscall_proof == built['syscall_exit_stack_proof'] == exit_binding['syscall_exit_stack_proof']
    assert syscall_proof['schema'] == 'heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1'
    assert syscall_proof['status'] == 'PASS'
    assert syscall_proof['actual_exit_kind'] == syscall_proof['expected_exit_kind'] == 'hia-exit-publish-v1'
    assert syscall_proof['actual_callback_kind'] == syscall_proof['expected_callback_kind'] == 'hia-callback-observe-v1'
    assert syscall_proof['actual_finish_kind'] == syscall_proof['expected_finish_kind'] == 'hia-callback-finish-v1'
    assert syscall_proof['actual_tls_kind'] == syscall_proof['expected_tls_kind'] == 'hia-tls-get-frame-v1'
    tls_stack_graph = syscall_proof['tls_graph']
    assert tls_stack_graph['kind'] == 'hia-tls-get-frame-v1' and tls_stack_graph['native_regions'] == 6
    assert tls_stack_graph['object_paths'] == native['object_paths'][97:103]
    assert tls_stack_graph['cross_object_call_count'] == len(tls_stack_graph['cross_object_calls']) == 9
    for key in ('all_six_object_roles_reachable','exact_released_analyzer_unchanged','swapgs_has_zero_synchronous_stack_debt'):
        assert tls_stack_graph[key] is True
    assert tls_stack_graph['asynchronous_safety_qualified'] is False
    assert set(tls_stack_graph['exports']) == {'native_disk_init_tls_active_gs','native_disk_init_tls_authorize','native_disk_init_tls_frame'}
    for name, row in tls_stack_graph['exports'].items():
        assert row['export_stack_bytes'] > 0
        assert row['with_one_call_return_bytes'] == row['export_stack_bytes'] + 8
        assert row['with_callback_debt_bytes'] == row['export_stack_bytes'] + 8 + 224
        assert syscall_proof['component_bounds'][name] == row['with_callback_debt_bytes']
    assert syscall_proof['required_fault_capture_kind'] == 'hia-fault-publish-v1'
    assert syscall_proof['observer_transitive_bound_bytes'] > 0
    assert syscall_proof['component_bounds']['callback_observation'] == 224 + 8 + syscall_proof['observer_transitive_bound_bytes']
    assert syscall_proof['finish_transitive_bound_bytes'] > 0
    assert syscall_proof['component_bounds']['callback_finish'] == 224 + 8 + syscall_proof['finish_transitive_bound_bytes']
    assert syscall_proof['configured_stack_bytes'] == syscall_proof['evaluated_stack_bytes'] == 262144
    assert syscall_proof['initial_stack_bytes'] == 224
    assert syscall_proof['captured_frame_bytes'] == 160 and syscall_proof['callback_entry_debt'] == 168
    assert syscall_proof['callback_local_bytes'] == 56
    assert syscall_proof['minimum_capacity_multiple'] == 3 and syscall_proof['additional_reserve_bytes'] == 4096
    assert syscall_proof['required_stack_bytes'] == 3 * syscall_proof['maximum_stack_bytes'] + 4096 <= 262144
    assert syscall_proof['all_reachable_native_calls_analyzed'] is True
    assert syscall_proof['return_addresses_included'] is True
    assert syscall_proof['raw_frame_root_preserves_parent_call_frame'] is True
    assert syscall_proof['normal_return_frame_restored'] is True
    assert syscall_proof['ordinary_user_return_stack_bound'] is True
    assert syscall_proof['ordinary_user_return_qualified'] is False
    assert syscall_proof['images'] == {key:built['executable'][key] for key in ('linked', 'image')}
    # NONBLOCK105 ADDITION BEGIN full105_proof_and_controls
    assert syscall_proof['native_regions'] == 106
    assert syscall_proof['nonblock_kind'] == 'hia-nonblock-frame-v1'
    assert syscall_proof['complete105_authenticated'] is True
    assert syscall_proof['original104_prefix_reused_without_count_relaxation'] is True
    _nb_raw_bindings = syscall_proof['complete_raw_object_binding']
    assert len(_nb_raw_bindings) == 106
    assert [row['object']['path'] for row in _nb_raw_bindings] == native['object_paths']
    assert [row['object']['sha256'] for row in _nb_raw_bindings] == native['object_sha256']
    for _nb_row in _nb_raw_bindings:
        assert identity(_nb_row['object']['path']) == _nb_row['object']
    _nb_stack_inventory = syscall_proof['fionbio_complete_inventory_binding']
    assert _nb_stack_inventory['input'] == _nb_inventory_input
    assert _nb_stack_inventory['complete_metadata'] == _nb_full_metadata
    assert _nb_stack_inventory['original_nonblock_owner'] == _nb_owner_binding
    for _nb_key in ('all106_objects_bound','all105_prefix_objects_preserved_in_order','full_section_tails_bound'):
        assert _nb_stack_inventory[_nb_key] is True
    _nb_graph = syscall_proof['nonblock_graph']
    assert _nb_graph['kind'] == 'hia-nonblock-frame-v1'
    assert (_nb_graph['native_regions'],_nb_graph['object_index'],_nb_graph['original_prefix_objects'],_nb_graph['total_native_objects']) == (1,104,104,105)
    assert _nb_graph['object'] == _nb_exec['nonblock_owner_native_text']
    assert _nb_graph['source'] == _nb_source and _nb_graph['abi'] == _nb_abi
    assert set(_nb_graph['exports']) == set(_nb_exports)
    assert {row['name']:row['register_words'] for row in _nb_graph['abi_records']} == {_nb_exports[0]:4,_nb_exports[1]:5}
    assert _nb_graph['unchanged_original_analyzer'] is True
    assert _nb_graph['additional_privileged_allowlist'] is False
    assert _nb_graph['ordinary_subgraph_admission_separately_required'] is True
    for _nb_name,_nb_bound in _nb_graph['exports'].items():
        assert _nb_bound['bytes'] > 0 and _nb_bound['return_sites'] > 0
        assert _nb_bound['bytes'] == _nb_owner['stack']['exports'][_nb_name]['export_stack_bytes']
        assert _nb_bound['with_callback_debt_bytes'] == 224+8+_nb_bound['bytes']
        assert syscall_proof['component_bounds'][_nb_name] == _nb_bound['with_callback_debt_bytes']
    assert syscall_proof['maximum_stack_bytes'] == max(syscall_proof['component_bounds'].values())
    assert syscall_proof['required_stack_bytes'] == 3*syscall_proof['maximum_stack_bytes']+4096 <= 262144
    _nb_proof_callback = syscall_proof['callback']
    assert _nb_proof_callback['nonblock_kind'] == 'hia-nonblock-frame-v1'
    assert _nb_proof_callback['nonblock_begin_call'] == _nb_symbols['nonblock_begin_call_site']
    assert _nb_proof_callback['nonblock_end_call'] == _nb_symbols['nonblock_end_call_site']
    assert (_nb_proof_callback['nonblock_status_bits'],_nb_proof_callback['provider_status_bits']) == (64,32)
    assert _nb_proof_callback['every_provider_return_reconciled_before_selection'] is True
    assert _nb_proof_callback['terminal_compare']['address'] == _nb_symbols['nonblock_end_call_return']
    assert bytes.fromhex(_nb_proof_callback['terminal_compare']['hex']) == bytes.fromhex('48 83 f8 10')
    assert _nb_proof_callback['normal_continuation'] == _nb_symbols['callback_finish_arguments_site']
    _nb_proof_physical = syscall_proof['nonblock_physical_binding']
    assert _nb_proof_physical['kind'] == 'hia-nonblock-frame-v1'
    assert _nb_proof_physical['raw'] == dict(address=_nb_symbols['syscall_top']-160,bytes=160)
    assert _nb_proof_physical['context'] == dict(address=_nb_symbols['system_context'],bytes=122880)
    assert _nb_proof_physical['sidecar'] == dict(address=_nb_symbols['nonblock_state'],offset=119040,bytes=160)
    for _nb_key in ('root_views_disjoint','raw_root_inside_original_capture','canonical_regions_preserved','sidecar_initialized_zero','exclusive_single_bsp_required'):
        assert _nb_proof_physical[_nb_key] is True
    assert _nb_proof_physical['physical_alias_outside_admitted_roots_qualified'] is False
    assert syscall_proof['checker'] == identity(_nb_root / 'tools/check_disk_init_fionbio_syscall_exit_stack.py')
    assert syscall_proof['policy'] == identity(_nb_root / 'compatibility/disk-init-syscall-exit-stack-abi.json')
    assert syscall_proof['policy']['sha256'] == '027cc223acb95110e544d9b960617b085b29e36610ae9decd82472fead8548b0'
    assert syscall_proof['source_inputs']['tools/check_disk_init_syscall_exit_stack.py'] == identity(_nb_root / 'tools/check_disk_init_syscall_exit_stack.py')
    assert syscall_proof['source_inputs']['tools/check_disk_init_syscall_exit_stack.py']['sha256'] == 'ca9621b993ee545f678f393730ef50bdd81afdf9c466c2dee6659e8002d8f199'
    assert syscall_proof['nonblock_policy'] == identity(_nb_root / 'compatibility/disk-init-nonblock-syscall-exit-stack-abi.json')
    assert json.loads(Path(syscall_proof['nonblock_policy']['path']).read_bytes()) == _nb_runtime.syscall_exit_stack.EXPECTED_NONBLOCK_POLICY
    for _nb_key in ('runtime_qualified','ordinary_user_return_qualified','irq_or_nested_entry_qualified','fred_or_shadow_stack_qualified'):
        assert syscall_proof[_nb_key] is False
    assert syscall_proof['guest_executions'] == syscall_proof['privileged_host_executions'] == syscall_proof['changed_image_executions'] == 0
    assert syscall_proof['full_linux_acceptance'] == 'HOLD'
    assert syscall_controls['preserved_full_TLS_GET_rejection_controls'] == 179
    assert syscall_controls['nonblock_binding_and_graph_controls'] == 44
    assert (syscall_controls['native_object_count'],syscall_controls['native_call_count'],syscall_controls['native_export_count']) == (106,44,34)
    assert len({row['name'] for row in syscall_controls['controls']}) == 278
    assert all(row['status']=='REJECT' and row['changed_images_executed']==0 for row in syscall_controls['controls'])
    assert Counter(row['stage'] for row in syscall_controls['controls'] if row['stage'].startswith('nonblock_')) == {
        'nonblock_callback':21,'nonblock_physical':6,'nonblock_inventory':7,'nonblock_policy':5,'nonblock_graph':5}
    assert syscall_controls['runtime_qualified'] is False and syscall_controls['guest_executions'] == 0
    assert syscall_controls['full_linux_acceptance'] == 'HOLD'
    for _nb_key in ('original_runtime_verified','original_images_and_objects_unchanged','all_inputs_reread',
            'actual_entry_debt_and_architectural_transport_controls',
            'meaningful_native_capacity_alignment_recursion_and_indirect_controls',
            'copied_native_mutations_have_no_runtime_admission_credit'):
        assert syscall_controls[_nb_key] is True
    _fi_binding_readback = _fi_support.verify_syscall_controls(syscall_controls,built,_nb_root)
    # NONBLOCK105 ADDITION END full105_proof_and_controls
    progress_host, progress_host_receipt = passed_report('build/disk-init-boot-progress-host/report.json')
    progress_binding, progress_binding_receipt = passed_report('build/disk-init-boot-progress-binding/report.json')
    assert progress_host['schema'] == 'heptakernel.disk-init-boot-progress-host.v1'
    assert progress_binding['schema'] == 'heptakernel.disk-init-boot-progress-runtime-binding.v1'
    progress_component = native['boot_progress_report']
    assert identity(progress_component['path']) == progress_component
    assert progress_host['native_report'] == progress_binding['component_report'] == progress_component
    assert progress_host['original_campaign_calls'] == 1167
    assert progress_host['original_control_witness_calls'] == 36
    assert progress_host['unmodified_coordinator_calls'] == 1203
    assert progress_host['unmodified_admitted_event_returns'] == 1155
    assert progress_host['unmodified_refusals'] == 48
    assert progress_host['unmodified_shape_refusals'] == 22 and progress_host['unmodified_event_refusals'] == 26
    assert progress_host['original_event14_returns'] == 284
    assert progress_host['compiled_source_variants'] == progress_host['compiled_normal_return_calls'] == 36
    assert progress_host['total_native_coordinator_calls'] == 1239
    assert progress_host['attempted_original_calls'] == progress_host['actual_original_calls'] == 1203
    assert progress_host['attempted_compiled_control_calls'] == progress_host['actual_compiled_control_calls'] == 36
    assert len(progress_host['cases']) == 1203 and len(progress_host['compiled_controls']) == 36
    assert progress_host['protected_original_calls'] == 47
    assert progress_host['compiled_early_read_fault_entries'] == progress_host['deliberate_memory_faults'] == 1
    assert progress_host['protected_high_word_length_refusals'] == 4
    assert progress_host['protected_unknown_event_refusals'] == 23
    assert progress_host['invalid_memory_probes'] == progress_host['instrumented_inaccessible_entries'] == 48
    assert progress_host['total_native_function_entries'] == 1287
    assert progress_host['total_native_function_entries'] == progress_host['total_native_coordinator_calls'] + progress_host['protected_original_calls'] + progress_host['compiled_early_read_fault_entries']
    assert progress_host['repeated_same_allocation_calls'] == 24
    assert progress_host['preserved_runtime_bytes_by_event'] == {'2':504,'4':496,'11':496,'14':504}
    assert progress_host['logical_root_bytes_per_admitted_call'] == 512
    assert progress_host['guard_bytes_per_call'] == 128
    assert progress_host['actual_device_io_calls'] == progress_host['guest_executions'] == 0
    assert progress_host['privileged_host_executions'] == progress_host['provider_calls'] == 0
    assert progress_host['machine_code_mutations'] == progress_host['terminal_executions'] == 0
    assert progress_host['full_u64_event_and_selected_counter_observed'] is True
    assert progress_host['both_selected_counter_wraps_observed'] is True
    assert progress_host['event14_is_ordinary_return_one'] is True
    assert progress_host['architectural_user_return'] is False
    assert progress_host['shape_gate_exact_source_bound'] is True
    assert progress_host['all_sources_tools_objects_loaded_text_and_saved_roots_reread'] is True
    assert progress_host['runtime_qualified'] is progress_host['physical_provenance_qualified'] is False
    assert progress_host['boot_stack_qualified'] is False
    assert progress_host['intermediate_publication_order_observed'] is False
    assert progress_host['field_updates_are_atomic'] is False
    progress_replay = progress_host['independent_trace_readback']
    assert progress_replay['original_campaign_calls'] == 1167
    assert progress_replay['original_control_witness_calls'] == progress_replay['compiled_control_calls'] == 36
    assert progress_replay['normal_return_calls'] == 1239
    assert progress_replay['original_refusal_calls'] == 48
    assert progress_replay['repeated_same_allocation_calls'] == 24
    assert progress_replay['complete_owned_payload_bytes_replayed'] == 634408
    assert progress_replay['complete_guard_bytes_replayed'] == 158592
    assert progress_replay['exact_seeded_inventory_replayed'] is True
    assert progress_replay['complete_attempt_and_return_journal_replayed'] is True
    assert progress_replay['native_calls_added'] == 0
    for key in ('seed', 'case_inventory', 'trace', 'attempts', 'artifact_manifest'):
        assert identity(progress_host[key]['path']) == progress_host[key]
    progress_artifacts = json.loads(Path(progress_host['artifact_manifest']['path']).read_bytes())
    progress_output = Path(progress_host_receipt['path']).parent
    assert all(identity(progress_output / name) == row for name, row in progress_artifacts.items())
    progress_protected = progress_host['protected_shapes']
    assert progress_protected['original_calls'] == 47 and progress_protected['compiled_fault_entries'] == 1
    assert progress_protected['high_word_length_refusals'] == 4 and progress_protected['unknown_event_refusals'] == 23
    assert progress_protected['ordinary_mutbuf_entries'] is False
    assert progress_protected['full_declared_virtual_extents_reserved'] is True
    assert progress_protected['protection_catches_payload_reads_and_writes'] is True
    for key in ('original_report', 'original_attempts', 'compiled_early_read_control'):
        assert identity(progress_protected[key]['path']) == progress_protected[key]
    progress_protected_report = json.loads(Path(progress_protected['original_report']['path']).read_bytes())
    assert progress_protected_report['status'] == 'PASS'
    assert progress_protected_report['native_calls'] == len(progress_protected_report['calls']) == 47
    assert progress_protected_report['ordinary_mutbuf_entry'] is False
    assert progress_protected_report['payload_reads_and_writes_excluded_by_protection'] is True
    assert progress_protected_report['library'] == identity(native['boot_progress']['graph']['linked']['path'])
    progress_early_read = json.loads(Path(progress_protected['compiled_early_read_control']['path']).read_bytes())
    assert progress_early_read['status'] == 'FAULT_OBSERVED'
    assert progress_early_read['native_calls'] == 1 and progress_early_read['normal_returns'] == 0
    assert progress_early_read['signal'] in (7,11) and progress_early_read['machine_code_mutations'] == 0
    assert identity(progress_early_read['attempts']['path']) == progress_early_read['attempts']
    assert identity(progress_early_read['library']['path']) == progress_early_read['library']
    assert progress_binding['runtime_report'] == runtime_identity
    assert progress_binding['native_object_count'] == 93 and progress_binding['preserved_predecessor_objects'] == 92
    assert progress_binding['current_native_object_count'] == 106
    assert progress_binding['rejected_controls'] == len(progress_binding['controls']) == 136
    assert all(row['status'] == 'REJECT' for row in progress_binding['controls'])
    assert progress_binding['native_executions'] == progress_binding['guest_executions'] == 0
    assert progress_binding['runtime_qualified'] is False
    assert progress_binding['architectural_entry_return_executed'] is False
    assert progress_binding['transport'] == built['native_boot_progress_binding']
    assert progress_binding['transport']['root_bytes'] == [512]
    assert progress_binding['transport']['machine_argument_words'] == 3
    assert progress_binding['transport']['status_bits'] == 64
    assert progress_binding['transport']['events'] == [2,4,11,14]
    assert progress_binding['transport']['call_sites'] == 4
    assert progress_binding['transport']['original_provider_arguments_reloaded'] is True
    assert progress_binding['transport']['unexpected_entry_return_diagnostic'] == 1
    assert progress_binding['transport']['assembly_phase_or_stage_counter_publications'] is False
    assert progress_binding['physical'] == built['physical_binding']['native_boot_progress_containment']
    assert progress_binding['physical']['root_bytes'] == [512]
    assert progress_binding['physical']['runtime_address'] == built['physical_binding']['symbols']['exec_fetch_context']
    assert progress_binding['physical']['all_four_active_stacks_excluded'] is True
    assert progress_binding['physical']['new_resident_roots'] == 0
    assert progress_binding['native_progress_source'] == native['boot_progress']['binding']['source']
    assert progress_binding['original_provider_objects_unchanged'] is True
    assert progress_binding['all_provider_arguments_reloaded'] is True
    assert progress_binding['unexpected_entry_return_status_not_overwritten'] is True
    assert progress_binding['copied_image_instruction_controls_bypass_image_receipt'] is True
    assert progress_binding['actual_boot_progress_call_sites'] == 4
    assert progress_binding['actual_all_native_call_sites'] == 44
    progress_stack = built['boot_stack_proof']
    assert progress_stack['status'] == 'PASS' and progress_stack['candidate_only'] is False
    assert progress_stack['native_regions'] == 106
    assert progress_stack['configured_stack_bytes'] == progress_stack['evaluated_stack_bytes'] == 65536
    assert progress_stack['minimum_capacity_multiple'] == 3 and progress_stack['additional_reserve_bytes'] == 4096
    assert progress_stack['required_stack_bytes'] == 3 * progress_stack['maximum_stack_bytes'] + 4096 <= 65536
    assert progress_binding['boot_stack'] == {key:progress_stack[key] for key in (
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
        'minimum_capacity_multiple','additional_reserve_bytes','native_regions')}
    assert progress_host['standalone_stack_receipt'] == native['boot_progress']['stack']
    assert progress_binding['boot_progress_export_stack_bytes'] == native['boot_progress']['stack']['export_stack_bytes']
    assert set(progress_binding['boot_progress_call_stack_bytes']) == {'memory','snapshot','enter','return'}
    assert all(value >= progress_binding['boot_progress_export_stack_bytes'] + 8 for value in progress_binding['boot_progress_call_stack_bytes'].values())
    storage_host, storage_host_receipt = passed_report('build/disk-init-storage-prepare-host/report.json')
    storage_binding, storage_binding_receipt = passed_report('build/disk-init-storage-prepare-binding/report.json')
    assert storage_host['schema'] == 'heptakernel.disk-init-storage-prepare-host.v1'
    assert storage_binding['schema'] == 'heptakernel.disk-init-storage-prepare-runtime-binding.v1'
    storage_component = native['storage_prepare_report']
    assert identity(storage_component['path']) == storage_component
    assert storage_host['native_report'] == storage_binding['component_report'] == storage_component
    assert storage_host['original_campaign_calls'] == 800
    assert storage_host['original_control_witness_calls'] == 32
    assert storage_host['unmodified_coordinator_calls'] == 832
    assert storage_host['unmodified_admitted_shape_returns'] == 815
    assert storage_host['unmodified_shape_refusals'] == 17
    assert storage_host['compiled_source_variants'] == storage_host['compiled_normal_return_calls'] == 32
    assert storage_host['total_native_coordinator_calls'] == 864
    assert storage_host['attempted_original_calls'] == storage_host['actual_original_calls'] == 832
    assert storage_host['attempted_compiled_control_calls'] == storage_host['actual_compiled_control_calls'] == 32
    assert len(storage_host['cases']) == 832 and len(storage_host['compiled_controls']) == 32
    assert storage_host['protected_original_calls'] == 16
    assert storage_host['compiled_early_read_fault_entries'] == storage_host['deliberate_memory_faults'] == 1
    assert storage_host['protected_high_word_length_refusals'] == 3
    assert storage_host['invalid_memory_probes'] == storage_host['instrumented_inaccessible_shape_entries'] == 17
    assert storage_host['total_native_function_entries'] == 881
    assert storage_host['total_native_function_entries'] == storage_host['total_native_coordinator_calls'] + storage_host['protected_original_calls'] + storage_host['compiled_early_read_fault_entries']
    assert storage_host['repeated_same_allocation_calls'] == 16
    assert storage_host['complete_context_bytes_cleared'] == 256
    assert storage_host['runtime_bytes_preserved'] == 488
    assert storage_host['logical_root_bytes_per_admitted_call'] == 768
    assert storage_host['guard_bytes_per_call'] == 256
    assert storage_host['actual_device_io_calls'] == storage_host['guest_executions'] == 0
    assert storage_host['privileged_host_executions'] == storage_host['provider_calls'] == 0
    assert storage_host['machine_code_mutations'] == 0
    assert storage_host['full_u64_snapshot_count_preserved'] is True
    assert storage_host['snapshot_counter_wrap_observed'] is True
    assert storage_host['shape_gate_exact_source_bound'] is True
    assert storage_host['all_sources_tools_objects_loaded_text_and_saved_roots_reread'] is True
    assert storage_host['runtime_qualified'] is storage_host['physical_provenance_qualified'] is False
    assert storage_host['boot_stack_qualified'] is False
    assert storage_host['intermediate_publication_order_observed'] is False
    assert storage_host['field_updates_are_atomic'] is False
    storage_replay = storage_host['independent_trace_readback']
    assert storage_replay['original_campaign_calls'] == 800
    assert storage_replay['original_control_witness_calls'] == storage_replay['compiled_control_calls'] == 32
    assert storage_replay['normal_return_calls'] == 864
    assert storage_replay['original_shape_refusal_calls'] == 17
    assert storage_replay['repeated_same_allocation_calls'] == 16
    assert storage_replay['complete_owned_payload_bytes_replayed'] == 663580
    assert storage_replay['complete_guard_bytes_replayed'] == 221184
    assert storage_replay['exact_seeded_inventory_replayed'] is True
    assert storage_replay['complete_attempt_and_return_journal_replayed'] is True
    assert storage_replay['native_calls_added'] == 0
    for key in ('seed', 'case_inventory', 'trace', 'attempts', 'artifact_manifest'):
        assert identity(storage_host[key]['path']) == storage_host[key]
    storage_artifacts = json.loads(Path(storage_host['artifact_manifest']['path']).read_bytes())
    storage_output = Path(storage_host_receipt['path']).parent
    assert all(identity(storage_output / name) == row for name, row in storage_artifacts.items())
    storage_protected = storage_host['protected_shapes']
    assert storage_protected['original_calls'] == 16 and storage_protected['compiled_fault_entries'] == 1
    assert storage_protected['high_word_length_refusals'] == 3
    assert storage_protected['ordinary_mutbuf_entries'] is False
    assert storage_protected['full_declared_virtual_extents_reserved'] is True
    assert storage_protected['protection_catches_payload_reads_and_writes'] is True
    for key in ('original_report', 'original_attempts', 'compiled_early_read_control'):
        assert identity(storage_protected[key]['path']) == storage_protected[key]
    storage_protected_report = json.loads(Path(storage_protected['original_report']['path']).read_bytes())
    assert storage_protected_report['status'] == 'PASS'
    assert storage_protected_report['native_calls'] == len(storage_protected_report['calls']) == 16
    assert storage_protected_report['ordinary_mutbuf_entry'] is False
    assert storage_protected_report['payload_reads_and_writes_excluded_by_protection'] is True
    assert storage_protected_report['library'] == identity(native['storage_prepare']['graph']['linked']['path'])
    storage_early_read = json.loads(Path(storage_protected['compiled_early_read_control']['path']).read_bytes())
    assert storage_early_read['status'] == 'FAULT_OBSERVED'
    assert storage_early_read['native_calls'] == 1 and storage_early_read['normal_returns'] == 0
    assert storage_early_read['signal'] == 11 and storage_early_read['machine_code_mutations'] == 0
    assert identity(storage_early_read['attempts']['path']) == storage_early_read['attempts']
    assert identity(storage_early_read['library']['path']) == storage_early_read['library']
    assert storage_binding['runtime_report'] == runtime_identity
    assert storage_binding['native_object_count'] == 92 and storage_binding['preserved_predecessor_objects'] == 91
    assert storage_binding['current_native_object_count'] == 106
    assert storage_binding['rejected_controls'] == len(storage_binding['controls']) == 88
    assert all(row['status'] == 'REJECT' for row in storage_binding['controls'])
    assert storage_binding['native_executions'] == storage_binding['guest_executions'] == 0
    assert storage_binding['runtime_qualified'] is False
    assert storage_binding['transport'] == built['native_storage_prepare_binding']
    assert storage_binding['transport']['root_bytes'] == [256, 512]
    assert storage_binding['transport']['machine_argument_words'] == 4
    assert storage_binding['transport']['status_bits'] == 64
    assert storage_binding['transport']['snapshot_arguments_preserved'] is True
    assert storage_binding['transport']['device_clear_and_runtime_publication_owned_by_hia'] is True
    assert storage_binding['transport']['assembly_device_context_clear'] is False
    assert storage_binding['transport']['assembly_storage_phase_counter_publications'] is False
    assert storage_binding['physical'] == built['physical_binding']['native_storage_prepare_containment']
    assert storage_binding['physical']['device_context_address'] == 0x5f0000
    assert storage_binding['physical']['device_context_bytes'] == 256
    assert storage_binding['physical']['device_reservation'] == [0x5ef000, 0x5f1000]
    assert storage_binding['physical']['roots_pairwise_disjoint'] is True
    assert storage_binding['physical']['all_four_active_stacks_excluded'] is True
    assert storage_binding['physical']['kernel_image_excluded'] is True
    assert storage_binding['physical']['new_resident_roots'] == 0
    assert storage_binding['native_storage_source'] == native['storage_prepare']['binding']['source']
    assert storage_binding['original_provider_objects_unchanged'] is True
    assert storage_binding['original_admission_and_pic_guards_bound'] is True
    assert storage_binding['original_snapshot_arguments_bound'] is True
    assert storage_binding['copied_image_instruction_controls_bypass_image_receipt'] is True
    storage_stack = built['boot_stack_proof']
    assert storage_stack['status'] == 'PASS' and storage_stack['candidate_only'] is False
    assert storage_stack['native_regions'] == 106
    assert storage_stack['configured_stack_bytes'] == storage_stack['evaluated_stack_bytes'] == 65536
    assert storage_stack['minimum_capacity_multiple'] == 3 and storage_stack['additional_reserve_bytes'] == 4096
    assert storage_stack['required_stack_bytes'] == 3 * storage_stack['maximum_stack_bytes'] + 4096 <= 65536
    assert storage_binding['boot_stack'] == {key:storage_stack[key] for key in (
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
        'minimum_capacity_multiple','additional_reserve_bytes','native_regions')}
    assert storage_host['standalone_stack_receipt'] == native['storage_prepare']['stack']
    assert storage_binding['storage_export_stack_bytes'] == native['storage_prepare']['stack']['export_stack_bytes']
    assert storage_binding['storage_call_stack_bytes'] >= storage_binding['storage_export_stack_bytes'] + 8
    finish_host, finish_host_receipt = passed_report('build/disk-init-callback-finish-host/report.json')
    finish_binding, finish_binding_receipt = passed_report('build/disk-init-callback-finish-binding/report.json')
    assert finish_host['schema'] == 'heptakernel.disk-init-callback-finish-host.v1'
    assert finish_binding['schema'] == 'heptakernel.disk-init-callback-finish-runtime-binding.v1'
    finish_component = native['callback_finish_report']
    assert identity(finish_component['path']) == finish_component
    assert finish_host['native_report'] == finish_binding['component_report'] == finish_component
    assert finish_host['original_campaign_calls'] == 1184
    assert finish_host['original_control_witness_calls'] == 32
    assert finish_host['unmodified_coordinator_calls'] == 1216
    assert finish_host['unmodified_admitted_shape_returns'] == 1199
    assert finish_host['unmodified_shape_refusals'] == 17
    assert finish_host['compiled_source_variants'] == finish_host['compiled_normal_return_calls'] == 32
    assert finish_host['total_native_coordinator_calls'] == 1248
    assert finish_host['attempted_original_calls'] == finish_host['actual_original_calls'] == 1216
    assert finish_host['attempted_compiled_control_calls'] == finish_host['actual_compiled_control_calls'] == 32
    assert len(finish_host['cases']) == 1216 and len(finish_host['compiled_controls']) == 32
    assert finish_host['repeated_same_allocation_calls'] == 16
    assert finish_host['complete_frame_bytes_preserved'] == 160
    assert finish_host['runtime_bytes_preserved'] == 480
    assert finish_host['logical_root_bytes_per_admitted_call'] == 672
    assert finish_host['guard_bytes_per_call'] == 256
    assert finish_host['actual_syscall_returns'] == finish_host['guest_executions'] == 0
    assert finish_host['privileged_host_executions'] == finish_host['provider_calls'] == 0
    assert finish_host['deliberate_memory_faults'] == finish_host['invalid_memory_probes'] == 0
    assert finish_host['machine_code_mutations'] == 0
    assert finish_host['frame_scalar_compared_as_full_u64'] is True
    assert finish_host['full_syscall_result_bits_preserved'] is True
    assert finish_host['completed_return_counter_wrap_observed'] is True
    assert finish_host['component_status_is_not_architectural_return_pointer'] is True
    assert finish_host['all_sources_tools_objects_loaded_text_and_saved_roots_reread'] is True
    assert finish_host['runtime_qualified'] is finish_host['architectural_return_qualified'] is False
    finish_replay = finish_host['independent_trace_readback']
    assert finish_replay['original_campaign_calls'] == 1184
    assert finish_replay['original_control_witness_calls'] == finish_replay['compiled_control_calls'] == 32
    assert finish_replay['normal_return_calls'] == 1248
    assert finish_replay['original_shape_refusal_calls'] == 17
    assert finish_replay['repeated_same_allocation_calls'] == 16
    assert finish_replay['exact_seeded_inventory_replayed'] is True
    assert finish_replay['complete_attempt_and_return_journal_replayed'] is True
    assert finish_replay['native_calls_added'] == 0
    for key in ('seed', 'case_inventory', 'trace', 'attempts', 'artifact_manifest'):
        assert identity(finish_host[key]['path']) == finish_host[key]
    finish_artifacts = json.loads(Path(finish_host['artifact_manifest']['path']).read_bytes())
    finish_output = Path(finish_host_receipt['path']).parent
    assert all(identity(finish_output / name) == row for name, row in finish_artifacts.items())
    assert finish_binding['runtime_report'] == runtime_identity
    assert finish_binding['native_object_count'] == 91
    assert finish_binding['preserved_predecessor_objects'] == 90
    assert finish_binding['rejected_controls'] == len(finish_binding['controls']) == 56
    assert all(row['status'] == 'REJECT' for row in finish_binding['controls'])
    assert finish_binding['native_executions'] == finish_binding['guest_executions'] == 0
    assert finish_binding['runtime_qualified'] is False
    assert finish_binding['transport'] == built['native_callback_finish_binding']
    assert finish_binding['physical'] == built['physical_binding']['native_callback_finish_containment']
    assert finish_binding['physical']['captured_frame_address'] == built['physical_binding']['symbols']['syscall_top'] - 160
    assert finish_binding['physical']['callback_rsp'] == built['physical_binding']['symbols']['syscall_top'] - 224
    assert finish_binding['physical']['frame_above_callback_saved_registers'] is True
    assert finish_binding['physical']['runtime_disjoint_from_all_four_stacks'] is True
    assert finish_binding['native_completion_source'] == native['callback_finish']['binding']['source']
    assert finish_binding['original_provider_objects_unchanged'] is True
    assert finish_binding['syscall_stack'] == {key:syscall_proof[key] for key in (
        'initial_stack_bytes','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')}
    observer_host, observer_host_receipt = passed_report('build/disk-init-callback-observe-host/report.json')
    observer_transport, observer_transport_receipt = passed_report('build/disk-init-callback-observe-transport/report.json')
    observer_binding, observer_binding_receipt = passed_report('build/disk-init-callback-observe-binding/report.json')
    assert observer_host['schema'] == 'heptakernel.disk-init-callback-observe-host.v1'
    assert observer_transport['schema'] == 'heptakernel.disk-init-callback-observe-transport.v1'
    assert observer_binding['schema'] == 'heptakernel.disk-init-callback-observe-runtime-binding.v1'
    observer_component = native['callback_observe_report']
    assert identity(observer_component['path']) == observer_component
    assert observer_host['native_report'] == observer_transport['native_report'] == observer_component
    assert observer_host['unmodified_coordinator_entries'] == 1330
    assert observer_host['unmodified_normal_returns'] == 1326
    assert observer_host['unmodified_fault_observation_entries'] == 4
    assert observer_host['compiled_normal_return_entries'] == 36
    assert observer_host['compiled_order_fault_entries'] == 4
    assert observer_host['compiled_variant_entries'] == 40
    assert observer_host['total_native_coordinator_entries'] == 1370
    assert observer_host['total_normal_returns'] == 1362 and observer_host['total_deliberate_host_faults'] == 8
    assert observer_host['guest_executions'] == observer_host['privileged_host_executions'] == 0
    assert observer_transport['native_entries'] == observer_transport['normal_host_returns'] == 96
    assert observer_transport['privileged_calls'] == observer_transport['frame_bridge_calls'] == observer_transport['guest_executions'] == 0
    assert observer_transport['production_callback_prefix_copied_verbatim'] is True
    assert observer_transport['expected_rsp_derived_before_callback_call'] is True
    assert observer_binding['runtime_report'] == runtime_identity
    assert observer_binding['native_object_count'] == 90
    assert observer_binding['current_native_object_count'] == 106
    assert observer_binding['preserved_predecessor_objects'] == 89
    assert observer_binding['rejected_controls'] == len(observer_binding['controls']) == 44
    assert observer_binding['native_executions'] == observer_binding['guest_executions'] == 0
    assert observer_binding['transport'] == built['native_callback_observe_binding']
    assert observer_binding['physical'] == built['physical_binding']['native_callback_observe_containment']
    assert observer_binding['physical']['all_four_active_stacks_excluded'] is True
    assert observer_binding['physical']['new_resident_roots'] == 0
    assert observer_binding['native_observer_source'] == native['callback_observe']['binding']['source']
    assert observer_binding['original_provider_objects_unchanged'] is True
    assert observer_binding['syscall_stack'] == {key:syscall_proof[key] for key in (
        'initial_stack_bytes','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')}
    assert syscall_proof['callback']['observer_scalar_frame'] == built['physical_binding']['symbols']['syscall_top'] - 160
    assert syscall_proof['callback']['observer_scalar_rsp'] == built['physical_binding']['symbols']['syscall_top'] - 224
    fault_host, fault_host_receipt = passed_report('build/disk-init-fault-publish-host/report.json')
    fault_transport, fault_transport_receipt = passed_report('build/disk-init-fault-publish-transport/report.json')
    fault_binding, fault_binding_receipt = passed_report('build/disk-init-fault-publish-binding/report.json')
    fault_stack_controls, fault_stack_controls_receipt = passed_report('build/disk-init-fault-stack-host/report.json')
    assert fault_host['native_report'] == native['fault_publish_report']
    assert fault_host['unmodified_coordinator_calls'] == 446
    assert fault_host['compiled_normal_return_calls'] == 32
    assert fault_host['total_native_coordinator_calls'] == 478
    assert fault_stack_controls['schema'] == 'heptakernel.disk-init-fault-stack-controls.v2'
    assert fault_stack_controls['capture_path_kind'] == 'hia-fault-publish-v1'
    assert fault_stack_controls['rejection_controls'] == len(fault_stack_controls['controls']) == 53
    assert fault_stack_controls['preserved_rejection_controls'] == 40
    assert fault_stack_controls['stop_argument_alignment_restore_controls'] == 13
    assert fault_stack_controls['expected_stop_kind'] == fault_stack_controls['fatal_path_kind'] == 'hia-stop-start-v1'
    assert fault_binding['native_object_count'] == 88
    assert fault_binding['current_native_object_count'] == 106
    assert fault_binding['preserved_predecessor_objects'] == 87
    assert fault_binding['runtime_report'] == runtime_identity
    assert fault_binding['component_report'] == fault_layer['fault_publish_report']
    assert native['paging_start_existing_objects_unchanged'] == 86
    stack = built['boot_stack_proof']
    fault_stack = built['fault_stack_proof']
    assert fault_stack['schema'] == 'heptakernel.disk-init-fault-stack-proof.v2'
    assert fault_stack['status'] == 'PASS'
    assert fault_stack['capture_path_kind'] == 'hia-fault-publish-v1'
    bootcall_bootstrap, bootcall_bootstrap_receipt = passed_report('build/ext2-syscall-bootcall-compiler/report.json')
    assert bootcall_bootstrap['schema'] == 'heptakernel.hia-bootcall-bootstrap.v1'
    assert bootcall_bootstrap['released'] is True
    assert bootcall_bootstrap['source_and_producers_reread_unchanged'] is True
    assert bootcall_bootstrap['old_profile_locks_unchanged'] is True
    assert bootcall_bootstrap['ordinary_native_gate_unchanged'] is True
    assert bootcall_bootstrap['new_external_seed'] is False and bootcall_bootstrap['python_machine_codegen'] is False
    assert bootcall_bootstrap['unified_mixed_gate_qualified'] is False and bootcall_bootstrap['guest_executions'] == 0
    bootcall_compiler = identity('build/ext2-syscall-bootcall-compiler/compiler-rebuilt-2')
    bootcall_lock = identity('compatibility/hia-bootcall/toolchain-lock.json')
    assert bootcall_compiler == native['compiler_identities']['bootcall'] == native['stop_start']['compiler']
    assert bootcall_compiler['sha256'] == bootcall_bootstrap['compiler_sha256'] == native['toolchains']['bootcall']['compiler_sha256']
    assert native['toolchains']['bootcall']['report_sha256'] == bootcall_bootstrap_receipt['sha256']
    assert native['toolchains']['bootcall']['lock_sha256'] == bootcall_lock['sha256']
    assert native['toolchains']['bootcall']['metadata_section'] == '.hia.babi'
    assert native['toolchains']['bootcall']['metadata_magic'] == 'HIABCW01'
    assert native['toolchains']['bootcall']['metadata_contract'] == 6
    stop_host, stop_host_receipt = passed_report('build/disk-init-stop-start-host/report.json')
    stop_binding, stop_binding_receipt = passed_report('build/disk-init-stop-start-binding/report.json')
    assert stop_host['schema'] == 'heptakernel.disk-init-stop-start-host.v1'
    assert stop_binding['schema'] == 'heptakernel.disk-init-stop-start-runtime-binding.v1'
    stop_component = native['stop_start_report']
    assert identity(stop_component['path']) == stop_component
    assert json.loads(Path(stop_component['path']).read_bytes()) == native['stop_start']
    assert stop_host['native_report'] == stop_binding['component_report'] == stop_component
    assert stop_host['actual_coordinator_calls'] == 3418
    assert stop_host['guarded_original_calls'] == stop_host['attempted_guarded_calls'] == len(stop_host['cases']) == 3405
    assert stop_host['protected_bad_shape_calls'] == 13
    assert stop_host['primary_matrix_cases'] == 3360 and stop_host['boundary_replays'] == 32
    assert stop_host['successful_shape_calls'] == stop_host['controlled_terminal_calls'] == 3392
    assert stop_host['guarded_shape_refusals'] == 13
    assert stop_host['compiled_normal_return_controls'] == stop_host['compiled_control_calls'] == stop_host['attempted_control_calls'] == len(stop_host['compiled_controls']) == 41
    assert all(row['detected'] and row['normal_return'] and row['guards_unchanged'] for row in stop_host['compiled_controls'])
    assert stop_host['total_native_coordinator_calls'] == 3459
    assert stop_host['total_native_coordinator_calls'] == stop_host['actual_coordinator_calls'] + stop_host['compiled_normal_return_controls']
    assert stop_host['complete_root_bytes_per_guarded_call'] == 528 and stop_host['guard_bytes_per_guarded_call'] == 128
    assert stop_host['complete_root_bytes_compared'] == 528 * 3405 and stop_host['guard_bytes_compared'] == 128 * 3405
    assert stop_host['runtime_preserved_bytes_per_call'] == 496 and stop_host['runtime_preserved_bytes_compared'] == 496 * 3405
    assert stop_host['complete_import_root_bytes_compared'] == 528 * 3392
    assert stop_host['phase_preserved_all_guarded_calls'] is True
    assert stop_host['accepted_calls_keep_original_fatal_status'] is True
    assert stop_host['preimport_fatal_stopped_count_and_old_report_status_observed'] is True
    assert stop_host['intra_preimport_store_order_independently_observed'] is False
    assert stop_host['actual_privileged_terminal_calls'] == stop_host['guest_executions'] == stop_host['host_halting_executions'] == 0
    assert stop_host['runtime_qualified'] is stop_host['physical_authority_qualified'] is False
    assert stop_host['interrupt_state_qualified'] is stop_host['boot_stack_qualified'] is stop_host['fault_stack_qualified'] is False
    assert stop_host['full_runtime_binding_and_stack_qualification_pending'] is True
    assert stop_host['ordinary_native_prelink'] is False
    assert stop_host['original_terminal_objects_absent_from_host_images'] is True
    assert stop_host['compiled_controls_not_added_to_production_call_count'] is True
    assert stop_host['all_sources_tools_objects_loaded_text_and_saved_roots_reread'] is True
    assert stop_host['controlled_import_kind'] == 'host-only full-root C observation; original stop-report body absent'
    stop_replay = stop_host['independent_trace_readback']
    assert stop_replay['guarded_original_calls'] == 3405 and stop_replay['guarded_shape_refusals'] == 13
    assert stop_replay['boundary_replays'] == 32 and stop_replay['compiled_control_calls'] == 41
    assert stop_replay['controlled_terminal_calls'] == 3392
    assert stop_replay['compiled_control_terminal_calls'] == stop_host['compiled_control_terminal_calls'] == sum(row['controlled_terminal_calls'] for row in stop_host['compiled_controls'])
    assert stop_replay['exact_seeded_inventory_replayed'] is True
    assert stop_replay['all_final_roots_guards_and_import_roots_replayed'] is True
    assert stop_replay['native_calls_added'] == 0
    for key in ('seed','case_inventory','trace','attempts','protected_trace','protected_attempts'):
        assert identity(stop_host[key]['path']) == stop_host[key]
    stop_protected = json.loads(Path(stop_host['protected_trace']['path']).read_bytes())
    assert stop_protected == stop_host['protected_shapes']
    assert stop_protected['status'] == 'PASS' and stop_protected['native_calls'] == len(stop_protected['cases']) == 13
    assert all(row['result'] == (1 << 64) - 22 and row['observations'] == [0] * 4 for row in stop_protected['cases'])
    assert stop_binding['runtime_report'] == runtime_identity
    assert stop_binding['native_object_count'] == 94 and stop_binding['preserved_predecessor_objects'] == 93
    assert stop_binding['current_native_object_count'] == 106
    assert stop_binding['preserved94_native_call_sites'] == 31
    assert stop_binding['rejected_controls'] == len(stop_binding['controls']) == 96
    assert all(row['status'] == 'REJECT' for row in stop_binding['controls'])
    assert stop_binding['native_executions'] == stop_binding['guest_executions'] == stop_binding['privileged_host_executions'] == 0
    assert stop_binding['privileged_terminal_executions'] == stop_binding['changed_images_executed'] == 0
    assert stop_binding['runtime_qualified'] is False
    assert stop_binding['ordinary_graphs_added'] == 0 and stop_binding['mixed_profile_native_prelink_gate_claimed'] is False
    assert stop_binding['original_reporter_reused_once'] is True and stop_binding['bootcall_metadata_bound_separately'] is True
    assert stop_binding['full_u64_status_transport_bound'] is True and stop_binding['all_original_objects_reread'] is True
    assert stop_binding['copied_image_instruction_and_metadata_controls_bypass_image_receipt'] is True
    assert stop_binding['native_stop_source'] == native['stop_start']['binding']['source']
    assert stop_binding['original_privileged_import_binding'] == native['stop_start_privileged_import_binding']
    assert stop_binding['transport'] == built['native_stop_start_binding']
    assert stop_binding['transport']['native_export'] == 'native_disk_init_stop_start'
    assert stop_binding['transport']['original_provider_export'] == 'native_disk_init_stop_report'
    assert stop_binding['transport']['root_bytes'] == [512,16] and stop_binding['transport']['machine_argument_words'] == 5
    assert stop_binding['transport']['status_bits'] == 64 and stop_binding['transport']['status_from_incoming_rax'] is True
    assert stop_binding['transport']['runtime_preserved_bytes'] == 496 and stop_binding['transport']['phase_preserved'] is True
    assert stop_binding['transport']['stop_coordination_owned_by_hia'] is True
    assert stop_binding['transport']['assembly_stop_publications'] is False
    assert stop_binding['transport']['original_rsp_and_r12_restored'] is True
    assert stop_binding['transport']['every_native_result_leads_to_halt'] is True
    assert stop_binding['transport']['interrupts_disabled_before_call'] is True and stop_binding['transport']['call_stack_alignment'] == 16
    stop_envelope = stop_binding['transport']['envelope']
    assert stop_envelope['kind'] == 'hia-stop-start-v1' and stop_envelope['bytes'] == 51
    assert stop_envelope['full_rax_transported_to_r8'] is True and stop_envelope['assembly_state_publications'] is False
    assert stop_binding['physical'] == built['physical_binding']['native_stop_start_containment']
    assert stop_binding['physical']['root_bytes'] == [512,16]
    assert stop_binding['physical']['runtime_address'] == built['physical_binding']['symbols']['exec_fetch_context']
    assert stop_binding['physical']['observation_address'] == built['physical_binding']['symbols']['stop_report_state']
    assert stop_binding['physical']['roots_pairwise_disjoint'] is True
    assert stop_binding['physical']['all_four_active_stacks_excluded'] is True
    assert stop_binding['physical']['original_resident_roots_unchanged'] is True
    assert stop_binding['physical']['new_resident_roots'] == 0 and stop_binding['physical']['runtime_preserved_bytes'] == 496
    stop_text = built['executable']['executable_binding']['stop_start_text']
    assert stop_binding['native_text'] == stop_text
    stop_caller = stop_text['native_disk_init_stop_start']
    stop_reporter = stop_text['native_disk_init_stop_report']
    assert stop_caller['metadata_section'] == '.hia.babi' and stop_caller['metadata_offset'] == 0
    assert stop_caller['metadata_bytes'] == 672 and stop_caller['contract'] == 6
    assert stop_caller['text_bytes'] == 3004 and stop_reporter['text_bytes'] == 2578
    assert len(stop_caller['relocations']) == 1 and stop_caller['relocations'][0]['target'] == 'native_disk_init_stop_report'
    assert stop_reporter['relocations'] == []
    assert stop_reporter['object_sha256'] == native['stop_start']['terminals']['native_disk_init_stop_report']['object_sha256']
    assert stop_reporter['path'] == native['standalone']['stop_report']['path']
    assert native['object_paths'].count(stop_reporter['path']) == native['object_sha256'].count(stop_reporter['object_sha256']) == 1
    assert stop_binding['stop_start_export_stack_bytes'] == 3784
    assert stop_binding['original_reporter_export_stack_bytes'] == 2584
    assert stop_binding['stop_reachable_native_functions'] == 7 and stop_binding['actual_all_native_call_sites'] == 44
    stop_proofs = dict(boot=stack,fault=fault_stack,syscall=syscall_proof)
    assert set(stop_binding['stack_proofs']) == set(stop_binding['native_stop_graphs']) == set(stop_proofs)
    for name, proof in stop_proofs.items():
        assert proof['status'] == 'PASS' and proof['native_regions'] == 106
        assert proof['expected_stop_kind'] == proof['fatal_path_kind'] == 'hia-stop-start-v1'
        assert proof['stop_binding'] == stop_envelope
        assert proof['minimum_capacity_multiple'] == 3 and proof['additional_reserve_bytes'] == 4096
        assert proof['required_stack_bytes'] == 3 * proof['maximum_stack_bytes'] + 4096 <= proof['configured_stack_bytes']
        assert stop_binding['stack_proofs'][name] == {key:proof[key] for key in (
            'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes','minimum_capacity_multiple',
            'additional_reserve_bytes','native_regions','fatal_path_kind','expected_stop_kind')}
        graph = stop_binding['native_stop_graphs'][name]
        assert graph['reachable_native_functions'] == 7 and graph['export_stack_bytes'] == 3784
        assert graph['original_reporter_stack_bytes'] == 2584 and graph['fatal_envelope_stack_bytes'] == 3808
        assert graph['original_reporter_reachable'] is True and graph['native_calls_executed'] == 0
    assert stop_binding['fault_path_maximum_stack_bytes'] == fault_stack['maximum_stack_bytes'] == 3984
    assert fault_stack['initial_stack_bytes'] == 176 and fault_stack['fatal_transitive_bound_bytes'] == 3808
    assert fault_stack['maximum_stack_bytes'] == max(176 + 3808, fault_stack['publication_maximum_stack_bytes'])
    assert stop_binding['fault_path_required_stack_bytes'] == fault_stack['required_stack_bytes'] == 16048
    assert fault_stack['configured_stack_bytes'] == 16384
    assert stop_binding['syscall_same_stack_fail_stop_bytes'] == syscall_proof['component_bounds']['same_stack_fail_stop'] == 4032
    assert syscall_proof['fatal_transitive_bound_bytes'] == 3808
    boot_controls, boot_controls_receipt = passed_report('build/disk-init-boot-stack-host/report.json')
    assert boot_controls['schema'] == 'heptakernel.disk-init-boot-stack-controls.v1'
    assert boot_controls['rejection_controls'] == len(boot_controls['assembled_rejection_controls']) + len(boot_controls['changed_image_controls']) == 61
    assert boot_controls['preserved_rejection_controls'] == 48
    assert boot_controls['stop_argument_alignment_restore_controls'] == 13
    assert boot_controls['expected_stop_kind'] == boot_controls['fatal_path_kind'] == 'hia-stop-start-v1'
    assert boot_controls['runtime_report'] == runtime_identity
    assert identity(boot_controls['proof']['path']) == boot_controls['proof']
    boot_control_proof = json.loads(Path(boot_controls['proof']['path']).read_bytes())
    assert boot_control_proof['candidate_only'] is True and stack['candidate_only'] is False
    assert {key:boot_control_proof[key] for key in ('maximum_stack_bytes','required_stack_bytes','native_regions','stop_binding')} == {key:stack[key] for key in ('maximum_stack_bytes','required_stack_bytes','native_regions','stop_binding')}
    assert identity(fault_stack_controls['proof']['path']) == fault_stack_controls['proof']
    assert json.loads(Path(fault_stack_controls['proof']['path']).read_bytes()) == fault_stack
    for controls in (boot_controls,fault_stack_controls,syscall_controls):
        assert controls['stop_binding'] == stop_envelope
        assert controls['runtime_qualified'] is False
    stop_paths, stop_paths_receipt = passed_report('build/disk-init-stop-paths/report.json')
    assert stop_paths['schema'] == 'heptakernel.disk-init-stop-paths-qualification.v1'
    assert stop_paths['runtime_report'] == runtime_identity and stop_paths['runtime_image'] == image
    assert stop_paths['fatal_path_kind'] == 'hia-stop-start-v1'
    assert stop_paths['native_stop_start_binding'] == built['native_stop_start_binding']
    assert stop_paths['native_stop_report_binding'] == built['native_stop_report_binding']
    assert stop_paths['actual_guest_executions'] == stop_paths['delivered_exceptions'] == 4
    assert stop_paths['native_stop_report_calls'] == stop_paths['native_stop_start_calls'] == 4
    assert stop_paths['exact_debug_bytes_compared'] == 264 and stop_paths['actual_syscalls'] == 0
    assert stop_paths['unchanged_native_object_count'] == 106
    assert len(stop_paths['results']) == 4 and all(row['status'] == 'PASS' for row in stop_paths['results'])
    assert len({row['runtime_image']['sha256'] for row in stop_paths['results']}) == 1
    assert stop_paths['stop_coordination_owned_by_hia'] is True
    assert stop_paths['full_u64_diagnostic_transport_observed'] is True
    assert stop_paths['bounded_cpl3_fail_stop_qualified'] is True
    assert stop_paths['one_unchanged_runtime_image'] is True and stop_paths['readonly_media'] is True
    assert stop_paths['original_runtime_reverified'] is True
    assert stop_paths['all_sources_tools_runtime_and_disks_reread'] is True
    assert stop_paths['runtime_qualified'] is stop_paths['general_fault_recovery_qualified'] is False
    assert stop_paths['faultable_usercopy_qualified'] is stop_paths['signal_delivery_qualified'] is False
    assert stop_paths['nested_exceptions_qualified'] is False
    stop_paths_manifest = stop_paths['artifact_manifest']
    stop_paths_manifest_raw = Path(stop_paths_manifest['path']).read_bytes()
    assert hashlib.sha256(stop_paths_manifest_raw).hexdigest() == stop_paths_manifest['sha256']
    stop_paths_files = json.loads(stop_paths_manifest_raw)
    assert len(stop_paths_files) == stop_paths_manifest['files'] and stop_paths_manifest['all_artifacts_reread'] is True
    for name, row in stop_paths_files.items():
        observed = identity(Path(stop_paths_receipt['path']).parent / name)
        assert {key:observed[key] for key in ('bytes','sha256')} == row
    activation_host, activation_host_receipt = passed_report('build/disk-init-activation-start-host/report.json')
    assert activation_host['schema'] == 'heptakernel.disk-init-activation-start-host.v1'
    activation_component = native['activation_start_report']
    assert identity(activation_component['path']) == activation_component
    assert json.loads(Path(activation_component['path']).read_bytes()) == native['activation_start']
    assert activation_host['native_report'] == activation_component
    assert activation_host['actual_coordinator_calls'] == 932
    assert activation_host['guarded_original_calls'] == activation_host['attempted_guarded_calls'] == len(activation_host['cases']) == 926
    assert activation_host['protected_bad_shape_calls'] == 6
    assert activation_host['valid_controlled_cases'] == 920 and activation_host['guarded_shape_refusals'] == 6
    assert activation_host['idt_success_then_tss_cases'] == 480 and activation_host['idt_refusal_cases'] == 440
    assert activation_host['both_terminals_success_cases'] == 40 and activation_host['tss_refusal_cases'] == 440
    assert activation_host['controlled_terminal_calls'] == 1400
    assert activation_host['compiled_normal_return_controls'] == activation_host['compiled_control_calls'] == activation_host['attempted_control_calls'] == len(activation_host['compiled_controls']) == 34
    assert all(row['detected'] and row['normal_return'] and row['guards_unchanged'] for row in activation_host['compiled_controls'])
    assert activation_host['total_native_coordinator_calls'] == 966
    assert activation_host['total_native_coordinator_calls'] == activation_host['actual_coordinator_calls'] + activation_host['compiled_normal_return_controls']
    assert activation_host['complete_root_bytes_per_guarded_call'] == 32 and activation_host['guard_bytes_per_guarded_call'] == 64
    assert activation_host['complete_root_bytes_compared'] == 32 * 926 and activation_host['guard_bytes_compared'] == 64 * 926
    assert activation_host['import_time_counter_and_old_status_observed'] is True
    assert activation_host['actual_privileged_terminal_calls'] == activation_host['guest_executions'] == 0
    assert activation_host['runtime_qualified'] is activation_host['physical_authority_qualified'] is False
    assert activation_host['full_runtime_binding_and_stack_qualification_pending'] is True
    assert activation_host['ordinary_native_prelink'] is False
    assert activation_host['original_terminal_objects_absent_from_host_images'] is True
    assert activation_host['compiled_controls_not_added_to_production_call_count'] is True
    assert activation_host['all_sources_tools_objects_loaded_text_and_saved_roots_reread'] is True
    assert activation_host['controlled_import_kind'] == 'host-only C observation; original IDT/TSS bodies absent'
    activation_replay = activation_host['independent_trace_readback']
    assert activation_replay['guarded_original_calls'] == 926 and activation_replay['guarded_shape_refusals'] == 6
    assert activation_replay['compiled_control_calls'] == 34
    assert activation_replay['controlled_terminal_calls'] == 1400
    assert activation_replay['compiled_control_terminal_calls'] == activation_host['compiled_control_terminal_calls'] == sum(row['controlled_terminal_calls'] for row in activation_host['compiled_controls']) == 60
    assert activation_replay['exact_fixed_inventory_replayed'] is True
    assert activation_replay['full_root_and_guards_replayed'] is True
    assert activation_replay['all_import_time_states_replayed'] is True and activation_replay['native_calls_added'] == 0
    for key in ('case_inventory','trace','attempts','protected_trace','protected_attempts'):
        assert identity(activation_host[key]['path']) == activation_host[key]
    activation_protected = json.loads(Path(activation_host['protected_trace']['path']).read_bytes())
    assert activation_protected == activation_host['protected_shapes']
    assert activation_protected['status'] == 'PASS' and activation_protected['native_calls'] == len(activation_protected['cases']) == 6
    assert activation_protected['all_payload_pointers_inaccessible'] is True
    assert activation_protected['controlled_terminal_calls'] == 0 and activation_protected['valid_pointer_provenance_qualified'] is False
    assert [row['length'] for row in activation_protected['cases']] == [0,1,31,33,32+(1<<32),(1<<64)-1]
    assert all(row['result'] == (1 << 64) - 22 and row['observations'] == [0] * 50 for row in activation_protected['cases'])
    boot_observe_host, boot_observe_host_receipt = passed_report('build/disk-init-boot-observe-host/report.json')
    assert boot_observe_host['schema'] == 'heptakernel.disk-init-boot-observe-host.v1'
    boot_observe_component = native['boot_observe_report']
    assert identity(boot_observe_component['path']) == boot_observe_component
    assert json.loads(Path(boot_observe_component['path']).read_bytes()) == native['boot_observe']
    assert boot_observe_host['native_report'] == boot_observe_component
    assert native['boot_observe']['native_object_count'] == 1 and native['boot_observe']['external_provider_count'] == 0
    boot_observe_gate = native['boot_observe']['graph']['prelink']
    assert tuple(boot_observe_gate[key] for key in ('objects','records','relocations','object_capacity','code')) == (1,1,0,24,0)
    assert native['boot_observe']['compilers']['core'] == native['compiler_identities']['core']
    assert native['boot_observe']['compilers']['disjoint'] == native['compiler_identities']['disjoint']
    assert native['boot_observe']['caller']['empty_PATH_identical_compiles'] == 2
    assert native['boot_observe']['caller']['text_bytes'] == 3576
    assert native['boot_observe']['caller']['abi'] == [dict(kind=2,name='native_disk_init_boot_observe',
        parameters=[7,1,1],result=1,effects=14,register_words=4,symbol=2,calls=0,contract=1)]
    assert boot_observe_host['original_campaign_calls'] == 773 and boot_observe_host['original_control_witness_calls'] == 29
    assert boot_observe_host['unmodified_owner_calls'] == boot_observe_host['actual_original_calls'] == boot_observe_host['attempted_original_calls'] == len(boot_observe_host['cases']) == 802
    assert boot_observe_host['unmodified_admitted_event_returns'] == 731 and boot_observe_host['unmodified_refusals'] == 71
    assert boot_observe_host['compiled_normal_return_calls'] == boot_observe_host['actual_compiled_control_calls'] == boot_observe_host['attempted_compiled_control_calls'] == len(boot_observe_host['compiled_controls']) == 29
    assert len({row['name'] for row in boot_observe_host['compiled_controls']}) == 29
    assert all(row['observation']['difference_observed'] and row['observation']['normal_return'] and
               row['observation']['guards_unchanged'] and not row['original_witness']['difference_observed']
               for row in boot_observe_host['compiled_controls'])
    assert boot_observe_host['compiled_source_variants'] == 31
    assert boot_observe_host['total_guarded_normal_returns'] == 802 + 29 == 831
    assert boot_observe_host['protected_original_calls'] == 70 and boot_observe_host['compiled_protected_fault_entries'] == 2
    assert boot_observe_host['total_native_normal_returns'] == 831 + 70 == 901
    assert boot_observe_host['total_native_function_entries'] == 903
    assert boot_observe_host['total_native_normal_returns'] + boot_observe_host['deliberate_memory_faults'] == boot_observe_host['total_native_function_entries']
    assert boot_observe_host['instrumented_inaccessible_entries'] == boot_observe_host['invalid_memory_probes'] == 72
    assert boot_observe_host['protected_high_word_length_refusals'] == 6 and boot_observe_host['protected_unknown_event_refusals'] == 28
    assert boot_observe_host['repeated_same_allocation_calls'] == 28 and boot_observe_host['guard_bytes_per_call'] == 128
    assert boot_observe_host['logical_root_bytes_by_event'] == {'0':16,'1':16,'2':512}
    assert boot_observe_host['preserved_root_bytes_by_event'] == {'0':8,'1':8,'2':504}
    for key in ('full_declared_buffer_extents_allocated','full_u64_event_count_value_and_status_observed',
                'counter_wrap_observed','count_ignores_value_observed','complete_status_return_observed',
                'captured_rsp_is_opaque_data','shape_gate_exact_source_bound',
                'all_sources_tools_objects_loaded_text_and_saved_roots_reread',
                'standalone_stack_is_not_boot_stack_proof','full_runtime_binding_and_boot_stack_qualification_pending'):
        assert boot_observe_host[key] is True
    for key in ('runtime_qualified','boot_stack_qualified','physical_provenance_qualified',
                'intermediate_publication_order_observed','field_updates_are_atomic',
                'architectural_user_return','compiler_or_native_gate_replacement'):
        assert boot_observe_host[key] is False
    assert boot_observe_host['actual_device_io_calls'] == boot_observe_host['guest_executions'] == boot_observe_host['privileged_host_executions'] == 0
    assert boot_observe_host['provider_calls'] == boot_observe_host['terminal_executions'] == boot_observe_host['machine_code_mutations'] == 0
    assert boot_observe_host['full_linux_acceptance'] == 'HOLD'
    boot_observe_replay = boot_observe_host['independent_trace_readback']
    assert boot_observe_replay['original_campaign_calls'] == 773 and boot_observe_replay['original_control_witness_calls'] == 29
    assert boot_observe_replay['compiled_control_calls'] == 29 and boot_observe_replay['normal_return_calls'] == 831
    assert boot_observe_replay['original_refusal_calls'] == 71 and boot_observe_replay['repeated_same_allocation_calls'] == 28
    assert boot_observe_replay['exact_seeded_inventory_replayed'] is boot_observe_replay['complete_attempt_and_return_journal_replayed'] is True
    assert boot_observe_replay['complete_guard_bytes_replayed'] == 831 * 128 and boot_observe_replay['native_calls_added'] == 0
    assert boot_observe_host['standalone_stack_receipt'] == native['boot_observe']['stack']
    assert native['boot_observe']['stack']['reachable_functions'] == 4
    assert native['boot_observe']['stack']['export_stack_bytes'] == 2440 and native['boot_observe']['stack']['with_one_call_return_bytes'] == 2448
    assert native['boot_observe']['stack']['standalone_only'] is native['boot_observe']['stack']['actual_boot_stack_not_proved_here'] is True
    for key in ('seed','case_inventory','trace','attempts','artifact_manifest'):
        assert identity(boot_observe_host[key]['path']) == boot_observe_host[key]
    boot_observe_protected = boot_observe_host['protected_shapes']
    for key in ('original_report','original_attempts'):
        assert identity(boot_observe_protected[key]['path']) == boot_observe_protected[key]
    boot_observe_protected_report = json.loads(Path(boot_observe_protected['original_report']['path']).read_bytes())
    assert boot_observe_protected_report['status'] == 'PASS' and boot_observe_protected_report['native_calls'] == len(boot_observe_protected_report['calls']) == 70
    assert boot_observe_protected_report['deliberately_inaccessible_payloads'] is boot_observe_protected_report['complete_declared_virtual_extents_reserved'] is True
    assert boot_observe_protected_report['ordinary_mutbuf_entry'] is False
    assert all(row['normal_return'] and row['actual'] == (1 << 64) - 22 for row in boot_observe_protected_report['calls'])
    assert boot_observe_protected['original_calls'] == 70 and boot_observe_protected['compiled_fault_entries'] == 2
    assert boot_observe_protected['full_declared_virtual_extents_reserved'] is boot_observe_protected['protection_catches_payload_reads_and_writes'] is True
    assert boot_observe_protected['ordinary_mutbuf_entries'] is False
    assert len(boot_observe_protected['compiled_protected_controls']) == 2
    boot_observe_fault_controls = []
    for receipt in boot_observe_protected['compiled_protected_controls']:
        assert identity(receipt['path']) == receipt
        recorded = json.loads(Path(receipt['path']).read_bytes())
        assert recorded['status'] == 'FAULT_OBSERVED' and recorded['signal'] in (7,11)
        assert recorded['native_calls'] == 1 and recorded['normal_returns'] == 0 and recorded['machine_code_mutations'] == 0
        assert recorded['privileged_operations'] is False
        boot_observe_fault_controls.append(recorded)
    assert {row['source_change']['name'] for row in boot_observe_fault_controls} == {'early-read','truncate-length'}
    paging_activate_host, paging_activate_host_receipt = passed_report('build/disk-init-paging-activate-host/report.json')
    assert paging_activate_host['schema'] == 'heptakernel.disk-init-paging-activate-host.v1'
    paging_activate_component = native['paging_activate_report']
    assert identity(paging_activate_component['path']) == paging_activate_component
    assert json.loads(Path(paging_activate_component['path']).read_bytes()) == native['paging_activate']
    assert paging_activate_host['native_report'] == paging_activate_component
    assert paging_activate_host['actual_coordinator_calls'] == 1116
    assert paging_activate_host['guarded_original_calls'] == paging_activate_host['attempted_guarded_calls'] == len(paging_activate_host['cases']) == 1110
    assert paging_activate_host['protected_bad_shape_calls'] == 6
    assert paging_activate_host['valid_controlled_cases'] == 1104 and paging_activate_host['guarded_shape_refusals'] == 6
    assert paging_activate_host['reload_success_then_pic_cases'] == 576 and paging_activate_host['reload_refusal_cases'] == 528
    assert paging_activate_host['both_terminals_success_cases'] == 48 and paging_activate_host['pic_refusal_cases'] == 528
    assert paging_activate_host['controlled_terminal_calls'] == 1680
    assert paging_activate_host['compiled_normal_return_controls'] == paging_activate_host['compiled_control_calls'] == paging_activate_host['attempted_control_calls'] == len(paging_activate_host['compiled_controls']) == 38
    assert all(row['detected'] and row['normal_return'] and row['guards_unchanged'] for row in paging_activate_host['compiled_controls'])
    assert paging_activate_host['total_native_coordinator_calls'] == 1154
    assert paging_activate_host['total_native_coordinator_calls'] == paging_activate_host['actual_coordinator_calls'] + paging_activate_host['compiled_normal_return_controls']
    assert paging_activate_host['complete_root_bytes_per_guarded_call'] == 32 and paging_activate_host['guard_bytes_per_guarded_call'] == 64
    assert paging_activate_host['complete_root_bytes_compared'] == 32 * 1110 and paging_activate_host['guard_bytes_compared'] == 64 * 1110
    assert paging_activate_host['import_time_counter_and_old_status_observed'] is True
    assert paging_activate_host['actual_privileged_terminal_calls'] == paging_activate_host['guest_executions'] == 0
    assert paging_activate_host['runtime_qualified'] is paging_activate_host['physical_authority_qualified'] is False
    assert paging_activate_host['full_runtime_binding_and_stack_qualification_pending'] is True
    assert paging_activate_host['ordinary_native_prelink'] is False
    assert paging_activate_host['original_terminal_objects_absent_from_host_images'] is True
    assert paging_activate_host['compiled_controls_not_added_to_production_call_count'] is True
    assert paging_activate_host['all_sources_tools_objects_loaded_text_and_saved_roots_reread'] is True
    assert paging_activate_host['controlled_import_kind'] == 'host-only C observation; original CR3/PIC bodies absent'
    paging_activate_replay = paging_activate_host['independent_trace_readback']
    assert paging_activate_replay['guarded_original_calls'] == 1110 and paging_activate_replay['guarded_shape_refusals'] == 6
    assert paging_activate_replay['compiled_control_calls'] == 38
    assert paging_activate_replay['controlled_terminal_calls'] == 1680
    assert paging_activate_replay['compiled_control_terminal_calls'] == paging_activate_host['compiled_control_terminal_calls'] == sum(row['controlled_terminal_calls'] for row in paging_activate_host['compiled_controls']) == 68
    assert paging_activate_replay['exact_seeded_inventory_replayed'] is True
    assert paging_activate_replay['full_root_and_guards_replayed'] is True
    assert paging_activate_replay['all_import_time_states_replayed'] is True and paging_activate_replay['native_calls_added'] == 0
    for key in ('seed','case_inventory','trace','attempts','protected_trace','protected_attempts'):
        assert identity(paging_activate_host[key]['path']) == paging_activate_host[key]
    paging_activate_protected = json.loads(Path(paging_activate_host['protected_trace']['path']).read_bytes())
    assert paging_activate_protected == paging_activate_host['protected_shapes']
    assert paging_activate_protected['status'] == 'PASS' and paging_activate_protected['native_calls'] == len(paging_activate_protected['cases']) == 6
    assert paging_activate_protected['all_payload_pointers_inaccessible'] is True
    assert paging_activate_protected['controlled_terminal_calls'] == 0 and paging_activate_protected['valid_pointer_provenance_qualified'] is False
    assert [row['length'] for row in paging_activate_protected['cases']] == [0,1,31,33,32+(1<<32),(1<<64)-1]
    assert all(row['result'] == (1 << 64) - 22 and row['observations'] == [0] * 66 for row in paging_activate_protected['cases'])
    executable_binding = built['executable']['executable_binding']
    bootcall_inventory = executable_binding['bootcall_metadata_inventory']
    assert bootcall_inventory['schema'] == 'heptakernel.disk-init-bootcall-runtime-inventory.v1'
    assert bootcall_inventory['kind'] == 'disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-fionbio-v1'
    assert bootcall_inventory['metadata_section'] == '.hia.babi' and bootcall_inventory['metadata_magic'] == 'HIABCW01'
    assert bootcall_inventory['metadata_contract'] == 6 and bootcall_inventory['metadata_bytes'] == 2656
    assert bootcall_inventory['native_object_count'] == 106 and bootcall_inventory['caller_count'] == 3 and bootcall_inventory['provider_count'] == 5
    assert bootcall_inventory['metadata_offsets'] == [0,672,1664] and bootcall_inventory['metadata_member_bytes'] == [672,992,992]
    assert bootcall_inventory['metadata_offsets'][:2] == [0,672] and sum(bootcall_inventory['metadata_member_bytes'][:2]) == 1664
    assert [row['name'] for row in bootcall_inventory['metadata_members']] == ['native_disk_init_stop_start','native_disk_init_activation_start','native_disk_init_paging_activate']
    assert [row['record_count'] for row in bootcall_inventory['metadata_members']] == [2,3,3]
    assert [row['path'] for row in bootcall_inventory['metadata_members']] == native['object_paths'][93:96]
    assert [row['object_sha256'] for row in bootcall_inventory['metadata_members']] == native['object_sha256'][93:96]
    assert bootcall_inventory['metadata_members'][0]['declared_imports'] == ['native_disk_init_stop_report']
    assert bootcall_inventory['metadata_members'][1]['declared_imports'] == ['native_disk_init_idt_activate','native_disk_init_tss_activate']
    assert bootcall_inventory['metadata_members'][2]['declared_imports'] == ['native_disk_init_cr3_reload','native_disk_init_pic_mask_all']
    assert set(bootcall_inventory['callers']) == {'native_disk_init_stop_start','native_disk_init_activation_start','native_disk_init_paging_activate'}
    assert set(bootcall_inventory['providers']) == {'native_disk_init_stop_report','native_disk_init_idt_activate','native_disk_init_tss_activate','native_disk_init_cr3_reload','native_disk_init_pic_mask_all'}
    for key in ('whole_metadata_section_bound','unknown_metadata_tail_rejected','only_declared_metadata_owners',
                'unique_raw_object_paths','unique_callers_and_providers','whole_original_caller_texts_bound',
                'whole_original_provider_texts_bound','only_declared_import_calls_relocated','all_95_raw_objects_reread','all_96_raw_objects_reread','all_97_raw_objects_reread'):
        assert bootcall_inventory[key] is True
    assert bootcall_inventory['original_whole_section_observer_executed'] is False
    assert bootcall_inventory['ordinary_native_prelink'] is bootcall_inventory['mixed_profile_native_prelink_gate_claimed'] is False
    assert bootcall_inventory['component_source_and_compiler_admission_required'] is True and bootcall_inventory['physical_authority_proved'] is False
    assert bootcall_inventory['native_executions'] == bootcall_inventory['privileged_host_executions'] == bootcall_inventory['guest_executions'] == 0
    assert executable_binding['stop_start_metadata_inventory_binding'] == bootcall_inventory
    assert executable_binding['stop_start_contract_binding_kind'] == bootcall_inventory['kind']
    assert executable_binding['stop_start_strict_single_caller_metadata_preserved'] is False
    assert executable_binding['stop_start_original_whole_section_observer_executed'] is False
    assert executable_binding['stop_start_contract_binding'] is None
    assert executable_binding['activation_start_explicit_two_caller_metadata_inventory'] is False
    assert executable_binding['activation_start_preserved_two_caller_metadata_prefix_bound'] is True
    assert executable_binding['activation_start_metadata_inventory_kind'] == bootcall_inventory['kind']
    assert executable_binding['activation_start_complete_added_native_text_bound'] is True
    assert executable_binding['activation_start_complete_added_metadata_bound'] is True
    assert executable_binding['activation_start_whole_provider_objects_preserved'] is True
    assert executable_binding['activation_start_ordinary_gate_groups_unchanged'] is True
    assert executable_binding['activation_start_new_closed_ordinary_graph'] is executable_binding['activation_start_mixed_native_prelink_gate_claimed'] is False
    assert native['compiler_identities']['bootcall'] == native['activation_start']['compiler'] == native['stop_start']['compiler']
    assert native['toolchains']['bootcall'] == native['activation_start']['compiler_qualification']
    activation_text = executable_binding['activation_start_text']
    activation_caller = activation_text['native_disk_init_activation_start']
    assert activation_caller == bootcall_inventory['callers']['native_disk_init_activation_start']
    assert activation_caller['metadata_section'] == '.hia.babi' and activation_caller['metadata_offset'] == 672
    assert activation_caller['metadata_bytes'] == 992 and activation_caller['contract'] == 6
    assert activation_caller['text_bytes'] == 3102
    assert [row['target'] for row in activation_caller['relocations']] == ['native_disk_init_idt_activate','native_disk_init_tss_activate']
    for key, symbol, text_bytes in (('idt_activate','native_disk_init_idt_activate',665),('tss_activate','native_disk_init_tss_activate',628)):
        provider = activation_text[symbol]
        assert provider == bootcall_inventory['providers'][symbol]
        assert provider['path'] == native['standalone'][key]['path']
        assert provider['object_sha256'] == native['standalone'][key]['object_sha256'] == native['activation_start']['terminals'][symbol]['object_sha256']
        assert provider['text_bytes'] == text_bytes and provider['relocations'] == []
        assert native['object_paths'].count(provider['path']) == native['object_sha256'].count(provider['object_sha256']) == 1
    assert executable_binding['paging_activate_explicit_three_caller_metadata_inventory'] is True
    assert executable_binding['paging_activate_strict96_object_inventory'] is False
    assert executable_binding['paging_activate_preserved96_object_prefix_bound'] is True
    assert executable_binding['paging_activate_metadata_inventory_kind'] == bootcall_inventory['kind']
    assert executable_binding['paging_activate_existing_objects_unchanged'] == 95
    assert executable_binding['total_native_object_count'] == 106 and executable_binding['new_native_object_count'] == 1
    for key in ('paging_activate_complete_added_native_text_bound','paging_activate_complete_added_metadata_bound',
                'paging_activate_whole_provider_objects_preserved','paging_activate_ordinary_gate_groups_unchanged'):
        assert executable_binding[key] is True
    assert executable_binding['paging_activate_new_closed_ordinary_graph'] is executable_binding['paging_activate_mixed_native_prelink_gate_claimed'] is False
    assert native['compiler_identities']['bootcall'] == native['paging_activate']['compiler']
    assert native['toolchains']['bootcall'] == native['paging_activate']['compiler_qualification']
    assert native['paging_activate']['ordinary_graphs_added'] == 0 and native['paging_activate']['component_native_object_count'] == 3
    assert native['paging_activate']['new_native_object_count'] == 1 and native['paging_activate']['original_terminal_count'] == 2
    assert native['paging_activate']['runtime_qualified'] is native['paging_activate']['native_prelink_gate'] is False
    assert native['paging_activate']['original_terminal_objects_preserved'] is native['paging_activate']['original_privileged_terminals_not_executed'] is True
    assert native['paging_activate']['actual_privileged_executions'] == native['paging_activate']['guest_executions'] == 0
    paging_activate_text = executable_binding['paging_activate_text']
    paging_activate_caller = paging_activate_text['native_disk_init_paging_activate']
    assert paging_activate_caller == bootcall_inventory['callers']['native_disk_init_paging_activate']
    assert paging_activate_caller['metadata_section'] == '.hia.babi' and paging_activate_caller['metadata_offset'] == 1664
    assert paging_activate_caller['metadata_bytes'] == 992 and paging_activate_caller['contract'] == 6
    assert paging_activate_caller['text_bytes'] == 3124
    assert [row['target'] for row in paging_activate_caller['relocations']] == ['native_disk_init_cr3_reload','native_disk_init_pic_mask_all']
    for key, symbol, text_bytes in (('paging_reload','native_disk_init_cr3_reload',1188),('pic_mask','native_disk_init_pic_mask_all',552)):
        provider = paging_activate_text[symbol]
        assert provider == bootcall_inventory['providers'][symbol]
        assert provider['path'] == native['standalone'][key]['path']
        assert provider['object_sha256'] == native['standalone'][key]['object_sha256'] == native['paging_activate']['terminals'][symbol]['object_sha256']
        assert provider['text_bytes'] == text_bytes and provider['relocations'] == []
        assert native['object_paths'].count(provider['path']) == native['object_sha256'].count(provider['object_sha256']) == 1
        assert native['standalone'][key] == activation_layer['standalone'][key]
    paging_activate_guest_observations = []
    activation_guest_reports = []
    activation_guest_observations = []
    symbols = built['physical_binding']['symbols']
    for guest_path, readonly in (('build/disk-init-runtime-guest/report.json',False),('build/disk-init-runtime-readonly-guest/report.json',True)):
        guest, guest_receipt = passed_report(guest_path)
        assert guest['schema'] == 'heptakernel.disk-init-runtime-qualification.v1'
        assert guest['runtime_report'] == runtime_identity and guest['runtime_image'] == image
        assert guest['development_filtered'] is False and guest['readonly_media'] is readonly
        assert guest['boots'] == len(guest['results']) == 12 and guest['successful_programs'] == 4
        assert guest['one_runtime_image_for_all_cases'] is True and guest['all_sources_tools_runtime_and_disks_reread'] is True
        assert guest['full_linux_acceptance'] == 'HOLD'
        for result in guest['results']:
            assert result['status'] == 'PASS' and result['runtime_image'] == image
            observed = result['observations']['native_descriptor_activation']
            assert observed['status'] == 'PASS' and observed['state_words'] == [1,0,1,0]
            assert observed['native_idt_calls'] == observed['native_tss_calls'] == 1
            assert observed['native_idt_status'] == observed['native_tss_status'] == 0
            assert observed['state_bytes_compared'] == 32 and observed['descriptor_operand_bytes_compared'] == 20
            hardware = observed['hardware_readback']
            assert hardware['status'] == 'PASS' and hardware['idtr_and_tr_observed'] is True
            assert hardware['cached_tr_flags_separate_from_gdt_busy'] is True and hardware['interrupt_delivery_qualified'] is False
            assert hardware['actual_cpu_state'] == dict(idtr_base=symbols['idt'],idtr_limit=4095,
                gdtr_base=symbols['gdt'],gdtr_limit=71,tr_selector=32,tr_base=symbols['tss'],tr_limit=103,tr_flags=0x8900)
            tables = result['observations']['descriptor_tables']
            assert tables['all256_gates_checked'] is tables['tss_and_gdt_checked'] is True
            assert tables['native_calls'] == 1 and tables['native_status'] == 0
            assert tables['complete_table_bytes_compared'] == 4272
            assert tables['tss_rsp0'] == symbols['irq_top'] and tables['tss_ist1'] == symbols['fault_top']
            activation_guest_observations.append(dict(readonly_media=readonly,case=result['case']['name'],activation=observed,descriptor_tables=tables))
            reload = result['observations']['native_cr3_reload']
            pic = result['observations']['native_pic_mask']
            assert reload['status'] == pic['status'] == 'PASS'
            assert type(reload['call_suppressed_on_memory_refusal']) is bool
            admitted = not reload['call_suppressed_on_memory_refusal']
            assert reload['call_suppressed_on_memory_refusal'] is pic['call_suppressed_on_memory_refusal']
            assert reload['native_calls'] == pic['native_calls'] == int(admitted)
            assert reload['native_status'] == pic['native_status'] == 0
            assert reload['state_bytes_compared'] == pic['state_bytes_compared'] == 16
            assert reload['expected_root'] == reload['candidate_root'] == reload['actual_root'] == symbols['pml4']
            assert reload['physical_bits'] == 32 and reload['same_root'] is True
            assert reload['runtime_cr3_write_instruction_count_measured'] is reload['general_mapping_update_or_smp_claimed'] is False
            assert pic['pending_irq_state_frozen_or_qualified'] is False
            assert identity(pic['raw_hardware_snapshot']['path']) == pic['raw_hardware_snapshot']
            if admitted:
                hardware = pic['hardware_readback']
                assert hardware['status'] == 'PASS' and hardware['hardware_source'] == 'QEMU HMP info pic'
                assert hardware['master_imr'] == (254 if pic['timer_started'] else 255) and hardware['slave_imr'] == 255
                assert hardware['required_masks'] == dict(pic0=hardware['master_imr'],pic1=255)
                assert hardware['exactly_two_legacy_pic_records'] is True and hardware['native_result_used'] is False
                assert hardware['timer_started'] is pic['timer_started']
                assert hardware['irq_delivery_qualified'] is hardware['pending_irq_state_frozen_or_compared'] is False
                snapshot = Path(pic['raw_hardware_snapshot']['path']).read_bytes()
                assert snapshot == hardware['raw_snapshot'].encode('utf-8')
                assert len(snapshot) == hardware['raw_snapshot_bytes'] and hashlib.sha256(snapshot).hexdigest() == hardware['raw_snapshot_sha256']
            else:
                assert pic['hardware_readback'] is None and pic['timer_started'] is False
            paging_activate_guest_observations.append(dict(readonly_media=readonly,case=result['case']['name'],
                admitted=admitted,cr3_reload=reload,pic_mask=pic))
        activation_guest_reports.append(guest_receipt)
    assert len(activation_guest_reports) == 2 and len(activation_guest_observations) == 24
    assert len(paging_activate_guest_observations) == 24
    assert {row['admitted'] for row in paging_activate_guest_observations} == {False,True}
    activation_binding, activation_binding_receipt = passed_report('build/disk-init-activation-start-binding/report.json')
    assert activation_binding['schema'] == 'heptakernel.disk-init-activation-start-runtime-binding.v1'
    assert activation_binding['runtime_report'] == runtime_identity and activation_binding['component_report'] == activation_component
    assert activation_binding['native_object_count'] == 95 and activation_binding['preserved_predecessor_objects'] == 94
    assert activation_binding['current_native_object_count'] == 106
    assert activation_binding['preserved95_metadata_bytes'] == 1664 and activation_binding['preserved95_metadata_callers'] == 2
    assert activation_binding['preserved95_native_call_sites'] == 30
    assert activation_binding['explicit_two_caller_inventory_required'] is False
    assert activation_binding['explicit_ordinary_tail_inventory_required'] is True
    assert activation_binding['descriptor_status_publication_kind'] == 'hia-boot-observe-v1'
    assert activation_binding['descriptor_u32_result_zero_extension_bound'] is True
    assert activation_binding['preserved95_two_caller_metadata_prefix_required'] is activation_binding['explicit_three_caller_inventory_required'] is True
    assert activation_binding['rejected_controls'] == len(activation_binding['controls']) == len({row['name'] for row in activation_binding['controls']}) == 151
    assert all(row['status'] == 'REJECT' for row in activation_binding['controls'])
    assert sum(activation_binding['controls_by_stage'].values()) == 151
    assert activation_binding['controls_by_stage'] == {stage:sum(row['stage']==stage for row in activation_binding['controls']) for stage in {row['stage'] for row in activation_binding['controls']}}
    assert activation_binding['native_executions'] == activation_binding['guest_executions'] == activation_binding['privileged_host_executions'] == 0
    assert activation_binding['privileged_terminal_executions'] == activation_binding['changed_images_executed'] == 0
    assert activation_binding['runtime_qualified'] is False and activation_binding['full_linux_acceptance'] == 'HOLD'
    assert activation_binding['ordinary_graphs_added'] == 0 and activation_binding['mixed_profile_native_prelink_gate_claimed'] is False
    for key in ('original_providers_reused_once_each',
                'default_single_caller_observer_preserved','full_u64_status_transport_bound',
                'idt_then_tss_order_owned_by_hia','all_original_objects_reread',
                'copied_image_instruction_and_metadata_controls_bypass_image_receipt'):
        assert activation_binding[key] is True
    assert activation_binding['native_activation_source'] == native['activation_start']['binding']['source']
    assert activation_binding['original_privileged_import_binding'] == native['activation_start_privileged_import_binding']
    assert activation_binding['bootcall_metadata_inventory'] == bootcall_inventory
    assert activation_binding['bootcall_metadata_bytes'] == 2656 and activation_binding['bootcall_metadata_callers'] == 3
    assert activation_binding['metadata_offsets'] == [0,672,1664]
    assert activation_binding['actual_all_native_call_sites'] == 44
    assert activation_binding['native_text'] == activation_text
    activation_transport = activation_binding['transport']
    assert activation_transport == built['native_activation_start_binding']
    assert activation_transport['native_export'] == 'native_disk_init_activation_start'
    assert activation_transport['provider_exports'] == ['native_disk_init_idt_activate','native_disk_init_tss_activate']
    assert activation_transport['root_bytes'] == [32] and activation_transport['machine_argument_words'] == 4
    assert activation_transport['activation_result_bits'] == 64 and activation_transport['selector_bits'] == 16 and activation_transport['selector'] == 32
    assert [len(bytes.fromhex(activation_transport[key])) for key in ('argument_bytes_hex','call_bytes_hex','status_guard_bytes_hex','descriptor_guard_bytes_hex')] == [24,5,9,33]
    for key in ('observation_counters_and_status_owned_by_hia','original_idtr_scalar_preserved',
                'idt_then_tss_order_owned_by_hia','idt_refusal_skips_tss','only_after_descriptor_success',
                'before_memory_admission','boot_stack_proof_required','original_providers_preserved'):
        assert activation_transport[key] is True
    assert activation_transport['assembly_observation_publications'] is activation_transport['atomic_live_update_claimed'] is False
    activation_physical = activation_binding['physical']
    assert activation_physical == built['physical_binding']['native_activation_start_containment']
    assert activation_physical['views'] == built['physical_binding']['native_activation_start_views']
    assert activation_physical['views'] == [dict(name='observation',address=symbols['activation_state'],bytes=32,readonly=False)]
    assert activation_physical['scalar_targets'] == [dict(name='idtr',address=symbols['idt_ptr'],bytes=10,readonly=True)]
    assert activation_physical['root_bytes'] == [32] and activation_physical['tss_selector'] == 32
    assert activation_physical['observation_address'] == symbols['activation_state']
    assert activation_physical['idtr_address'] == symbols['idt_ptr'] and activation_physical['idt_address'] == symbols['idt']
    assert activation_physical['roots_pairwise_disjoint'] is activation_physical['all_four_active_stacks_excluded'] is True
    assert activation_physical['original_resident_roots_unchanged'] is True and activation_physical['new_resident_roots'] == 0
    activation_policy = built['native_boot_policy_binding']['descriptors']
    assert activation_policy['activation_coordinator_export'] == activation_transport['native_export']
    assert activation_policy['activation_argument_bytes_hex'] == activation_transport['argument_bytes_hex']
    assert activation_policy['activation_status_guard_bytes_hex'] == activation_transport['status_guard_bytes_hex']
    assert activation_policy['activation_observation_bytes'] == 32 and activation_policy['activation_provider_exports'] == activation_transport['provider_exports']
    assert activation_policy['activation_only_after_success'] is activation_policy['activation_idt_then_tss_owned_by_hia'] is True
    assert activation_policy['assembly_activation_publications'] is activation_policy['activation_in_assembly'] is activation_policy['atomic_live_update_claimed'] is False
    assert activation_binding['activation_start_export_stack_bytes'] == 2272
    assert activation_binding['original_idt_export_stack_bytes'] == 1040 and activation_binding['original_tss_export_stack_bytes'] == 992
    assert activation_binding['activation_reachable_native_functions'] == 8
    activation_graph = activation_binding['native_activation_graph']
    assert activation_graph['reachable_native_functions'] == 8 and activation_graph['export_stack_bytes'] == 2272
    assert activation_graph['provider_stack_bytes'] == dict(native_disk_init_idt_activate=1040,native_disk_init_tss_activate=992)
    assert activation_graph['direct_call']['address'] == symbols['activation_start_call_site']
    assert activation_graph['direct_call']['target'] == symbols['native_disk_init_activation_start']
    assert activation_graph['direct_call']['caller_debt'] == 0 and activation_graph['direct_call']['bound'] == 8 + 2272 == 2280
    assert activation_graph['caller_and_providers_closed'] is activation_graph['only_two_declared_privileged_imports'] is True
    assert activation_graph['native_calls_executed'] == 0
    assert activation_binding['boot_stack_proof'] == {key:stack[key] for key in (
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
        'minimum_capacity_multiple','additional_reserve_bytes','native_regions')}
    assert stack['native_regions'] == 106 and stack['configured_stack_bytes'] == stack['evaluated_stack_bytes'] == 65536
    assert stack['minimum_capacity_multiple'] == 3 and stack['additional_reserve_bytes'] == 4096
    assert stack['required_stack_bytes'] == 3 * stack['maximum_stack_bytes'] + 4096 <= 65536
    paging_activate_binding, paging_activate_binding_receipt = passed_report('build/disk-init-paging-activate-binding/report.json')
    assert paging_activate_binding['schema'] == 'heptakernel.disk-init-paging-activate-runtime-binding.v1'
    assert paging_activate_binding['runtime_report'] == runtime_identity and paging_activate_binding['component_report'] == paging_activate_component
    assert paging_activate_binding['native_object_count'] == 96 and paging_activate_binding['preserved_predecessor_objects'] == 95
    assert paging_activate_binding['current_native_object_count'] == 106
    assert paging_activate_binding['preserved96_native_call_sites'] == 29
    assert paging_activate_binding['explicit_ordinary_tail_inventory_required'] is paging_activate_binding['default_strict96_metadata_preserved'] is True
    assert paging_activate_binding['rejected_controls'] == len(paging_activate_binding['controls']) == len({row['name'] for row in paging_activate_binding['controls']}) == 161
    assert all(row['status'] == 'REJECT' for row in paging_activate_binding['controls'])
    assert sum(paging_activate_binding['controls_by_stage'].values()) == 161
    assert paging_activate_binding['controls_by_stage'] == {stage:sum(row['stage']==stage for row in paging_activate_binding['controls']) for stage in {row['stage'] for row in paging_activate_binding['controls']}}
    assert paging_activate_binding['native_executions'] == paging_activate_binding['guest_executions'] == paging_activate_binding['privileged_host_executions'] == 0
    assert paging_activate_binding['privileged_terminal_executions'] == paging_activate_binding['changed_images_executed'] == 0
    assert paging_activate_binding['runtime_qualified'] is False and paging_activate_binding['full_linux_acceptance'] == 'HOLD'
    assert paging_activate_binding['ordinary_graphs_added'] == 0 and paging_activate_binding['mixed_profile_native_prelink_gate_claimed'] is False
    for key in ('original_providers_reused_once_each','explicit_three_caller_inventory_required',
                'default_strict95_metadata_preserved','default_strict94_observer_preserved',
                'full_u64_status_transport_bound','cr3_then_pic_order_owned_by_hia',
                'all_original_objects_reread','copied_image_instruction_and_metadata_controls_bypass_image_receipt'):
        assert paging_activate_binding[key] is True
    assert paging_activate_binding['native_paging_source'] == native['paging_activate']['binding']['source']
    assert paging_activate_binding['original_privileged_import_binding'] == native['paging_activate_privileged_import_binding']
    assert paging_activate_binding['bootcall_metadata_inventory'] == bootcall_inventory
    assert paging_activate_binding['bootcall_metadata_bytes'] == 2656 and paging_activate_binding['bootcall_metadata_callers'] == 3
    assert paging_activate_binding['metadata_offsets'] == [0,672,1664]
    assert paging_activate_binding['actual_all_native_call_sites'] == len(built['native_call_binding']) == 44
    assert paging_activate_binding['native_text'] == paging_activate_text
    paging_activate_transport = paging_activate_binding['transport']
    assert paging_activate_transport == built['native_paging_activate_binding']
    assert paging_activate_transport['native_export'] == 'native_disk_init_paging_activate'
    assert paging_activate_transport['provider_exports'] == ['native_disk_init_cr3_reload','native_disk_init_pic_mask_all']
    assert paging_activate_transport['root_bytes'] == [32] and paging_activate_transport['machine_argument_words'] == 5
    assert paging_activate_transport['status_bits'] == 64 and paging_activate_transport['physical_bits'] == 32
    assert paging_activate_transport['expected_root'] == paging_activate_transport['candidate_root'] == symbols['pml4']
    assert paging_activate_transport['argument_site'] == symbols['paging_activate_arguments_site']
    assert [len(bytes.fromhex(paging_activate_transport[key])) for key in ('argument_bytes_hex','call_bytes_hex','status_guard_bytes_hex','paging_guard_bytes_hex')] == [32,5,9,9]
    for key in ('observation_counters_and_status_owned_by_hia','cr3_then_pic_order_owned_by_hia',
                'cr3_refusal_skips_pic','only_after_paging_success','before_device_context_initialization',
                'original_providers_preserved','exactly_two_adjacent_original_roots','boot_stack_proof_required'):
        assert paging_activate_transport[key] is True
    assert paging_activate_transport['assembly_observation_publications'] is paging_activate_transport['atomic_live_update_claimed'] is paging_activate_transport['smp_tlb_shootdown_claimed'] is False
    assert symbols['paging_call_return'] + 9 == symbols['paging_activate_arguments_site'] == symbols['paging_cr3_reload_site']
    assert symbols['paging_activate_guard_return'] == symbols['pic_mask_guard_return'] == symbols['storage_prepare_arguments_site']
    assert symbols['memory_start_call_site'] < symbols['paging_call_site'] < symbols['paging_activate_call_site'] < symbols['storage_prepare_call_site']
    paging_activate_physical = paging_activate_binding['physical']
    assert paging_activate_physical == built['physical_binding']['native_paging_activate_containment']
    assert paging_activate_physical['views'] == built['physical_binding']['native_paging_activate_views']
    assert paging_activate_physical['views'] == [dict(name='observation',address=symbols['paging_reload_state'],bytes=32,readonly=False)]
    assert paging_activate_physical['root_bytes'] == [32] and paging_activate_physical['observation_address'] == symbols['paging_reload_state']
    assert paging_activate_physical['composite_members'] == [
        dict(name='paging_reload_state',offset=0,address=symbols['paging_reload_state'],bytes=16),
        dict(name='pic_mask_state',offset=16,address=symbols['pic_mask_state'],bytes=16)]
    assert paging_activate_physical['composite_end'] == symbols['stop_report_state'] == symbols['paging_reload_state'] + 32
    assert paging_activate_physical['composite_bytes'] == 32 and paging_activate_physical['original_table_root_bytes'] == 24576
    assert paging_activate_physical['scalar_targets'] == [dict(name=name,address=symbols['pml4'],bytes=4096) for name in ('expected_root','candidate_root')]
    assert paging_activate_physical['expected_root'] == paging_activate_physical['candidate_root'] == symbols['pml4']
    assert paging_activate_physical['physical_bits'] == 32
    for key in ('scalar_roots_intentionally_equal','observation_disjoint_from_page_tables',
                'exactly_two_adjacent_original_roots','one_writable_load_contains_composite',
                'all_four_active_stacks_excluded','original_resident_roots_unchanged'):
        assert paging_activate_physical[key] is True
    assert paging_activate_physical['new_resident_roots'] == paging_activate_binding['new_resident_roots'] == 0
    assert paging_activate_binding['borrowed_original_observation_bytes'] == 32 and paging_activate_binding['borrowed_original_observation_members'] == 2
    assert built['native_paging_binding']['activation_coordination'] == built['native_pic_mask_binding']['activation_coordination'] == paging_activate_transport
    assert built['native_paging_binding']['assembly_cr3_observation_publications'] is built['native_pic_mask_binding']['assembly_observation_publications'] is False
    assert paging_activate_binding['paging_activate_export_stack_bytes'] == 2624
    assert paging_activate_binding['original_reload_export_stack_bytes'] == 1360 and paging_activate_binding['original_pic_export_stack_bytes'] == 960
    assert paging_activate_binding['paging_reachable_native_functions'] == 8
    paging_activate_graph = paging_activate_binding['native_paging_graph']
    assert paging_activate_graph['reachable_native_functions'] == 8 and paging_activate_graph['export_stack_bytes'] == 2624
    assert paging_activate_graph['provider_stack_bytes'] == dict(native_disk_init_cr3_reload=1360,native_disk_init_pic_mask_all=960)
    assert paging_activate_graph['direct_call']['address'] == symbols['paging_activate_call_site']
    assert paging_activate_graph['direct_call']['target'] == symbols['native_disk_init_paging_activate']
    assert paging_activate_graph['direct_call']['caller_debt'] == 0 and paging_activate_graph['direct_call']['bound'] == 8 + 2624 == 2632
    assert paging_activate_graph['caller_and_providers_closed'] is paging_activate_graph['only_two_declared_privileged_imports'] is True
    assert paging_activate_graph['native_calls_executed'] == 0
    assert paging_activate_binding['boot_stack_proof'] == {key:stack[key] for key in (
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
        'minimum_capacity_multiple','additional_reserve_bytes','native_regions')}
    boot_observe_binding, boot_observe_binding_receipt = passed_report('build/disk-init-boot-observe-binding/report.json')
    assert boot_observe_binding['schema'] == 'heptakernel.disk-init-boot-observe-runtime-binding.v1'
    assert boot_observe_binding['runtime_report'] == runtime_identity and boot_observe_binding['component_report'] == boot_observe_component
    assert boot_observe_binding['native_object_count'] == 97 and boot_observe_binding['preserved_predecessor_objects'] == 96
    assert boot_observe_binding['current_native_object_count'] == 106
    assert boot_observe_binding['ordinary_metadata_final_tail_bound'] is False
    assert boot_observe_binding['ordinary_metadata_ordered_full_section_bound'] is True
    assert boot_observe_binding['preserved97_native_call_sites'] == 36
    assert boot_observe_binding['rejected_controls'] == len(boot_observe_binding['controls']) == len({row['name'] for row in boot_observe_binding['controls']}) == 375
    assert all(row['status'] == 'REJECT' for row in boot_observe_binding['controls'])
    assert sum(boot_observe_binding['controls_by_stage'].values()) == 375
    assert boot_observe_binding['controls_by_stage'] == {stage:sum(row['stage']==stage for row in boot_observe_binding['controls']) for stage in {row['stage'] for row in boot_observe_binding['controls']}}
    assert boot_observe_binding['native_executions'] == boot_observe_binding['guest_executions'] == boot_observe_binding['privileged_host_executions'] == 0
    assert boot_observe_binding['changed_images_executed'] == boot_observe_binding['privileged_terminal_executions'] == 0
    assert boot_observe_binding['runtime_qualified'] is boot_observe_binding['mixed_profile_native_prelink_gate_claimed'] is False
    assert boot_observe_binding['full_linux_acceptance'] == 'HOLD'
    for key in ('original96_objects_preserved','observer_not_reachable_from_fault_or_syscall',
                'all_original_provider_arguments_reloaded','descriptor_u32_result_zero_extension_bound',
                'loader_and_timer_full_u64_result_transport_bound','memory_rsp_captured_before_call',
                'all_publications_owned_by_hia','original_privileged_providers_preserved',
                'explicit_three_caller_plus_ordinary_inventory_required','default_strict96_metadata_preserved',
                'default_strict95_metadata_preserved','default_strict94_observer_preserved',
                'ordinary_export_symbol_size_bound','ordinary_metadata_ordered_full_section_bound',
                'all_original_objects_reread','copied_image_controls_bypass_image_receipt'):
        assert boot_observe_binding[key] is True
    assert boot_observe_binding['native_boot_observe_source'] == native['boot_observe']['binding']['source']
    assert boot_observe_binding['ordinary_graphs_added'] == boot_observe_binding['ordinary_graph_objects'] == boot_observe_binding['ordinary_abi_records'] == 1
    assert boot_observe_binding['ordinary_graph_relocations'] == 0 and boot_observe_binding['ordinary_gate_capacity'] == 24
    assert boot_observe_binding['bootcall_metadata_inventory'] == bootcall_inventory
    assert boot_observe_binding['bootcall_metadata_bytes'] == 2656 and boot_observe_binding['bootcall_metadata_callers'] == 3
    assert boot_observe_binding['metadata_offsets'] == [0,672,1664]
    assert boot_observe_binding['metadata_owner_object_indices'] == bootcall_inventory['metadata_owner_object_indices'] == [93,94,95]
    assert boot_observe_binding['ordinary_tail_object_index'] == 96 and bootcall_inventory['ordinary_tail_object_indices'] == [96]
    assert bootcall_inventory['ordinary_tail_export'] == 'native_disk_init_boot_observe'
    assert bootcall_inventory['ordinary_tail_has_no_bootcall_metadata'] is bootcall_inventory['ordinary_tail_has_no_elf_relocations'] is bootcall_inventory['ordinary_tail_whole_text_bound'] is True
    assert bootcall_inventory['ordinary_tail_prelink_gate_claimed'] is False
    assert executable_binding['boot_observe_explicit_three_caller_plus_ordinary_inventory'] is True
    assert executable_binding['boot_observe_existing_objects_unchanged'] == 96
    assert executable_binding['boot_observe_complete_added_native_text_bound'] is executable_binding['boot_observe_complete_added_metadata_bound'] is True
    assert executable_binding['boot_observe_closed_graph_objects'] == executable_binding['boot_observe_ordinary_graphs_added'] == 1
    assert executable_binding['boot_observe_new_closed_ordinary_graph'] is True and executable_binding['boot_observe_mixed_native_prelink_gate_claimed'] is False
    boot_observe_text = executable_binding['boot_observe_graph_native_text']
    assert boot_observe_binding['native_text'] == boot_observe_text
    boot_observe_caller = boot_observe_text['native_disk_init_boot_observe']
    assert boot_observe_caller['path'] == native['object_paths'][96] and boot_observe_caller['object_sha256'] == native['object_sha256'][96]
    assert boot_observe_caller['text_bytes'] == 3576 and boot_observe_caller['relocations'] == []
    assert boot_observe_caller['metadata_section'] == '.hia.abi' and boot_observe_caller['metadata_bytes'] == 352
    assert boot_observe_caller['abi_records'] == native['boot_observe']['caller']['abi']
    for key, value in bootcall_inventory['ordinary_tail_binding'].items():
        assert boot_observe_caller[key] == value
    for image_binding in executable_binding['images']:
        assert len(image_binding['native']) == 106
        assert [row for row in image_binding['native'] if 'native_disk_init_boot_observe' in row['exports']] == [boot_observe_caller]
    assert boot_observe_binding['actual_all_native_call_sites'] == len(built['native_call_binding']) == 44
    assert boot_observe_binding['actual_boot_observe_call_sites'] == 7
    boot_observe_transport = boot_observe_binding['transport']
    assert boot_observe_transport == built['native_boot_observe_binding']
    assert boot_observe_transport['native_export'] == 'native_disk_init_boot_observe'
    assert boot_observe_transport['root_bytes'] == [16,512] and boot_observe_transport['events'] == [0,1,2]
    assert boot_observe_transport['machine_argument_words'] == 4 and boot_observe_transport['status_bits'] == 64
    assert boot_observe_transport['call_sites'] == 7
    boot_observe_stages = {
        'descriptor_count':('descriptor_state',16,0,'31c9','zero'),
        'descriptor_status':('descriptor_state',16,1,'89c1','provider-u32-zero-extended'),
        'memory_rsp':('exec_fetch_context',512,2,'4889e1','caller-rsp-u64'),
        'loader_alias_retire_count':('loader_alias_retire_state',16,0,'31c9','zero'),
        'loader_alias_retire_status':('loader_alias_retire_state',16,1,'4889c1','provider-u64'),
        'timer_start_count':('timer_start_state',16,0,'31c9','zero'),
        'timer_start_status':('timer_start_state',16,1,'4889c1','provider-u64')}
    assert set(boot_observe_transport['calls']) == set(boot_observe_stages)
    assert [boot_observe_transport['calls'][stage]['call_site'] for stage in boot_observe_stages] == sorted(row['call_site'] for row in boot_observe_transport['calls'].values())
    for stage, (root, size, event, capture, kind) in boot_observe_stages.items():
        row = boot_observe_transport['calls'][stage]
        assert row['stage'] == stage and row['root_symbol'] == root and row['root_bytes'] == [size]
        assert row['event'] == event and row['value_capture_bytes_hex'] == capture and row['value_kind'] == kind
        assert row['machine_argument_words'] == 4 and row['status_bits'] == 64
        assert row['native_export'] == 'native_disk_init_boot_observe' and row['kind'] == 'hia-boot-observe-v1'
        assert row['argument_site'] == symbols[stage + '_observe_arguments_site']
        assert row['call_site'] == symbols[stage + '_observe_call_site'] and row['guard_return'] == symbols[stage + '_observe_guard_return']
        assert [len(bytes.fromhex(row[key])) for key in ('argument_bytes_hex','call_bytes_hex','status_guard_bytes_hex')] == [len(bytes.fromhex(capture)) + 17,5,9]
        assert row['full_width_failure_guard'] is True and row['assembly_observation_publications'] is False
    for key in ('existing_original_provider_calls_retained','memory_rsp_captured_before_call',
                'descriptor_status_zero_extended_from_u32','loader_and_timer_status_preserved_as_u64',
                'no_privileged_imports','boot_stack_proof_required','single_bsp_interrupts_disabled_required'):
        assert boot_observe_transport[key] is True
    for key in ('assembly_observation_publications','field_updates_are_atomic','hardware_call_sequence_owned_by_observer'):
        assert boot_observe_transport[key] is False
    assert activation_transport['descriptor_status_observation'] == boot_observe_transport['calls']['descriptor_status']
    assert activation_transport['descriptor_status_owned_by_hia'] is True and activation_transport['descriptor_provider_result_bits'] == 32
    boot_observe_physical = boot_observe_binding['physical']
    assert boot_observe_physical == built['physical_binding']['native_boot_observe_containment']
    assert boot_observe_physical['views'] == built['physical_binding']['native_boot_observe_views']
    assert boot_observe_physical['views'] == [dict(name=name,address=symbols[name],bytes=size,readonly=False) for name,size in
        (('descriptor_state',16),('loader_alias_retire_state',16),('timer_start_state',16),('exec_fetch_context',512))]
    assert boot_observe_physical['root_bytes'] == [16,16,16,512] and boot_observe_physical['observation_fields'] == dict(counter=0,status=8,rsp=232)
    assert boot_observe_physical['status_record_bytes'] == 16 and boot_observe_physical['runtime_record_bytes'] == 512
    assert boot_observe_binding['borrowed_original_observation_roots'] == 4
    assert boot_observe_physical['new_resident_roots'] == boot_observe_binding['new_resident_roots'] == 0
    assert boot_observe_physical['request_relocation'] is False
    for key in ('four_original_roots_pairwise_disjoint','all_four_active_stacks_excluded',
                'each_root_has_one_writable_load','existing_resident_roots_unchanged','physical_provenance_bound'):
        assert boot_observe_physical[key] is True
    boot_observe_graph = boot_observe_binding['native_boot_observe_graph']
    assert boot_observe_graph['reachable_native_functions'] == boot_observe_binding['boot_observe_reachable_native_functions'] == 4
    assert boot_observe_graph['export_stack_bytes'] == boot_observe_binding['boot_observe_export_stack_bytes'] == 2440
    assert boot_observe_graph['direct_call_sites'] == len(boot_observe_graph['direct_calls']) == 7
    assert boot_observe_graph['all_direct_caller_debts_zero'] is True and boot_observe_graph['all_direct_call_bounds_bytes'] == 2448
    assert boot_observe_binding['boot_observe_call_stack_bytes'] == [2448] * 7
    assert [row['address'] for row in boot_observe_graph['direct_calls']] == sorted(symbols[stage + '_observe_call_site'] for stage in boot_observe_stages)
    assert all(row['target'] == symbols['native_disk_init_boot_observe'] and row['caller_debt'] == 0 and row['bound'] == 2448 for row in boot_observe_graph['direct_calls'])
    assert boot_observe_graph['complete_single_object_call_graph_closed'] is boot_observe_graph['observer_not_reachable_from_fault_or_syscall'] is True
    assert boot_observe_graph['external_call_targets'] == [] and boot_observe_graph['native_calls_executed'] == 0
    assert boot_observe_binding['boot_stack_proof'] == {key:stack[key] for key in (
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
        'minimum_capacity_multiple','additional_reserve_bytes','native_regions')}
    assert stack['maximum_stack_bytes'] == 20320 and stack['required_stack_bytes'] == 65056
    tls_component_receipt = native['tls_frame_report']
    assert identity(tls_component_receipt['path']) == tls_component_receipt
    tls_component = json.loads(Path(tls_component_receipt['path']).read_bytes())
    assert tls_component == native['tls_frame']
    assert tls_component['schema'] == 'heptakernel.disk-init-tls-frame-native.v1'
    assert tls_component['status'] == 'COMPILED' and tls_component['native_object_count'] == 6
    tls_roles = ['coordinator','owner','planner','snapshot','set','active_gs']
    assert tls_component['object_roles'] == tls_roles and tls_component['mixed_graph_roles'] == tls_roles[:5]
    assert [tls_component['objects'][role]['path'] for role in tls_roles] == native['object_paths'][97:103]
    assert [tls_component['objects'][role]['sha256'] for role in tls_roles] == native['object_sha256'][97:103]
    for row in tls_component['objects'].values():
        assert identity(row['path']) == row
    tls_gate = tls_component['linked']['graph']
    assert (tls_gate['objects'],tls_gate['records'],tls_gate['calls']) == (5,22,9)
    assert tls_component['active_gs_leaf_outside_mixed_gate'] is tls_component['tlscall_import_allowlist_unchanged'] is True
    assert tls_component['privileged_host_calls'] == tls_component['guest_executions'] == 0
    assert tls_component['runtime_qualified'] is False and tls_component['full_linux_acceptance'] == 'HOLD'
    tls_release = tls_component['released_compiler_validation']
    assert tls_release['mode'] == 'isolated-release-project'
    assert tls_release['compiler'] == tls_component['compiler'] == native['tls_compiler_inputs']['tlscall']
    assert tls_release['compiler']['sha256'] == '47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4'
    for key in ('original_validation_assertions_executed','original_source_inventory_and_tools_verified',
                'original_recursive_producer_artifact_inventory_verified'):
        assert tls_release[key] is True
    assert tls_release['validator_or_lock_modified'] is tls_release['current_runtime_source_used_as_release_source'] is False
    tls_leaf = tls_component['active_gs']
    assert tls_leaf['object'] == tls_component['objects']['active_gs']
    assert tls_leaf['stack']['export_stack_bytes'] == 712
    assert tls_leaf['stack']['with_one_call_return_bytes'] == 720
    assert tls_leaf['stack']['exactly_one_reachable_RDMSR'] is True
    assert tls_leaf['stack']['hardware_writes'] == tls_leaf['stack']['selector_writes'] == tls_leaf['stack']['swapgs'] == 0
    tls_inventory = executable_binding['tls_frame_binding']
    assert tls_inventory['kind'] == bootcall_inventory['kind']
    assert tls_inventory['native_object_count'] == 106 and tls_inventory['original_runtime_object_count'] == 97
    assert tls_inventory['added_native_object_count'] == 6 and tls_inventory['object_roles'] == tls_roles
    assert tls_inventory['typed_object_count'] == 5 and tls_inventory['typed_record_count'] == 22
    assert tls_inventory['typed_external_relocations'] == 9 and tls_inventory['independent_active_gs_leaf_count'] == 1
    for key in ('all_103_raw_objects_reread','all_103_complete_original_texts_bound',
                'unique_export_ledger_bound','complete_metadata_sections_bound',
                'only_declared_rel32_fields_changed','all_native_text_resides_in_executable_load',
                'original_tls_gate_qualified_only_for_five_object_subgraph',
                'active_gs_leaf_has_no_typed_metadata','tlscall_import_allowlist_unchanged'):
        assert tls_inventory[key] is True
    assert tls_inventory['original_tls_gate_whole_runtime_observer_executed'] is False
    assert tls_inventory['native_executions'] == tls_inventory['privileged_host_executions'] == tls_inventory['guest_executions'] == 0
    tls_metadata = tls_inventory['metadata_inventory']
    assert tls_metadata == executable_binding['tls_complete_metadata_inventory'] == bootcall_inventory['complete_runtime_metadata_inventory']
    assert tls_metadata['schema'] == 'heptakernel.disk-init-complete-runtime-metadata.v1'
    assert tls_metadata['native_object_count'] == 106 and tls_metadata['all_complete_sections_bound'] is True
    assert tls_metadata['bootcall_owner_object_indices'] == [93,94,95]
    assert tls_metadata['bootcall_metadata_bytes'] == 2656 and tls_metadata['tls_object_indices'] == list(range(97,103))
    for section, indices in (('.hia.tcabi',[97]),('.hia.kbuf',[100]),('.hia.ktls',[101])):
        assert [row['object_index'] for row in tls_metadata['sections'][section]['members']] == indices
    assert [row['object_index'] for row in tls_metadata['sections']['.hia.abi']['members'] if row['object_index']>=97] == [98,99,104]
    for row in tls_metadata['sections'].values():
        assert row['complete_ordered_raw_concatenation'] is row['unknown_tail_rejected'] is True
    assert bootcall_inventory['all_103_raw_objects_reread'] is True
    for row in executable_binding['images']:
        assert row['native'][97:103] == tls_inventory['objects']
    # NONBLOCK105 ADDITION BEGIN whole_metadata_tail
    assert tls_metadata == _nb_full_metadata
    assert tls_inventory['nonblock_object'] == _nb_exec['nonblock_owner_native_text']
    assert tls_inventory['nonblock'] == _nb_owner_binding
    assert tls_inventory['retained_current_104_objects'] is True
    assert tls_inventory['all_105_raw_objects_reread'] is True
    assert tls_inventory['all_105_complete_original_texts_bound'] is True
    # NONBLOCK105 ADDITION END whole_metadata_tail
    tls_transport = built['native_tls_frame_binding']
    assert tls_transport['kind'] == 'hia-tls-get-frame-v1'
    assert tls_transport['native_exports'] == ['native_disk_init_tls_active_gs','native_disk_init_tls_authorize','native_disk_init_tls_frame','native_disk_init_tls_get_copyout']
    assert tls_transport['root_bytes'] == [1024,32,160]
    assert (tls_transport['authorize_machine_words'],tls_transport['frame_machine_words']) == (6,4)
    assert [len(bytes.fromhex(tls_transport[key])) for key in
        ('sample_call_bytes_hex','authorize_argument_bytes_hex','authorize_call_bytes_hex','authorize_guard_bytes_hex',
         'frame_argument_bytes_hex','frame_call_bytes_hex','frame_dispatch_bytes_hex')] == [5,34,5,9,24,5,35]
    assert tls_transport['sampled_active_gs_bits'] == 64 and tls_transport['extra_stack_saves'] == 0
    assert tls_transport['handled_status'] == 0 and tls_transport['delegate_status'] == 1
    for key in ('sampled_active_gs_passed_in_r8','expected_gs_from_original_descriptor',
                'process_from_original_lifecycle_root','same_tls_root_for_authorize_and_frame',
                'full_u64_control_result','other_control_results_fail_stop','syscall_stack_proof_required'):
        assert tls_transport[key] is True
    assert tls_transport['handled_next_export'] == 'native_disk_init_callback_finish'
    assert tls_transport['ordinary_user_return_qualified'] is tls_transport['general_linux_arch_prctl_qualified'] is False
    tls_physical = built['physical_binding']['native_tls_frame_containment']
    assert tls_physical['views'] == built['physical_binding']['native_tls_frame_views']
    assert tls_physical['root_bytes'] == 1024 and tls_physical['process_root_bytes'] == 32
    assert tls_physical['captured_frame_bytes'] == 160 and tls_physical['expected_active_gs'] == symbols['gs_descriptor']
    assert tls_physical['actual_process_root'] == symbols['process_state']
    assert tls_physical['all_original_resident_parents_bound'] is True
    assert tls_physical['original_resident_parents'] == [
        dict(name=name,start=symbols[name],end=symbols[name]+size,bytes=size,kind=kind)
        for name,size,kind in (('system_context',122880,'system-context'),
            ('captured_frame',8,'mutable'),('user_context',192,'mutable'))]
    assert tls_physical['views'] == [dict(name=name,address=symbols[symbol],bytes=size,readonly=readonly)
        for name,symbol,size,readonly in (('tls','tls_context',1024,False),('process','process_state',32,True),
            ('captured_frame_slot','captured_frame',8,True),('gs_descriptor','gs_descriptor',32,True))]
    assert symbols['tls_context'] % 16 == 0 and symbols['tls_context_end'] - symbols['tls_context'] == 1024
    for key in ('all_resident_views_disjoint','tls_root_excludes_all_reserved_stacks',
                'old_resident_root_offsets_unchanged','initialization_after_actual_capture_required','single_process_single_bsp'):
        assert tls_physical[key] is True
    tls_snapshot_host, tls_snapshot_host_receipt = passed_report('build/disk-init-tls-user-snapshot-host/report.json')
    assert tls_snapshot_host['schema'] == 'heptakernel.disk-init-tls-accept-user-snapshot-host.v1'
    assert tls_snapshot_host['native_report'] == native['tls_provider_reports']['owner']
    tls_host_counts = tls_snapshot_host['observations']
    tls_expected_counts = dict(original_guarded_calls=3921,original_control_witnesses=11,
        rejected_compiled_source_controls=11,compiled_source_variants=13,guarded_native_normal_returns=3943,
        protected_original_normal_returns=18,controlled_fault_entries=4,total_native_normal_returns=3961,
        total_native_entries=3965,reused_root_observations=662,independent_replay_adds_calls=0)
    assert {key:tls_host_counts[key] for key in tls_expected_counts} == tls_expected_counts
    assert sum(tls_host_counts['categories'].values()) == 3921
    assert sum(tls_host_counts['return_counts'].values()) == 3943
    assert tls_host_counts['complete_guard_bytes'] == 3943 * 6 * 64
    assert tls_host_counts['complete_payload_bytes'] > 0
    for key in ('loaded_text_reread','complete_owned_roots_compared','accepted_refresh_mutates_exact_cache32_only'):
        assert tls_snapshot_host[key] is True
    assert tls_snapshot_host['guest_executions'] == tls_snapshot_host['privileged_provider_calls'] == tls_snapshot_host['hardware_snapshot_calls'] == 0
    assert tls_snapshot_host['physical_task_authentication'] is tls_snapshot_host['runtime_qualified'] is False
    tls_runtime_binding, tls_runtime_binding_receipt = passed_report('build/disk-init-tls-frame-binding/report.json')
    assert tls_runtime_binding['schema'] == 'heptakernel.disk-init-tls-frame-runtime-binding.v1'
    assert tls_runtime_binding['runtime_report'] == runtime_identity and tls_runtime_binding['component_report'] == tls_component_receipt
    assert tls_runtime_binding['native_object_count'] == 103 and tls_runtime_binding['preserved_predecessor_objects'] == 97
    assert tls_runtime_binding['current_native_object_count'] == 106
    assert tls_runtime_binding['current_source_TLS_logical_prefix'] is True
    assert tls_runtime_binding['historical103_bytes_all_unchanged_claimed'] is False
    assert tls_runtime_binding['rejected_controls'] == len(tls_runtime_binding['controls']) == len({row['name'] for row in tls_runtime_binding['controls']}) == 258
    assert all(row['status']=='REJECT' for row in tls_runtime_binding['controls'])
    assert sum(tls_runtime_binding['controls_by_stage'].values()) == 258
    assert tls_runtime_binding['controls_by_stage'] == {stage:sum(row['stage']==stage for row in tls_runtime_binding['controls']) for stage in {row['stage'] for row in tls_runtime_binding['controls']}}
    assert tls_runtime_binding['transport'] == tls_transport and tls_runtime_binding['physical'] == tls_physical
    assert tls_runtime_binding['metadata_inventory'] == tls_metadata and tls_runtime_binding['tls_frame_binding'] == tls_inventory
    assert tls_runtime_binding['bootcall_metadata_inventory'] == bootcall_inventory
    assert tls_runtime_binding['tls_native_graph'] == tls_stack_graph
    assert tls_runtime_binding['syscall_exit_stack_proof'] == {key:syscall_proof[key] for key in (
        'schema','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
        'initial_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes','native_regions')}
    assert tls_runtime_binding['actual_all_native_call_sites'] == 44 and tls_runtime_binding['actual_tls_call_sites'] == 3
    assert tls_runtime_binding['native_objects_added'] == 6 and tls_runtime_binding['independent_active_gs_leaf_objects'] == 1
    assert (tls_runtime_binding['mixed_graph_objects'],tls_runtime_binding['mixed_graph_records'],tls_runtime_binding['mixed_graph_external_calls']) == (5,22,9)
    assert tls_runtime_binding['metadata_bootcall_bytes'] == 2656 and tls_runtime_binding['extra_stack_saves'] == 0
    for key in ('original97_objects_preserved','complete_metadata_sections_bound','ordinary_metadata_ordered_full_section_bound',
                'sampled_gs_authority_transport_bound','raw_frame_captured_slot_bound','token_consumption_requires_original_source_binding',
                'public_contracts_and_cross_profile_imports_bound','tlscall_import_allowlist_unchanged',
                'all_original_objects_reread','copied_image_controls_bypass_image_receipt'):
        assert tls_runtime_binding[key] is True
    assert tls_runtime_binding['changed_images_executed'] == tls_runtime_binding['privileged_terminal_executions'] == 0
    assert tls_runtime_binding['native_executions'] == tls_runtime_binding['privileged_host_executions'] == tls_runtime_binding['guest_executions'] == 0
    assert tls_runtime_binding['runtime_qualified'] is False and tls_runtime_binding['full_linux_acceptance'] == 'HOLD'
    assert tls_runtime_binding['general_linux_arch_prctl_qualified'] is False
    tls_guest, tls_guest_receipt = passed_report('build/disk-init-tls-set-runtime/report.json')
    assert tls_guest['schema'] == 'heptakernel.disk-init-tls-set-runtime.v2'
    assert tls_guest['runtime_report'] == runtime_identity and tls_guest['runtime_image'] == image
    assert tls_guest['runtime_qualified'] is True and tls_guest['full_linux_acceptance'] == 'HOLD'
    assert tls_guest['complete_linux_arch_prctl'] is tls_guest['GET_copyout_qualified'] is False
    assert tls_guest['single_bsp_single_initial_task'] is True and tls_guest['SMP_NMI_SMI_MCE_qualified'] is False
    assert tls_guest['boots'] == len(tls_guest['results']) == 6
    assert tls_guest['actual_syscalls'] == tls_guest['completed_returns'] == 204
    assert tls_guest['successful_sets'] == 120 and tls_guest['invalid_sets'] == 30
    assert tls_guest['successful_gets'] == 12 and tls_guest['GET_copyout_observed'] is True
    assert sum(row['tls']['delegated_syscalls'] for row in tls_guest['results']) == 42
    assert tls_guest['actual_segment_reads'] == 278
    assert {(row['case']['board'],row['case']['variant'],row['case']['readonly']) for row in tls_guest['results']} == {
        (board,variant,readonly) for board in ('pc','q35') for variant,readonly in (('a',False),('b',False),('b',True))}
    for row in tls_guest['results']:
        assert row['status'] == 'PASS' and row['runtime_image'] == image and row['disk_unchanged'] is True
        assert row['tls']['complete_root_bytes_compared'] == 1024 and row['tls']['record_bytes_compared'] == 1088
        assert row['tls']['full_return_register_bytes_compared'] == 5440
        assert row['tls']['generation'] == row['tls']['successful_sets'] == 20 and row['tls']['invalid_sets'] == 5
        assert row['tls']['delegated_syscalls'] == row['observations']['actual_native_frame_bridge_calls'] == 7
        assert row['tls']['successful_gets'] == 2 and row['tls']['complete_get_plan_bytes_compared'] == 256
        assert row['tls']['actual_segment_reads'] == (51 if row['case']['variant']=='a' else 44)
        assert row['observations']['actual_syscalls'] == row['observations']['completed_returns'] == 34
        assert row['observations']['full_final_user_code_data_stack_bytes_compared'] == 24576
        assert row['observations']['full_device_snapshot_bytes_compared'] == row['backing_disk_bytes_compared'] == 4194304
        assert row['tls']['final_full_u64_bases_compared'] is row['tls']['frozen_last_successful_material_preserved'] is True
    assert tls_guest['all_sources_tools_runtime_and_disks_reread'] is True

    get_component_receipt = native['tls_get_copyout_report']
    assert identity(get_component_receipt['path']) == get_component_receipt
    get_component = json.loads(Path(get_component_receipt['path']).read_bytes())
    assert get_component == native['tls_get_copyout']
    assert get_component['schema'] == 'heptakernel.disk-init-tls-get-copyout-native.v1'
    assert get_component['status'] == 'COMPILED'
    assert get_component['providers_runtime_report'] == tls_prefix_receipt
    assert (get_component['native_object_count'],get_component['new_caller_objects'],get_component['original_provider_objects']) == (5,1,4)
    assert (get_component['userview_abi_records'],get_component['caller_external_call_sites'],get_component['transitive_external_call_sites']) == (4,3,4)
    assert get_component['objects']['caller']['path'] == native['object_paths'][103]
    assert get_component['objects']['caller']['sha256'] == native['object_sha256'][103]
    assert get_component['compiler'] == native['compiler_identities']['user_views']
    assert get_component['native_executions'] == get_component['privileged_host_executions'] == get_component['guest_executions'] == 0
    assert get_component['runtime_qualified'] is get_component['mixed_profile_prelink_claimed'] is False
    assert get_component['full_linux_acceptance'] == 'HOLD'
    for receipt in get_component['objects'].values():
        assert identity(receipt['path']) == receipt
    assert executable_binding['tls_get_binding'] == tls_inventory
    assert executable_binding['tls_get_retained_current_prefix_objects'] == 103
    assert executable_binding['tls_get_complete_added_text_bound'] is executable_binding['tls_get_complete_added_metadata_bound'] is True
    assert executable_binding['tls_get_whole_runtime_gate_claimed'] is False
    assert tls_inventory['all_104_raw_objects_reread'] is tls_inventory['all_104_complete_original_texts_bound'] is True
    assert tls_inventory['tls_coordinator_changed_for_GET'] is True
    assert tls_inventory['historical103_objects_all_unchanged_claimed'] is False
    assert (tls_inventory['unchanged_historical_role_count'],tls_inventory['current_tls_coordinator_object_index'],tls_inventory['added_GET_caller_object_index']) == (102,97,103)
    get_userviews = tls_inventory['userviews_binding']
    assert get_userviews['schema'] == 'heptakernel.disk-init-fionbio-userviews-inventory.v1'
    assert get_userviews['kind'] == bootcall_inventory['kind']
    assert get_userviews['native_object_count'] == 106
    assert get_userviews['owner_object_indices'] == [75,103,105]
    assert get_userviews['metadata_bytes'] == 9376
    assert get_userviews['metadata_offsets'] == [0,6432,7744]
    assert get_userviews['metadata_member_bytes'] == [6432,1312,1632]
    assert get_userviews['caller_count'] == 3 and get_userviews['record_counts'] == [20,4,5]
    assert get_userviews['caller_external_call_counts'] == [35,3,2]
    assert (get_userviews['get_external_call_count'],get_userviews['get_caller_direct_import_count']) == (4,3)
    assert [row['object_index'] for row in tls_metadata['sections']['.hia.uabi']['members']] == [75,103,105]
    for key in ('complete_section_ordered_raw_concatenation','unknown_tail_rejected',
                'caller_and_provider_complete_texts_bound','ordinary_signatures_exactly_bound',
                'kernel_usercopy_six_scalar_transport_preserved'):
        assert get_userviews[key] is True
    assert get_userviews['kernel_usercopy_typed_metadata_invented'] is get_userviews['mixed_profile_native_gate_claimed'] is False
    for row in executable_binding['images']:
        assert row['native'][103] == tls_inventory['get_copyout_object']
    assert tls_transport['control_domain'] == [0,1,2,3]
    assert (tls_transport['owned_get_status'],tls_transport['legacy_get_status']) == (2,3)
    assert tls_transport['same_tls_root_for_get_copyout'] is tls_transport['get_mode_bound_to_exact_work_root'] is True
    assert tls_transport['get_copyout_machine_words'] == 6
    assert len(tls_transport['get_copyout_transports']) == 2
    for row,mode,work,size,token in zip(tls_transport['get_copyout_transports'],
            ('legacy','owned'),('user_first','system_context'),(8192,122880),(3,2),strict=True):
        assert (row['mode'],row['work_root'],row['work_address'],row['work_bytes'],row['token']) == (mode,work,symbols[work],size,token)
        assert row['root_bytes'] == [160,1024,size] and row['machine_words'] == 6
        assert [len(bytes.fromhex(row[key])) for key in ('argument_bytes_hex','call_bytes_hex','guard_bytes_hex')] == [37,5,14]
        assert row['full_u64_result'] is True and row['handled_result'] == row['extra_stack_saves'] == 0
        assert row['next_export'] == 'native_disk_init_callback_finish'
    assert tls_physical['get_copyout_work_roots'] == [
        dict(name=name,start=symbols[name],end=symbols[name]+size,bytes=size,kind=kind,one_shot_token=token)
        for name,size,kind,token in (('system_context',122880,'system-context',2),('user_first',8192,'copy-window',3))]
    assert tls_physical['legacy_user_virtual_range'] == [0x600000,0x602000]
    assert tls_physical['legacy_user_backing_bytes'] == 8192 and tls_physical['owned_work_bytes'] == 122880
    assert symbols['user_second'] == symbols['user_first'] + 4096 and symbols['COPY_BASE'] == 0x600000
    get_graph = syscall_proof['get_graph']
    assert get_graph == syscall_controls['get_graph']
    assert get_graph['kind'] == 'hia-tls-get-frame-v1'
    assert get_graph['export'] == 'native_disk_init_tls_get_copyout'
    assert get_graph['native_regions'] == 5 and get_graph['object_roles'] == ['caller','arch_plan','usercopy_plan','ownership','transfer']
    assert get_graph['object_paths'] == [native['object_paths'][get_userviews['get_object_indices'][role]] for role in get_graph['object_roles']]
    assert get_graph['cross_object_call_count'] == len(get_graph['cross_object_calls']) == 4
    assert get_graph['caller_direct_import_count'] == 3
    assert get_graph['export_stack_bytes'] == get_component['stack']['export_stack_bytes'] == 24376
    assert get_graph['with_one_call_return_bytes'] == get_component['stack']['with_one_call_return_bytes'] == 24384
    assert get_graph['with_callback_debt_bytes'] == 24608
    assert get_graph['reachable_functions'] == len(get_graph['functions']) == get_component['stack']['reachable_functions'] == 73
    assert get_graph['shared_original_functions'] and get_graph['shared_tls_functions']
    assert get_graph['additional_callback_stack_saves'] == 0
    for key in ('all_five_object_roles_reachable','shared_provider_functions_exactly_equal',
                'original_TLS_graph_disjointness_preserved','no_new_privileged_allowlist',
                'kernel_scalar_copy_provider_not_misrepresented_as_typed','ordinary_return_only'):
        assert get_graph[key] is True
    assert tls_stack_graph['exports']['native_disk_init_tls_frame']['export_stack_bytes'] == 17064
    get_host, get_host_receipt = passed_report('build/disk-init-tls-get-copyout-host/report.json')
    assert get_host['schema'] == 'heptakernel.disk-init-tls-get-copyout-host.v1'
    assert get_host['native_report'] == get_component_receipt
    assert get_host['native_entry_calls'] == get_host['counts']['native_entry_calls'] == 1963
    assert get_host['protected_shape_cases'] == 36 and get_host['rejected_native_variants'] == 12
    assert get_host['native_entry_calls_including_protected_shapes'] == 1999 and get_host['native_mutation_entry_attempts'] == 12
    assert get_host['counts']['complete_root_bytes_compared'] == 813618912
    assert get_host['counts']['guard_bytes_compared'] == 1005056
    assert get_host['counts']['refusal_all_user_bytes_unchanged'] == 1269
    assert get_host['counts']['full_owner_320_and_SET_evidence_336_preserved'] == 1963
    assert get_host['independent_saved_replay']['independent_replay_adds_native_calls'] == 0
    for key in ('real_HIA_caller_and_three_ordinary_providers_executed','explicit_privileged_copy_double',
                'complete_owner_and_SET_evidence_preserved','all_user_refusals_before_privileged_double',
                'all_original_sources_compilers_and_objects_reread','saved_full_root_bytes_available'):
        assert get_host[key] is True
    assert get_host['privileged_host_executions'] == get_host['guest_executions'] == 0
    assert get_host['runtime_qualified'] is get_host['actual_page_table_permission_or_fault_recovery_qualified'] is False
    assert get_host['full_linux_acceptance'] == 'HOLD'
    get_binding, get_binding_receipt = passed_report('build/disk-init-tls-get-binding/report.json')
    assert get_binding['schema'] == 'heptakernel.disk-init-tls-get-runtime-binding.v1'
    assert get_binding['runtime_report'] == runtime_identity and get_binding['component_report'] == get_component_receipt
    assert get_binding['native_object_count'] == 104 and get_binding['current_source_predecessor_objects'] == 103
    # NONBLOCK105 ADDITION BEGIN GET_current_scope
    assert get_binding['current_native_object_count'] == 106
    assert get_userviews['retained_GET_prefix_object_count'] == 104
    assert get_userviews['ordinary_extension_object_index'] == 104
    # NONBLOCK105 ADDITION END GET_current_scope
    assert get_binding['preserved_original_runtime_objects'] == 97 and get_binding['current_source_logical_prefix'] is True
    assert get_binding['historical103_objects_all_unchanged_claimed'] is False
    assert (get_binding['rewritten_coordinator_object_index'],get_binding['new_get_caller_object_index']) == (97,103)
    assert get_binding['rejected_controls'] == len(get_binding['controls']) == len({row['name'] for row in get_binding['controls']}) == 202
    assert all(row['status']=='REJECT' for row in get_binding['controls'])
    assert sum(get_binding['controls_by_stage'].values()) == 202
    assert get_binding['controls_by_stage'] == {'preserved-current-source103-report':3,'strict104-inventory':12,'strict103-default-remains-strict':2,'actual-get-instruction-transport':72,'actual-get-symbol-boundary':10,'actual-get-work-root':8,'complete-get-native-text':8,'actual-get-export-symbol-entry':8,'complete-two-caller-metadata':18,'whole-userviews-section-boundary':10,'complete-metadata-section-inventory':2,'independently-authored-get-raw-contract':18,'complete-third-caller-metadata':16,'authenticated106-to105-prefix':4,'strict106-complete-inventory':9,'strict105-default-remains-strict':2}
    assert get_binding['controls_by_stage'] == {stage:sum(row['stage']==stage for row in get_binding['controls']) for stage in {row['stage'] for row in get_binding['controls']}}
    assert get_binding['transport'] == tls_transport and get_binding['physical'] == tls_physical
    assert get_binding['metadata_inventory'] == tls_metadata and get_binding['userviews_binding'] == get_userviews
    assert get_binding['bootcall_metadata_inventory'] == bootcall_inventory and get_binding['get_native_graph'] == get_graph
    assert get_binding['syscall_exit_stack_proof'] == {key:syscall_proof[key] for key in
        ('schema','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
         'initial_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes','native_regions')}
    assert (get_binding['actual_all_native_call_sites'],get_binding['actual_get_copyout_call_sites']) == (44,2)
    assert (get_binding['get_graph_objects'],get_binding['get_graph_external_calls'],get_binding['get_caller_direct_imports']) == (5,4,3)
    assert (get_binding['tls_graph_objects'],get_binding['tls_graph_external_calls']) == (6,9)
    assert (get_binding['metadata_userviews_bytes'],get_binding['metadata_bootcall_bytes']) == (9376,2656)
    for key in ('complete_metadata_sections_bound','ordinary_metadata_ordered_full_section_bound',
                'original_SET_source_bodies_preserved','tlscall_import_allowlist_unchanged',
                'shared_native_functions_compared_exactly','all_original_objects_reread','copied_image_controls_bypass_image_receipt'):
        assert get_binding[key] is True
    assert get_binding['extra_stack_saves'] == get_binding['native_executions'] == get_binding['privileged_host_executions'] == get_binding['guest_executions'] == 0
    assert get_binding['changed_images_executed'] == 0 and get_binding['runtime_qualified'] is False
    assert get_binding['general_linux_arch_prctl_qualified'] is False and get_binding['full_linux_acceptance'] == 'HOLD'
    get_guest, get_guest_receipt = passed_report('build/disk-init-tls-get-runtime/report.json')
    assert get_guest['schema'] == 'heptakernel.disk-init-tls-get-runtime.v1'
    assert get_guest['runtime_report'] == runtime_identity and get_guest['runtime_image'] == image
    assert get_guest['runtime_qualified'] is get_guest['bounded_tls_get_copyout_qualified'] is True
    assert get_guest['development_filtered'] is False and get_guest['full_linux_acceptance'] == 'HOLD'
    assert get_guest['boots'] == len(get_guest['results']) == 6
    assert get_guest['actual_syscalls'] == get_guest['completed_returns'] == 210
    assert (get_guest['get_syscalls'],get_guest['successful_gets'],get_guest['refused_gets']) == (108,56,52)
    assert get_guest['successful_sets'] == 30 and get_guest['native_copied_bytes'] == 448
    assert get_guest['partial_prefix_refusals'] == 14 and get_guest['short_positive_transfers'] == 0
    assert (get_guest['legacy_get_syscalls'],get_guest['owned_get_syscalls']) == (10,98)
    assert get_guest['actual_segment_reads'] == 80 and get_guest['two_segment_transfers'] == 14
    assert get_guest['noncontiguous_two_segment_transfers'] >= 4
    assert (get_guest['complete_tls_root_bytes_compared'],get_guest['complete_tls_observation_bytes_compared']) == (6144,6720)
    assert {(row['case']['board'],row['case']['variant'],row['case']['readonly']) for row in get_guest['results']} == {
        (board,variant,readonly) for board in ('pc','q35') for variant,readonly in (('a',False),('b',False),('b',True))}
    for row in get_guest['results']:
        assert row['status'] == 'PASS' and row['runtime_image'] == image and row['disk_unchanged'] is True
        assert row['program_created_after_runtime_and_observer_freeze'] is True
        assert row['guest_memory_or_register_mutation'] is False and row['external_qmp_quit'] is True
        assert row['backing_disk_bytes_compared'] == 4194304
        assert row['observations']['actual_syscalls'] == row['observations']['completed_returns'] == 35
        assert row['observations']['complete_tls_root_bytes_compared'] == 1024
    for key in ('one_runtime_image_for_all_cases','user_program_is_normal_disk_input','external_readonly_qmp_observation',
                'program_generation_after_input_freeze','all_anonymous_pages_released','initial_six_frames_retained',
                'all_transferred_physical_pages_observed_in_full','all_sources_tools_runtime_and_disk_inputs_reread'):
        assert get_guest[key] is True
    for key in ('live_guest_memory_modified','runtime_test_oracle','runtime_syscall_quota',
                'general_usercopy_or_linux_compatibility_qualified','complete_linux_arch_prctl_qualified',
                'supervisor_fault_recovery_qualified','scheduler_or_smp_qualified','initial_six_frame_release_qualified'):
        assert get_guest[key] is False
    assert get_guest['privileged_host_executions'] == 0

    cr3_refusal, cr3_refusal_receipt = passed_report('build/disk-init-cr3-refusal/report.json')
    assert cr3_refusal['schema'] == 'heptakernel.disk-init-cr3-refusal-qualification.v1'
    assert cr3_refusal['runtime_report'] == runtime_identity and cr3_refusal['original_image'] == image
    assert cr3_refusal['unchanged_native_object_count'] == 106
    assert cr3_refusal['actual_guest_executions'] == cr3_refusal['native_cr3_refusals'] == len(cr3_refusal['results']) == 4
    assert cr3_refusal['actual_syscalls'] == cr3_refusal['device_initialization_calls'] == 0
    assert cr3_refusal['runtime_qualified'] is False and cr3_refusal['full_linux_acceptance'] == 'HOLD'
    assert cr3_refusal['test_only_caller_variants'] is True
    assert cr3_refusal['standard_caller_binding_claimed'] is cr3_refusal['native_implementation_changed'] is False
    assert cr3_refusal['original_runtime_reverified'] is cr3_refusal['all_sources_tools_and_images_reread'] is True
    assert cr3_refusal['fixture_created_after_all_images_frozen'] is True
    refusal_statuses = {'stale-expected-root':9,'invalid-physical-width':6}
    assert set(cr3_refusal['variants']) == set(refusal_statuses)
    assert {(row['variant'],row['board']) for row in cr3_refusal['results']} == {(name,board) for name in refusal_statuses for board in ('pc','q35')}
    for name, variant in cr3_refusal['variants'].items():
        assert variant['schema'] == 'heptakernel.disk-init-cr3-refusal-image.v1'
        assert variant['native_object_sha256'] == native['object_sha256']
        variant_binding = variant['argument_binding']
        assert variant_binding['standard_caller_binding_claimed'] is False
        for key in ('test_only_caller_variant','native_objects_unchanged','all_other_allocated_bytes_identical'):
            assert variant_binding[key] is True
        assert len(bytes.fromhex(variant_binding['before_hex'])) == len(bytes.fromhex(variant_binding['after_hex'])) == 32
        assert variant_binding['operand_address'] == symbols['paging_activate_arguments_site']
        assert variant_binding['candidate_root'] == symbols['pml4']
        assert variant_binding['expected_root'] == symbols['pml4'] + (4096 if name == 'stale-expected-root' else 0)
        assert variant_binding['physical_bits'] == (32 if name == 'stale-expected-root' else 31)
        assert variant_binding['native_call_binding'] == built['native_call_binding']
        assert variant_binding['native_boot_policy_binding'] == built['native_boot_policy_binding']
        assert len(variant_binding['images']) == 2
        assert variant_binding['images'][0]['changed_bytes'] == variant_binding['images'][1]['changed_bytes']
    for result in cr3_refusal['results']:
        observed = result['observations']
        expected_status = refusal_statuses[result['variant']]
        assert result['status'] == observed['status'] == 'PASS'
        assert observed['native_refusal_status'] == expected_status and observed['native_cr3_calls'] == 1
        assert observed['reload_state_words'] == [1,expected_status]
        assert observed['runtime_diagnostics_bytes_compared'] == 256
        assert len(observed['exact_runtime_state_words']) == 32 and observed['exact_runtime_state_words'][2:4] == [2,expected_status]
        assert observed['actual_cr3'] == observed['expected_live_cr3'] == symbols['pml4']
        assert observed['no_cr3_change_observed'] is observed['stale_root_was_not_activated'] is True
        assert observed['device_initialization_calls'] == observed['snapshot_calls'] == observed['actual_syscalls'] == observed['completed_returns'] == 0
        assert observed['frame_vfs_process_bytes_compared'] == 13712 and observed['backing_disk_unchanged'] is True
        assert observed['standard_caller_binding_claimed'] is observed['general_recovery_or_smp_claimed'] is False
        pic_roots = [row for row in observed['untouched_roots'] if row['name'] == 'pic_mask_state']
        assert pic_roots == [dict(name='pic_mask_state',bytes=16,sha256=hashlib.sha256(bytes(16)).hexdigest())]
    cr3_refusal_manifest = cr3_refusal['artifact_manifest']
    assert identity(cr3_refusal_manifest['path'])['sha256'] == cr3_refusal_manifest['sha256']
    cr3_refusal_files = json.loads(Path(cr3_refusal_manifest['path']).read_bytes())
    assert len(cr3_refusal_files) == cr3_refusal_manifest['files'] and cr3_refusal_manifest['all_artifacts_reread'] is True
    for name, row in cr3_refusal_files.items():
        observed = identity(Path(cr3_refusal_receipt['path']).parent / name)
        assert {key:observed[key] for key in ('bytes','sha256')} == row
    report = dict(schema='heptakernel.coordinated-runtime-ci-receipt.v1',
        status='OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX',
        runtime_target_count=102,
        preserved_runtime_target_count=99,
        added_runtime_targets=['test-native-disk-init-tls-get-copyout', 'test-disk-init-tls-get-binding', 'test-disk-init-tls-get-runtime'],
        requested_runtime_targets=["test-native-disk-init-boot-observe","test-disk-init-boot-observe-binding","test-native-disk-init-paging-activate","test-disk-init-paging-activate-binding","test-native-disk-init-activation-start","test-disk-init-activation-start-binding","test-native-disk-init-stop-start","test-disk-init-stop-start-binding","test-native-disk-init-boot-progress","test-disk-init-boot-progress-binding","test-native-disk-init-storage-prepare","test-disk-init-storage-prepare-binding","test-native-disk-init-callback-finish","test-disk-init-callback-finish-binding","test-native-disk-init-callback-observe","test-disk-init-callback-observe-transport","test-disk-init-callback-observe-binding","test-native-disk-init-exit-publish","test-disk-init-exit-publish-transport","test-disk-init-exit-publish-binding","test-disk-init-syscall-exit-stack","test-native-disk-init-fault-publish","test-disk-init-fault-publish-transport","test-disk-init-fault-publish-binding","test-disk-init-fault-stack","test-disk-init-paging-start-binding","test-native-disk-init-paging-start","test-disk-init-anon-start-binding","test-native-disk-init-anon-start","test-disk-init-pages-start-binding","test-disk-init-context-start-binding","test-disk-init-stack-start-binding","test-disk-init-resource-layout","test-disk-init-arena-entry","test-disk-init-boot-stack","test-native-disk-init-exec-fetch","test-native-disk-init-exec-prepare","test-native-disk-init-exec-start","test-disk-init-exec-start-binding","test-disk-init-exec-fetch-runtime","test-native-disk-boot-memory","test-native-disk-init-user-paging","test-native-disk-init-descriptors","test-native-disk-init-elf-pages","test-native-disk-init-user-context","test-native-disk-init-elf-layout","test-native-disk-init-start-stack","test-native-vfs-fstat","test-disk-init-runtime-cache","test-native-vfs-frame-bridge","test-disk-init-runtime","test-disk-init-runtime-readonly","test-disk-init-process","test-disk-init-cr3-refusal","test-disk-init-stop-paths","test-disk-init-timer","test-native-disk-init-pmm","test-native-disk-init-memory-admit","test-disk-init-memory-admit-binding","test-native-disk-init-memory-start","test-disk-init-memory-start-binding","test-native-disk-init-user-memory-claim","test-disk-init-pmm-runtime","test-disk-init-loader-alias-retire-reference","test-disk-init-loader-alias-retire-refusal","test-native-disk-init-anon-model","test-native-disk-init-anon-ownership","test-native-disk-init-anon-coordinator","test-native-disk-init-anon-zero-readers","test-disk-init-anon-runtime","test-disk-init-mprotect-runtime","test-disk-init-mprotect-faults","test-native-disk-init-usercopy-plan","test-native-vfs-path-stat","test-native-vfs-newfstatat","test-disk-init-path-stat-runtime","test-disk-init-newfstatat-runtime","test-disk-init-usercopy-runtime","test-disk-init-owned-fstat-runtime","test-disk-init-owned-pio-runtime","test-disk-init-owned-stat-runtime","test-disk-init-owned-stat-metadata","test-disk-init-owned-path-caller","test-disk-init-owned-path-runtime","test-disk-init-owned-open-caller","test-disk-init-owned-open-runtime","test-disk-init-owned-iovec-caller","test-disk-init-owned-iovec-runtime","test-disk-init-owned-piov-caller","test-disk-init-owned-piov-runtime","test-disk-init-owned-piov2-caller","test-disk-init-owned-piov2-runtime","test-disk-init-owned-fionread-caller","test-disk-init-owned-fionread-runtime","test-disk-init-ioctl-cloexec-caller","test-disk-init-ioctl-cloexec-runtime","test-native-disk-init-tls-user-snapshot","test-disk-init-tls-frame-binding","test-disk-init-tls-set-runtime","test-native-disk-init-tls-get-copyout","test-disk-init-tls-get-binding","test-disk-init-tls-get-runtime"],
        tls_component_report=tls_component_receipt,tls_released_compiler_validation=tls_release,
        tls_complete_metadata_inventory=tls_metadata,tls_transport=tls_transport,tls_physical=tls_physical,
        tls_snapshot_host_report=tls_snapshot_host_receipt,tls_snapshot_host_observations=tls_host_counts,
        tls_runtime_binding_report=tls_runtime_binding_receipt,
        tls_get_component_report=get_component_receipt,tls_get_userviews_binding=get_userviews,
        tls_get_host_report=get_host_receipt,tls_get_host_counts=get_host['counts'],
        tls_get_runtime_binding_report=get_binding_receipt,tls_get_native_graph=get_graph,
        tls_get_guest_report=get_guest_receipt,tls_get_guest_counts={key:get_guest[key] for key in
            ('boots','actual_syscalls','completed_returns','get_syscalls','successful_gets','refused_gets',
             'native_copied_bytes','partial_prefix_refusals','actual_segment_reads')},
        current_source_TLS_prefix_receipt=tls_prefix_receipt,current_source_TLS_prefix_objects=103,
        historical103_objects_all_unchanged_claimed=False,
        tls_guest_report=tls_guest_receipt,tls_guest_observations={key:tls_guest[key] for key in
            ('boots','actual_syscalls','completed_returns','successful_sets','invalid_sets','successful_gets','actual_segment_reads')},
        source_commit=args.source_commit,
        build_report_sha256=hashlib.sha256(raw).hexdigest(),
        image=image, native_object_count=native['linked_object_count'],
        preserved_predecessor_objects=native['tls_frame_existing_objects_unchanged'],
        preserved_boot_observe_predecessor_objects=native['boot_observe_existing_objects_unchanged'],
        preserved_boot_observe_runtime_report=boot_observe_layer_receipt,
        preserved_paging_activate_predecessor_objects=native['paging_activate_existing_objects_unchanged'],
        preserved_paging_activate_runtime_report=paging_layer_receipt,
        preserved_activation_start_predecessor_objects=native['activation_start_existing_objects_unchanged'],
        preserved_activation_start_runtime_report=activation_layer_receipt,
        preserved_stop_start_predecessor_objects=native['stop_start_existing_objects_unchanged'],
        preserved_stop_start_runtime_report=stop_layer_receipt,
        preserved_boot_progress_predecessor_objects=native['boot_progress_existing_objects_unchanged'],
        preserved_boot_progress_runtime_report=progress_layer_receipt,
        preserved_storage_prepare_predecessor_objects=native['storage_prepare_existing_objects_unchanged'],
        preserved_storage_prepare_runtime_report=storage_layer_receipt,
        preserved_callback_finish_predecessor_objects=native['callback_finish_existing_objects_unchanged'],
        preserved_callback_finish_runtime_report=finish_layer_receipt,
        preserved_callback_observe_predecessor_objects=native['callback_observe_existing_objects_unchanged'],
        preserved_callback_observe_runtime_report=observer_layer_receipt,
        preserved_exit_predecessor_objects=native['exit_publish_existing_objects_unchanged'],
        preserved_exit_runtime_report=exit_layer_receipt,
        preserved_fault_predecessor_objects=native['fault_publish_existing_objects_unchanged'],
        preserved_fault_runtime_report=fault_layer_receipt,
        preserved_paging_predecessor_objects=native['paging_start_existing_objects_unchanged'],
        preserved_vm_dependency_objects=native['anon_start_preserved_vm_dependency_objects'],
        source_inputs=len(built['source_inputs']),
        ordinary_graph_sizes=native['ordinary_graph_sizes'],
        boot_stack={key:stack[key] for key in ('configured_stack_bytes',
            'required_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')},
        anon_start_host={key:host[key] for key in ('actual_coordinator_calls',
            'observed_controlled_import_calls','controlled_shape_refusals',
            'compiled_normal_return_controls','actual_privileged_provider_calls','guest_executions')},
        anon_start_binding_controls=binding['rejected_controls'],
        paging_start_host={key:paging_host[key] for key in ('actual_coordinator_calls',
            'original_provider_admitted_calls','observed_controlled_import_calls',
            'original_graph_shape_refusals','controlled_graph_shape_refusals',
            'compiled_normal_return_controls','guest_executions')},
        paging_start_binding_controls=paging_binding['rejected_controls'],
        bootcall_compiler=bootcall_compiler,bootcall_bootstrap_report=bootcall_bootstrap_receipt,
        bootcall_lock=bootcall_lock,bootcall_qualification=native['toolchains']['bootcall'],
        boot_observe_component=boot_observe_component,
        boot_observe_host_report=boot_observe_host_receipt,
        boot_observe_host={key:boot_observe_host[key] for key in (
            'original_campaign_calls','original_control_witness_calls','unmodified_owner_calls',
            'unmodified_admitted_event_returns','unmodified_refusals','compiled_normal_return_calls',
            'compiled_source_variants','total_guarded_normal_returns','protected_original_calls',
            'compiled_protected_fault_entries','total_native_normal_returns','total_native_function_entries',
            'repeated_same_allocation_calls','guest_executions','privileged_host_executions')},
        boot_observe_trace_readback=boot_observe_replay,
        boot_observe_protected_shapes=boot_observe_protected,
        boot_observe_host_artifacts={key:boot_observe_host[key] for key in (
            'seed','case_inventory','trace','attempts','artifact_manifest')},
        boot_observe_binding_report=boot_observe_binding_receipt,
        boot_observe_binding_controls=boot_observe_binding['rejected_controls'],
        boot_observe_binding_controls_by_stage=boot_observe_binding['controls_by_stage'],
        boot_observe_binding_native_executions=boot_observe_binding['native_executions'],
        boot_observe_binding_guest_executions=boot_observe_binding['guest_executions'],
        boot_observe_native_text=boot_observe_text,
        boot_observe_transport=boot_observe_transport,boot_observe_physical=boot_observe_physical,
        boot_observe_native_graph=boot_observe_graph,
        boot_observe_boot_stack_proof=boot_observe_binding['boot_stack_proof'],
        boot_observe_ordinary_graphs_added=boot_observe_binding['ordinary_graphs_added'],
        paging_activate_cr3_refusal_report=cr3_refusal_receipt,paging_activate_cr3_refusal_manifest=cr3_refusal_manifest,
        paging_activate_cr3_refusal_guest_executions=cr3_refusal['actual_guest_executions'],
        paging_activate_cr3_refusal_observations=[row['observations'] for row in cr3_refusal['results']],
        paging_activate_binding_report=paging_activate_binding_receipt,
        paging_activate_binding_controls=paging_activate_binding['rejected_controls'],
        paging_activate_binding_controls_by_stage=paging_activate_binding['controls_by_stage'],
        paging_activate_binding_native_executions=paging_activate_binding['native_executions'],
        paging_activate_binding_guest_executions=paging_activate_binding['guest_executions'],
        paging_activate_transport=paging_activate_transport,paging_activate_physical=paging_activate_physical,
        paging_activate_original_privileged_import_binding=paging_activate_binding['original_privileged_import_binding'],
        paging_activate_export_stack_bytes=paging_activate_binding['paging_activate_export_stack_bytes'],
        paging_activate_original_reload_export_stack_bytes=paging_activate_binding['original_reload_export_stack_bytes'],
        paging_activate_original_pic_export_stack_bytes=paging_activate_binding['original_pic_export_stack_bytes'],
        paging_activate_native_graph=paging_activate_graph,
        paging_activate_boot_stack_proof=paging_activate_binding['boot_stack_proof'],
        paging_activate_ordinary_graphs_added=paging_activate_binding['ordinary_graphs_added'],
        paging_activate_component=paging_activate_component,
        paging_activate_host={key:paging_activate_host[key] for key in ('actual_coordinator_calls',
            'guarded_original_calls','protected_bad_shape_calls','controlled_terminal_calls',
            'compiled_normal_return_controls','compiled_control_terminal_calls','total_native_coordinator_calls',
            'actual_privileged_terminal_calls','guest_executions')},
        paging_activate_host_report=paging_activate_host_receipt,paging_activate_trace_readback=paging_activate_replay,
        paging_activate_protected_shapes=paging_activate_protected,
        paging_activate_host_artifacts={key:paging_activate_host[key] for key in (
            'seed','case_inventory','trace','attempts','protected_trace','protected_attempts')},
        paging_activate_native_text=paging_activate_text,
        paging_activate_actual_guest_observations=paging_activate_guest_observations,
        paging_activate_actual_guest_boots=len(paging_activate_guest_observations),
        activation_start_component=activation_component,
        activation_start_host={key:activation_host[key] for key in ('actual_coordinator_calls',
            'guarded_original_calls','protected_bad_shape_calls','controlled_terminal_calls',
            'compiled_normal_return_controls','compiled_control_terminal_calls','total_native_coordinator_calls',
            'actual_privileged_terminal_calls','guest_executions')},
        activation_start_host_report=activation_host_receipt,activation_start_trace_readback=activation_replay,
        activation_start_protected_shapes=activation_protected,
        activation_start_host_artifacts={key:activation_host[key] for key in (
            'case_inventory','trace','attempts','protected_trace','protected_attempts')},
        activation_start_binding_report=activation_binding_receipt,
        activation_start_binding_controls=activation_binding['rejected_controls'],
        activation_start_binding_controls_by_stage=activation_binding['controls_by_stage'],
        activation_start_binding_native_executions=activation_binding['native_executions'],
        activation_start_binding_guest_executions=activation_binding['guest_executions'],
        activation_start_transport=activation_transport,activation_start_physical=activation_physical,
        activation_start_original_privileged_import_binding=activation_binding['original_privileged_import_binding'],
        activation_start_export_stack_bytes=activation_binding['activation_start_export_stack_bytes'],
        activation_start_original_idt_export_stack_bytes=activation_binding['original_idt_export_stack_bytes'],
        activation_start_original_tss_export_stack_bytes=activation_binding['original_tss_export_stack_bytes'],
        activation_start_native_graph=activation_graph,
        activation_start_boot_stack_proof=activation_binding['boot_stack_proof'],
        activation_start_ordinary_graphs_added=activation_binding['ordinary_graphs_added'],
        bootcall_metadata_inventory=bootcall_inventory,
        activation_start_native_text=activation_text,
        activation_actual_guest_reports=activation_guest_reports,
        activation_actual_guest_observations=activation_guest_observations,
        activation_actual_guest_boots=len(activation_guest_observations),
        stop_start_component=stop_component,
        stop_start_host={key:stop_host[key] for key in ('actual_coordinator_calls',
            'guarded_original_calls','protected_bad_shape_calls','controlled_terminal_calls',
            'compiled_normal_return_controls','compiled_control_terminal_calls','total_native_coordinator_calls',
            'actual_privileged_terminal_calls','host_halting_executions','guest_executions')},
        stop_start_host_report=stop_host_receipt,stop_start_trace_readback=stop_replay,
        stop_start_protected_shapes=stop_protected,
        stop_start_host_artifacts={key:stop_host[key] for key in (
            'seed','case_inventory','trace','attempts','protected_trace','protected_attempts')},
        stop_start_binding_report=stop_binding_receipt,
        stop_start_binding_controls=stop_binding['rejected_controls'],
        stop_start_binding_native_executions=stop_binding['native_executions'],
        stop_start_binding_guest_executions=stop_binding['guest_executions'],
        stop_start_transport=stop_binding['transport'],stop_start_physical=stop_binding['physical'],
        stop_start_native_text=stop_binding['native_text'],
        stop_start_original_privileged_import_binding=stop_binding['original_privileged_import_binding'],
        stop_start_export_stack_bytes=stop_binding['stop_start_export_stack_bytes'],
        stop_start_original_reporter_export_stack_bytes=stop_binding['original_reporter_export_stack_bytes'],
        stop_start_stack_proofs=stop_binding['stack_proofs'],
        stop_start_native_stop_graphs=stop_binding['native_stop_graphs'],
        stop_start_ordinary_graphs_added=stop_binding['ordinary_graphs_added'],
        boot_stack_controls_report=boot_controls_receipt,
        boot_stack_controls=boot_controls['rejection_controls'],
        stop_paths_report=stop_paths_receipt,stop_paths_artifact_manifest=stop_paths_manifest,
        stop_paths={key:stop_paths[key] for key in ('actual_guest_executions','delivered_exceptions',
            'native_stop_report_calls','native_stop_start_calls','exact_debug_bytes_compared',
            'actual_syscalls','unchanged_native_object_count','full_u64_diagnostic_transport_observed',
            'bounded_cpl3_fail_stop_qualified','runtime_qualified')},
        boot_progress_component=progress_component,
        boot_progress_host={key:progress_host[key] for key in ('original_campaign_calls',
            'original_control_witness_calls','unmodified_coordinator_calls','unmodified_admitted_event_returns',
            'unmodified_refusals','unmodified_shape_refusals','unmodified_event_refusals','original_event14_returns',
            'compiled_source_variants','compiled_normal_return_calls','total_native_coordinator_calls',
            'protected_original_calls','compiled_early_read_fault_entries','total_native_function_entries',
            'protected_high_word_length_refusals','protected_unknown_event_refusals',
            'invalid_memory_probes','deliberate_memory_faults','repeated_same_allocation_calls',
            'actual_device_io_calls','privileged_host_executions','terminal_executions','guest_executions')},
        boot_progress_host_report=progress_host_receipt,
        boot_progress_trace_readback=progress_replay,
        boot_progress_protected_shapes=progress_protected,
        boot_progress_host_artifacts={key:progress_host[key] for key in (
            'seed','case_inventory','trace','attempts','artifact_manifest')},
        boot_progress_binding_report=progress_binding_receipt,
        boot_progress_binding_controls=progress_binding['rejected_controls'],
        boot_progress_binding_native_executions=progress_binding['native_executions'],
        boot_progress_binding_guest_executions=progress_binding['guest_executions'],
        boot_progress_export_stack_bytes=progress_binding['boot_progress_export_stack_bytes'],
        boot_progress_call_stack_bytes=progress_binding['boot_progress_call_stack_bytes'],
        storage_prepare_component=storage_component,
        storage_prepare_host={key:storage_host[key] for key in ('original_campaign_calls',
            'original_control_witness_calls','unmodified_coordinator_calls',
            'unmodified_admitted_shape_returns','unmodified_shape_refusals',
            'compiled_source_variants','compiled_normal_return_calls','total_native_coordinator_calls',
            'protected_original_calls','compiled_early_read_fault_entries','total_native_function_entries',
            'protected_high_word_length_refusals','invalid_memory_probes','deliberate_memory_faults',
            'repeated_same_allocation_calls','complete_context_bytes_cleared','runtime_bytes_preserved',
            'actual_device_io_calls','privileged_host_executions','guest_executions')},
        storage_prepare_host_report=storage_host_receipt,
        storage_prepare_trace_readback=storage_replay,
        storage_prepare_protected_shapes=storage_protected,
        storage_prepare_host_artifacts={key:storage_host[key] for key in (
            'seed','case_inventory','trace','attempts','artifact_manifest')},
        storage_prepare_binding_report=storage_binding_receipt,
        storage_prepare_binding_controls=storage_binding['rejected_controls'],
        storage_prepare_binding_native_executions=storage_binding['native_executions'],
        storage_prepare_binding_guest_executions=storage_binding['guest_executions'],
        storage_prepare_export_stack_bytes=storage_binding['storage_export_stack_bytes'],
        storage_prepare_call_stack_bytes=storage_binding['storage_call_stack_bytes'],
        callback_finish_component=finish_component,
        callback_finish_host={key:finish_host[key] for key in ('original_campaign_calls',
            'original_control_witness_calls','unmodified_coordinator_calls',
            'unmodified_admitted_shape_returns','unmodified_shape_refusals',
            'compiled_source_variants','compiled_normal_return_calls','total_native_coordinator_calls',
            'repeated_same_allocation_calls','actual_syscall_returns','guest_executions')},
        callback_finish_host_report=finish_host_receipt,
        callback_finish_trace_readback=finish_replay,
        callback_finish_host_artifacts={key:finish_host[key] for key in (
            'seed','case_inventory','trace','attempts','artifact_manifest')},
        callback_finish_binding_report=finish_binding_receipt,
        callback_finish_binding_controls=finish_binding['rejected_controls'],
        callback_finish_binding_native_executions=finish_binding['native_executions'],
        callback_finish_binding_guest_executions=finish_binding['guest_executions'],
        callback_observe_component=observer_component,
        callback_observe_host={key:observer_host[key] for key in ('unmodified_coordinator_entries',
            'unmodified_normal_returns','unmodified_fault_observation_entries',
            'compiled_normal_return_entries','compiled_order_fault_entries','compiled_variant_entries',
            'total_native_coordinator_entries','total_normal_returns','total_deliberate_host_faults','guest_executions')},
        callback_observe_host_report=observer_host_receipt,
        callback_observe_transport_report=observer_transport_receipt,
        callback_observe_transport_returns=observer_transport['normal_host_returns'],
        callback_observe_binding_report=observer_binding_receipt,
        callback_observe_binding_controls=observer_binding['rejected_controls'],
        exit_publish_component=exit_component,
        exit_publish_host={key:exit_host[key] for key in ('unmodified_coordinator_entries',
            'unmodified_normal_returns','unmodified_fault_observation_entries',
            'compiled_normal_return_controls','compiled_order_fault_controls',
            'compiled_variant_entries','total_native_coordinator_calls','guest_executions')},
        exit_publish_transport={key:exit_transport[key] for key in ('ordinary_transport_calls',
            'shape_refusal_calls','native_entries','normal_host_returns')},
        exit_publish_host_report=exit_host_receipt,
        exit_publish_transport_report=exit_transport_receipt,
        exit_publish_binding_report=exit_binding_receipt,
        exit_publish_binding_controls=exit_binding['rejected_controls'],
        syscall_exit_stack_controls_report=syscall_controls_receipt,
        syscall_exit_stack_controls=syscall_controls['rejection_controls'],
        syscall_exit_stack_proof_report=syscall_controls['proof'],
        syscall_exit_stack={key:syscall_proof[key] for key in ('configured_stack_bytes',
            'maximum_stack_bytes','required_stack_bytes','minimum_capacity_multiple',
            'additional_reserve_bytes','actual_exit_kind','actual_callback_kind','required_fault_capture_kind',
            'actual_finish_kind','expected_finish_kind','finish_transitive_bound_bytes','component_bounds',
            'normal_return_frame_restored','ordinary_user_return_stack_bound','ordinary_user_return_qualified')},
        fault_publish_component=native['fault_publish_report'],
        fault_publish_host={key:fault_host[key] for key in ('unmodified_coordinator_calls',
            'unmodified_admitted_shape_returns','unmodified_shape_refusals',
            'compiled_normal_return_calls','total_native_coordinator_calls',
            'actual_fault_entries','guest_executions')},
        fault_publish_host_report=fault_host_receipt,
        fault_publish_transport_report=fault_transport_receipt,
        fault_publish_binding_report=fault_binding_receipt,
        fault_stack_controls_report=fault_stack_controls_receipt,
        fault_stack={key:fault_stack[key] for key in ('configured_stack_bytes',
            'required_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')},
        full_linux_acceptance='HOLD', full_hia_rewrite_complete=False)
    # NONBLOCK105 ADDITION BEGIN bounded_receipt_scope
    assert identity(_nb_runtime_path) == runtime_identity and _nb_runtime_path.read_bytes() == _nb_runtime_bytes
    assert identity(Path(__file__)) == _nb_checker_identity
    assert identity(get_prefix104_receipt['path']) == get_prefix104_receipt
    assert identity(_nb_owner_receipt['path']) == _nb_owner_receipt
    assert identity(_nb_inventory_input['path']) == _nb_inventory_input
    for _nb_key in ('linked','image'):
        assert identity(built['executable'][_nb_key]['path']) == built['executable'][_nb_key]
    for _nb_row in _nb_raw_bindings:
        assert identity(_nb_row['object']['path']) == _nb_row['object']
    for _nb_name,_nb_identity in built['source_inputs'].items():
        assert identity(_nb_root / _nb_name) == _nb_identity
    assert report['build_report_sha256'] == runtime_identity['sha256']
    _nb_baseline_workflow_path = _nb_root / '.github/workflows/native-ext2-vfs-syscall.yml'
    _nb_baseline_workflow_identity = identity(_nb_baseline_workflow_path)
    _nb_baseline_workflow_text = _nb_baseline_workflow_path.read_text()
    _nb_baseline_anchor = "      - name: Record the exact coordinated runtime receipt\n        run: |\n          python3 -I -S -B - <<'PYCODE'\n"
    assert _nb_baseline_workflow_text.count(_nb_baseline_anchor) == 1
    _nb_baseline_python = _nb_baseline_workflow_text.split(_nb_baseline_anchor,1)[1].split("          PYCODE\n",1)[0]
    _nb_baseline_python = ''.join(line[10:] if line.startswith('          ') else line for line in _nb_baseline_python.splitlines(keepends=True))
    assert len(_nb_baseline_python.encode()) == 182506
    assert hashlib.sha256(_nb_baseline_python.encode()).hexdigest() == 'dc1c4f0028ed291d1cbeb44db231c6125b017548199bd67395ef7cb5e0e4a8b5'
    assert identity(_nb_baseline_workflow_path) == _nb_baseline_workflow_identity
    _fi_assertions = _fi_support.assertion_conservation(_nb_baseline_python,Path(__file__))
    _fi_execution = _fi_context.verify_execution(report,built)
    report.update(schema='heptakernel.fionbio106-original102-runtime-ci-receipt.v1',
        original_receipt_schema='heptakernel.coordinated-runtime-ci-receipt.v1',
        qualification_scope='original102_matrix_on_exact106_with_complete_saved_FIONBIO_binding',
        original102_constraints_retained=True,original_assertion_statements=1432,
        exactly_mapped_original_assertions=_fi_assertions['mapped_assertions'],unchanged_original_assertions=_fi_assertions['unchanged_assertions'],
        assertion_conservation=_fi_assertions,historical105_mapped_assertions=44,historical105_unchanged_assertions=1388,
        original_receipt_python_sha256='dc1c4f0028ed291d1cbeb44db231c6125b017548199bd67395ef7cb5e0e4a8b5',
        original_receipt_workflow=_nb_baseline_workflow_identity,receipt_checker=_nb_checker_identity,
        actual_current_runtime_schema=built['schema'],actual_current_native_schema=native['schema'],
        actual_current_native_objects=106,actual_current_native_call_sites=44,actual_current_native_export_targets=34,
        retained_current104_prefix_report=get_prefix104_receipt,
        nonblock_owner_report=_nb_owner_receipt,nonblock_owner_source=_nb_source,nonblock_owner_abi=_nb_abi,
        nonblock_complete_metadata_input=_nb_inventory_input,nonblock_complete_metadata=_nb_full_metadata,
        nonblock_callback_transport=_nb_transport,nonblock_physical_binding=_nb_physical,
        nonblock_syscall_graph=_nb_graph,nonblock_syscall_controls=44,
        complete_current_syscall_controls=278,preserved_full_TLS_GET_syscall_controls=179,
        preserved_full_NONBLOCK_syscall_controls=223,fionbio_syscall_controls=55,
        default106_qualified=False,additional_nonblock_gates_included=False,additional_fionbio_gates_included=False,
        retained_current105_prefix_report=_fi_prefix105_receipt,complete_fionbio_native=_fi_native,
        saved_syscall_controls_readback=_fi_binding_readback,source_freeze=_fi_frozen_sources,
        matrix_execution=_fi_execution,runtime_source_root=str(_nb_root),additional_tools_root=str(_fi_tool_root),
        additional_nonblock_gates_required=[
            'fresh604_pinned_reference','same_current_image140_transport',
            'same_current_image4_NONBLOCK_guest_boots','exact4_pinned_history_replays',
            'same_current_image2_dupfd_guest_boots','exact2_dupfd_pinned_history_replays'],
        additional_fionbio_gates_required=['same_current_image588_transport','complete106_stack',
            'same_current_image8_FIONBIO_guest_boots','exact8_pinned_history_replays'],
        full_linux_acceptance='HOLD',full_hia_rewrite_complete=False)
    # NONBLOCK105 ADDITION END bounded_receipt_scope
    assert report['runtime_target_count'] == len(report['requested_runtime_targets']) == len(set(report['requested_runtime_targets'])) == 102
    assert report['preserved_runtime_target_count'] + len(report['added_runtime_targets']) == report['runtime_target_count']
    output = args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()

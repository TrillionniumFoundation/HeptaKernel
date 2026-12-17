assert bootcall_inventory['schema'] == 'heptakernel.disk-init-bootcall-runtime-inventory.v1'
assert bootcall_inventory['kind'] == 'disk-init-stop-activation-paging-bootcall-v1'
assert bootcall_inventory['metadata_section'] == '.hia.babi' and bootcall_inventory['metadata_magic'] == 'HIABCW01'
assert bootcall_inventory['metadata_contract'] == 6 and bootcall_inventory['metadata_bytes'] == 2656
assert bootcall_inventory['native_object_count'] == 96 and bootcall_inventory['caller_count'] == 3 and bootcall_inventory['provider_count'] == 5
assert bootcall_inventory['metadata_offsets'] == [0,672,1664] and bootcall_inventory['metadata_member_bytes'] == [672,992,992]
assert bootcall_inventory['metadata_offsets'][:2] == [0,672] and sum(bootcall_inventory['metadata_member_bytes'][:2]) == 1664
assert [row['name'] for row in bootcall_inventory['metadata_members']] == ['native_disk_init_stop_start','native_disk_init_activation_start','native_disk_init_paging_activate']
assert [row['record_count'] for row in bootcall_inventory['metadata_members']] == [2,3,3]
assert bootcall_inventory['metadata_members'][0]['declared_imports'] == ['native_disk_init_stop_report']
assert bootcall_inventory['metadata_members'][1]['declared_imports'] == ['native_disk_init_idt_activate','native_disk_init_tss_activate']
assert bootcall_inventory['metadata_members'][2]['declared_imports'] == ['native_disk_init_cr3_reload','native_disk_init_pic_mask_all']
assert set(bootcall_inventory['callers']) == {'native_disk_init_stop_start','native_disk_init_activation_start','native_disk_init_paging_activate'}
assert set(bootcall_inventory['providers']) == {'native_disk_init_stop_report','native_disk_init_idt_activate','native_disk_init_tss_activate','native_disk_init_cr3_reload','native_disk_init_pic_mask_all'}
for key in ('whole_metadata_section_bound','unknown_metadata_tail_rejected','only_declared_metadata_owners',
            'unique_raw_object_paths','unique_callers_and_providers','whole_original_caller_texts_bound',
            'whole_original_provider_texts_bound','only_declared_import_calls_relocated','all_95_raw_objects_reread','all_96_raw_objects_reread'):
    assert bootcall_inventory[key] is True
assert bootcall_inventory['original_whole_section_observer_executed'] is False
assert bootcall_inventory['ordinary_native_prelink'] is bootcall_inventory['mixed_profile_native_prelink_gate_claimed'] is False
assert bootcall_inventory['component_source_and_compiler_admission_required'] is True and bootcall_inventory['physical_authority_proved'] is False
assert bootcall_inventory['native_executions'] == bootcall_inventory['privileged_host_executions'] == bootcall_inventory['guest_executions'] == 0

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
assert stack['native_regions'] == 96 and stack['configured_stack_bytes'] == stack['evaluated_stack_bytes'] == 65536
assert stack['minimum_capacity_multiple'] == 3 and stack['additional_reserve_bytes'] == 4096
assert stack['required_stack_bytes'] == 3 * stack['maximum_stack_bytes'] + 4096 <= 65536
assert built['native_paging_binding']['activation_coordination'] == built['native_pic_mask_binding']['activation_coordination'] == paging_activate_transport
assert built['native_paging_binding']['assembly_cr3_observation_publications'] is built['native_pic_mask_binding']['assembly_observation_publications'] is False

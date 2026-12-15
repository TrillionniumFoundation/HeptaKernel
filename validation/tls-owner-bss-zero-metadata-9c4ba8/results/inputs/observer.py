#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete 103-object syscall proof with the unchanged 102-object call paths.

The old strict whole-inventory checker is not called on an incomplete prefix.
Its proof body is adapted by thirteen explicit, source-bound transformations:
complete inventory/composition, appended object identity, timer unreachability,
new publication roots, exact versioned physical request, input custody and reports. Every original
capture, native call, failure envelope, return, stack and margin rule survives.
No subject or changed executable is run by this static observer.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS owner syscall proof requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_tls_syscall_stack as predecessor
import disk_init_tls_timer_binding as timer_wiring
import disk_init_tls_timer_build_support as timer_component

stack, native, wiring = predecessor.stack, predecessor.native, predecessor.wiring
sha, identity, require = predecessor.sha, predecessor.identity, predecessor.require
image_binding, completion = predecessor.image_binding, predecessor.completion
KINDS, CALLBACK_KINDS = predecessor.KINDS, predecessor.CALLBACK_KINDS
NONBLOCK_KINDS, COMPLETION_KINDS = predecessor.NONBLOCK_KINDS, predecessor.COMPLETION_KINDS
CAPTURE_EXPORT, BRIDGE_EXPORT = predecessor.CAPTURE_EXPORT, predecessor.BRIDGE_EXPORT
OBSERVER_EXPORT, PUBLISHER_EXPORT = predecessor.OBSERVER_EXPORT, predecessor.PUBLISHER_EXPORT
COMPLETION_EXPORT, NONBLOCK_EXPORTS = predecessor.COMPLETION_EXPORT, predecessor.NONBLOCK_EXPORTS
capture_entry, bind_original_objects = predecessor.capture_entry, predecessor.bind_original_objects
bind_capture_lock = predecessor.bind_capture_lock
bind_setup, bind_exit = predecessor.bind_setup, predecessor.bind_exit
bind_relevant_symbols = predecessor.bind_relevant_symbols
bind_tls_reachable_graph = predecessor.bind_tls_reachable_graph
POLICY = ROOT / 'compatibility/disk-init-tls-owner-syscall-stack-abi.json'
DOC = ROOT / 'docs/native-disk-init-tls-timer-runtime-draft.md'
POLICY_SHA256 = 'b93081d85db347905f9f3d78860ec54320e25df5f6d36c3c9734e601b8143802'
SCHEMA = 'heptakernel.disk-init-tls-owner-syscall-stack-proof.v1'


def source_paths():
    return set(predecessor.source_paths()) | set(timer_wiring.source_paths()) | \
        set(timer_component.source_paths()) | {Path(__file__).resolve(),POLICY,DOC}


def load_policy():
    raw = POLICY.read_bytes()
    require(sha(raw) == POLICY_SHA256, 'complete owner syscall policy bytes changed')
    policy = json.loads(raw)
    require(policy['schema'] == 'heptakernel.disk-init-tls-owner-syscall-stack-abi.v1' and
            policy['status'] == 'STATIC_PROOF_SOURCE_DRAFT' and policy['kind'] == timer_wiring.KIND,
            'unknown complete owner syscall policy')
    require((policy['native_objects'],policy['preserved_tls_prefix_native_objects'],
             policy['syscall_stack_bytes'],policy['initial_stack_bytes'],
             policy['minimum_capacity_multiple'],policy['additional_reserve_bytes']) ==
            (103,102,262144,224,3,4096), 'complete owner syscall inventory or policy changed')
    for key in ('inherited_checker','timer_binding'):
        row = policy[key]
        actual = identity(ROOT/row['path'])
        require((actual['bytes'],actual['sha256']) == (row['bytes'],row['sha256']),
                'complete owner syscall prerequisite changed: '+key)
    require(Path(predecessor.__file__).resolve() == ROOT/policy['inherited_checker']['path'],
            'complete owner syscall predecessor module is not pinned')
    original = timer_component._python_function(Path(predecessor.__file__).read_bytes(),'prove')
    require((len(original),sha(original)) ==
            (policy['inherited_prove']['bytes'],policy['inherited_prove']['sha256']),
            'original full syscall proof body changed')
    expected = original
    require(len(policy['proof_body_adaptations']) == 13,
            'complete syscall proof adapter inventory changed')
    for edit in policy['proof_body_adaptations']:
        old,new = edit['before'].encode('ascii'),edit['after'].encode('ascii')
        require(expected.count(old) == edit['count'],
                'complete syscall proof adaptation has an ambiguous original anchor')
        expected = expected.replace(old,new)
    actual = timer_component._python_function(Path(__file__).read_bytes(),'prove')
    require(actual == expected and (len(actual),sha(actual)) ==
            (policy['adapted_prove']['bytes'],policy['adapted_prove']['sha256']),
            'complete syscall proof changed another original gate or instruction rule')
    physical = policy['physical_binding_adapter']
    require(physical['kind'] == 'hia-tls-owner-physical-v1' and
            (physical['request_bytes'],physical['changed_word_index'],physical['changed_word_offset'],
             physical['other_request_words_preserved']) == (80,8,64,9) and
            physical['expected_callback'] == timer_wiring.ADAPTER,
            'versioned physical request contract changed')
    previous_file = ROOT/physical['original_checker']['path']
    require(Path(predecessor.previous.__file__).resolve() == previous_file and
            physical['original_checker']['path'] == 'tools/check_disk_init_syscall_exit_stack.py',
            'versioned physical observer does not use the original full checker')
    original_file = previous_file.read_bytes()
    require((len(original_file),sha(original_file)) ==
            (physical['original_checker']['bytes'],physical['original_checker']['sha256']),
            'original physical checker bytes changed')
    original_physical = timer_component._python_function(original_file,'bind_physical')
    require((len(original_physical),sha(original_physical)) ==
            (physical['original_function']['bytes'],physical['original_function']['sha256']) and
            physical['original_function']['name'] == 'bind_physical',
            'original complete physical observer body changed')
    require(physical['body_adaptations'] == [
        dict(before='def bind_physical(images,physical):',
             after='def bind_owner_physical(images,physical):',count=1),
        dict(before="s['native_disk_init_timer_irq'],s['irq_state'])",
             after="s[timer_wiring.ADAPTER],s['irq_state'])",count=1)],
            'physical observer changed more than its name and exact timer target')
    expected_physical = original_physical
    for edit in physical['body_adaptations']:
        old_bytes,new_bytes = edit['before'].encode('ascii'),edit['after'].encode('ascii')
        require(expected_physical.count(old_bytes) == edit['count'],
                'physical observer adaptation has an ambiguous original anchor')
        expected_physical = expected_physical.replace(old_bytes,new_bytes)
    actual_physical = timer_component._python_function(
        Path(__file__).read_bytes(),'bind_owner_physical')
    require(actual_physical == expected_physical and
            (len(actual_physical),sha(actual_physical)) ==
            (physical['adapted_function']['bytes'],physical['adapted_function']['sha256']) and
            physical['adapted_function']['name'] == 'bind_owner_physical',
            'versioned physical observer weakened another original check')
    require(physical['all_original_root_extent_disjointness_and_loaded_byte_checks_retained'] and
            physical['old_checker_and_symbol_table_and_images_unchanged'] and
            physical['original_constructor_publication_separately_bound'],
            'versioned physical observer scope changed')
    root_adapters = policy['root_view_adapters']
    require(set(root_adapters) == {'callback', 'timer'},
            'complete owner root-view adapter inventory changed')
    require(wiring.legacy is predecessor.previous and
            wiring.image_binding is image_binding and
            timer_wiring.prefix is wiring and
            timer_wiring.image_binding is image_binding,
            'complete owner root adapters lost their original module dependencies')
    for key,module,path,kind,name,edits in (
        ("callback", wiring, "tools/disk_init_tls_dispatch_binding.py", "hia-tls-owner-callback-roots-v1", "bind_owner_callback_roots", [{"before":"def physical_views(images, physical, capture, callback):","after":"def bind_owner_callback_roots(images, physical, capture, callback):","count":1},{"before":"    policy = load_policy()","after":"    policy = wiring.load_policy()","count":1},{"before":"    legacy.bind_physical(images, physical)","after":"    bind_owner_physical(images, physical)","count":1},{"before":"    inherited = legacy.bind_nonblock_roots(images, physical, capture, callback)","after":"    inherited = predecessor.previous.bind_nonblock_roots(images, physical, capture, callback)","count":1}]),
        ("timer", timer_wiring, "tools/disk_init_tls_timer_binding.py", "hia-tls-owner-timer-roots-v1", "bind_owner_timer_roots", [{"before":"def physical_views(images, physical, capture, callback):","after":"def bind_owner_timer_roots(images, physical, capture, callback):","count":1},{"before":"    inherited = prefix.physical_views(images, physical, capture, callback)","after":"    inherited = bind_owner_callback_roots(images, physical, capture, callback)","count":1},{"before":"    bind_symbols(images, s)","after":"    timer_wiring.bind_symbols(images, s)","count":1},{"before":"        require(image_binding.section_bytes(image,s['gs_descriptor'],192,section='.data') == bytes(192),\n                'original context is not initially empty before HIA publication')\n        require(image_binding.section_bytes(image,s['irq_state'],256,section='.data') == bytes(256),\n                'original timer state is not initially empty')","after":"        require(bss_initial_zero(image,s['gs_descriptor'],192),\n                'original context is not initially empty before HIA publication')\n        require(bss_initial_zero(image,s['irq_state'],256),\n                'original timer state is not initially empty')","count":1}])):
        row = root_adapters[key]
        require(row['kind'] == kind and row['body_adaptations'] == edits,
                'versioned root adapter changed an unapproved original expression')
        require(row['original_module']['path'] == path and
                Path(module.__file__).resolve() == ROOT/path,
                'versioned root adapter module differs from the fixed original')
        module_raw = (ROOT/path).read_bytes()
        require((len(module_raw),sha(module_raw)) ==
                (row['original_module']['bytes'],row['original_module']['sha256']),
                'complete original root adapter module changed: '+key)
        original_roots = timer_component._python_function(module_raw,'physical_views')
        require(row['original_function']['name'] == 'physical_views' and
                (len(original_roots),sha(original_roots)) ==
                (row['original_function']['bytes'],row['original_function']['sha256']),
                'complete original physical_views body changed: '+key)
        expected_roots = original_roots
        for edit in edits:
            old_bytes,new_bytes = edit['before'].encode('ascii'),edit['after'].encode('ascii')
            require(expected_roots.count(old_bytes) == edit['count'],
                    'versioned physical_views has an ambiguous original anchor')
            expected_roots = expected_roots.replace(old_bytes,new_bytes)
        actual_roots = timer_component._python_function(Path(__file__).read_bytes(),name)
        require(actual_roots == expected_roots and row['adapted_function']['name'] == name and
                (len(actual_roots),sha(actual_roots)) ==
                (row['adapted_function']['bytes'],row['adapted_function']['sha256']),
                'versioned physical_views weakened another original root check: '+key)
        require(row['all_original_root_range_permissions_disjointness_initial_bytes_and_report_fields_retained'] and
                (row['fixed_versioned_target_only'] is True if key == 'callback' else
                 row['fixed_versioned_target_only'] is False and
                 row['fixed_versioned_target_and_bss_zero_contract_only'] is True and
                 row['complete_bss_zero_requirements_preserved_by_load_semantics'] is True) and
                row['original_modules_symbols_and_images_unchanged'],
                'versioned physical_views preservation scope changed: '+key)
    zero = policy['bss_initial_zero']
    require(zero['schema'] == 'heptakernel.disk-init-tls-owner-bss-initial-zero.v1' and
            (zero['section_name'],zero['section_type'],zero['section_flags'],
             zero['segment_type'],zero['segment_flags'],zero['elf_kind']) ==
            ('.bss',8,3,1,6,2) and zero['image_bits'] == [64,32] and
            zero['targets'] == dict(gs_descriptor=192,irq_state=256),
            'BSS initial-zero contract changed its fixed sources or extents')
    helper = timer_component._python_function(Path(__file__).read_bytes(),'bss_initial_zero')
    require(zero['helper']['name'] == 'bss_initial_zero' and
            (len(helper),sha(helper)) == (zero['helper']['bytes'],zero['helper']['sha256']),
            'complete BSS initial-zero helper changed')
    require(all(zero[name] is True for name in (
            'complete_target_inside_whole_bss','complete_bss_inside_zero_tail',
            'unique_identity_rw_nonexecutable_PT_LOAD',
            'bounded_unsigned_fields_and_nonwrapping_extents',
            'no_other_PT_LOAD_overlaps_whole_bss',
            'no_allocated_file_backed_section_overlaps_whole_bss',
            'original_both_image_and_physical_root_binders_required')) and
            zero['original_data_owner_zero_read_unchanged'] ==
            dict(section='.data',context_offset=119200,bytes=1024),
            'BSS initial-zero proof weakened an original physical or loaded-data gate')
    source_pins = zero['original_source_pins']
    require(set(source_pins) ==
            {'arch/x86_64/disk_init_boot.S','arch/x86_64/disk_init_boot.ld'} and
            image_binding.BOOT == ROOT/'arch/x86_64/disk_init_boot.S' and
            image_binding.LINKER == ROOT/'arch/x86_64/disk_init_boot.ld',
            'BSS declaration or linker is not the original fixed runtime input')
    for path,row in source_pins.items():
        source_raw = (ROOT/path).read_bytes()
        require((len(source_raw),sha(source_raw)) == (row['bytes'],row['sha256']),
                'original BSS declaration or linker source changed: '+path)
    require(zero['scope'] == dict(pure_static_metadata_proof=True,
            file_bytes_read_as_zero=False,live_memory_observed=False,
            actual_loader_compliance_observed=False,loader_compliance_external_precondition=True,
            no_intervening_writes_external_precondition=True,
            actual_permissions_and_mapping_external_precondition=True,
            initial_zero_is_registration=False,current_task_authority_proved=False,
            native_executions=0,guest_executions=0,runtime_qualified=False),
            'BSS metadata proof was promoted into a hardware or execution claim')
    old = predecessor.load_policy()
    require(old['total_native_objects'] == 102 and old['syscall_stack_bytes'] == 262144 and
            old['expected_derived_callback_debt'] == 224 and
            old['minimum_capacity_multiple'] == 3 and old['additional_reserve_bytes'] == 4096,
            'original syscall policy was not preserved')
    require(policy['whole_native_inventory_checked_before_semantic_prefix'] and
            policy['new_timer_must_be_unreachable_from_syscall'] and
            not policy['old_checker_or_policy_modified'] and
            policy['scope']['source_only'] and not policy['scope']['proof_executed'] and
            policy['scope']['provider_calls'] == policy['scope']['guest_boots'] == 0 and
            policy['scope']['full_linux_acceptance'] == 'HOLD',
            'complete owner syscall proof scope changed')
    # Only this independent policy view changes the actual inventory count.
    # No old module, policy object, function or executable is mutated.
    return dict(old,total_native_objects=103,owner_irq_policy=policy)


def bind_owner_physical(images,physical):
    """Reuse strict loaded-image checks and add the exact syscall roots."""
    all_roots=image_binding.bind_physical(images,physical)
    s=physical['symbols'];roots={row['name']:row for row in physical['resident_roots']}
    require(s['syscall_top']-s['syscall_stack']==262144 and
            s['syscall_top']%16==s['syscall_stack']%16==0, 'syscall stack extent or alignment changed')
    require(s['runtime_state']==s['exec_fetch_context'] and
            s['exec_fetch_context_end']==s['runtime_state']+512, 'runtime root changed')
    require(s['process_state']==s['frame_bridge_context']+13680==
            s['system_context']+79280 and
            s['frame_bridge_context_end']==s['process_state']+32 and
            s['system_context_end']==s['system_context']+122880, 'process root moved')
    require(roots['system_context']==dict(name='system_context',start=s['system_context'],
            end=s['system_context']+122880,bytes=122880,kind='system-context'),
            'process root lacks its original resident owner')
    require(s['gs_descriptor']==s['user_context'] and
            s['initial_frame']==s['user_context']+32 and
            s['user_context_end']==s['user_context']+192, 'GS descriptor/frame layout changed')
    require(roots['user_context']==dict(name='user_context',start=s['user_context'],
            end=s['user_context']+192,bytes=192,kind='mutable'), 'GS root extent changed')
    require(roots['user_context_request']==dict(name='user_context_request',start=s['user_context_request'],
            end=s['user_context_request']+80,bytes=80,kind='readonly'), 'context request owner changed')
    views=[dict(name='process',address=s['process_state'],bytes=32,readonly=True),
           dict(name='runtime',address=s['runtime_state'],bytes=512,readonly=False),
           dict(name='gs_descriptor',address=s['gs_descriptor'],bytes=32,readonly=False),
           dict(name='captured_slot',address=s['captured_frame'],bytes=8,readonly=False)]
    require(s['captured_frame']==s['user_context_end'] and
            roots['captured_frame']==dict(name='captured_frame',start=s['captured_frame'],
                end=s['captured_frame']+8,bytes=8,kind='mutable'), 'captured-frame slot root changed')
    spans=sorted((row['address'],row['address']+row['bytes']) for row in views)
    require(all(left[1]<=right[0] for left,right in zip(spans,spans[1:])), 'syscall roots overlap')
    for stack_row in all_roots['stacks']:
        require(all(end<=stack_row['address'] or stack_row['top']<=start for start,end in spans),
                'entry/publication root aliases an active stack')
    request=struct.pack('<10Q',2,s['__kernel_start'],s['__kernel_end'],
        s['syscall_callback'],s['syscall_stack'],s['syscall_top'],s['user_context'],0,
        s[timer_wiring.ADAPTER],s['irq_state'])
    for image in images:
        require(image_binding.section_bytes(image,s['user_context_request'],80,section='.rodata')==request,
                'context constructor request or callback/stack target changed')
    return dict(syscall_stack=dict(address=s['syscall_stack'],top=s['syscall_top'],bytes=262144),
        views=views,all_resident_roots_checked=all_roots['provided_resident_roots_bound'],
        context_request_bytes=80,context_request_sha256=sha(request),
        original_context_constructor_required=True,all_four_stacks_excluded_from_views=True,
        descriptor_and_stack_mapping_requires_successful_original_admission=True)


def bind_owner_callback_roots(images, physical, capture, callback):
    policy = wiring.load_policy()
    bind_owner_physical(images, physical)
    inherited = predecessor.previous.bind_nonblock_roots(images, physical, capture, callback)
    s = physical['symbols']
    context, end = s['system_context'], s['system_context_end']
    owner, owner_end = context + 119200, context + 120224
    slot, active = s['captured_frame'], s['gs_descriptor']
    raw, raw_end = inherited['raw']['address'], s['syscall_top']
    backing = s['user_first']
    roots = {row['name']: row for row in physical['resident_roots']}
    require(len(roots) == len(physical['resident_roots']), 'duplicate TLS callback resident root')
    require(context == 0x401000 and end == context + 122880 and
            context + 119040 + 160 == owner and owner_end < end,
            'TLS owner does not immediately follow the unchanged NONBLOCK sidecar')
    require(roots['system_context'] == dict(name='system_context', start=context,
            end=end, bytes=122880, kind='system-context'), 'TLS owner has no original context parent')
    require(roots['user_first'] == dict(name='user_first', start=backing,
            end=backing + 8192, bytes=8192, kind='copy-window') and
            s['user_second'] == backing + 4096 and backing % 4096 == 0,
            'TLS copy alias lost its original full backing root')
    require(active == s['user_context'] == s['irq_top'] and
            s['user_context_end'] == active + 192 and slot == s['user_context_end'] and
            0x100000 <= active <= 0x5df000 - 16 and active % 16 == 0,
            'TLS active-GS key or protected captured-slot parent changed')
    require(roots['captured_frame'] == dict(name='captured_frame', start=slot,
            end=slot + 8, bytes=8, kind='mutable'), 'TLS captured slot owner changed')
    spans = sorted(((context, end), (raw, raw_end), (backing, backing + 8192),
                    (active, active + 192), (slot, slot + 8)))
    require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
            'TLS callback original physical roots overlap')
    for name, size in (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144)):
        first, last = s[name + '_stack'], s[name + '_top']
        require(last - first == size and first % 16 == last % 16 == 0,
                'TLS callback original stack extent changed')
        for lo, hi in ((context, end), (backing, backing + 8192), (active, active + 192), (slot, slot + 8)):
            require(hi <= first or last <= lo, 'TLS callback data aliases an active stack')
        if name != 'syscall':
            require(raw_end <= first or last <= raw, 'TLS captured frame aliases another stack')
    for image in images:
        for lo, hi in spans:
            owners = [row for row in image['segments'] if row['type'] == 1 and
                row['physical'] <= lo < hi <= row['physical'] + row['memory_bytes']]
            require(len(owners) == 1 and owners[0]['flags'] == 6,
                    'TLS callback physical root lacks its unique original RW/NX load')
        require(image_binding.section_bytes(image, owner, 1024, section='.data') == bytes(1024),
                'protected TLS owner is not initially zero')
    return dict(schema='heptakernel.disk-init-tls-callback-roots.v1',
        inherited_nonblock=inherited, owner=dict(address=owner, bytes=1024,
            context_offset=119200, initial_zero=True),
        protected_active_gs_key=active, captured_slot=slot,
        raw_frame=dict(address=raw, bytes=160),
        context=dict(address=context, bytes=122880),
        legacy_user_alias=dict(address=0x600000, bytes=4096, backing_address=backing,
            original_backing_parent=roots['user_first']),
        roots_pairwise_disjoint=True, owner_excludes_all_four_stacks=True,
        new_owner_context_offset=119200,
        original_copy_stage_remains_separately_owned=True,
        old_provider_tail_preservation_is_separate_obligation=True,
        actual_alias_mapping_requires_original_paging_binding=True,
        actual_gs_authority_requires_original_setup_and_capture_binding=True,
        physical_interval_checks_do_not_establish_current_task_authority=True,
        exclusive_singleton_no_nmi_migration_or_async_observer_required=True,
        initial_zero_is_not_a_registration_receipt=True,
        runtime_qualified=False, guest_boots=0)


def bss_initial_zero(image, address, size):
    """Prove initial zero from PT_LOAD metadata, conditional on loader compliance.

    No file byte or live memory is read here. The caller separately binds both
    complete original images and their physical roots. Actual loading, mappings
    and absence of intervening writes remain runtime premises.
    """
    require(type(image['bits']) is int and image['bits'] in (32, 64) and
            type(image['kind']) is int and image['kind'] == 2,
            'BSS zero proof requires an original ELF32/ELF64 ET_EXEC image')
    limit = 1 << image['bits']
    require(type(address) is int and type(size) is int and
            0 <= address < address + size <= limit,
            'BSS zero target is empty, negative or outside the ELF address width')
    sections, segments = image['sections'], image['segments']
    require(type(sections) is dict and type(segments) is list and '.bss' in sections,
            'BSS zero proof lacks the complete parsed section/load inventory')
    bss = sections['.bss']
    fields = ('type', 'flags', 'address', 'size')
    require(type(bss) is dict and
            all(type(bss.get(name)) is int and 0 <= bss[name] < limit for name in fields) and
            bss['type'] == 8 and bss['flags'] == 3,
            'BSS zero source is not exactly allocated writable SHT_NOBITS')
    first, last = bss['address'], bss['address'] + bss['size']
    require(0 <= first < last <= limit and first <= address < address + size <= last,
            'complete BSS zero target is outside its bounded nonempty section')
    loads = []
    for row in segments:
        require(type(row) is dict and type(row.get('type')) is int,
                'BSS zero proof has an invalid program-header record')
        if row['type'] != 1:
            continue
        fields = ('flags', 'address', 'physical', 'file_bytes', 'memory_bytes')
        require(all(type(row.get(name)) is int and 0 <= row[name] < limit for name in fields),
                'BSS zero load fields are not bounded unsigned ELF integers')
        require(row['address'] == row['physical'] and
                0 <= row['file_bytes'] <= row['memory_bytes'] and
                row['physical'] + row['memory_bytes'] <= limit,
                'BSS zero load is not identity mapped or has invalid file/memory extents')
        loads.append(row)
    owners = [index for index, row in enumerate(loads)
              if row['physical'] <= first < last <= row['physical'] + row['memory_bytes']]
    require(len(owners) == 1, 'complete BSS has no unique identity-mapped load owner')
    owner_index = owners[0]
    owner = loads[owner_index]
    zero_first = owner['physical'] + owner['file_bytes']
    zero_last = owner['physical'] + owner['memory_bytes']
    require(owner['flags'] == 6 and
            zero_first <= first < last <= zero_last and
            zero_first <= address < address + size <= zero_last,
            'complete BSS and target are not entirely in the original RW non-executable zero tail')
    for index, row in enumerate(loads):
        if index != owner_index:
            require(row['physical'] + row['memory_bytes'] <= first or
                    last <= row['physical'],
                    'another PT_LOAD overlaps the complete BSS zero interval')
    for name, row in sections.items():
        fields = ('type', 'flags', 'address', 'size')
        require(type(row) is dict and
                all(type(row.get(field)) is int and 0 <= row[field] < limit for field in fields),
                'BSS zero proof has invalid allocated-section metadata')
        if row['flags'] & 2 and row['type'] != 8 and row['size']:
            lo, hi = row['address'], row['address'] + row['size']
            require(lo < hi <= limit and (hi <= first or last <= lo),
                    'allocated file-backed section overlaps the complete BSS zero interval: ' + name)
    return True


def bind_owner_timer_roots(images, physical, capture, callback):
    """Keep the callback roots and add the separately captured IRQ frame."""
    inherited = bind_owner_callback_roots(images, physical, capture, callback)
    s = physical['symbols']
    timer_wiring.bind_symbols(images, s)
    require(s['system_context'] == 0x401000 and
            s['system_context_end'] == s['system_context'] + 122880 and
            s['process_state'] == s['system_context'] + 79280,
            'timer lost the fixed original system/process context')
    owner = s['system_context'] + 119200
    require(inherited['owner']['address'] == owner and inherited['owner']['bytes'] == 1024,
            'timer and syscall do not observe the same protected TLS owner')
    roots = {row['name']:row for row in physical['resident_roots']}
    require(len(roots) == len(physical['resident_roots']), 'timer resident roots are duplicated')
    require(roots['irq_state'] == dict(name='irq_state', start=s['irq_state'],
        end=s['irq_state']+256, bytes=256, kind='mutable'), 'timer state parent changed')
    require(roots['irq_stack'] == dict(name='irq_stack', start=s['irq_stack'],
        end=s['irq_top'], bytes=262144, kind='stack'), 'timer IRQ stack parent changed')
    require(s['gs_descriptor'] == s['user_context'] == s['irq_top'] and
            s['user_context_end'] == s['user_context'] + 192,
            'timer descriptor differs from the original context parent')
    spans = [(s['system_context'],s['system_context_end']),
             (s['irq_state'],s['irq_state']+256),
             (s['user_context'],s['user_context_end'])]
    ordered = sorted(spans)
    require(all(left[1] <= right[0] for left, right in zip(ordered,ordered[1:])),
            'timer read/write parents overlap')
    irq_raw = s['irq_top'] - 160
    require(s['irq_stack'] <= irq_raw and irq_raw % 16 == 0 and
            s['irq_state'] % 16 == s['gs_descriptor'] % 16 == 0,
            'timer frame/state/descriptor alignment changed')
    for name, extent in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        lo, hi = s[name+'_stack'],s[name+'_top']
        require(hi-lo == extent and lo % 16 == hi % 16 == 0, 'original stack extent changed')
        for first,last in spans:
            require(last <= lo or hi <= first, 'timer protected root overlaps an active stack')
        if name != 'irq':
            require(s['irq_top'] <= lo or hi <= irq_raw, 'IRQ raw frame aliases another stack')
    for image in images:
        for lo,hi in spans:
            owners = [row for row in image['segments'] if row['type'] == 1 and
                row['physical'] <= lo < hi <= row['physical'] + row['memory_bytes']]
            require(len(owners) == 1 and owners[0]['flags'] == 6,
                    'timer root lacks its unique RW/NX physical load')
        require(bss_initial_zero(image,s['gs_descriptor'],192),
                'original context is not initially empty before HIA publication')
        require(bss_initial_zero(image,s['irq_state'],256),
                'original timer state is not initially empty')
        require(image_binding.section_bytes(image,owner,1024,section='.data') == bytes(1024),
                'timer owner lacks the same initial zero provenance as the syscall')
    return dict(schema='heptakernel.disk-init-tls-timer-roots.v1',
        inherited_syscall_roots=inherited, context=dict(address=s['system_context'],bytes=122880),
        owner=dict(address=owner,bytes=1024,context_offset=119200),
        process=dict(address=s['process_state'],bytes=32,context_offset=79280),
        state=dict(address=s['irq_state'],bytes=256),
        descriptor=dict(address=s['gs_descriptor'],bytes=32,parent_bytes=192),
        irq_frame=dict(address=irq_raw,bytes=160,parent_stack_bytes=262144),
        roots_exclude_all_other_live_stacks=True, original_parent_roots_retained=True,
        owner_initial_zero_is_not_registration=True, physical_intervals_do_not_create_task_authority=True,
        actual_mapping_and_live_descriptor_require_guest=True, runtime_qualified=False)


def input_digest(executable, physical_binding, native_build, timer_build, expected_tls_kind):
    return sha(json.dumps(dict(executable=executable,physical=physical_binding,
        native_build=native_build,timer_build=timer_build,expected_tls_kind=expected_tls_kind),
        sort_keys=True,separators=(',',':')).encode())


def prove(executable, physical_binding, native_build, timer_build, *, expected_tls_kind=wiring.KIND):
    """Prove the complete 103-object image with the unchanged actual syscall paths."""
    require(expected_tls_kind == wiring.KIND, 'unsupported explicit TLS callback proof kind')
    expected_exit_kind, expected_callback_kind = KINDS[1], CALLBACK_KINDS[1]
    expected_nonblock_kind, expected_completion_kind = NONBLOCK_KINDS[1], COMPLETION_KINDS[1]
    source_before={str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths())}
    policy=load_policy();s=physical_binding['symbols']
    before_digest = input_digest(executable, physical_binding, native_build, timer_build, expected_tls_kind)
    native.verify_build(native_build)
    timer_component.verify(timer_build)
    actual_native_binding = timer_wiring.compose_native_binding(native_build, timer_build,
        executable['linked']['path'], executable['image']['path'])
    require(executable['executable_binding'] == actual_native_binding,
            'TLS executable binding differs from the complete reverified original graph')
    gate_inputs = native.mixed_gate_inventory(native_build)
    images,raw_images,rows=image_binding.bind_images(executable,s)
    symbols=bind_relevant_symbols(images,physical_binding,expected_exit_kind,expected_callback_kind,expected_nonblock_kind,expected_completion_kind)
    require(len(rows) == policy['total_native_objects'] == 103,
            'TLS owner syscall proof requires the complete 103-object image')
    symbols.update(wiring.bind_symbols(images, s))
    physical=bind_owner_physical(images,physical_binding)
    spans,names,bound_text=image_binding.bind_native(images,rows,s)
    bound_objects=bind_original_objects(images,rows,s)
    require([row['object']['path'] for row in bound_objects] ==
            [*[str(Path(path).resolve()) for path in native_build['object_paths']],
             str(Path(timer_build['provider']['path']).resolve())] and
            [row['object']['sha256'] for row in bound_objects] ==
            [*native_build['object_sha256'],timer_build['provider']['object_sha256']],
            'TLS owner syscall native order differs from original102 plus the new timer')
    capture_release=bind_capture_lock(rows,policy)
    setup=bind_setup(images,s)
    critical={}
    for name in ('native_vfs_syscall_gs','native_syscall_setup',BRIDGE_EXPORT):
        selected=[row for row in bound_objects if name in row['exports']]
        require(len(selected)==1, 'required syscall provider is not uniquely bound: '+name)
        critical[name]=selected[0]
    objdump_name=shutil.which('objdump')
    require(objdump_name is not None, 'objdump is required for syscall stack proof')
    objdump=Path(objdump_name).resolve()
    decoder_before=identity(objdump);python_before=identity(Path(sys.executable).resolve())
    section=images[0]['sections']['.text']
    start=s['syscall_callback'];end=section['address']+section['size']
    instructions=stack.decode(image_binding.section_bytes(images[0],start,end-start),start,objdump)
    capture=capture_entry(instructions,s)
    callback=wiring.bind_callback(images,s,capture,instructions,expected_callback_kind,expected_nonblock_kind)
    require(callback['tls_kind'] == expected_tls_kind, 'actual callback is not the explicit TLS route')
    tls_roots=bind_owner_callback_roots(images,physical_binding,capture,callback)
    nonblock_roots=tls_roots['inherited_nonblock']
    exit_binding=bind_exit(images,s,expected_exit_kind)
    debt=callback['derived_before_native_call_bytes']
    require(debt == policy['expected_derived_callback_debt'] == 224 and
            capture['captured_frame_bytes'] == policy['captured_frame_bytes'] == 160 and
            capture['callback_entry_debt'] == policy['callback_entry_debt'] == 168 and
            callback['callback_local_bytes'] == policy['callback_save_and_alignment_bytes'] == 56,
            'actual capture and callback debts differ from the unchanged stack contract')
    completion_binding=completion.bind_transport(images,s,expected_kind=expected_completion_kind,
        callback_debt=debt,capture_return=capture['callback_return'],normal_entry=callback['normal_completion_entry'])
    completion_roots=completion.physical_views(s,[row for row in images[0]['segments'] if row['type']==1],
        physical_binding['resident_roots'])
    completion_object=None
    if completion_binding['call'] is not None:
        completion_object=completion.bind_native(images,rows,s)
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-debt)
    observer=None
    if callback['observer_call'] is not None:
        observer=analyzer.function(s[OBSERVER_EXPORT])
        require(observer['return_sites']>0, 'ordinary callback observer cannot return')
    nonblock_begin=nonblock_end=None;nonblock_object=None
    if callback['nonblock_begin_call'] is not None:
        selected=[row for row in bound_objects if any(name in row['exports'] for name in NONBLOCK_EXPORTS)]
        require(len(selected)==1 and set(selected[0]['exports'])==set(NONBLOCK_EXPORTS) and
                not selected[0]['relocations'], 'NONBLOCK entries do not share one whole closed native object')
        nonblock_object=selected[0]
        nonblock_begin=analyzer.function(s[NONBLOCK_EXPORTS[0]])
        nonblock_end=analyzer.function(s[NONBLOCK_EXPORTS[1]])
        require(nonblock_begin['return_sites']>0 and nonblock_end['return_sites']>0,
                'ordinary NONBLOCK entries cannot return')
    bridge=analyzer.function(s[BRIDGE_EXPORT])
    require(bridge['return_sites']>0, 'current bridge has no normal return to the terminal selector')
    publisher=None
    if exit_binding['call'] is not None:
        publisher=analyzer.function(s[PUBLISHER_EXPORT])
        require(publisher['return_sites']>0, 'ordinary exit publisher cannot return')
    finisher=None;completion_functions=[]
    if completion_binding['call'] is not None:
        finisher=analyzer.function(s[COMPLETION_EXPORT])
        require(finisher['return_sites']>0, 'ordinary callback finisher cannot return')
        first=completion_object['text_base'];last=first+completion_object['text_bytes']
        reached=set();pending=[s[COMPLETION_EXPORT]]
        while pending:
            address=pending.pop()
            if address in reached:continue
            require(first<=address<last, 'callback finish graph escapes its whole closed object')
            reached.add(address)
            function=analyzer.functions.get((address,'native'))
            require(function is not None, 'callback finish private function lacks an analyzed bound')
            pending.extend(call['target'] for call in function['calls'])
        completion_functions=sorted(reached)
    require(all(row is not None for row in (observer, nonblock_begin, nonblock_end, publisher, finisher)),
            'TLS image lost a required original callback, exit or completion owner')
    # Semantic seven-object TLS attribution uses the exact preserved 102-row prefix.
    # The full native image inventory was already checked as all 103 rows above.
    tls_graph = bind_tls_reachable_graph(analyzer, bound_objects[:102], s, callback, gate_inputs)
    # A publication refusal reaches fatal_status on this same syscall stack,
    # without the hardware/stub/GPR debt of the separate IST1 fault path.
    require(image_binding.section_bytes(images[0],s['fatal_status'],1)==b'\xfa' and
            image_binding.section_bytes(images[0],s['halt_forever'],4)==bytes.fromhex('fa f4 eb fc'),
            'same-stack fail-stop envelope changed')
    fatal=analyzer.function(s['fatal_status'],'boot')
    require(fatal['return_sites']==0 and len(fatal['calls'])==1 and
            fatal['calls'][0]['address']==s['stop_report_call_site'] and
            fatal['calls'][0]['caller_debt']==16, 'same-stack stop-report envelope changed')
    stop_target=fatal['calls'][0]['target']
    require(names.get(stop_target) in ('native_disk_init_stop_report','native_disk_init_stop_start'),
            'same-stack refusal calls an unqualified stop target')
    reached=set();pending=[stop_target]
    while pending:
        address=pending.pop()
        if address in reached:continue
        reached.add(address)
        pending.extend(call['target'] for call in analyzer.functions[(address,'native')]['calls'])
    require(s['native_disk_init_stop_report'] in reached, 'same-stack refusal lost the original stop reporter')
    require(not analyzer.handoff_sites, 'syscall-exit native path reaches an unmodeled stack handoff')
    timer_object=bound_objects[-1]
    require(set(timer_object['exports']) == {timer_wiring.PROVIDER} and not timer_object['relocations'],
            'syscall graph lost the unique closed new timer object')
    timer_first=timer_object['text_base'];timer_last=timer_first+timer_object['text_bytes']
    require(not any(timer_first <= address < timer_last for address in analyzer.decoded_reachable),
            'IRQ-only timer unexpectedly entered the actual syscall call graph')
    timer_publication=timer_wiring.bind_publication(executable,physical_binding,native_build,timer_build)
    timer_roots=bind_owner_timer_roots(images,physical_binding,capture,callback)
    require(timer_roots['inherited_syscall_roots'] == tls_roots,
            'timer and syscall complete protected-root observations differ')
    require(timer_publication['request_callback'] == s[timer_wiring.ADAPTER] and
            timer_publication['original_boot_policy_with_one_callback_word']['user_context']['request_sha256'] ==
            physical['context_request_sha256'],
            'versioned physical request differs from the complete constructor publication binding')
    bounds=dict(capture_and_guard=capture['maximum_before_callback'],
        callback_prefix=debt,callback_observation=debt+(8+observer['bytes'] if observer else 0),
        nonblock_begin=debt+(8+nonblock_begin['bytes'] if nonblock_begin else 0),
        bridge_call=debt+8+bridge['bytes'],
        nonblock_end=debt+(8+nonblock_end['bytes'] if nonblock_end else 0),
        terminal_publication=debt+(8+publisher['bytes'] if publisher else 0),
        normal_completion=debt+(8+finisher['bytes'] if finisher else 0),
        same_stack_fail_stop=debt+fatal['bytes'],
        tls_owner_enter=debt+8+tls_graph['entries']['owner_enter']['transitive_bound_bytes'],
        tls_dispatch=debt+8+tls_graph['entries']['dispatch']['transitive_bound_bytes'],
        tls_complete=debt+8+tls_graph['entries']['complete']['transitive_bound_bytes'])
    maximum=max(bounds.values())
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    require(required<=262144, 'syscall stack lacks the unchanged transitive-bound margin')
    require(identity(objdump)==decoder_before and identity(Path(sys.executable).resolve())==python_before,
            'syscall proof decoder/interpreter changed')
    require({str(path.relative_to(ROOT)) for path in source_paths()}==set(source_before),
            'syscall checker input inventory changed')
    for relative,receipt in source_before.items():
        require(identity(ROOT/relative)==receipt, 'syscall checker/source/policy changed during proof')
    for row in bound_objects:
        require(identity(row['object']['path'])==row['object'], 'native object changed during syscall proof')
    for key,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[key]['path']).read_bytes()==raw, 'syscall image changed during proof')
    native.verify_build(native_build)
    timer_component.verify(timer_build)
    require(timer_wiring.compose_native_binding(native_build,timer_build,
            executable['linked']['path'],executable['image']['path']) == actual_native_binding,
            'complete timer image binding changed during syscall proof')
    require(input_digest(executable, physical_binding, native_build, timer_build, expected_tls_kind) == before_digest,
            'TLS syscall input receipt changed during proof')
    functions=[dict(row,name=names.get(address,'fatal_status' if address==s['fatal_status'] else 'function@'+hex(address)))
        for (address,mode),row in sorted(analyzer.functions.items())]
    return dict(schema=SCHEMA,status='PASS',
        proof_kind='complete-linked-static-stack-and-custody',
        expected_tls_kind=expected_tls_kind,actual_tls_kind=callback['tls_kind'],
        tls_owner_enter_transitive_bound_bytes=tls_graph['entries']['owner_enter']['transitive_bound_bytes'],
        tls_dispatch_transitive_bound_bytes=tls_graph['entries']['dispatch']['transitive_bound_bytes'],
        tls_complete_transitive_bound_bytes=tls_graph['entries']['complete']['transitive_bound_bytes'],
        tls_reachable_graph=tls_graph,tls_physical_binding=tls_roots,
        tls_complete_native_binding=actual_native_binding,tls_mixed_gate_inputs=gate_inputs,
        tls_added_top_level_call_sites=3,total_top_level_call_sites=31,
        timer_added_direct_adapter_calls=1,timer_adapter_not_reachable_from_syscall=True,
        preserved_original_native_objects=98,added_native_objects=5,
        preserved_tls_prefix_native_objects=102,appended_raw_timer_objects=1,
        timer_publication_binding=timer_publication,timer_physical_binding=timer_roots,
        timer_whole_object=timer_object,semantic_tls_prefix_inventory=102,
        complete_image_inventory_is_103=True,predecessor_proof_not_called_with_partial_inventory=True,
        versioned_context_physical_binding='hia-tls-owner-physical-v1',
        context_request_callback=timer_wiring.ADAPTER,inherited_physical_gates_source_bound=True,
        versioned_callback_root_binding='hia-tls-owner-callback-roots-v1',
        versioned_timer_root_binding='hia-tls-owner-timer-roots-v1',
        complete_root_view_body_adaptations_source_bound=True,
        callback_and_timer_root_observations_equal=True,
        original_syscall_checker_unchanged=True,explicit_independent_tls_analyzer=True,
        canonical_checker_mutated_or_monkeypatched=False,
        unresolved_import_cost_assumed_zero=False,tls_standalone_bounds_reused=False,
        native_mixed_prelink_gate_separately_required=True,native_mixed_prelink_gate_qualified=False,
        original_boot_fault_irq_proofs_separately_required=True,
        new_owner_irq_and_IF_exclusion_proofs_separately_required=True,
        current_task_authority_proved=False,default158_qualified=False,
        unknown_arch_prctl_options_compatibility='HOLD',
        scope=policy['scope'],expected_exit_kind=expected_exit_kind,actual_exit_kind=exit_binding['kind'],
        expected_callback_kind=expected_callback_kind,actual_callback_kind=callback['observation_kind'],
        expected_nonblock_kind=expected_nonblock_kind,actual_nonblock_kind=callback['nonblock_kind'],
        expected_completion_kind=expected_completion_kind,actual_completion_kind=completion_binding['kind'],
        baseline_runtime_verification_required=True,configured_stack_bytes=262144,evaluated_stack_bytes=262144,
        hardware_stack_bytes=0,initial_stack_bytes=debt,initial_stack_bytes_derived_from_actual_instructions=True,
        captured_frame_bytes=capture['captured_frame_bytes'],callback_entry_debt=capture['callback_entry_debt'],
        callback_local_bytes=callback['callback_local_bytes'],
        observer_transitive_bound_bytes=observer['bytes'] if observer else 0,
        nonblock_begin_transitive_bound_bytes=nonblock_begin['bytes'] if nonblock_begin else 0,
        bridge_transitive_bound_bytes=bridge['bytes'],
        nonblock_end_transitive_bound_bytes=nonblock_end['bytes'] if nonblock_end else 0,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher else 0,
        completion_transitive_bound_bytes=finisher['bytes'] if finisher else 0,
        fatal_transitive_bound_bytes=fatal['bytes'],component_bounds=bounds,
        maximum_stack_bytes=maximum,required_stack_bytes=required,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,unused_stack_bytes=262144-maximum,
        syscall_stack_address=s['syscall_stack'],syscall_top_address=s['syscall_top'],
        entry=capture,callback=callback,exit_binding=exit_binding,msr_setup=setup,
        capture_release=capture_release,critical_original_providers=critical,
        physical_binding=physical,relevant_symbol_binding=symbols,
        nonblock_physical_binding=nonblock_roots,nonblock_whole_native_object=nonblock_object,
        completion_binding=completion_binding,completion_physical_binding=completion_roots,
        completion_whole_native_object=completion_object,completion_reachable_functions=completion_functions,
        sequential_native_call_peaks_combined_by_maximum=True,
        native_regions=len(spans),complete_native_text_binding=bound_text,
        complete_raw_object_binding=bound_objects,all_original_objects_reread=True,
        complete_loaded_text_sha256=sha(section['data']),
        actual_PT_LOAD_bytes_bound=True,native_rows_equal_in_both_images=True,
        functions=functions,reachable_functions=len(functions),
        native_reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=sorted(analyzer.trap_sites),further_exception_is_precondition_violation=True,
        explicit_resolved_indirect_callbacks=1,unresolved_indirect_calls=0,recursive_calls=0,
        unknown_instructions=0,unknown_stack_mutations=0,inconsistent_stack_merges=0,
        all_reachable_native_calls_analyzed=True,return_addresses_included=True,
        unchanged_boot_and_fault_analyzer=True,old_stack_reservations_unchanged=True,
        raw_frame_root_preserves_parent_call_frame=True,
        same_stack_fail_stop_bound=True,original_stop_report_reachable=True,
        normal_callback_ret_bound=True,normal_callback_returned_frame_address=s['syscall_top']-160,
        normal_callback_status_is_not_architectural_return=True,
        completion_standalone_bound_reused=False,post_callback_architectural_return_qualified=False,
        ordinary_user_return_qualified=False,irq_or_nested_entry_qualified=False,
        fred_or_shadow_stack_qualified=False,runtime_qualified=False,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,full_linux_acceptance='HOLD',
        preconditions=policy['preconditions'],limitations=policy['limitations'],
        images={key:executable[key] for key in ('linked','image')},
        decoder=decoder_before,interpreter=python_before,source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=source_before[str(POLICY.relative_to(ROOT))],all_inputs_reread=True)




def qualify(native_report, timer_report, link_report, physical_report):
    paths = dict(native=Path(native_report).resolve(),timer=Path(timer_report).resolve(),
                 link=Path(link_report).resolve(),physical=Path(physical_report).resolve())
    before = {name:identity(path) for name,path in paths.items()}
    reports = {name:json.loads(path.read_bytes()) for name,path in paths.items()}
    result = prove(reports['link'],reports['physical'],reports['native'],reports['timer'])
    require({name:identity(path) for name,path in paths.items()} == before,
            'complete syscall report bytes changed during readback')
    result.update(input_reports=before,input_reports_reread=True,
                  native_gate_and_other_three_stack_proofs_separately_required=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',required=True,type=Path)
    parser.add_argument('--timer-report',required=True,type=Path)
    parser.add_argument('--link-report',required=True,type=Path)
    parser.add_argument('--physical-report',required=True,type=Path)
    args = parser.parse_args()
    result = qualify(args.native_report,args.timer_report,args.link_report,args.physical_report)
    print(json.dumps(result,sort_keys=True))


if __name__ == '__main__':
    main()

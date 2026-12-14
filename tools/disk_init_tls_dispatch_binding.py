#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact source and transport binding for the isolated TLS callback candidate.

The default boot source remains unchanged. assembly_source() constructs only
the reviewed source replacement. No assembler, linker or subject is run here.
Whole-provider linkage, physical mappings and complete stack proof are separate
mandatory integration gates; this source checkpoint does not satisfy them.
"""
from __future__ import annotations
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS callback binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_syscall_exit_stack as legacy

stack, image_binding = legacy.stack, legacy.image_binding
sha, identity, require = legacy.sha, legacy.identity, legacy.require
sequence, compact, SAVED = legacy.sequence, legacy.compact, legacy.SAVED
CALLBACK_KINDS, NONBLOCK_KINDS = legacy.CALLBACK_KINDS, legacy.NONBLOCK_KINDS
OBSERVER_EXPORT, BRIDGE_EXPORT = legacy.OBSERVER_EXPORT, legacy.BRIDGE_EXPORT
NONBLOCK_EXPORTS = legacy.NONBLOCK_EXPORTS
EXPORTS = ('native_disk_init_tls_owner_enter', 'native_disk_init_tls_dispatch',
           'native_disk_init_tls_complete')
KIND = 'hia-tls-singleton-callback-v1'
BOOT = ROOT / 'arch/x86_64/disk_init_boot.S'
FRAGMENT = ROOT / 'arch/x86_64/disk_init_tls_callback.inc.S'
POLICY = ROOT / 'compatibility/disk-init-tls-callback-abi.json'
CALLER_SOURCE = ROOT / 'src/disk_init_tls_dispatch.hepta'
CALLER_ABI = ROOT / 'compatibility/disk-init-tls-dispatch-abi.json'
DOC = ROOT / 'docs/native-disk-init-tls-callback-draft.md'
SOURCE_IDENTITIES = {
    "original_boot": {
        "path": "arch/x86_64/disk_init_boot.S",
        "git_blob": "6624ab550e46b3db95960b7dcfda7b535c8352c4",
        "bytes": 23753,
        "sha256": "3aa52eb3118ca783887151ac736ec84b472216861ae0dd0769bf259262393522"
    },
    "original_callback": {
        "bytes": 2530,
        "sha256": "8fb730524af89c54f60ccae326ecfd711fddbe3b092adc92ad60b9c577d94726"
    },
    "fragment": {
        "path": "arch/x86_64/disk_init_tls_callback.inc.S",
        "bytes": 3839,
        "sha256": "d9d3ab432e281325ee6e7a32bd348b90e012dfb7598d3d272a95b7af82ba906a"
    },
    "generated_boot": {
        "bytes": 25062,
        "sha256": "5aefec33b57046afe0e1384d01e1b40c215b33f48b95a101f9b69a5bbac3b1a9"
    },
    "caller": {
        "path": "src/disk_init_tls_dispatch.hepta",
        "bytes": 61891,
        "sha256": "2aa0b611d694031bf6ad12855b9bfd4457893bcec8c2de05d57b5a981d1f9214"
    },
    "legacy_syscall_checker": {
        "path": "tools/check_disk_init_syscall_exit_stack.py",
        "bytes": 67843,
        "sha256": "11389385628c33f71edef995db0bcfe693dd21bdd18009176eff4828baf6299c"
    }
}
LABELS = tuple(prefix + suffix for prefix in
    ('tls_owner_enter', 'tls_dispatch', 'tls_complete')
    for suffix in ('_arguments_site', '_call_site', '_call_return')) + (
    'tls_owner_enter_guard_return', 'tls_dispatch_handled_site', 'tls_complete_guard_return')


def source_paths():
    return set(legacy.source_paths()) | {Path(__file__).resolve(), POLICY, BOOT,
        FRAGMENT, CALLER_SOURCE, CALLER_ABI, DOC,
        ROOT / 'tests/disk_init_tls_dispatch_build_support.py',
        ROOT / 'docs/native-disk-init-tls-owner.md',
        ROOT / 'docs/native-disk-init-tls-dispatch.md'}


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['schema'] == 'heptakernel.disk-init-tls-callback-abi.v1' and
            policy['status'] == 'SOURCE_WIRING_DRAFT' and policy['kind'] == KIND,
            'unknown TLS callback source contract')
    require(policy['base_runtime'] == '4ae54efdf34ccb95401f1f1810d31331fe3efb00' and
            policy['new_call_peak'] == '224 + 8 + actual whole-image transitive callee bound',
            'TLS callback base or transitive stack accounting changed')
    require(policy['source_identities'] == SOURCE_IDENTITIES, 'TLS callback source identities changed')
    require(policy['new_exports'] == list(EXPORTS), 'TLS callback exports changed')
    require((policy['new_top_level_call_sites'], policy['expected_linked_object_count'],
             policy['expected_top_level_call_sites'], policy['prior_linked_object_count'],
             policy['prior_top_level_call_sites']) == (3, 102, 30, 98, 27),
            'TLS callback object or call inventory changed')
    require(policy['public_machine_words'] == [3, 6, 5] and
            policy['argument_instruction_bytes'] == [19, 35, 27],
            'TLS callback argument shape changed')
    require(policy['dispatch_statuses'] == dict(handled=0, delegate=1, other='fatal_status') and
            policy['bridge_saved_register'] == 'rbx' and policy['bridge_transport_bits'] == 32,
            'TLS callback result transport changed')
    require((policy['syscall_stack_bytes'], policy['captured_frame_bytes'],
             policy['callback_save_and_alignment_bytes'], policy['callback_debt_bytes'],
             policy['call_return_bytes'], policy['minimum_capacity_multiple'],
             policy['additional_reserve_bytes']) == (262144, 160, 56, 224, 8, 3, 4096),
            'TLS callback original stack contract changed')
    require(policy['root_bytes'] == dict(raw=160, user=4096, context=122880) and
            policy['owner'] == dict(context_offset=119200, bytes=1024, initial_zero=True) and
            policy['nonblock'] == dict(context_offset=119040, bytes=160) and
            policy['context_address'] == 0x401000, 'TLS callback owner geometry changed')
    require(policy['legacy_copy_alias'] == dict(address=0x600000, bytes=4096,
            backing_symbol='user_first', whole_parent_bytes=8192),
            'TLS callback legacy alias geometry changed')
    gs = policy['active_gs']
    require(gs == dict(symbol='gs_descriptor', source='src/disk_init_syscall_gs.hepta',
        source_git_blob='44d1dc8181d558765b3111ae25dfe9a994fb6e34',
        source_sha256='15de0aadb1620f36a45c3e4802af4ad2fb5d129ee936ccef39629302659d2d8f',
        range=[1048576, 6156272], alignment=16, scalar_range_is_not_hardware_authority=True),
        'TLS callback active-GS source or range changed')
    require(sha((ROOT / gs['source']).read_bytes()) == gs['source_sha256'],
            'TLS callback original GS installer changed')
    require(policy['protected_slot_symbol'] == 'captured_frame' and
            policy['expected_exec_errno_u64_min'] == '18446744073709547521' and
            policy['unknown_arch_prctl_options_compatibility'] == 'HOLD',
            'TLS callback completion scope changed')
    for name in ('original_objects_preserved', 'full_u64_tls_guards',
            'bridge_result_preserved_across_completion', 'completion_zero_is_admission_only',
            'completion_before_nonblock_end', 'sequential_peaks_combined_by_maximum',
            'normal_completion_reloads_frame_into_rax', 'requires_original_capture_swapgs_and_frame_admission',
            'requires_existing_gs_and_setup_transport', 'requires_original_paging_and_usercopy_ownership',
            'requires_complete_mixed_graph_binding', 'requires_fixed_whole_image_stack_proof',
            'requires_source_bound_old_context_tail_oracles', 'old_boot_and_fault_checkers_unchanged',
            'nonreentrant_singleton_only', 'no_async_observer_or_nmi_migration',
            'source_only_generated_boot_not_default_assembly'):
        require(policy[name] is True, 'missing TLS callback obligation: ' + name)
    for name in ('whole_image_stack_qualified', 'physical_mapping_qualified',
            'current_task_authority_qualified', 'runtime_qualified', 'default158_qualified'):
        require(policy[name] is False, 'unsupported TLS callback qualification: ' + name)
    require(policy['subject_calls'] == policy['privileged_calls'] == policy['guest_boots'] == 0 and
            policy['full_linux_acceptance'] == 'HOLD', 'unexpected TLS callback execution credit')
    legacy.load_policy()
    return policy


def source_binding():
    policy = load_policy()
    for name in ('original_boot', 'fragment', 'caller', 'legacy_syscall_checker'):
        expected = SOURCE_IDENTITIES[name]
        raw = (ROOT / expected['path']).read_bytes()
        require(len(raw) == expected['bytes'] and sha(raw) == expected['sha256'],
                'reviewed TLS callback input changed: ' + name)
    source = BOOT.read_bytes()
    begin = source.index(b'syscall_callback:\n')
    end = source.index(b'/* The sole process has terminated.', begin)
    prior = source[begin:end]
    expected = SOURCE_IDENTITIES['original_callback']
    require(len(prior) == expected['bytes'] and sha(prior) == expected['sha256'],
            'original callback source interval changed')
    fragment = FRAGMENT.read_bytes()
    require(fragment.startswith(b'syscall_callback:\n') and
            fragment.endswith(b'    ret\n'), 'TLS callback fragment boundaries changed')
    generated = source[:begin] + fragment + source[end:]
    expected = SOURCE_IDENTITIES['generated_boot']
    require(len(generated) == expected['bytes'] and sha(generated) == expected['sha256'],
            'generated TLS boot source changed outside the reviewed replacement')
    declaration = json.loads(CALLER_ABI.read_bytes())
    require(declaration['source_sha256'] == SOURCE_IDENTITIES['caller']['sha256'] and
            declaration['source_bytes'] == SOURCE_IDENTITIES['caller']['bytes'],
            'TLS callback caller source ABI changed')
    require(declaration['raw_layout']['argument_1_option'] == 72 and
            declaration['raw_layout']['argument_2_value_or_pointer'] == 80,
            'TLS callback must retain the original captured Linux argument offsets')
    require(declaration['exec_boundary']['accepted_original_u64_min'] == '18446744073709547521' and
            declaration['exec_boundary']['full_u64_comparison'] is True,
            'TLS callback exec errno boundary changed')
    return dict(schema='heptakernel.disk-init-tls-callback-source.v1',
        kind=KIND, source_identities=SOURCE_IDENTITIES, policy=identity(POLICY),
        caller_abi=identity(CALLER_ABI), replacement_start=begin, replacement_end=end,
        original_boot_source_unchanged=True, all_noncallback_source_bytes_unchanged=True,
        source_only=True, assemblers_run=0, linkers_run=0, subject_calls=0,
        privileged_calls=0, guest_boots=0, runtime_qualified=False)


def assembly_source():
    source_binding()
    source = BOOT.read_bytes()
    begin = source.index(b'syscall_callback:\n')
    end = source.index(b'/* The sole process has terminated.', begin)
    generated = source[:begin] + FRAGMENT.read_bytes() + source[end:]
    require(sha(generated) == SOURCE_IDENTITIES['generated_boot']['sha256'],
            'TLS callback source changed after readback')
    return generated


def bind_symbols(images, symbols):
    names = set(LABELS) | set(EXPORTS) | {
        'native_disk_init_tls_owner_start', 'syscall_callback', 'boot_flow_end',
        'callback_observe_arguments_site', 'callback_observe_call_site',
        'callback_observe_call_return', 'callback_observe_guard_return', OBSERVER_EXPORT,
        'nonblock_begin_arguments_site', 'nonblock_begin_call_site',
        'nonblock_begin_call_return', 'nonblock_begin_guard_return',
        'nonblock_end_arguments_site', 'nonblock_end_call_site', 'nonblock_end_call_return',
        *NONBLOCK_EXPORTS, 'bridge_arguments_site', 'bridge_call_site', 'bridge_call_return',
        BRIDGE_EXPORT, 'fatal_status', 'process_exit', 'process_halt', 'trap_0',
        'runtime_state', 'exec_fetch_context', 'system_context', 'system_context_end',
        'captured_frame', 'gs_descriptor', 'user_context', 'user_context_end', 'syscall_top',
        'user_first', 'user_second'}
    data = {'runtime_state', 'exec_fetch_context', 'system_context', 'system_context_end',
            'captured_frame', 'gs_descriptor', 'user_context', 'user_context_end',
            'syscall_top', 'user_first', 'user_second'}
    require(names <= set(symbols), 'TLS callback symbols are incomplete')
    for image in images:
        require(names <= set(image['symbols']), 'TLS callback ELF symbols are incomplete')
        require(all(image['symbols'][name]['value'] == symbols[name] for name in names),
                'TLS callback supplied symbols differ from actual ELF')
        require(all(image['symbols'][name]['section'] == image['sections']['.text']['index']
                    for name in names - data), 'TLS callback code symbol moved outside text')
    return {name: symbols[name] for name in sorted(names)}


def physical_views(images, physical, capture, callback):
    policy = load_policy()
    legacy.bind_physical(images, physical)
    inherited = legacy.bind_nonblock_roots(images, physical, capture, callback)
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


def bind_callback(images,s,capture,instructions,expected_callback_kind,expected_nonblock_kind):
    source_receipt = source_binding()
    symbols = bind_symbols(images, s)
    require(expected_callback_kind == CALLBACK_KINDS[1] and
            expected_nonblock_kind == NONBLOCK_KINDS[1],
            'TLS transport requires the original HIA observer and NONBLOCK bracket')
    base=s['syscall_callback'];code,parts,emit,rip=sequence(base)
    tls_calls = {}
    def branch(name, short_opcode, near_opcode, target):
        at = base + len(code)
        displacement = target - at - 2
        if -128 <= displacement <= 127:
            emit(name, bytes([short_opcode]) + struct.pack('<b', displacement), target=target)
        else:
            displacement = target - at - len(near_opcode) - 4
            require(-(1 << 31) <= displacement < (1 << 31), 'TLS branch target exceeds rel32')
            emit(name, near_opcode + struct.pack('<i', displacement), target=target)
    derived=0
    for register in SAVED:
        index=stack.REG64.index(register)
        raw=(b'\x41' if index>=8 else b'')+bytes([0x50+index%8])
        emit('push_'+register,raw,stack_change=8);derived+=8
    emit('align_callback',bytes.fromhex('48 83 ec 08'),stack_change=8);derived+=8
    emit('clear_direction',b'\xfc')
    require(expected_callback_kind in CALLBACK_KINDS, 'unknown requested callback observation kind')
    new_names={'callback_observe_arguments_site','callback_observe_call_site',
        'callback_observe_call_return','callback_observe_guard_return',OBSERVER_EXPORT}
    present=new_names&set(s)
    require(not present or present==new_names, 'partial HIA callback observation symbols')
    kind=CALLBACK_KINDS[1] if present else CALLBACK_KINDS[0]
    require(kind==expected_callback_kind, 'actual callback differs from explicitly requested observation kind')
    observer_call=None
    if kind==CALLBACK_KINDS[0]:
        rip('save_frame_pointer',bytes.fromhex('48 89 3d'),s['captured_frame'])
        rip('observe_frame_pointer',bytes.fromhex('48 89 3d'),s['runtime_state']+192)
        rip('observe_callback_rsp',bytes.fromhex('48 89 25'),s['runtime_state']+184)
        rip('count_callback',bytes.fromhex('48 ff 05'),s['runtime_state']+32)
        rip('phase12',bytes.fromhex('48 c7 05'),s['runtime_state']+16,struct.pack('<I',12))
    else:
        require(base+len(code)==s['callback_observe_arguments_site'],
                'HIA callback arguments do not follow the original saved-register prefix')
        emit('observer_frame_scalar',bytes.fromhex('49 89 f8'))
        emit('observer_rsp_scalar',bytes.fromhex('49 89 e1'))
        rip('observer_runtime_root',bytes.fromhex('48 8d 3d'),s['exec_fetch_context'])
        emit('observer_runtime_length',b'\xbe'+struct.pack('<I',512))
        rip('observer_captured_slot',bytes.fromhex('48 8d 15'),s['captured_frame'])
        emit('observer_slot_length',b'\xb9'+struct.pack('<I',8))
        require(base+len(code)==s['callback_observe_call_site'] and
                s['callback_observe_call_return']==s['callback_observe_call_site']+5 and
                s['callback_observe_call_site']-s['callback_observe_arguments_site']==30,
                'HIA callback observation call boundary changed')
        observer_call=dict(address=s['callback_observe_call_site'],
            return_site=s['callback_observe_call_return'],target=s[OBSERVER_EXPORT],target_name=OBSERVER_EXPORT)
        emit('observer_call',b'\xe8'+struct.pack('<i',s[OBSERVER_EXPORT]-s['callback_observe_call_return']))
        emit('observer_refusal_guard',b'\x48\x85\xc0\x0f\x85'+
            struct.pack('<i',s['fatal_status']-s['callback_observe_call_return']-9))
        require(base+len(code)==s['callback_observe_guard_return'],
                'HIA callback observation full-u64 guard boundary changed')
    require(base + len(code) == s['tls_owner_enter_arguments_site'],
            'TLS entry does not immediately follow successful callback observation')
    rip('tls_owner_context', bytes.fromhex('48 8d 3d'), s['system_context'])
    emit('tls_owner_context_length', b'\xbe' + struct.pack('<I', 122880))
    rip('tls_owner_active_gs_key', bytes.fromhex('48 8d 15'), s['gs_descriptor'])
    require(base + len(code) == s['tls_owner_enter_call_site'] and
            s['tls_owner_enter_call_site'] - s['tls_owner_enter_arguments_site'] == 19 and
            s['tls_owner_enter_call_return'] == s['tls_owner_enter_call_site'] + 5,
            'TLS owner entry argument or call boundary changed')
    tls_calls['owner_enter'] = dict(address=s['tls_owner_enter_call_site'],
        return_site=s['tls_owner_enter_call_return'], target=s[EXPORTS[0]], target_name=EXPORTS[0])
    emit('tls_owner_enter_call', b'\xe8' + struct.pack('<i',
         s[EXPORTS[0]] - s['tls_owner_enter_call_return']), target=s[EXPORTS[0]])
    emit('tls_owner_enter_guard', b'\x48\x85\xc0\x0f\x85' +
         struct.pack('<i', s['fatal_status'] - s['tls_owner_enter_call_return'] - 9))
    require(base + len(code) == s['tls_owner_enter_guard_return'] ==
            s['nonblock_begin_arguments_site'],
            'TLS owner entry full-u64 admission does not dominate original NONBLOCK begin')
    require(expected_nonblock_kind in NONBLOCK_KINDS, 'unknown requested NONBLOCK interval kind')
    nonblock_names={'nonblock_begin_arguments_site','nonblock_begin_call_site',
        'nonblock_begin_call_return','nonblock_begin_guard_return','nonblock_end_arguments_site',
        'nonblock_end_call_site','nonblock_end_call_return',*NONBLOCK_EXPORTS}
    present=nonblock_names&set(s)
    require(not present or present==nonblock_names, 'partial HIA NONBLOCK interval symbols')
    nonblock_kind=NONBLOCK_KINDS[1] if present else NONBLOCK_KINDS[0]
    require(nonblock_kind==expected_nonblock_kind,
            'actual callback differs from explicitly requested NONBLOCK interval kind')
    begin_call=end_call=None
    if nonblock_kind==NONBLOCK_KINDS[1]:
        require(base+len(code)==s['nonblock_begin_arguments_site'],
                'NONBLOCK begin does not follow the original observation prefix')
        rip('nonblock_begin_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
        emit('nonblock_begin_frame_length',b'\xbe'+struct.pack('<I',160))
        rip('nonblock_begin_context',bytes.fromhex('48 8d 15'),s['system_context'])
        emit('nonblock_begin_context_length',b'\xb9'+struct.pack('<I',122880))
        require(base+len(code)==s['nonblock_begin_call_site'] and
                s['nonblock_begin_call_site']-s['nonblock_begin_arguments_site']==24 and
                s['nonblock_begin_call_return']==s['nonblock_begin_call_site']+5,
                'NONBLOCK begin call boundary changed')
        begin_call=dict(address=s['nonblock_begin_call_site'],return_site=s['nonblock_begin_call_return'],
            target=s[NONBLOCK_EXPORTS[0]],target_name=NONBLOCK_EXPORTS[0])
        emit('nonblock_begin_call',b'\xe8'+struct.pack('<i',begin_call['target']-begin_call['return_site']))
        emit('nonblock_begin_guard',b'\x48\x85\xc0\x0f\x85'+
            struct.pack('<i',s['fatal_status']-begin_call['return_site']-9))
        require(base+len(code)==s['nonblock_begin_guard_return'],
                'NONBLOCK begin full-u64 guard boundary changed')
    require(base + len(code) == s['tls_dispatch_arguments_site'],
            'TLS dispatch does not follow the original NONBLOCK begin guard')
    rip('tls_dispatch_frame', bytes.fromhex('48 8b 3d'), s['captured_frame'])
    emit('tls_dispatch_frame_length', b'\xbe' + struct.pack('<I', 160))
    emit('tls_dispatch_user_alias', b'\xba' + struct.pack('<I', 0x600000))
    emit('tls_dispatch_user_length', b'\xb9' + struct.pack('<I', 4096))
    rip('tls_dispatch_context', bytes.fromhex('4c 8d 05'), s['system_context'])
    emit('tls_dispatch_context_length', bytes.fromhex('41 b9') + struct.pack('<I', 122880))
    require(base + len(code) == s['tls_dispatch_call_site'] and
            s['tls_dispatch_call_site'] - s['tls_dispatch_arguments_site'] == 35 and
            s['tls_dispatch_call_return'] == s['tls_dispatch_call_site'] + 5,
            'TLS dispatcher six-word argument or call boundary changed')
    tls_calls['dispatch'] = dict(address=s['tls_dispatch_call_site'],
        return_site=s['tls_dispatch_call_return'], target=s[EXPORTS[1]], target_name=EXPORTS[1])
    emit('tls_dispatch_call', b'\xe8' + struct.pack('<i',
         s[EXPORTS[1]] - s['tls_dispatch_call_return']), target=s[EXPORTS[1]])
    emit('tls_dispatch_delegate_status', bytes.fromhex('48 83 f8 01'))
    branch('tls_dispatch_delegate', 0x74, b'\x0f\x84', s['bridge_arguments_site'])
    emit('tls_dispatch_handled_status', bytes.fromhex('48 85 c0'))
    branch('tls_dispatch_refusal', 0x75, b'\x0f\x85', s['fatal_status'])
    require(base + len(code) == s['tls_dispatch_handled_site'],
            'TLS handled branch admits a nonzero full-width return')
    emit('tls_handled_bridge_zero', bytes.fromhex('31 db'))
    branch('tls_handled_completion', 0xeb, b'\xe9', s['tls_complete_arguments_site'])
    require(base+len(code)==s['bridge_arguments_site'], 'callback prefix boundary changed')
    rip('bridge_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('bridge_frame_length',b'\xbe'+struct.pack('<I',160))
    emit('bridge_user_window',b'\xba'+struct.pack('<I',0x600000))
    emit('bridge_user_length',b'\xb9'+struct.pack('<I',4096))
    rip('bridge_context',bytes.fromhex('4c 8d 05'),s['system_context'])
    emit('bridge_context_length',bytes.fromhex('41 b9')+struct.pack('<I',122880))
    require(base+len(code)==s['bridge_call_site'] and
            s['bridge_call_return']==s['bridge_call_site']+5, 'native bridge call boundary changed')
    emit('bridge_call',b'\xe8'+struct.pack('<i',s[BRIDGE_EXPORT]-s['bridge_call_return']),
         target=s[BRIDGE_EXPORT])
    require(base + len(code) == s['bridge_call_return'],
            'original bridge return does not precede preserved result transport')
    emit('save_original_bridge_u32', bytes.fromhex('89 c3'))
    require(base + len(code) == s['tls_complete_arguments_site'],
            'TLS completion does not receive the original bridge or handled-zero result')
    emit('tls_complete_original_status', bytes.fromhex('41 89 d8'))
    rip('tls_complete_frame', bytes.fromhex('48 8b 3d'), s['captured_frame'])
    emit('tls_complete_frame_length', b'\xbe' + struct.pack('<I', 160))
    rip('tls_complete_context', bytes.fromhex('48 8d 15'), s['system_context'])
    emit('tls_complete_context_length', b'\xb9' + struct.pack('<I', 122880))
    require(base + len(code) == s['tls_complete_call_site'] and
            s['tls_complete_call_site'] - s['tls_complete_arguments_site'] == 27 and
            s['tls_complete_call_return'] == s['tls_complete_call_site'] + 5,
            'TLS completion five-word argument or call boundary changed')
    tls_calls['complete'] = dict(address=s['tls_complete_call_site'],
        return_site=s['tls_complete_call_return'], target=s[EXPORTS[2]], target_name=EXPORTS[2])
    emit('tls_complete_call', b'\xe8' + struct.pack('<i',
         s[EXPORTS[2]] - s['tls_complete_call_return']), target=s[EXPORTS[2]])
    emit('tls_complete_guard', b'\x48\x85\xc0\x0f\x85' +
         struct.pack('<i', s['fatal_status'] - s['tls_complete_call_return'] - 9))
    require(base + len(code) == s['tls_complete_guard_return'],
            'TLS completion full-u64 admission boundary changed')
    if nonblock_kind==NONBLOCK_KINDS[1]:
        require(base+len(code)==s['nonblock_end_arguments_site'],
                'NONBLOCK end does not follow complete owner admission')
        emit('nonblock_end_bridge_status',bytes.fromhex('41 89 d8'))
        rip('nonblock_end_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
        emit('nonblock_end_frame_length',b'\xbe'+struct.pack('<I',160))
        rip('nonblock_end_context',bytes.fromhex('48 8d 15'),s['system_context'])
        emit('nonblock_end_context_length',b'\xb9'+struct.pack('<I',122880))
        require(base+len(code)==s['nonblock_end_call_site'] and
                s['nonblock_end_call_site']-s['nonblock_end_arguments_site']==27 and
                s['nonblock_end_call_return']==s['nonblock_end_call_site']+5,
                'NONBLOCK end call boundary changed')
        end_call=dict(address=s['nonblock_end_call_site'],return_site=s['nonblock_end_call_return'],
            target=s[NONBLOCK_EXPORTS[1]],target_name=NONBLOCK_EXPORTS[1])
        emit('nonblock_end_call',b'\xe8'+struct.pack('<i',end_call['target']-end_call['return_site']))
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'callback frame/save/alignment/bridge transport bytes changed')
    comparison_at=s['nonblock_end_call_return'] if end_call else s['bridge_call_return']
    expected_cmp=bytes.fromhex('48 83 f8 10') if end_call else bytes.fromhex('83 f8 10')
    expected_test=bytes.fromhex('48 85 c0') if end_call else bytes.fromhex('85 c0')
    result_register='rax' if end_call else 'eax'
    comparison=instructions.get(comparison_at)
    require(comparison is not None and comparison.raw==expected_cmp and
            comparison.operation=='cmp' and compact(comparison.operands)==result_register+',0x10',
            'terminal selection differs from the explicit interval status width')
    exit_branch=instructions.get(comparison.following)
    require(exit_branch is not None and exit_branch.operation=='je' and
            stack.direct_target(exit_branch)==s['process_exit'], 'terminal branch target changed')
    check=instructions.get(exit_branch.following)
    require(check is not None and check.raw==expected_test and
            check.operation=='test' and compact(check.operands)==result_register+','+result_register, 'bridge refusal test changed')
    refusal=instructions.get(check.following)
    require(refusal is not None and refusal.operation=='jne' and
            stack.direct_target(refusal)==s['fatal_status'], 'bridge refusal branch target changed')
    require(s['boot_flow_end']==base<s['bridge_call_site']<s['bridge_call_return']<
            s['process_exit']<s['process_halt']<s['trap_0'], 'callback/exit text ordering changed')
    before_call=capture['callback_entry_debt']+derived
    require(derived==8*len(SAVED)+8 and before_call%16==0, 'callback ABI stack alignment changed')
    # 224 is a checked consequence of actual capture and callback bytes, not
    # the starting assumption supplied to the native Analyzer.
    require(before_call==224, 'derived current callback checkpoint changed')
    return dict(site=base,bytes=len(code),hex=code.hex(),parts=parts,
        tls_kind=KIND,tls_calls=tls_calls,tls_source_binding=source_receipt,
        tls_symbol_binding=symbols,original_bridge_result_saved_in='rbx',
        original_bridge_result_bits=32,completion_result_is_admission_only=True,
        completion_refusal_stops_before_nonblock_end=True,
        handled_and_original_bridge_paths_mutually_exclusive=True,
        observation_kind=kind,observer_call=observer_call,
        nonblock_kind=nonblock_kind,nonblock_begin_call=begin_call,nonblock_end_call=end_call,
        bridge_status_argument_bits=32 if end_call else None,terminal_selector_bits=64 if end_call else 32,
        original_frame_returns_reconciled_before_original_status_selection=bool(end_call),
        observer_scalar_frame=s['syscall_top']-capture['captured_frame_bytes'],
        observer_scalar_rsp=s['syscall_top']-before_call,
        capture_entry_debt=capture['callback_entry_debt'],callback_local_bytes=derived,
        derived_before_native_call_bytes=before_call,bridge_call=s['bridge_call_site'],
        bridge_return=s['bridge_call_return'],bridge_export=BRIDGE_EXPORT,
        terminal_compare=dict(address=comparison.address,hex=comparison.raw.hex()),
        terminal_branch=dict(address=exit_branch.address,hex=exit_branch.raw.hex(),target=s['process_exit']),
        refusal_branch=dict(address=refusal.address,hex=refusal.raw.hex(),target=s['fatal_status']),
        normal_completion_entry=refusal.following,
        raw_frame=dict(address=s['syscall_top']-capture['captured_frame_bytes'],bytes=160,
            upper_exclusive=s['syscall_top'],separate_from_callback_and_native_frames=True),
        live_frame_root_is_intentionally_inside_owned_capture_prefix=True,
        callback_return_address_and_callee_saves_outside_raw_frame=True)


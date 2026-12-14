#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind ordinary callback completion, physical views and the exact pointer return.

This module performs static custody checks. It never executes an image or grants
architectural user-return or nested-entry qualification.
"""
from __future__ import annotations
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-finish binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_boot_stack as stack
import disk_init_callback_finish_build_support as component
sha, identity, elf, require = stack.sha, stack.identity, stack.elf, stack.require
SOURCE, ABI, EXPORT = component.SOURCE, component.ABI, component.EXPORT
POLICY = ROOT / 'compatibility/disk-init-callback-finish-stack-abi.json'
KINDS = ('original-assembly-completion-v1', 'hia-callback-finish-v1')
SOURCE_SHA256 = 'ae67bf920330d8a1dca46ad774cacd2f74caf999d649c0e327ce40afb0558330'
ABI_SHA256 = '57680ba51706d1a559ae6d8b9384347982ea2bbd748d99a691e3a84669be3693'
LABELS = ('callback_finish_arguments_site', 'callback_finish_call_site',
          'callback_finish_call_return', 'callback_finish_guard_return',
          'callback_finish_frame_reload_return', 'callback_finish_return_site')
SAVED = ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')
STACKS = dict(boot=65536, fault=16384, syscall=262144, irq=262144)


def source_paths():
    return set(component.source_paths()) | {Path(__file__).resolve(), POLICY}


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['schema'] == 'heptakernel.disk-init-callback-finish-stack-abi.v1',
            'unknown callback completion stack policy')
    require(policy['scope'] == 'current single-BSP non-reentrant CPL3 SYSCALL normal callback completion',
            'callback completion scope changed')
    require(policy['accepted_completion_kinds'] == list(KINDS) and
            policy['default_expected_completion_kind'] == KINDS[1],
            'legacy callback tail must not qualify HIA completion')
    require(policy['source'] == str(SOURCE.relative_to(ROOT)) and
            policy['abi'] == str(ABI.relative_to(ROOT)) and policy['export'] == EXPORT and
            policy['source_sha256'] == sha(SOURCE.read_bytes()) == SOURCE_SHA256 and
            policy['abi_sha256'] == sha(ABI.read_bytes()) == ABI_SHA256,
            'reviewed callback completion source or ABI changed')
    component.source_binding()
    require(policy['root_bytes'] == [160, 512] and policy['machine_argument_words'] == 5 and
            policy['captured_slot_bytes'] == 8 and policy['frame_scalar_bits'] == policy['status_bits'] == 64,
            'callback completion public ABI changed')
    require((policy['derived_callback_debt'], policy['call_return_bytes'],
             policy['callback_restore_bytes'], policy['callback_return_address_bytes'],
             policy['before_callback_ret_debt'], policy['after_callback_ret_debt']) ==
            (224, 8, 56, 8, 168, 160), 'callback completion stack checkpoint changed')
    require((policy['syscall_stack_bytes'], policy['minimum_capacity_multiple'],
             policy['additional_reserve_bytes']) == (262144, 3, 4096),
            'callback completion stack capacity or margin changed')
    require(policy['normal_completion_peak'] ==
            'derived callback debt + 8 + measured complete finish export bound',
            'callback completion peak formula changed')
    require((policy['arguments_bytes'], policy['status_guard_bytes'],
             policy['captured_frame_reload_bytes'], policy['restore_and_ret_bytes']) == (27, 9, 7, 15),
            'callback completion transport extent changed')
    for name in ('raw_frame_readonly_borrow', 'runtime_mutable_borrow',
                 'captured_slot_is_separate_preserved_root', 'frame_scalar_copied_from_actual_frame_argument',
                 'frame_scalar_is_not_dereferenced_by_component', 'component_status_is_not_architectural_return',
                 'captured_pointer_reloaded_after_zero_status_guard',
                 'captured_slot_stable_during_nonreentrant_callback_required',
                 'normal_selector_must_follow_original_bridge_and_nonblock_success',
                 'terminal_exit_and_refusal_bypass_completion',
                 'complete_original_objects_and_loaded_text_required', 'normal_callback_ret_bound'):
        require(policy[name] is True, 'missing callback completion obligation: ' + name)
    for name in ('standalone_bound_reused', 'full_architectural_user_return_qualified',
                 'nested_entry_qualified', 'intermediate_publication_order_observed', 'runtime_qualified'):
        require(policy[name] is False, 'unsupported callback completion credit: ' + name)
    require(policy['new_resident_roots'] == policy['privileged_operations_added'] ==
            policy['guest_executions'] == policy['privileged_host_executions'] ==
            policy['changed_image_executions'] == 0 and policy['full_linux_acceptance'] == 'HOLD' and
            len(policy['limitations']) == 6, 'callback completion qualification scope changed')
    return policy


def section_bytes(image, address, count):
    section = image['sections']['.text']
    offset = address - section['address']
    require(0 <= offset and offset + count <= section['size'], 'completion bytes outside loaded text')
    return section['data'][offset:offset + count]


def inspect_object(row):
    raw = Path(row['path']).read_bytes()
    require(sha(raw) == row['object_sha256'], 'callback completion raw object changed')
    require(raw[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', raw, 16) == (1, 62),
            'callback completion requires an original ELF64 relocatable object')
    parsed = elf(raw)
    text = parsed['sections']['.text']
    exports = {name: symbol for name, symbol in parsed['symbols'].items()
               if symbol['info'] == 18 and symbol['section'] == text['index']}
    require(set(exports) == {EXPORT}, 'callback completion export inventory changed')
    symbol = exports[EXPORT]
    require(0 <= symbol['value'] < symbol['value'] + symbol['size'] <= text['size'],
            'callback completion export lies outside complete native object')
    require(all(not section['size'] for section in parsed['sections'].values() if section['type'] in (4, 9)),
            'callback completion acquired an external relocation')
    records = component.abi_records(Path(row['path']))
    expected = dict(kind=2, name=EXPORT, parameters=[6, 7, 1], result=1,
                    effects=14, register_words=5, calls=0, contract=1)
    require(len(records) == 1 and {name: records[0][name] for name in expected} == expected,
            'callback completion ordinary ABI metadata changed')
    metadata = parsed['sections']['.hia.abi']
    require((metadata['type'], metadata['flags'], metadata['alignment'], metadata['size']) == (1, 0, 8, 352),
            'callback completion complete metadata extent changed')
    return raw, parsed, exports, records


def bind_native(images, rows, symbols):
    selected = [row for row in rows if EXPORT in row['exports']]
    require(len(selected) == 1, 'callback completion is not one unique native object')
    row = selected[0]
    raw, parsed, exports, records = inspect_object(row)
    text = parsed['sections']['.text']
    require(row['exports'] == {EXPORT: symbols[EXPORT]} and row['relocations'] == [] and
            row['text_base'] == symbols[EXPORT] - exports[EXPORT]['value'] and
            row['text_bytes'] == text['size'] and
            row['original_text_sha256'] == row['loaded_text_sha256'] == sha(text['data']),
            'callback completion whole-object anchor changed')
    require(all(section_bytes(image, row['text_base'], text['size']) == text['data'] for image in images),
            'callback completion complete loaded text differs from original object')
    return dict(object=identity(row['path']), text_base=row['text_base'], text_bytes=text['size'],
        original_text_sha256=sha(text['data']), loaded_text_sha256=sha(text['data']),
        exports=row['exports'], abi_records=records, relocations=[], source=identity(SOURCE), abi=identity(ABI))


def physical_views(symbols, loads, resident_roots):
    """Bind existing resident owners and the borrowed live capture prefix."""
    s = symbols
    require(len({row['name'] for row in resident_roots}) == len(resident_roots),
            'duplicate callback completion resident root')
    roots = {row['name']: row for row in resident_roots}
    runtime, slot = s['runtime_state'], s['captured_frame']
    top, raw, callback_rsp = s['syscall_top'], s['syscall_top'] - 160, s['syscall_top'] - 224
    require(runtime == s['exec_fetch_context'] == s['boot_request'] + 32 == 0x400070 and
            s['exec_fetch_context_end'] == runtime + 512, 'callback completion runtime alias changed')
    require(slot == s['user_context_end'] == s['user_context'] + 192 and
            s['user_context'] == s['irq_top'], 'callback completion captured slot moved')
    require(roots['exec_fetch_context'] == dict(name='exec_fetch_context', start=runtime,
                end=runtime + 512, bytes=512, kind='mutable') and
            roots['captured_frame'] == dict(name='captured_frame', start=slot,
                end=slot + 8, bytes=8, kind='mutable') and
            roots['syscall_stack'] == dict(name='syscall_stack', start=s['syscall_stack'],
                end=top, bytes=262144, kind='stack'), 'callback completion resident owner changed')
    spans = sorted(((raw, top), (runtime, runtime + 512), (slot, slot + 8)))
    require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
            'callback completion roots or captured slot overlap')
    require(s['syscall_stack'] < callback_rsp < callback_rsp + 56 < raw < top and
            callback_rsp + 56 + 8 == raw and raw + 160 == top and
            callback_rsp % 16 == raw % 16 == top % 16 == 0,
            'callback completion raw frame aliases callback saves or return address')
    for name, size in STACKS.items():
        first, last = s[name + '_stack'], s[name + '_top']
        require(last - first == size and first % 16 == last % 16 == 0,
                'callback completion active stack extent changed')
        require(runtime + 512 <= first or last <= runtime,
                'callback completion runtime aliases an active stack')
        require(slot + 8 <= first or last <= slot,
                'callback completion captured slot aliases an active stack')
        if name != 'syscall':
            require(top <= first or last <= raw, 'callback completion frame aliases another stack')
    for first, last in spans:
        owners = [row for row in loads if row['physical'] <= first < last <=
                  row['physical'] + row['memory_bytes']]
        require(len(owners) == 1 and owners[0]['flags'] == 6,
                'callback completion view lacks its original RW/NX PT_LOAD owner')
    require(not any(row['name'].startswith('callback_finish_') for row in resident_roots),
            'callback completion introduced a resident root')
    return dict(views=[dict(name='frame', address=raw, bytes=160, readonly=True),
                       dict(name='runtime', address=runtime, bytes=512, readonly=False)],
        runtime_root=roots['exec_fetch_context'], raw_parent=roots['syscall_stack'],
        captured_slot_root=roots['captured_frame'],
        raw_pointer_source='captured_frame', callback_rsp=callback_rsp,
        captured_slot_preserved_by_finish=True, captured_slot_bytes=8,
        raw_is_inside_owned_capture_prefix=True, raw_is_readonly_borrow_not_readonly_mapping=True,
        raw_excludes_callback_return_and_saved_registers=True, raw_excludes_all_native_call_frames=True,
        runtime_and_slot_exclude_all_four_active_stacks=True, raw_excludes_boot_fault_irq_stacks=True,
        roots_and_slot_pairwise_disjoint=True, pt_load_flags=6,
        runtime_fields=dict(phase=16, completed_returns=40, syscall_result=112, returned_frame=200),
        runtime_preserved_regions=[[0,16],[24,16],[48,64],[120,80],[208,304]],
        preserved_runtime_bytes=480, complete_frame_bytes_preserved=160,
        frame_scalar_bits=64, frame_scalar_equals_actual_frame_argument=True,
        scalar_equality_requires_exact_transport=True, physical_authority_requires_entry_proof=True,
        single_bsp_exclusive_nonreentrant_ownership_required=True,
        captured_slot_stability_requires_original_provider_custody=True,
        existing_resident_inventory_unchanged=True, new_resident_roots=0,
        compiler_proves_physical_authority=False, ordinary_user_return_qualified=False)


def sequence(base):
    code, parts = bytearray(), []
    def emit(name, raw, **extra):
        parts.append(dict(name=name, address=base + len(code), bytes=len(raw), hex=raw.hex(), **extra))
        code.extend(raw)
    def rip(name, opcode, target, trailer=b''):
        at = base + len(code)
        displacement = target - at - len(opcode) - 4 - len(trailer)
        require(-(1 << 31) <= displacement < (1 << 31), 'completion RIP target exceeds rel32')
        emit(name, opcode + struct.pack('<i', displacement) + trailer, target=target)
    return code, parts, emit, rip


def select_normal_entry(images, symbols):
    """Bind the original success selector, including terminal and refusal edges."""
    s = symbols
    bracketed = 'nonblock_end_call_return' in s
    base = s['nonblock_end_call_return'] if bracketed else s['bridge_call_return']
    code, parts, emit, rip = sequence(base)
    emit('terminal_status', bytes.fromhex('48 83 f8 10' if bracketed else '83 f8 10'))
    at = base + len(code)
    short = s['process_exit'] - at - 2
    if -128 <= short <= 127:
        emit('terminal_exit', b'\x74' + struct.pack('<b', short), target=s['process_exit'])
    else:
        emit('terminal_exit', b'\x0f\x84' + struct.pack('<i', s['process_exit'] - at - 6),
             target=s['process_exit'])
    emit('nonzero_status', bytes.fromhex('48 85 c0' if bracketed else '85 c0'))
    at = base + len(code)
    emit('fatal_refusal', b'\x0f\x85' + struct.pack('<i', s['fatal_status'] - at - 6),
         target=s['fatal_status'])
    for image in images:
        require(section_bytes(image, base, len(code)) == code,
                'callback completion original success selector changed')
    return dict(address=base, bytes=len(code), hex=code.hex(), parts=parts,
        normal_entry=base + len(code), status_bits=64 if bracketed else 32,
        terminal_status=16, terminal_target=s['process_exit'], refusal_target=s['fatal_status'],
        active_sidecar_owner_preserved=bracketed, normal_completion_requires_zero=True)


def bind_transport(images, symbols, *, expected_kind=KINDS[1], callback_debt=224,
                   capture_return=None, normal_entry=None):
    """Construct the complete normal tail and derive its actual unwind debt."""
    s = symbols
    require(expected_kind in KINDS and callback_debt == 224,
            'unsupported explicit callback completion contract')
    new_names = set(LABELS) | {EXPORT}
    present = new_names & set(s)
    require(not present or present == new_names, 'partial HIA callback completion symbols')
    kind = KINDS[1] if present else KINDS[0]
    require(kind == expected_kind, 'actual completion differs from explicitly requested completion kind')
    for image in images:
        require(bool(EXPORT in image['symbols']) == (kind == KINDS[1]),
                'legacy completion cannot hide an actual HIA completion object')
        names = set(new_names) if kind == KINDS[1] else set()
        names |= {'captured_frame','exec_fetch_context','runtime_state','process_exit','fatal_status',
                  'syscall_callback','bridge_call_return'}
        if 'nonblock_end_call_return' in s:
            names.add('nonblock_end_call_return')
        require(names <= set(image['symbols']) and
                all(image['symbols'][name]['value'] == s[name] for name in names),
                'callback completion symbol receipt differs from actual ELF')
        require(all(image['symbols'][name]['section'] == image['sections']['.text']['index']
                    for name in names - {'captured_frame','exec_fetch_context','runtime_state'}),
                'callback completion code label moved outside loaded text')
    selector = select_normal_entry(images, s)
    base = selector['normal_entry']
    require(normal_entry is None or base == normal_entry,
            'completion does not follow the parsed original refusal branch')
    code, parts, emit, rip = sequence(base)
    call = None
    if kind == KINDS[1]:
        require(selector['active_sidecar_owner_preserved'],
                'HIA completion must follow the original bridge and active sidecar owner')
        require(base == s['callback_finish_arguments_site'],
                'completion arguments do not begin at normal success')
        rip('frame_root', bytes.fromhex('48 8b 3d'), s['captured_frame'])
        emit('frame_length', b'\xbe' + struct.pack('<I', 160))
        rip('runtime_root', bytes.fromhex('48 8d 15'), s['exec_fetch_context'])
        emit('runtime_length', b'\xb9' + struct.pack('<I', 512))
        emit('frame_address_scalar', bytes.fromhex('49 89 f8'))
        require(base + len(code) == s['callback_finish_call_site'] and len(code) == 27,
                'callback completion five-word arguments changed')
        returned = s['callback_finish_call_return']
        require(returned == s['callback_finish_call_site'] + 5, 'completion call-return label moved')
        call = dict(address=s['callback_finish_call_site'], return_site=returned,
                    target=s[EXPORT], target_name=EXPORT)
        emit('completion_call', b'\xe8' + struct.pack('<i', s[EXPORT] - returned),
             target=s[EXPORT], return_site=returned)
        emit('completion_status_guard', b'\x48\x85\xc0\x0f\x85' +
             struct.pack('<i', s['fatal_status'] - returned - 9), target=s['fatal_status'])
        require(base + len(code) == s['callback_finish_guard_return'] == returned + 9,
                'completion full-u64 zero guard changed')
        rip('reload_captured_pointer', bytes.fromhex('48 8b 05'), s['captured_frame'])
        require(base + len(code) == s['callback_finish_frame_reload_return'] ==
                s['callback_finish_guard_return'] + 7, 'completion architectural pointer reload changed')
    else:
        rip('phase13', bytes.fromhex('48 c7 05'), s['runtime_state'] + 16, struct.pack('<I', 13))
        rip('load_frame', bytes.fromhex('48 8b 05'), s['captured_frame'])
        emit('read_syscall_result', bytes.fromhex('48 8b 50 70'))
        rip('publish_syscall_result', bytes.fromhex('48 89 15'), s['runtime_state'] + 112)
        rip('count_return', bytes.fromhex('48 ff 05'), s['runtime_state'] + 40)
        rip('reload_captured_pointer', bytes.fromhex('48 8b 05'), s['captured_frame'])
        rip('publish_returned_pointer', bytes.fromhex('48 89 05'), s['runtime_state'] + 200)
        rip('phase11', bytes.fromhex('48 c7 05'), s['runtime_state'] + 16, struct.pack('<I', 11))
    debt, unwind = callback_debt, []
    emit('release_alignment', bytes.fromhex('48 83 c4 08'), stack_change=-8)
    debt -= 8
    unwind.append(dict(part=parts[-1]['name'], address=parts[-1]['address'], debt=debt))
    for register in reversed(SAVED):
        index = stack.REG64.index(register)
        raw = (b'\x41' if index >= 8 else b'') + bytes([0x58 + index % 8])
        emit('pop_' + register, raw, stack_change=-8)
        debt -= 8
        unwind.append(dict(part=parts[-1]['name'], address=parts[-1]['address'], debt=debt))
    require(debt == 168 and callback_debt - debt == 56,
            'callback completion saved-register unwind changed')
    ret_at = base + len(code)
    if kind == KINDS[1]:
        require(ret_at == s['callback_finish_return_site'],
                'completion RET no longer follows the original pops')
    emit('callback_ret', b'\xc3', stack_change=-8)
    debt -= 8
    require(debt == 160 and base + len(code) == s['process_exit'] and
            len(code) == (63 if kind == KINDS[1] else 76),
            'completion tail has extra bytes or reaches terminal exit')
    for image in images:
        require(section_bytes(image, base, len(code)) == code,
                'callback completion full tail differs from exact pointer-return contract')
    return dict(kind=kind, address=base, bytes=len(code), hex=code.hex(), parts=parts, call=call,
        selector=selector, raw_root_bytes=160, runtime_root_bytes=512,
        machine_argument_words=5 if call else 0, scalar_bits=64, status_bits=64,
        frame_scalar_from_actual_frame_argument=bool(call),
        component_zero_status_is_not_architectural_return=True,
        pointer_reloaded_after_status_guard=bool(call), architectural_return_register='rax',
        architectural_return_source='captured_frame', scalar_not_dereferenced_by_component=True,
        original_register_restore_order=list(reversed(SAVED)), unwind=unwind,
        derived_before_call_bytes=callback_debt, derived_restore_bytes=56,
        derived_before_ret_bytes=168, derived_after_ret_bytes=160,
        callback_return_address=s['syscall_top'] - 168, ret_address=ret_at,
        callback_return_target=capture_return, callback_return_target_requires_actual_entry_proof=True,
        captured_pointer_stability_requires_nonreentrant_original_provider_contract=True,
        normal_callback_ret_bound=True, full_architectural_user_return_qualified=False,
        intermediate_publication_order_observed=False, guest_executions=0, changed_image_executions=0)

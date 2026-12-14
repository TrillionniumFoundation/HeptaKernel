#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prove the separate first-entry IST1 fail-stop stack in both loaded images.

The ordinary runtime verifier remains mandatory. This additional checker binds
the complete trap-entry bytes and uses the unchanged boot-stack Analyzer for
the reachable fatal-status call graph. It executes no guest or privileged
terminal, and does not qualify nested faults, recovery, NMI or IRQ stacks.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault-stack verification requires assertions; disable optimization')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import check_disk_init_boot_stack as boot_stack

ProofError, require = boot_stack.ProofError, boot_stack.require
sha, identity, elf = boot_stack.sha, boot_stack.identity, boot_stack.elf
POLICY = ROOT / 'compatibility/disk-init-fault-stack-abi.json'
BOOT = ROOT / 'arch/x86_64/disk_init_boot.S'
LINKER = ROOT / 'arch/x86_64/disk_init_boot.ld'
ERROR_VECTORS = frozenset((8, 10, 11, 12, 13, 14, 17, 21, 29, 30))
GPRS = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
STACKS = dict(boot=65536, fault=16384, syscall=262144, irq=262144)
INITIAL_BYTES = 176
PUBLICATION_KINDS = ('original-assembly-fault-publication-v1', 'hia-fault-publish-v1')
PUBLICATION_POLICY = ROOT / 'compatibility/disk-init-fault-publication-stack-abi.json'
PUBLISHER_SOURCE = ROOT / 'src/disk_init_fault_publish.hepta'
PUBLISHER_ABI = ROOT / 'compatibility/disk-init-fault-publish-abi.json'
PUBLISHER_EXPORT = 'native_disk_init_fault_publish'
SDM_URL = 'https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf'


def source_paths():
    return boot_stack.source_paths() | {
        Path(__file__).resolve(), POLICY, PUBLICATION_POLICY, PUBLISHER_SOURCE, PUBLISHER_ABI, BOOT, LINKER,
        ROOT / 'tests/disk_init_fault_publish_build_support.py',
        ROOT / 'tests/disk_init_fault_publish_runtime_build_support.py',
        ROOT / 'tests/test_disk_init_fault_publish_runtime_binding.py',
        ROOT / 'docs/native-disk-init-fault-publish-runtime.md',
        ROOT / 'tools/build_disk_init_runtime.py',
        ROOT / 'tests/test_disk_init_fault_stack.py',
        ROOT / 'docs/native-disk-init-fault-stack.md'}


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['schema'] == 'heptakernel.disk-init-fault-stack-abi.v1', 'unknown fault-stack policy')
    require(policy['scope'] == 'first non-reentrant nonrecovering exception on already activated IST1',
            'fault-stack scope changed')
    require(policy['fault_stack_bytes'] == 16384 and policy['stack_alignment'] == 16,
            'fixed fault-stack extent or alignment changed')
    require(policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096,
            'fault-stack margin policy changed')
    require(policy['hardware_frame'] == dict(word_bytes=8, pushed_words=['SS', 'RSP', 'RFLAGS', 'CS', 'RIP'],
            bytes=40, alignment_before_frame=16), 'hardware frame model changed')
    require(policy['stub_error_code_vectors'] == sorted(ERROR_VECTORS), 'stub error-code vector set changed')
    require(policy['intel_error_code_vectors'] == [8, 10, 11, 12, 13, 14, 17, 21] and
            policy['platform_extension_vectors_unqualified'] == [29, 30],
            'platform error-code scope changed')
    require((policy['normalized_error_bytes'], policy['vector_bytes'], policy['normalized_entry_bytes']) ==
            (8, 8, 56), 'normalized exception frame changed')
    require(policy['gpr_push_order'] == list(GPRS) and policy['gpr_bytes'] == 120 and
            policy['initial_stack_bytes'] == INITIAL_BYTES, 'saved-register frame changed')
    require((policy['fault_record_bytes'], policy['snapshot_words'], policy['snapshot_bytes']) ==
            (256, 22, 176), 'fault capture extent changed')
    require(policy['control_register_offsets'] == dict(cr2=176, cr3=184, cr0=192, cr4=200) and
            policy['diagnostic_fields'] == dict(vector=120, error=128, vector_shift=32, phase=15),
            'fault diagnostics layout changed')
    require((policy['descriptor_request_bytes'], policy['descriptor_request_version'],
             policy['fault_ist_index'], policy['irq_ist_index'], policy['irq_vector']) ==
            (2128, 2, 1, 2, 32), 'descriptor entry contract changed')
    for key in ('first_entry_only', 'requires_successful_idt_and_tr_activation',
                'hardware_error_shape_required', 'further_exception_during_handling_excluded'):
        require(policy[key] is True, 'fault entry precondition changed: ' + key)
    for key in ('recovery_qualified', 'nested_entry_qualified', 'nmi_or_machine_check_qualified',
                'software_int_error_vector_qualified', 'fred_or_shadow_stack_qualified',
                'irq_stack_qualified', 'preactivation_entry_qualified',
                'privileged_host_execution', 'runtime_qualified'):
        require(policy[key] is False, 'fault proof acquired unsupported execution credit: ' + key)
    require(policy['guest_executions'] == 0 and policy['full_linux_acceptance'] == 'HOLD',
            'fault proof execution scope changed')
    require(policy['reference'] == dict(publisher='Intel',
        manual="Intel 64 and IA-32 Architectures Software Developer's Manual, revision 090, Volume 3A",
        sections=['7.13', '7.14.2', '7.14.5'], url=SDM_URL, pages=[3354, 3355, 3357]),
        'hardware model reference changed')
    require(len(policy['preconditions']) == 7 and len(policy['limitations']) == 6,
            'fault entry assumptions or limitations changed')
    old = boot_stack.load_policy()
    require(old['separate_stack_bytes'] == dict(fault=16384, syscall=262144, irq=262144),
            'original independent stack policy changed')
    return policy


def section_bytes(parsed, address, size, *, section='.text'):
    row = parsed['sections'][section]
    offset = address - row['address']
    require(row['type'] != 8 and 0 <= offset and offset + size <= len(row['data']),
            'bound bytes outside ' + section)
    return row['data'][offset:offset + size]


def legacy_fatal_prefix(symbols):
    """Construct every trap-capture byte independently of the assembly source."""
    base = symbols['fatal_trap']
    code, parts = bytearray(), {}
    def emit(name, raw, **extra):
        require(name not in parts, 'duplicate fatal-prefix part')
        parts[name] = dict(address=base + len(code), bytes=len(raw), hex=bytes(raw).hex(), **extra)
        code.extend(raw)
    def rip(name, opcode, target, trailer=b''):
        following = base + len(code) + len(opcode) + 4 + len(trailer)
        displacement = target - following
        require(-(1 << 31) <= displacement < 1 << 31, 'fatal-prefix RIP target out of range')
        emit(name, opcode + struct.pack('<i', displacement) + trailer, target=target)
    for register in GPRS:
        index = boot_stack.REG64.index(register)
        emit('push_' + register, (b'\x41' if index >= 8 else b'') + bytes([0x50 + index % 8]))
    emit('clear_direction', b'\xfc')
    emit('snapshot_source', bytes.fromhex('48 89 e6'))
    rip('record_destination', bytes.fromhex('48 8d 3d'), symbols['fault_record'])
    emit('snapshot_words', b'\xb9' + struct.pack('<I', 22))
    emit('copy_frame', bytes.fromhex('f3 48 a5'))
    for register, opcode, offset in (
            ('cr2', '0f 20 d0', 176), ('cr3', '0f 20 d8', 184),
            ('cr0', '0f 20 c0', 192), ('cr4', '0f 20 e0', 200)):
        emit('read_' + register, bytes.fromhex(opcode))
        rip('save_' + register, bytes.fromhex('48 89 05'), symbols['fault_record'] + offset)
    rip('publish_phase', bytes.fromhex('48 c7 05'), symbols['runtime_state'] + 16, struct.pack('<I', 15))
    rip('load_vector', bytes.fromhex('48 8b 05'), symbols['fault_record'] + 120)
    emit('shift_vector', bytes.fromhex('48 c1 e0 20'))
    rip('or_error', bytes.fromhex('48 0b 05'), symbols['fault_record'] + 128)
    require(base + len(code) == symbols['fatal_status'], 'fatal capture does not fall through exactly to fatal_status')
    require(len(code) == 111, 'unexpected independently constructed fatal-prefix size')
    return dict(site=base, end=base + len(code), bytes=len(code), hex=bytes(code).hex(),
                sha256=sha(bytes(code)), parts=parts, stack_bytes=120,
                record_bytes_written=208, snapshot_bytes=176)



def load_publication_policy():
    policy = json.loads(PUBLICATION_POLICY.read_bytes())
    require(policy['schema'] == 'heptakernel.disk-init-fault-publication-stack-abi.v1',
            'unknown fault publication stack policy')
    require(policy['parent_policy'] == str(POLICY.relative_to(ROOT)),
            'fault publication detached from original IST1 policy')
    require(policy['accepted_publication_kinds'] == list(PUBLICATION_KINDS) and
            policy['default_expected_publication_kind'] == PUBLICATION_KINDS[1],
            'legacy fault publication cannot silently qualify HIA publication')
    require((policy['fault_stack_bytes'], policy['minimum_capacity_multiple'],
             policy['additional_reserve_bytes']) == (16384, 3, 4096),
            'fault publication capacity or reserve changed')
    require((policy['original_frame_bytes'], policy['temporary_control_bytes'],
             policy['capture_bytes'], policy['call_return_bytes']) == (176, 32, 208, 8),
            'fault publication entry/capture/call debt changed')
    require(policy['publisher_root_bytes'] == [208, 256, 512] and
            policy['machine_argument_words'] == 6 and policy['publisher_export'] == PUBLISHER_EXPORT,
            'fault publisher public ABI changed')
    require(policy['control_read_order'] == ['cr2', 'cr3', 'cr0', 'cr4'] and
            policy['control_capture_offsets'] == dict(cr2=0, cr3=8, cr0=16, cr4=24) and
            policy['control_push_order'] == ['r11', 'r10', 'r9', 'r8'] and
            policy['original_frame_capture_offset'] == 32,
            'control-register capture ordering or frame offset changed')
    require((policy['release_bytes_before_fatal_status'], policy['restored_fatal_entry_bytes'],
             policy['stop_stack_alignment_debt_bytes'], policy['stop_call_return_bytes']) == (32, 176, 16, 8),
            'restored fail-stop stack envelope changed')
    require(policy['publisher_peak'] == '208 + 8 + full publisher native bound' and
            policy['stop_peak'] == '176 + 16 + 8 + full stop_start native bound' and
            policy['maximum'] == 'maximum of the separately live publisher and restored fail-stop paths',
            'fault publication sequential peak formula changed')
    require((policy['maximum_publisher_native_bound'], policy['maximum_stop_start_native_bound']) == (3880, 3896),
            'fault publication margin boundary changed')
    for key in ('full_image_measurement_required', 'standalone_measurement_not_reused',
                'publisher_result_is_full_u64_diagnostic', 'zero_and_shape_refusal_value_can_be_valid_diagnostics',
                'original_r12_alignment_and_halt_preserved', 'capture_readonly_borrow_is_not_hardware_readonly',
                'capture_is_stack_subview_not_new_resident_root', 'temporary_capture_lifetime_ends_before_fail_stop',
                'first_nonreentrant_IST1_only'):
        require(policy[key] is True, 'missing fault publication proof obligation: ' + key)
    for key in ('publisher_result_is_success_status', 'nested_entry_qualified',
                'actual_control_register_read_execution_observed', 'intermediate_publication_order_observed',
                'runtime_qualified'):
        require(policy[key] is False, 'unsupported fault publication proof credit: ' + key)
    require(policy['publisher_guard_branches'] == policy['guest_executions'] ==
            policy['privileged_host_executions'] == policy['changed_image_executions'] == 0 and
            policy['full_linux_acceptance'] == 'HOLD' and len(policy['limitations']) == 6,
            'fault publication scope or execution claim changed')
    require(policy['publisher_source'] == str(PUBLISHER_SOURCE.relative_to(ROOT)) and
            policy['publisher_abi'] == str(PUBLISHER_ABI.relative_to(ROOT)) and
            sha(PUBLISHER_SOURCE.read_bytes()) == policy['publisher_source_sha256'] ==
            'b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79' and
            sha(PUBLISHER_ABI.read_bytes()) == policy['publisher_abi_sha256'] ==
            '447b93692ad8cad886750a276e1e244a1165d2d64fb90595f6213c7e3a232010',
            'reviewed fault publisher source or ABI changed')
    abi = json.loads(PUBLISHER_ABI.read_bytes())
    require(abi['parameters'] == ['readbuf', 'mutbuf', 'mutbuf'] and
            abi['result'] == 'u64' and abi['effects'] == ['read', 'write', 'trap'] and
            abi['exact_root_bytes'] == [208, 256, 512] and abi['imports'] == [] and
            abi['copy_regions'] == [[32, 0, 176], [0, 176, 32]] and
            abi['diagnostic']['normal_result_is_diagnostic_not_success_status'] is True,
            'fault publication source contract changed')
    return policy


def published_fatal_prefix(symbols):
    """Bind the complete new entry, six ABI words, CALL and release independently."""
    base = symbols['fatal_trap']
    code, parts = bytearray(), {}
    def emit(name, raw, **extra):
        require(name not in parts, 'duplicate fatal-prefix part')
        parts[name] = dict(address=base + len(code), bytes=len(raw), hex=bytes(raw).hex(), **extra)
        code.extend(raw)
    def mark(name):
        require(symbols[name] == base + len(code), 'fault publication label moved: ' + name)
    def rip(name, opcode, target):
        following = base + len(code) + len(opcode) + 4
        require(-(1 << 31) <= target - following < 1 << 31, 'fault publication RIP target out of range')
        emit(name, opcode + struct.pack('<i', target - following), target=target)
    for register in GPRS:
        index = boot_stack.REG64.index(register)
        emit('push_' + register, (b'\x41' if index >= 8 else b'') + bytes([0x50 + index % 8]))
    emit('clear_direction', b'\xfc')
    mark('fault_publish_capture_site')
    for name, encoding in (('cr2', '41 0f 20 d0'), ('cr3', '41 0f 20 d9'),
                           ('cr0', '41 0f 20 c2'), ('cr4', '41 0f 20 e3')):
        emit('read_' + name, bytes.fromhex(encoding))
    for name, encoding in (('cr4', '41 53'), ('cr0', '41 52'), ('cr3', '41 51'), ('cr2', '41 50')):
        emit('push_' + name, bytes.fromhex(encoding))
    mark('fault_publish_arguments_site')
    emit('capture_source', bytes.fromhex('48 89 e7'))
    emit('capture_length', b'\xbe' + struct.pack('<I', 208))
    rip('record_destination', bytes.fromhex('48 8d 15'), symbols['fault_record'])
    emit('record_length', b'\xb9' + struct.pack('<I', 256))
    rip('runtime_destination', bytes.fromhex('4c 8d 05'), symbols['exec_fetch_context'])
    emit('runtime_length', b'\x41\xb9' + struct.pack('<I', 512))
    mark('fault_publish_call_site')
    rip('call_publisher', b'\xe8', symbols[PUBLISHER_EXPORT])
    mark('fault_publish_call_return')
    emit('release_capture', bytes.fromhex('48 83 c4 20'))
    mark('fault_publish_release_return')
    mark('fatal_status')
    require(len(code) == 90, 'unexpected independently constructed HIA fatal-prefix size')
    return dict(site=base, end=base + len(code), bytes=len(code), hex=bytes(code).hex(),
        sha256=sha(code), parts=parts, stack_bytes=152, saved_gpr_bytes=120,
        temporary_control_bytes=32, capture_bytes=208, restored_frame_bytes=176,
        record_bytes_written=208, snapshot_bytes=176, record_publication_owned_by_hia=True,
        six_machine_argument_words=True, result_is_full_u64_diagnostic=True,
        zero_status_guard=False, diagnostic_preserved_to_fatal_status=True)


def fatal_prefix(symbols, *, expected_publication_kind=PUBLICATION_KINDS[1]):
    require(expected_publication_kind in PUBLICATION_KINDS, 'unsupported explicit fault publication kind')
    if expected_publication_kind == PUBLICATION_KINDS[0]:
        return legacy_fatal_prefix(symbols)
    return published_fatal_prefix(symbols)


def bind_publisher_symbols(images, physical, expected_kind):
    symbols = physical['symbols']
    labels = {'fault_publish_capture_site', 'fault_publish_arguments_site',
              'fault_publish_call_site', 'fault_publish_call_return', 'fault_publish_release_return',
              PUBLISHER_EXPORT}
    present = expected_kind == PUBLICATION_KINDS[1]
    for image in images:
        require(all((name in image['symbols']) == present for name in labels),
                'fault publication mode differs from actual ELF labels or export')
        if present:
            require(all(name in symbols and image['symbols'][name]['value'] == symbols[name] and
                        image['symbols'][name]['section'] == image['sections']['.text']['index'] for name in labels),
                    'fault publication symbol differs from actual loaded text')
    require(all((name in symbols) == present for name in labels),
            'fault publication mode differs from physical symbol receipt')
    if present:
        extra = ('stop_start_arguments_site', 'native_disk_init_stop_start')
        for image in images:
            require(all(name in symbols and name in image['symbols'] and
                        image['symbols'][name]['value'] == symbols[name] and
                        image['symbols'][name]['section'] == image['sections']['.text']['index'] for name in extra),
                    'fault publisher stop-start label differs from actual ELF')
        labels.update(extra)
    return {name: symbols[name] for name in sorted(labels)} if present else {}


def publisher_physical_views(symbols, loads, resident_roots):
    """A live readonly stack subview, plus the two unchanged resident outputs."""
    roots = {row['name']: row for row in resident_roots}
    require(len(roots) == len(resident_roots), 'duplicate fault publisher resident root')
    top, low = symbols['fault_top'], symbols['fault_stack']
    require(top - low == 16384 and low % 16 == top % 16 == 0, 'fault publisher stack extent changed')
    require(roots['fault_stack'] == dict(name='fault_stack', start=low, end=top, bytes=16384, kind='stack'),
            'fault publisher parent stack changed')
    capture = top - 208
    require(low < capture and capture % 16 == 0, 'fault publisher capture crosses its owned stack')
    record, runtime = symbols['fault_record'], symbols['exec_fetch_context']
    require(runtime == symbols['runtime_state'] and symbols['exec_fetch_context_end'] == runtime + 512,
            'fault publisher runtime root alias changed')
    require(roots['fault_record'] == dict(name='fault_record', start=record, end=record + 256, bytes=256, kind='mutable') and
            roots['exec_fetch_context'] == dict(name='exec_fetch_context', start=runtime, end=runtime + 512,
                                               bytes=512, kind='mutable'),
            'fault publisher output root changed')
    views = [dict(name='capture', address=capture, bytes=208, readonly=True),
             dict(name='record', address=record, bytes=256, readonly=False),
             dict(name='runtime', address=runtime, bytes=512, readonly=False)]
    intervals = sorted((row['address'], row['address'] + row['bytes']) for row in views)
    require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), 'fault publisher views overlap')
    for row in views:
        first, last = row['address'], row['address'] + row['bytes']
        owners = [load for load in loads if load['physical'] <= first < last <=
                  load['physical'] + load['memory_bytes']]
        require(len(owners) == 1 and owners[0]['flags'] == 6, 'fault publisher view lacks original RW/NX owner')
    for stem, size in STACKS.items():
        first, last = symbols[stem + '_stack'], symbols[stem + '_top']
        require(last - first == size, 'fault publisher changed a separate stack extent')
        require(record + 256 <= first or last <= record, 'fault publisher record overlaps a stack')
        require(runtime + 512 <= first or last <= runtime, 'fault publisher runtime overlaps a stack')
        if stem != 'fault':
            require(top <= first or last <= capture, 'fault capture overlaps another active stack')
    overlapping = [row['name'] for row in resident_roots if row['start'] < top and capture < row['end']]
    require(overlapping == ['fault_stack'], 'fault capture overlaps a resident root other than its parent')
    require(not any(row['name'].startswith('fault_publish_') for row in resident_roots),
            'fault publication introduced a resident capture allocation')
    return dict(views=views, capture_parent=roots['fault_stack'], record_root=roots['fault_record'],
        runtime_root=roots['exec_fetch_context'], roots_pairwise_disjoint=True,
        capture_address_source='fault_top - 208', capture_original_frame_offset=32,
        capture_regions=dict(cr2=[0,8], cr3=[8,8], cr0=[16,8], cr4=[24,8], original_frame=[32,176]),
        original_frame_address=top-176, temporary_prefix=[capture,top-176],
        call_return_slot=[capture-8,capture], native_frame_upper_bound=capture-8,
        capture_excludes_all_publisher_call_frames=True, capture_excludes_other_three_stacks=True,
        resident_outputs_exclude_all_four_stacks=True, readonly_borrow_not_hardware_readonly=True,
        temporary_prefix_lifetime_ends_before_fail_stop=True, new_resident_roots=0,
        current_nonreentrant_IST1_required=True, pt_load_flags=6,
        architecture_stack_switch_requires_separate_descriptor_and_entry_binding=True)


def bind_publisher_stop(images, symbols):
    """The returned diagnostic reaches the unchanged full-width stop-start input."""
    fatal, saved = symbols['fatal_status'], symbols['stop_report_arguments_site']
    require(saved == fatal + 1, 'fault publisher lost immediate CLI')
    alignment = bytes.fromhex('41 54 49 89 e4 48 83 e4 f0')
    arguments_site = symbols['stop_start_arguments_site']
    require(arguments_site == saved + len(alignment), 'fault publisher changed original saved-R12 alignment')
    arguments = (bytes.fromhex('49 89 c0 48 8d 3d') +
        struct.pack('<i', symbols['exec_fetch_context'] - (arguments_site + 10)) +
        b'\xbe' + struct.pack('<I', 512) + bytes.fromhex('48 8d 15') +
        struct.pack('<i', symbols['stop_report_state'] - (arguments_site + 22)) +
        b'\xb9' + struct.pack('<I', 16))
    site, returned = symbols['stop_report_call_site'], symbols['stop_report_call_return']
    require(len(arguments) == 27 and arguments_site + 27 == site and returned == site + 5,
            'fault publisher changed original stop-start argument extent')
    call = b'\xe8' + struct.pack('<i', symbols['native_disk_init_stop_start'] - returned)
    restore = bytes.fromhex('4c 89 e4 41 5c')
    require(returned + len(restore) == symbols['stop_report_restore_return'] == symbols['halt_forever'],
            'fault publisher changed original RSP/R12 restore extent')
    segments = [(fatal,b'\xfa'), (saved,alignment), (arguments_site,arguments),
                (site,call), (returned,restore), (symbols['halt_forever'],bytes.fromhex('fa f4 eb fc'))]
    for image in images:
        require(all(section_bytes(image, at, len(raw)) == raw for at, raw in segments),
                'fault publisher original full-diagnostic stop-start envelope changed')
    return dict(argument_bytes_hex=arguments.hex(), alignment_bytes_hex=alignment.hex(),
        restore_bytes_hex=restore.hex(), full_diagnostic_register='r8', diagnostic_truncated=False,
        status_guard=False, every_diagnostic_reaches_stop_start=True, call_target=symbols['native_disk_init_stop_start'],
        original_diagnostic_and_terminal_result_separate=True, unconditional_halt=True)


def bind_publisher_object(images, rows, symbols):
    """Re-read the exact single ordinary object; imports or extra exports fail."""
    sys.path.insert(0, str(ROOT / 'tests'))
    import disk_init_fault_publish_build_support as component
    chosen = [row for row in rows if PUBLISHER_EXPORT in row['exports']]
    require(len(chosen) == 1, 'fault publisher is not one unique bound native object')
    row = chosen[0]
    try:
        raw, parsed, exports, records = component.inspect_caller(row)
        source = component.source_binding()
    except (AssertionError, KeyError, ValueError) as error:
        raise ProofError('fault publisher original object/source admission failed: ' + repr(error)) from error
    require(raw[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', raw, 16) == (1, 62),
            'fault publisher is not an original ELF64 relocatable object')
    text = parsed['sections']['.text']
    require(row['exports'] == {PUBLISHER_EXPORT:symbols[PUBLISHER_EXPORT]} and row['relocations'] == [] and
            row['text_bytes'] == text['size'] and row['original_text_sha256'] == sha(text['data']) and
            row['text_base'] == symbols[PUBLISHER_EXPORT] - exports[PUBLISHER_EXPORT]['value'],
            'fault publisher complete raw-object anchor changed')
    require(all(section_bytes(image, row['text_base'], text['size']) == text['data'] for image in images),
            'fault publisher whole native text differs from original object')
    return dict(object=identity(row['path']), text_base=row['text_base'], text_bytes=text['size'],
        original_text_sha256=sha(text['data']), loaded_text_sha256=sha(text['data']),
        exports=row['exports'], abi_records=records, relocations=[],
        source=source['source'], abi=source['abi'], unchanged_component=True)

def bind_stubs(parsed, symbols):
    """Accept only exact GAS constant pushes and a direct branch to fatal_trap."""
    rows = []
    for vector in range(256):
        site = symbols['trap_' + str(vector)]
        end = symbols['trap_' + str(vector + 1)] if vector < 255 else symbols['fatal_trap']
        require(site < end, 'trap stub order or boundary changed')
        dummy = b'' if vector in ERROR_VECTORS else b'\x6a\x00'
        constant = bytes((0x6a, vector)) if vector < 128 else b'\x68' + struct.pack('<I', vector)
        branch_at = site + len(dummy) + len(constant)
        short = symbols['fatal_trap'] - (branch_at + 2)
        if -128 <= short <= 127:
            branch = b'\xeb' + struct.pack('<b', short)
        else:
            displacement = symbols['fatal_trap'] - (branch_at + 5)
            require(-(1 << 31) <= displacement < 1 << 31, 'trap jump out of rel32 range')
            branch = b'\xe9' + struct.pack('<i', displacement)
        expected = dummy + constant + branch
        require(site + len(expected) == end, 'trap stub has extra bytes or noncanonical branch width')
        require(section_bytes(parsed, site, len(expected)) == expected, 'trap stub byte binding failed: ' + str(vector))
        rows.append(dict(vector=vector, site=site, end=end, bytes=len(expected), hex=expected.hex(),
            vector_push_address=site + len(dummy), jump_address=branch_at, jump_bytes=len(branch),
            target=symbols['fatal_trap'], hardware_error_code_expected=vector in ERROR_VECTORS,
            synthetic_error_bytes=0 if vector in ERROR_VECTORS else 8,
            normalized_entry_bytes=56, gpr_bytes=120, fatal_entry_stack_bytes=176,
            actually_installed_as_fault_entry=vector != 32,
            architectural_or_guest_execution_credit=False))
    return rows

def bind_images(executable, symbols):
    bindings = executable['executable_binding']['images']
    require([row['bits'] for row in bindings] == [64, 32], 'missing fault ELF64/ELF32 bindings')
    require(bindings[0]['native'] == bindings[1]['native'], 'fault image native rows differ')
    images, raw_images, allocated, load_maps = [], [], [], []
    for key, bits in (('linked', 64), ('image', 32)):
        receipt = executable[key]
        raw = Path(receipt['path']).read_bytes()
        require(identity(receipt['path']) == receipt, 'fault image identity changed')
        parsed = elf(raw)
        require(parsed['bits'] == bits and parsed['kind'] == 2, 'fault proof requires both fixed ET_EXEC images')
        require(parsed['entry'] == symbols['_start'], 'fault image loader entry changed')
        loads = [row for row in parsed['segments'] if row['type'] == 1]
        require(len(loads) == 2 and sorted(row['flags'] for row in loads) == [5, 6],
                'fault image must retain separate RX and RW/NX loads')
        require(all(row['address'] == row['physical'] and
                    symbols['__kernel_start'] <= row['physical'] <
                    row['physical'] + row['memory_bytes'] <= symbols['__kernel_end'] for row in loads),
                'fault image physical load ownership changed')
        intervals = sorted((row['address'], row['address'] + row['memory_bytes']) for row in loads)
        require(all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:])),
                'fault image load segments overlap')
        sections = {name: (row['address'], row['size'], row['flags'], row['type'], row['data'])
                    for name, row in parsed['sections'].items() if row['flags'] & 2}
        for name, row in parsed['sections'].items():
            if not row['flags'] & 2 or not row['size']:
                continue
            owners = [load for load in loads if load['address'] <= row['address'] and
                      row['address'] + row['size'] <= load['address'] + load['memory_bytes']]
            require(len(owners) == 1, 'allocated section has no unique physical owner: ' + name)
            owner = owners[0]
            require(bool(row['flags'] & 1) == bool(owner['flags'] & 2) and
                    (not row['flags'] & 4 or owner['flags'] & 1),
                    'allocated section permissions disagree with PT_LOAD: ' + name)
            if row['type'] != 8:
                offset = owner['offset'] + row['address'] - owner['address']
                require(offset >= owner['offset'] and offset + row['size'] <= owner['offset'] + owner['file_bytes'],
                        'allocated section is not completely file-backed: ' + name)
                require(raw[offset:offset + row['size']] == row['data'],
                        'section bytes differ from actual PT_LOAD bytes: ' + name)
        images.append(parsed)
        raw_images.append(raw)
        allocated.append(sections)
        load_maps.append([{k: row[k] for k in ('type', 'flags', 'address', 'physical',
                                              'file_bytes', 'memory_bytes', 'alignment')} for row in loads])
    require(allocated[0] == allocated[1], 'fault ELF32 and ELF64 loaded sections differ')
    require(load_maps[0] == load_maps[1], 'fault ELF32 and ELF64 physical loads differ')
    return images, raw_images, bindings[0]['native']


def bind_symbols(images, physical):
    symbols = physical['symbols']
    names = {'_start', 'long64', 'boot_flow_end', 'syscall_callback', 'fatal_trap', 'fatal_status',
        'halt_forever', 'stop_report_arguments_site', 'stop_report_call_site', 'stop_report_call_return',
        'stop_report_restore_return',
        'fault_record', 'runtime_state', 'exec_fetch_context', 'exec_fetch_context_end',
        'stop_report_state', 'descriptor_request', 'trap_table', 'gdt', 'idt', 'tss', 'idt_ptr',
        '__kernel_start', '__kernel_end', '__writable_start', 'native_disk_init_irq_user',
        'native_disk_init_stop_report'}
    names.update(stem + suffix for stem in STACKS for suffix in ('_stack', '_top'))
    names.update('trap_' + str(number) for number in range(256))
    names.update(row['name'] for row in physical['resident_roots'])
    require(names <= set(symbols), 'missing fault proof symbol in physical binding')
    for image in images:
        require(names <= set(image['symbols']), 'missing fault proof symbol in linked image')
        require(all(image['symbols'][name]['value'] == symbols[name] for name in names),
                'fault stack/control/root symbol differs from linked image')
        require('invoke_parser' not in image['symbols'], 'fault proof requires the current native boot-flow boundary')
    require('invoke_parser' not in symbols and symbols['boot_flow_end'] == symbols['syscall_callback'],
            'fault boot-flow boundary changed')
    require(symbols['_start'] < symbols['long64'] < symbols['boot_flow_end'] <
            symbols['trap_0'] < symbols['fatal_trap'] < symbols['fatal_status'] < symbols['halt_forever'],
            'fault control-region order changed')
    require(symbols['fatal_status'] <= symbols['stop_report_arguments_site'] <
            symbols['stop_report_restore_return'] == symbols['halt_forever'],
            'fault stop stack-save/restore boundaries changed')
    for image in images:
        text_index = image['sections']['.text']['index']
        code = {'_start', 'long64', 'boot_flow_end', 'syscall_callback', 'fatal_trap', 'fatal_status',
                'halt_forever', 'stop_report_arguments_site', 'stop_report_call_site', 'stop_report_call_return',
                'stop_report_restore_return', 'native_disk_init_irq_user', 'native_disk_init_stop_report'}
        code.update('trap_' + str(number) for number in range(256))
        require(all(image['symbols'][name]['section'] == text_index for name in code),
                'fault code symbol is outside loaded text')
    return {name: symbols[name] for name in sorted(names)}

def bind_physical(images, physical):
    symbols = physical['symbols']
    require(symbols['__kernel_start'] == 0x100000 and symbols['__kernel_end'] % 4096 == 0 and
            symbols['__kernel_start'] < symbols['__writable_start'] < symbols['__kernel_end'] <= 0x5df000,
            'fault resident image extent changed')
    loads = [row for row in images[0]['segments'] if row['type'] == 1]
    require(physical['allocated_load_segments'] == loads, 'fault physical PT_LOAD receipt changed')
    roots = physical['resident_roots']
    require(len({row['name'] for row in roots}) == len(roots), 'duplicate fault resident-root name')
    named = {row['name']: row for row in roots}
    needed = {'fault_record': (256, 'mutable'), 'exec_fetch_context': (512, 'mutable'),
              'stop_report_state': (16, 'mutable'), 'descriptor_request': (2128, 'readonly'),
              'idt_ptr': (10, 'readonly'), 'gdt': (72, 'mutable'), 'idt': (4200, 'descriptor-table')}
    needed.update({stem + '_stack': (size, 'stack') for stem, size in STACKS.items()})
    require(set(needed) <= set(named), 'missing required fault physical root')
    for name, (size, kind) in needed.items():
        require(named[name] == dict(name=name, start=symbols[name], end=symbols[name] + size,
                                   bytes=size, kind=kind), 'fault physical root extent changed: ' + name)
    for row in roots:
        require(row['name'] in symbols and row['start'] == symbols[row['name']] and
                row['bytes'] > 0 and row['end'] == row['start'] + row['bytes'],
                'fault resident-root symbol or extent differs')
        require(symbols['__kernel_start'] <= row['start'] < row['end'] <= symbols['__kernel_end'],
                'fault resident root outside complete image')
        owners = [load for load in loads if load['physical'] <= row['start'] and
                  row['end'] <= load['physical'] + load['memory_bytes']]
        require(len(owners) == 1 and owners[0]['flags'] == (5 if row['kind'] == 'readonly' else 6),
                'fault resident-root physical owner or permission changed')
    intervals = sorted((row['start'], row['end']) for row in roots)
    require(all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:])),
            'fault resident roots overlap')
    stack_rows = []
    for stem, size in STACKS.items():
        start, top = symbols[stem + '_stack'], symbols[stem + '_top']
        require(top - start == size and start % 16 == top % 16 == 0,
                'fault or preserved separate stack extent/alignment changed')
        stack_rows.append(dict(name=stem, address=start, top=top, bytes=size))
    record = symbols['fault_record']
    require(record % 16 == 0 and all(record + 256 <= row['address'] or row['top'] <= record for row in stack_rows),
            'fault capture record overlaps a fixed stack or is misaligned')
    require(symbols['runtime_state'] == symbols['exec_fetch_context'] and
            symbols['exec_fetch_context_end'] == symbols['runtime_state'] + 512,
            'fault runtime publication root alias changed')
    require(symbols['tss'] == symbols['idt'] + 4096 and symbols['tss'] + 104 == named['idt']['end'],
            'fault IST table is outside original descriptor root')
    require(symbols['trap_table'] == symbols['descriptor_request'] + 80 and symbols['idt_ptr'] % 16 == 0,
            'fault descriptor-request or IDTR pointer layout changed')
    request = struct.pack('<266Q', 2, symbols['__kernel_start'], symbols['__kernel_end'],
        symbols['gdt'], symbols['idt'], symbols['tss'], symbols['fault_stack'], symbols['fault_top'],
        symbols['irq_stack'], symbols['irq_top'],
        *(symbols['native_disk_init_irq_user'] if vector == 32 else symbols['trap_' + str(vector)]
          for vector in range(256)))
    idtr = struct.pack('<HQ', 4095, symbols['idt'])
    for image in images:
        require(section_bytes(image, symbols['descriptor_request'], len(request), section='.rodata') == request,
                'fault descriptor request or installed trap target changed')
        require(section_bytes(image, symbols['idt_ptr'], len(idtr), section='.rodata') == idtr,
                'fault IDTR pointer changed')
    return dict(stacks=stack_rows, fault_record=dict(address=record, bytes=256),
        runtime_root=dict(address=symbols['runtime_state'], bytes=512),
        observation_root=dict(address=symbols['stop_report_state'], bytes=16),
        descriptor_request_sha256=sha(request), descriptor_request_bytes=len(request),
        idtr_sha256=sha(idtr), provided_resident_roots_bound=len(roots),
        all_provided_resident_roots_disjoint=True, fault_record_disjoint_from_all_stacks=True,
        irq32_target=symbols['native_disk_init_irq_user'], irq32_fault_execution_credit=False)

def bind_native(images, rows, symbols):
    require(rows, 'fault proof has no bound native objects')
    spans, exports, named_addresses, bound = [], {}, {}, []
    for row in rows:
        base, size = row['text_base'], row['text_bytes']
        require(size > 0 and base >= symbols['halt_forever'] + 4, 'native text overlaps fault assembly or is empty')
        raw = section_bytes(images[0], base, size)
        require(sha(raw) == row['loaded_text_sha256'], 'bound native text changed')
        require(section_bytes(images[1], base, size) == raw, 'fault native text differs across images')
        require(row['exports'], 'bound native object has no public anchor')
        for name, address in row['exports'].items():
            require(name in symbols and symbols[name] == address and name not in exports and
                    address not in named_addresses and base <= address < base + size,
                    'fault native export is duplicated, aliased or outside its object')
            for image in images:
                require(name in image['symbols'], 'fault native export missing from image')
                symbol = image['symbols'][name]
                require(symbol['value'] == address and symbol['section'] == image['sections']['.text']['index']
                        and symbol['info'] == 18 and symbol['other'] == 0,
                        'fault native export metadata differs from image')
            exports[name], named_addresses[address] = address, name
        spans.append((base, base + size))
        bound.append(dict(text_base=base, text_bytes=size, loaded_text_sha256=sha(raw), exports=row['exports']))
    spans.sort()
    require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
            'fault native text regions overlap')
    for image in images:
        actual = {name: row['value'] for name, row in image['symbols'].items()
                  if row['info'] == 18 and row['section'] == image['sections']['.text']['index']
                  and row['value'] >= symbols['halt_forever'] + 4}
        require(actual == exports, 'fault native export inventory is incomplete or changed')
    require(exports.get('native_disk_init_stop_report') == symbols['native_disk_init_stop_report'],
            'original stop reporter missing from complete native inventory')
    return spans, named_addresses, bound


def prove(executable, physical_binding, *, expected_publication_kind=PUBLICATION_KINDS[1]):
    """Low-level static proof; first verify the original baseline runtime.

    Negative controls call this layer with copied images and fresh image/native
    hashes. They never bypass baseline verification or execute a changed image.
    """
    source_before = {str(path.relative_to(ROOT)): identity(path) for path in sorted(source_paths())}
    policy = load_policy()
    publication_policy = load_publication_policy()
    require(expected_publication_kind in PUBLICATION_KINDS, 'unsupported explicit fault publication kind')
    is_published = expected_publication_kind == PUBLICATION_KINDS[1]
    symbols = physical_binding['symbols']
    required_symbols = {'_start', '__kernel_start', '__kernel_end', 'fatal_trap', 'fatal_status',
                        'halt_forever', 'fault_stack', 'fault_top'}
    require(required_symbols <= set(symbols), 'missing fault proof entry symbols')
    input_digest = sha(json.dumps(dict(executable=executable, physical=physical_binding,
        expected_publication_kind=expected_publication_kind),
                                 sort_keys=True, separators=(',', ':')).encode())
    images, raw_images, native_rows = bind_images(executable, symbols)
    symbol_binding = bind_symbols(images, physical_binding)
    symbol_binding.update(bind_publisher_symbols(images, physical_binding, expected_publication_kind))
    physical = bind_physical(images, physical_binding)
    stubs = bind_stubs(images[0], symbols)
    require(bind_stubs(images[1], symbols) == stubs, 'fault stubs differ between images')
    prefix = fatal_prefix(symbols, expected_publication_kind=expected_publication_kind)
    for image in images:
        require(section_bytes(image, prefix['site'], prefix['bytes']) == bytes.fromhex(prefix['hex']),
                'fatal capture prefix byte binding failed')
        require(section_bytes(image, symbols['fatal_status'], 1) == b'\xfa',
                'fatal_status does not begin with CLI')
        require(section_bytes(image, symbols['halt_forever'], 4) == bytes.fromhex('fa f4 eb fc'),
                'fault fail-stop terminal changed')
    spans, names, bound_native = bind_native(images, native_rows, symbols)
    capture_physical = publisher_object = stop_transport = None
    if is_published:
        capture_physical = publisher_physical_views(symbols, physical_binding['allocated_load_segments'],
                                                   physical_binding['resident_roots'])
        require(physical_binding['native_fault_publish_containment'] == capture_physical and
                physical_binding['native_fault_publish_views'] == capture_physical['views'],
                'fault publisher physical view receipt changed')
        publisher_object = bind_publisher_object(images, native_rows, symbols)
        stop_transport = bind_publisher_stop(images, symbols)
    objdump_name = shutil.which('objdump')
    require(objdump_name is not None, 'objdump unavailable')
    objdump = Path(objdump_name).resolve()
    decoder_before = identity(objdump)
    python_before = identity(Path(sys.executable).resolve())
    start = symbols['fatal_status']
    section = images[0]['sections']['.text']
    suffix = section_bytes(images[0], start, section['address'] + section['size'] - start)
    instructions = boot_stack.decode(suffix, start, objdump)
    analyzer = boot_stack.Analyzer(instructions, spans, symbols, -1, 16384 - INITIAL_BYTES)
    root = analyzer.function(start, 'boot')
    require(not analyzer.handoff_sites, 'fault path reaches an external stack handoff')
    require(root['return_sites'] == 0, 'fault path returns to the interrupted context')
    require(len(root['calls']) == 1 and root['calls'][0]['address'] == symbols['stop_report_call_site'] and
            root['calls'][0]['caller_debt'] == 16, 'fault stop envelope has an unexpected direct call')
    call = root['calls'][0]
    require(instructions[call['address']].following == symbols['stop_report_call_return'],
            'fault stop call-return label changed')
    direct_name = names.get(call['target'])
    require(direct_name in ('native_disk_init_stop_report', 'native_disk_init_stop_start'),
            'fault stop envelope calls an unqualified coordinator')
    fatal_path_kind = ('original-direct-stop-report-v1' if direct_name == 'native_disk_init_stop_report'
                       else 'hia-stop-start-v1')
    reachable_exports = {names[address] for address, mode in analyzer.functions
                         if mode == 'native' and address in names}
    require('native_disk_init_stop_report' in reachable_exports,
            'fault path does not reach the preserved original stop reporter')
    require({symbols['halt_forever'], symbols['halt_forever'] + 1,
             symbols['halt_forever'] + 2} <= analyzer.decoded_reachable,
            'fault path does not retain the exact unconditional halt loop')
    stop_native = analyzer.functions[(call['target'], 'native')]
    require(root['bytes'] == 16 + 8 + stop_native['bytes'],
            'fault stop peak differs from actual saved-R12/alignment/CALL debt')
    publisher = publisher_analyzer = None
    if is_published:
        require(direct_name == 'native_disk_init_stop_start', 'HIA fault publication requires preserved stop-start')
        first = publisher_object['text_base']
        publisher_analyzer = boot_stack.Analyzer(instructions,
            [(first, first + publisher_object['text_bytes'])], symbols, -1, 16384 - 208 - 8)
        publisher = publisher_analyzer.function(symbols[PUBLISHER_EXPORT])
        require(publisher['return_sites'] > 0 and not publisher_analyzer.handoff_sites and
                all(mode == 'native' for address, mode in publisher_analyzer.functions),
                'fault publisher does not return through a closed ordinary call graph')
    bounds = dict(captured_entry=208 if is_published else INITIAL_BYTES,
                  publisher_call=208 + 8 + publisher['bytes'] if publisher else INITIAL_BYTES,
                  restored_fail_stop=INITIAL_BYTES + root['bytes'])
    maximum = max(bounds.values())
    required = maximum * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
    require(required <= 16384, 'fault stack lacks required transitive-bound margin')
    lifetimes = None
    if publisher:
        top = symbols['fault_top'];capture = top - 208
        publisher_low = top - bounds['publisher_call']
        stop_low = top - bounds['restored_fail_stop']
        require(symbols['fault_stack'] <= publisher_low <= capture - 8 < capture < top and
                symbols['fault_stack'] <= stop_low < top - 176,
                'fault native frames overlap capture or escape the original stack')
        require(publisher['bytes'] <= publication_policy['maximum_publisher_native_bound'] and
                stop_native['bytes'] <= publication_policy['maximum_stop_start_native_bound'],
                'fault publication separate native bound exceeds the unchanged margin')
        lifetimes = dict(capture=[capture,top], publisher_return_slot=[capture-8,capture],
            publisher_native_frames=[publisher_low,capture-8], restored_original_frame=[top-176,top],
            stop_native_envelope=[stop_low,top-176], released_temporary_prefix=[capture,top-176],
            publisher_and_stop_are_sequential=True, temporary_prefix_dead_before_stop=True,
            capture_and_publisher_frames_disjoint=True, original_frame_and_stop_frames_disjoint=True)
        require(identity(publisher_object['object']['path']) == publisher_object['object'],
                'fault publisher raw object changed during proof')
    require(identity(objdump) == decoder_before and identity(Path(sys.executable).resolve()) == python_before,
            'fault proof decoder or interpreter identity changed')
    require({str(path.relative_to(ROOT)) for path in source_paths()} == set(source_before),
            'fault proof source inventory changed')
    for relative, receipt in source_before.items():
        require(identity(ROOT / relative) == receipt, 'fault checker/source/policy changed during proof')
    for key, original in zip(('linked', 'image'), raw_images):
        require(Path(executable[key]['path']).read_bytes() == original, 'fault image changed during proof')
    require(sha(json.dumps(dict(executable=executable, physical=physical_binding,
        expected_publication_kind=expected_publication_kind),
                           sort_keys=True, separators=(',', ':')).encode()) == input_digest,
            'fault in-memory image or physical receipt changed')
    combined_functions = dict(analyzer.functions)
    reached = set(analyzer.decoded_reachable);traps = set(analyzer.trap_sites)
    if publisher_analyzer is not None:
        require(not (set(combined_functions) & set(publisher_analyzer.functions)),
                'fault publisher is not a separate closed native graph')
        combined_functions.update(publisher_analyzer.functions)
        reached.update(publisher_analyzer.decoded_reachable);traps.update(publisher_analyzer.trap_sites)
    functions = [{**row, 'name': names.get(address, 'fatal_status' if address == start else 'function@' + hex(address))}
                 for (address, mode), row in sorted(combined_functions.items())]
    critical_chain = (publisher['chain'] if publisher and
                      bounds['publisher_call'] > bounds['restored_fail_stop'] else root['chain'])
    return dict(schema='heptakernel.disk-init-fault-stack-proof.v2', status='PASS',
        scope=policy['scope'], baseline_runtime_verification_required=True,
        expected_publication_kind=expected_publication_kind, actual_publication_kind=expected_publication_kind,
        fatal_path_kind=fatal_path_kind, fatal_root_call=dict(call, target_name=direct_name),
        original_stop_report_reachable=True,
        runtime_qualified=False, full_linux_acceptance='HOLD', qemu_boots=0,
        guest_executions=0, privileged_host_executions=0, changed_image_executions=0,
        configured_stack_bytes=16384, evaluated_stack_bytes=16384,
        fault_stack_address=symbols['fault_stack'], fault_top_address=symbols['fault_top'],
        initial_stack_bytes=INITIAL_BYTES, fatal_transitive_bound_bytes=root['bytes'],
        capture_stack_bytes=208 if is_published else INITIAL_BYTES,
        temporary_control_bytes=32 if is_published else 0,
        publisher_call_return_bytes=8 if is_published else 0,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher else 0,
        stop_native_transitive_bound_bytes=stop_native['bytes'],
        stop_start_transitive_bound_bytes=stop_native['bytes'] if direct_name == 'native_disk_init_stop_start' else 0,
        component_bounds=bounds, capture_physical_binding=capture_physical,
        publisher_whole_native_object=publisher_object, stop_transport_binding=stop_transport,
        live_stack_intervals=lifetimes, sequential_native_call_peaks_combined_by_maximum=True,
        full_diagnostic_not_zero_status_guard=is_published, standalone_bound_reused=False,
        maximum_stack_bytes=maximum, required_stack_bytes=required,
        unused_stack_bytes=16384 - maximum, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, fatal_entry_rsp_modulo_16=0,
        hardware_frame_bytes=40, normalized_stub_frame_bytes=56, saved_gpr_bytes=120,
        stubs=stubs, fatal_prefix=prefix, bound_stub_count=256,
        physical_binding=physical, relevant_symbol_binding=symbol_binding,
        native_regions=len(spans), complete_native_text_binding=bound_native,
        native_rows_equal_in_both_images=True, actual_PT_LOAD_bytes_bound=True,
        complete_loaded_text_sha256=sha(section['data']),
        functions=functions, reachable_functions=len(functions),
        reachable_instructions=len(reached),
        longest_path=[names.get(address, 'fatal_status' if address == start else 'function@' + hex(address))
                      for address in critical_chain],
        synchronous_trap_sites=sorted(traps),
        further_exception_is_precondition_violation=True, handoff_sites=[],
        indirect_calls=0, recursive_calls=0, unknown_instructions=0,
        unknown_stack_mutations=0, inconsistent_stack_merges=0,
        all_reachable_direct_calls_analyzed=True, return_addresses_included=True,
        frame_spills_and_manual_alignment_included=True, original_halt_bound=True,
        nested_fault_recovery_qualified=False, nmi_or_machine_check_qualified=False,
        irq_stack_qualified=False, preactivation_entry_qualified=False,
        preconditions=policy['preconditions'], limitations=policy['limitations'],
        publication_limitations=publication_policy['limitations'],
        images={key: executable[key] for key in ('linked', 'image')},
        decoder=decoder_before, interpreter=python_before, source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=source_before[str(POLICY.relative_to(ROOT))],
        publication_policy=source_before[str(PUBLICATION_POLICY.relative_to(ROOT))], all_inputs_reread=True)

def qualify(runtime_report, *, expected_publication_kind=PUBLICATION_KINDS[1]):
    """Verify the full original runtime before the additional fault proof."""
    import build_disk_init_runtime as runtime
    runtime_report = Path(runtime_report).resolve()
    before = runtime_report.read_bytes()
    verified = runtime.verify_runtime(runtime_report)
    result = prove(verified['executable'], verified['physical_binding'],
                   expected_publication_kind=expected_publication_kind)
    require(runtime_report.read_bytes() == before, 'runtime report changed during fault qualification')
    for relative, receipt in verified['source_inputs'].items():
        require(identity(ROOT / relative) == receipt, 'runtime source changed during fault qualification')
        require(sha((Path(verified['output']) / 'inputs' / relative).read_bytes()) == receipt['sha256'],
                'retained runtime source changed during fault qualification')
    for receipt in verified['tools'].values():
        require(identity(receipt['path']) == receipt, 'runtime tool changed during fault qualification')
    result.update(original_runtime_verified=True, runtime_report=identity(runtime_report),
                  original_runtime_source_and_tool_receipts_reread=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--publication-kind', choices=PUBLICATION_KINDS, default=PUBLICATION_KINDS[1])
    args = parser.parse_args()
    result = dict(schema='heptakernel.disk-init-fault-stack-proof.v2', status='FAIL',
                  runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD')
    try:
        result = qualify(args.runtime_report, expected_publication_kind=args.publication_kind)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'actual_publication_kind', 'initial_stack_bytes',
        'capture_stack_bytes', 'publisher_transitive_bound_bytes', 'stop_start_transitive_bound_bytes',
        'fatal_transitive_bound_bytes', 'maximum_stack_bytes', 'required_stack_bytes',
        'configured_stack_bytes', 'reachable_functions', 'guest_executions')}))


if __name__ == '__main__':
    main()

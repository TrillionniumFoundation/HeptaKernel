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
CAPTURE_KINDS = ('original-assembly-capture-v1', 'hia-fault-publish-v1')
PUBLISH_EXPORT = 'native_disk_init_fault_publish'
PUBLISH_LABELS = ('fault_publish_arguments_site', 'fault_publish_call_site',
                  'fault_publish_call_return', 'fault_publish_restore_return')
CONTROL_BYTES = 32
SDM_URL = 'https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf'


def source_paths():
    return boot_stack.source_paths() | {
        Path(__file__).resolve(), POLICY, BOOT, LINKER,
        ROOT / 'tools/build_disk_init_runtime.py',
        ROOT / 'tests/test_disk_init_fault_stack.py',
        ROOT / 'src/disk_init_fault_publish.hepta',
        ROOT / 'compatibility/disk-init-fault-publish-runtime-abi.json',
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


def fatal_prefix(symbols):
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


def native_fatal_prefix(symbols):
    """Bind the entire hardware capture, six ABI words, call and restoration.

    Four control-register reads remain the architecture boundary. The original
    HIA object owns the 176-byte frame copy, control-word publication, phase and
    full-width diagnostic. The 32 temporary bytes are below the untouched
    saved architectural frame and are released before the stop path.
    """
    base = symbols['fatal_trap']
    code, parts = bytearray(), {}
    def emit(name, raw, **extra):
        require(name not in parts, 'duplicate native fatal-prefix part')
        parts[name] = dict(address=base + len(code), bytes=len(raw), hex=bytes(raw).hex(), **extra)
        code.extend(raw)
    def relative(name, opcode, target):
        following = base + len(code) + len(opcode) + 4
        displacement = target - following
        require(-(1 << 31) <= displacement < 1 << 31, 'native fault target out of range')
        emit(name, opcode + struct.pack('<i', displacement), target=target)
    for register in GPRS:
        index = boot_stack.REG64.index(register)
        emit('push_' + register, (b'\x41' if index >= 8 else b'') + bytes([0x50 + index % 8]))
    emit('clear_direction', b'\xfc')
    for register, opcode in (('cr4', '0f 20 e0'), ('cr0', '0f 20 c0'),
                             ('cr3', '0f 20 d8'), ('cr2', '0f 20 d0')):
        emit('read_' + register, bytes.fromhex(opcode))
        emit('push_' + register, b'\x50')
    require(base + len(code) == symbols['fault_publish_arguments_site'],
            'native fault argument label changed')
    emit('capture_source', bytes.fromhex('48 89 e7'))
    emit('capture_bytes', b'\xbe' + struct.pack('<I', 208))
    relative('record_destination', bytes.fromhex('48 8d 15'), symbols['fault_record'])
    emit('record_bytes', b'\xb9' + struct.pack('<I', 256))
    relative('runtime_destination', bytes.fromhex('4c 8d 05'), symbols['exec_fetch_context'])
    emit('runtime_bytes', b'\x41\xb9' + struct.pack('<I', 512))
    require(base + len(code) == symbols['fault_publish_call_site'],
            'native fault call label changed')
    relative('publisher_call', b'\xe8', symbols[PUBLISH_EXPORT])
    require(base + len(code) == symbols['fault_publish_call_return'],
            'native fault call-return label changed')
    emit('restore_controls', bytes.fromhex('48 83 c4 20'))
    require(base + len(code) == symbols['fault_publish_restore_return'] == symbols['fatal_status'],
            'native fault restore does not fall through exactly to fatal_status')
    require(len(code) == 82, 'unexpected independently constructed native fatal-prefix size')
    return dict(site=base, end=base + len(code), bytes=len(code), hex=bytes(code).hex(),
        sha256=sha(bytes(code)), parts=parts, stack_bytes=120 + CONTROL_BYTES,
        temporary_control_bytes=CONTROL_BYTES, capture_bytes=208, machine_argument_words=6,
        capture_offsets=dict(cr2=0, cr3=8, cr0=16, cr4=24, frame=32),
        record_bytes_written=208, snapshot_bytes=176, full_u64_diagnostic_preserved=True,
        assembly_fault_state_publications=False, restored_stack_bytes=INITIAL_BYTES)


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


def bind_symbols(images, physical, capture_kind):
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
    if capture_kind == CAPTURE_KINDS[1]:
        names.update(PUBLISH_LABELS)
        names.add(PUBLISH_EXPORT)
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
        if capture_kind == CAPTURE_KINDS[1]:
            code.update(PUBLISH_LABELS)
            code.add(PUBLISH_EXPORT)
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


def prove(executable, physical_binding, *, expected_capture_kind=CAPTURE_KINDS[0],
          expected_stop_kind=boot_stack.STOP_KINDS[0]):
    """Low-level static proof; first verify the original baseline runtime.

    Negative controls call this layer with copied images and fresh image/native
    hashes. They never bypass baseline verification or execute a changed image.
    """
    source_before = {str(path.relative_to(ROOT)): identity(path) for path in sorted(source_paths())}
    policy = load_policy()
    require(expected_capture_kind in CAPTURE_KINDS, 'unsupported fault capture selection')
    symbols = physical_binding['symbols']
    required_symbols = {'_start', '__kernel_start', '__kernel_end', 'fatal_trap', 'fatal_status',
                        'halt_forever', 'fault_stack', 'fault_top'}
    require(required_symbols <= set(symbols), 'missing fault proof entry symbols')
    input_digest = sha(json.dumps(dict(executable=executable, physical=physical_binding),
                                 sort_keys=True, separators=(',', ':')).encode())
    images, raw_images, native_rows = bind_images(executable, symbols)
    symbol_binding = bind_symbols(images, physical_binding, expected_capture_kind)
    physical = bind_physical(images, physical_binding)
    stubs = bind_stubs(images[0], symbols)
    require(bind_stubs(images[1], symbols) == stubs, 'fault stubs differ between images')
    prefix = (native_fatal_prefix(symbols) if expected_capture_kind == CAPTURE_KINDS[1]
              else fatal_prefix(symbols))
    for image in images:
        require(section_bytes(image, prefix['site'], prefix['bytes']) == bytes.fromhex(prefix['hex']),
                'fatal capture prefix byte binding failed')
        require(section_bytes(image, symbols['fatal_status'], 1) == b'\xfa',
                'fatal_status does not begin with CLI')
        require(section_bytes(image, symbols['halt_forever'], 4) == bytes.fromhex('fa f4 eb fc'),
                'fault fail-stop terminal changed')
    spans, names, bound_native = bind_native(images, native_rows, symbols)
    stop_binding = boot_stack.bind_stop_envelope(images, symbols, expected_stop_kind)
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
    require(direct_name == stop_binding['native_export'],
            'fault stop envelope calls a different explicitly selected target')
    fatal_path_kind = stop_binding['kind']
    # Capture and stop execute sequentially: the original native publisher
    # returns and the exact prefix releases its 32 control bytes before the
    # stop envelope runs. Compute both complete peaks, never sum independent
    # function peaks and never omit the caller's hardware/saved frame debt.
    publisher, capture_call = None, None
    publication_maximum = INITIAL_BYTES
    if expected_capture_kind == CAPTURE_KINDS[1]:
        require(names.get(symbols[PUBLISH_EXPORT]) == PUBLISH_EXPORT,
                'original native fault publisher missing from complete inventory')
        publisher = analyzer.function(symbols[PUBLISH_EXPORT], 'native')
        require(publisher['return_sites'] > 0 and not analyzer.handoff_sites,
                'native fault publisher does not return through the bound caller')
        require((INITIAL_BYTES + CONTROL_BYTES) % 16 == 0,
                'native fault publisher call is unaligned')
        publication_maximum = INITIAL_BYTES + CONTROL_BYTES + 8 + publisher['bytes']
        capture_call = dict(address=symbols['fault_publish_call_site'],
            target=symbols[PUBLISH_EXPORT], target_name=PUBLISH_EXPORT,
            return_address=symbols['fault_publish_call_return'],
            caller_debt=INITIAL_BYTES + CONTROL_BYTES,
            return_address_bytes=8, native_transitive_bound_bytes=publisher['bytes'],
            maximum_stack_bytes=publication_maximum,
            restored_fatal_entry_bytes=INITIAL_BYTES)
    reachable_exports = {names[address] for address, mode in analyzer.functions
                         if mode == 'native' and address in names}
    require('native_disk_init_stop_report' in reachable_exports,
            'fault path does not reach the preserved original stop reporter')
    require({symbols['halt_forever'], symbols['halt_forever'] + 1,
             symbols['halt_forever'] + 2} <= analyzer.decoded_reachable,
            'fault path does not retain the exact unconditional halt loop')
    maximum = max(INITIAL_BYTES + root['bytes'], publication_maximum)
    required = maximum * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
    require(required <= 16384, 'fault stack lacks required transitive-bound margin')
    require(identity(objdump) == decoder_before and identity(Path(sys.executable).resolve()) == python_before,
            'fault proof decoder or interpreter identity changed')
    require({str(path.relative_to(ROOT)) for path in source_paths()} == set(source_before),
            'fault proof source inventory changed')
    for relative, receipt in source_before.items():
        require(identity(ROOT / relative) == receipt, 'fault checker/source/policy changed during proof')
    for key, original in zip(('linked', 'image'), raw_images):
        require(Path(executable[key]['path']).read_bytes() == original, 'fault image changed during proof')
    require(sha(json.dumps(dict(executable=executable, physical=physical_binding),
                           sort_keys=True, separators=(',', ':')).encode()) == input_digest,
            'fault in-memory image or physical receipt changed')
    functions = [{**row, 'name': names.get(address, 'fatal_status' if address == start else 'function@' + hex(address))}
                 for (address, mode), row in sorted(analyzer.functions.items())]
    longest_chain = (publisher['chain'] if publisher is not None and
                     publication_maximum > INITIAL_BYTES + root['bytes'] else root['chain'])
    return dict(schema='heptakernel.disk-init-fault-stack-proof.v2', status='PASS',
        scope=policy['scope'], baseline_runtime_verification_required=True,
        fatal_path_kind=fatal_path_kind, expected_stop_kind=expected_stop_kind, stop_binding=stop_binding,
        fatal_root_call=dict(call, target_name=direct_name),
        capture_path_kind=expected_capture_kind, native_capture_call=capture_call,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher is not None else 0,
        publication_maximum_stack_bytes=publication_maximum,
        publication_and_stop_frames_live_sequentially=True,
        original_stop_report_reachable=True,
        runtime_qualified=False, full_linux_acceptance='HOLD', qemu_boots=0,
        guest_executions=0, privileged_host_executions=0, changed_image_executions=0,
        configured_stack_bytes=16384, evaluated_stack_bytes=16384,
        fault_stack_address=symbols['fault_stack'], fault_top_address=symbols['fault_top'],
        initial_stack_bytes=INITIAL_BYTES, fatal_transitive_bound_bytes=root['bytes'],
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
        reachable_instructions=len(analyzer.decoded_reachable),
        longest_path=[names.get(address, 'fatal_status' if address == start else 'function@' + hex(address))
                      for address in longest_chain],
        synchronous_trap_sites=sorted(analyzer.trap_sites),
        further_exception_is_precondition_violation=True, handoff_sites=[],
        indirect_calls=0, recursive_calls=0, unknown_instructions=0,
        unknown_stack_mutations=0, inconsistent_stack_merges=0,
        all_reachable_direct_calls_analyzed=True, return_addresses_included=True,
        frame_spills_and_manual_alignment_included=True, original_halt_bound=True,
        nested_fault_recovery_qualified=False, nmi_or_machine_check_qualified=False,
        irq_stack_qualified=False, preactivation_entry_qualified=False,
        preconditions=policy['preconditions'], limitations=policy['limitations'],
        images={key: executable[key] for key in ('linked', 'image')},
        decoder=decoder_before, interpreter=python_before, source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=source_before[str(POLICY.relative_to(ROOT))], all_inputs_reread=True)

def qualify(runtime_report, *, expected_capture_kind=CAPTURE_KINDS[0],
            expected_stop_kind=boot_stack.STOP_KINDS[0]):
    """Verify the full original runtime before the additional fault proof."""
    import build_disk_init_runtime as runtime
    runtime_report = Path(runtime_report).resolve()
    before = runtime_report.read_bytes()
    verified = runtime.verify_runtime(runtime_report)
    result = prove(verified['executable'], verified['physical_binding'],
                   expected_capture_kind=expected_capture_kind, expected_stop_kind=expected_stop_kind)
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
    parser.add_argument('--capture-kind', choices=CAPTURE_KINDS, default=CAPTURE_KINDS[0])
    parser.add_argument('--stop-kind', choices=boot_stack.STOP_KINDS, default=boot_stack.STOP_KINDS[0])
    args = parser.parse_args()
    result = dict(schema='heptakernel.disk-init-fault-stack-proof.v2', status='FAIL',
                  runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD')
    try:
        result = qualify(args.runtime_report, expected_capture_kind=args.capture_kind,
                         expected_stop_kind=args.stop_kind)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'initial_stack_bytes',
        'fatal_transitive_bound_bytes', 'maximum_stack_bytes', 'required_stack_bytes',
        'configured_stack_bytes', 'reachable_functions', 'guest_executions')}))


if __name__ == '__main__':
    main()

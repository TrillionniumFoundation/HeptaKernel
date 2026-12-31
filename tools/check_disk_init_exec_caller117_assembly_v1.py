#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the fixed caller117 assembly CFG and combine actual native root bounds.

This recognizes the complete version-2 stub, not arbitrary x86 programs. The
separately retained native report owns native CFG analysis. Full 120-input
text/relocation/metadata binding is an unfinished, separate gate; success here
does not satisfy that gate. No generated instruction is executed here.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Assembly verification requires assertions')

OBSERVER_SHA = '18182c5f1b5be58e90c714922a3a37f0b8a3207867c993678cebe8e96774fb9b'
ANALYZER_SOURCE_SHA = '5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb'
ANALYZER_DEFINITION_SHA = '4681923064e73d795a991f557fddc9147b20c2d309a87f9ed1f74d240d31547d'
REFERENCES = {
    'native_syscall_capture': '79a8bdf9ed2ee76920870baf416007cd8b74766a41e9e44bc9ba00d90d99a73c',
    'native_disk_init_callback_observe': 'e95d31d3e2b4c0dc0474e3c1ad1c6ec2d87f56384110a8b204c7593e743ed2c8',
    'native_disk_init_syscall_start': '567fb94051c415a506363689e82707ef5430a6895f89b17b854454d2004455d3',
}
ENTRY = 'exec_prepare_callback_entry_v1'
READY = 'exec_prepare_ready_hold_v1'
PROTOCOL = 'exec_prepare_protocol_hold_v1'
PREPARE = 'native_disk_init_exec_path_prepare_v1'
CONTINUE = 'native_disk_init_exec_prepare_continue_v1'
OLD = 'native_disk_init_usercopy_frame'
ROOT_DEBTS = {
    'native_disk_init_callback_observe': 232,
    OLD: 232,
    PREPARE: 248,
    CONTINUE: 248,
    'native_disk_init_callback_dispatch': 232,
    'native_disk_init_exit_publish': 232,
    'native_disk_init_stop_start': 248,
}

# Complete observed v2 stub, with only its five ELF PC-relative fields zero.
# All branch opcodes/displacements, register moves, stack changes and terminal
# loops are included. Different code requires a new reviewed contract.
STUB = bytes.fromhex(
    '837f703b7405e90000000041544989fc4c89c24c89c94c8d0500000000'
    '41b930fa0700e8000000004889c74c89e6baa0000000488d0d00000000'
    '41b830fa0700e8000000004885c074084883f8207405eb07415cc3'
    'faf4ebfdfaf4ebfd')
STUB_RELOCATIONS = ((7, OLD), (25, 'exec_prepare_workspace'),
                    (36, PREPARE), (54, 'exec_prepare_workspace'), (65, CONTINUE))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


class ELF:
    def __init__(self, path):
        self.path = Path(path).resolve(strict=True)
        self.raw = self.path.read_bytes()
        require(len(self.raw) >= 64 and self.raw[:6] == b'\x7fELF\x02\x01', 'ELF64 little-endian required')
        h = struct.unpack_from('<16sHHIQQQIHHHHHH', self.raw, 0)
        require(h[1] in (1, 2) and h[2] == 62 and h[3] == 1, 'Unexpected ELF type or architecture')
        require(h[11] == 64 and h[6] + h[12] * 64 <= len(self.raw), 'Section table bounds')
        self.type = h[1]
        rows = [struct.unpack_from('<IIQQQQIIQQ', self.raw, h[6] + i * 64) for i in range(h[12])]
        names = self.extent(rows[h[13]][4], rows[h[13]][5])
        self.sections, self.by_index, self.symbols, self.symtabs = {}, {}, {}, {}
        for i, row in enumerate(rows):
            name = self.string(names, row[0])
            body = b'' if row[1] == 8 else self.extent(row[4], row[5])
            value = dict(name=name, index=i, type=row[1], flags=row[2], address=row[3],
                         offset=row[4], size=row[5], link=row[6], info=row[7], stride=row[9], data=body)
            self.sections[name] = value
            self.by_index[i] = value
        for row in self.sections.values():
            if row['type'] != 2:
                continue
            strings = self.by_index[row['link']]['data']
            require(row['stride'] == 24 and row['size'] % 24 == 0, 'Symbol table shape')
            records = []
            for at in range(0, row['size'], 24):
                name, info, other, section, value, size = struct.unpack_from('<IBBHQQ', row['data'], at)
                record = dict(name=self.string(strings, name), info=info, section=section, value=value, size=size)
                records.append(record)
                if record['name'] and section != 0:
                    old = self.symbols.get(record['name'])
                    if old is None or info >> 4:
                        self.symbols[record['name']] = record
            self.symtabs[row['index']] = records
        self.loads = []
        if self.type == 2:
            require(h[9] == 56 and h[5] + h[10] * 56 <= len(self.raw), 'Program-header bounds')
            for i in range(h[10]):
                kind, flags, offset, address, physical, filesz, memsz, alignment = struct.unpack_from(
                    '<IIQQQQQQ', self.raw, h[5] + i * 56)
                if kind == 1:
                    require(filesz <= memsz, 'Load-file extent exceeds memory extent')
                    self.extent(offset, filesz)
                    self.loads.append(dict(flags=flags, offset=offset, address=address, filesz=filesz, memsz=memsz))

    @staticmethod
    def string(blob, at):
        require(0 <= at < len(blob), 'String-table offset')
        end = blob.find(b'\0', at)
        require(end >= 0, 'Unterminated ELF string')
        return blob[at:end].decode('utf-8')

    def extent(self, at, count):
        require(0 <= at <= at + count <= len(self.raw), 'ELF file extent')
        return self.raw[at:at + count]

    def address(self, name):
        require(name in self.symbols, 'Missing symbol ' + name)
        return self.symbols[name]['value']

    def mapped(self, address, size, executable=False):
        rows = [row for row in self.loads if row['address'] <= address and
                address + size <= row['address'] + row['filesz'] and
                (not executable or row['flags'] & 1)]
        require(len(rows) == 1, 'Mapped extent is absent or ambiguous')
        row = rows[0]
        return self.extent(row['offset'] + address - row['address'], size)


def relocated(source, section_name, target, bases, override=None):
    section = source.sections[section_name]
    base = bases[section['index']]
    wanted = bytearray(section['data'])
    patches = []
    for row in source.sections.values():
        if row['type'] != 4 or row['info'] != section['index']:
            continue
        require(row['stride'] == 24 and row['size'] % 24 == 0, 'Relocation table shape')
        for at in range(0, row['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', row['data'], at)
            kind, index = info & 0xffffffff, info >> 32
            require(kind in (2, 4, 10) and 0 <= offset <= len(wanted) - 4, 'Unexpected code relocation')
            symbol = source.symtabs[row['link']][index]
            name = symbol['name']
            destination = override.get(name, name) if override else name
            if symbol['section'] == 0:
                address = target.address(destination)
            elif symbol['section'] == 0xfff1:
                address = symbol['value']
            else:
                require(symbol['section'] in bases, 'Missing original section base')
                address = bases[symbol['section']] + symbol['value']
            if kind == 10:  # R_X86_64_32 in the retained 32-bit boot prefix.
                value = address + addend
                require(0 <= value < (1 << 32), 'Unsigned absolute relocation overflows')
                struct.pack_into('<I', wanted, offset, value)
            else:
                value = address + addend - (base + offset)
                require(-(1 << 31) <= value < (1 << 31), 'Relative relocation overflows')
                struct.pack_into('<i', wanted, offset, value)
            patches.append(dict(offset=offset, type=kind, symbol=name, destination=destination,
                                addend=addend, target=address, value=value,
                                calculation='S+A' if kind == 10 else 'S+A-P'))
    actual = target.mapped(base, len(wanted), executable=True)
    require(actual == wanted, 'Complete relocated code differs: ' + section_name)
    return dict(address=base, bytes=len(wanted), before_sha256=sha(section['data']),
                final_sha256=sha(actual), patches=patches)


def direct(image, at, opcode, length, wanted):
    raw = image.mapped(at, length, executable=True)
    require(raw.startswith(opcode) and len(opcode) in (1, 2), 'Control opcode differs')
    displacement = int.from_bytes(raw[len(opcode):], 'little', signed=True)
    actual = at + length + displacement
    require(actual == wanted, 'Control target differs')
    return dict(address=at, bytes=raw.hex(), target=actual)


def check_assembly(image, observer, references):
    require(sha(observer.raw) == OBSERVER_SHA, 'Original observer identity differs')
    bases = {}
    for section, anchor in (('.text.boot', '_start'), ('.data', 'system_context'),
                            ('.bss', 'captured_frame'), ('.rodata', 'user_context_request')):
        bases[observer.sections[section]['index']] = image.address(anchor) - observer.address(anchor)
    original = relocated(observer, '.text.boot', image, bases, {OLD: ENTRY})
    redirected = [row for row in original['patches'] if row['symbol'] == OLD]
    require(len(redirected) == 1 and redirected[0]['offset'] == 0x4d9, 'Bridge redirect is not unique')
    require(redirected[0]['type'] == 4 and redirected[0]['addend'] == -4, 'Bridge relocation kind differs')
    retained = {}
    for export, expected_sha in REFERENCES.items():
        source = references[export]
        require(sha(source.raw) == expected_sha, 'Retained object identity differs: ' + export)
        text = source.sections['.text']
        base = image.address(export) - source.address(export)
        retained[export] = relocated(source, '.text', image, {text['index']: base})

    # The complete fixed capture object is bound above. These byte checks state
    # the entry/IF/stack facts used by this assembly composition explicitly.
    capture = references['native_syscall_capture'].sections['.text']['data']
    require(capture[0x18:0x4b] == bytes.fromhex(
        '0f01f86548872425080000006a3b65ff34250800000041536a435150535152565755'
        '41504151415241534154415541564157fc'), 'Capture frame-push sequence differs')
    require(capture[0x80:0x8d] == bytes.fromhex('9c5a48f7c20002000074020f0b'), 'Capture IF=0 guard differs')
    require(capture[0x11d:0x120] == bytes.fromhex('4889c7'), 'Capture raw RDI source differs')
    require(capture[0x160:0x175] == bytes.fromhex('488d97a000000048899008000000488b8000000000'),
            'Capture kernel-top restore or callback load differs')
    require(capture[0x18a:0x190] == bytes.fromhex('4883e4f0ffd0'), 'Capture alignment/callback call differs')

    address = image.address
    callback = address('syscall_callback')
    require(image.mapped(callback, 15, True) == bytes.fromhex('535541544155415641574883ec08fc'),
            'Callback prologue differs')
    observe_args = address('callback_observe_arguments_site')
    require(observe_args == callback + 15, 'Callback argument prefix changed')
    require(image.mapped(observe_args, 6, True) == bytes.fromhex('4989f84989e1'), 'Observe raw/RSP sources differ')
    require(address('callback_observe_guard_return') == address('bridge_arguments_site'), 'Observe guard fallthrough differs')
    controls = [direct(image, address('callback_observe_call_site'), b'\xe8', 5, address('native_disk_init_callback_observe'))]
    guard = address('callback_observe_call_return')
    require(image.mapped(guard, 3, True) == bytes.fromhex('4885c0'), 'Observe status guard differs')
    controls.append(direct(image, guard + 3, b'\x0f\x85', 6, address('fatal_status')))
    bridge = address('bridge_arguments_site')
    require(address('bridge_call_site') - bridge == 35, 'Bridge six-word argument block changed')
    require(image.mapped(bridge, 3, True) == bytes.fromhex('488b3d'), 'Raw argument must load the captured slot')
    require(image.mapped(bridge + 7, 15, True) == bytes.fromhex('bea0000000ba00006000b900100000'), 'Bridge descriptor constants differ')
    require(image.mapped(bridge + 29, 6, True) == bytes.fromhex('41b900e00100'), 'Original context length differs')
    controls.append(direct(image, address('bridge_call_site'), b'\xe8', 5, address(ENTRY)))
    controls.append(direct(image, address('callback_dispatch_call_site'), b'\xe8', 5, address('native_disk_init_callback_dispatch')))
    dispatch = address('callback_dispatch_action_site')
    require(image.mapped(dispatch, 4, True) == bytes.fromhex('4883f810'), 'Dispatch exit action differs')
    controls.append(direct(image, dispatch + 4, b'\x74', 2, address('process_exit')))
    status = address('callback_dispatch_action_return')
    require(image.mapped(status, 3, True) == bytes.fromhex('4885c0'), 'Dispatch error guard differs')
    controls.append(direct(image, status + 3, b'\x0f\x85', 6, address('fatal_status')))
    controls.append(direct(image, address('exit_publish_call_site'), b'\xe8', 5, address('native_disk_init_exit_publish')))
    guard = address('exit_publish_call_return')
    require(image.mapped(guard, 3, True) == bytes.fromhex('4885c0'), 'Exit status guard differs')
    controls.append(direct(image, guard + 3, b'\x0f\x85', 6, address('fatal_status')))
    require(image.mapped(address('fatal_status'), 1, True) == b'\xfa', 'Fatal IF clear differs')
    require(image.mapped(address('stop_report_arguments_site'), 9, True) == bytes.fromhex('41544989e44883e4f0'),
            'Fatal alignment/save prefix differs')
    controls.append(direct(image, address('stop_report_call_site'), b'\xe8', 5, address('native_disk_init_stop_start')))
    require(image.mapped(address('stop_report_call_return'), 5, True) == bytes.fromhex('4c89e4415c'),
            'Fatal native-return stack restore differs')
    require(image.mapped(address('halt_forever'), 4, True) == bytes.fromhex('faf4ebfc'),
            'Fatal terminal loop differs')
    require(image.mapped(address('callback_finish_restore_return'), 15, True) ==
            bytes.fromhex('4883c408415f415e415d415c5d5bc3'), 'Callback return stack restore differs')
    require(image.mapped(address('exit_publish_guard_return'), 4, True) == bytes.fromhex('faf4ebfd'),
            'Successful exit terminal loop differs')

    stub = address(ENTRY)
    require(len(STUB) == 93, 'Checker stub literal length differs')
    wanted = bytearray(STUB)
    stub_patches = []
    for offset, target in STUB_RELOCATIONS:
        value = address(target) - (stub + offset + 4)
        require(-(1 << 31) <= value < (1 << 31), 'Stub relocation overflows')
        struct.pack_into('<i', wanted, offset, value)
        stub_patches.append(dict(offset=offset, target=target, address=address(target), displacement=value))
    require(image.mapped(stub, 93, True) == wanted, 'Complete v2 stub CFG/register/stack bytes differ')
    require(image.symbols[ENTRY]['size'] == 85 and address(READY) == stub + 85 and address(PROTOCOL) == stub + 89,
            'Stub export boundaries differ')
    require(image.symbols[READY]['size'] == image.symbols[PROTOCOL]['size'] == 4, 'Held-path extents differ')
    controls.extend((direct(image, stub + 4, b'\x74', 2, stub + 11),
                     direct(image, stub + 6, b'\xe9', 5, address(OLD)),
                     direct(image, stub + 0x23, b'\xe8', 5, address(PREPARE)),
                     direct(image, stub + 0x40, b'\xe8', 5, address(CONTINUE)),
                     direct(image, stub + 0x48, b'\x74', 2, stub + 0x52),
                     direct(image, stub + 0x4e, b'\x74', 2, address(READY)),
                     direct(image, stub + 0x50, b'\xeb', 2, address(PROTOCOL)),
                     direct(image, stub + 0x57, b'\xeb', 2, address(READY) + 1),
                     direct(image, stub + 0x5b, b'\xeb', 2, address(PROTOCOL) + 1)))

    request = struct.unpack('<10Q', image.mapped(address('user_context_request'), 80))
    require(request == (2, address('__kernel_start'), address('__kernel_end'), callback,
                        address('syscall_stack'), address('syscall_top'), address('user_context'), 0,
                        address('native_disk_init_timer_irq'), address('irq_state')), 'Initial callback/stack request binding differs')
    capacity = address('syscall_top') - address('syscall_stack')
    require(capacity == 262144 and address('syscall_top') % 16 == 0, 'Syscall-stack allocation/alignment differs')
    require(address('exec_prepare_workspace_end') - address('exec_prepare_workspace') == 522800,
            'Prepare workspace extent differs')
    return dict(original_observer=original, retained_objects=retained, control_edges=controls,
                stub=dict(address=stub, bytes=93, sha256=sha(wanted), relocations=stub_patches),
                caller_arguments=dict(original=['raw', 160, 0x600000, 4096, 'system_context', 122880],
                                      prepare=['raw', 160, 'system_context', 122880, 'workspace', 522800],
                                      continuation=['current_prepare_status', 'saved_raw_in_r12', 160, 'workspace', 522800]),
                raw_address=address('syscall_top') - 160,
                stack_prefix_bytes=dict(raw_frame=160, capture_temporary_flags=168, callback_entry=168,
                                        callback_before_call=224, stub_entry=232, exec_body=240,
                                        exec_native_entry=248, fatal_native_entry=248),
                root_entry_debts=ROOT_DEBTS,
                native_entry_addresses={name: address(name) for name in ROOT_DEBTS},
                stack_capacity_bytes=capacity,
                no59_tail_jump_preserves_original_six_words=True,
                errno_zero_returns_to_original_dispatch=True, ready32_never_returns_to_dispatch=True,
                protocol_failures_never_return_to_dispatch=True,
                capture_requires_current_if_clear=True, callback_and_stub_do_not_enable_interrupts=True,
                initial_callback_request_bound=True, generated_instructions_executed=0)


def combine_native(image_identity, assembly, native):
    # The native report is produced by the original Analyzer on this exact ELF.
    # Its root bytes exclude the calling instruction's return address.
    require(native['schema'] == 'heptakernel.runtime117-native-stack-roots.v1' and
            native['status'] == 'NATIVE_ROOT_STACK_BOUNDS_PASS', 'Native bound report schema/status differs')
    require(native['linked']['sha256'] == image_identity['sha256'] and
            native['linked']['bytes'] == image_identity['bytes'], 'Native bound report image differs')
    require(native['all_internal_call_return_slots_included'] is True and
            native['assembly_callback_prefix_included'] is False, 'Native bound stack convention differs')
    for field in ('recursive_calls', 'indirect_calls', 'unknown_reachable_instructions', 'unknown_stack_mutations'):
        require(type(native[field]) is int and native[field] == 0, 'Unresolved native analysis: ' + field)
    require(native['margin_policy'] == dict(additional_reserve_bytes=4096,
            minimum_capacity_multiple=3, applied_to_assembly_callback=False), 'Margin policy differs')
    original = [entry for entry in native['original_definitions']
                if entry['source']['sha256'] == ANALYZER_SOURCE_SHA]
    require(len(original) == 1 and original[0]['complete_module_imported'] is False,
            'Original stack analyzer source differs')
    definitions = [entry for entry in original[0]['definitions'] if entry['names'] == ['Analyzer']]
    require(len(definitions) == 1 and definitions[0]['sha256'] == ANALYZER_DEFINITION_SHA,
            'Original stack analyzer definition differs')
    roots = native['roots']
    require(set(roots) == set(ROOT_DEBTS), 'Native root set differs; fatal stop path is mandatory')
    paths = {}
    for name, debt in ROOT_DEBTS.items():
        row = roots[name]
        bound = row['native_entry_bound_bytes']
        require(type(bound) is int and bound >= 0 and row['with_external_call_return_bytes'] == bound + 8,
                'Invalid native stack bound')
        require(row['address'] == assembly['native_entry_addresses'][name], 'Native root address differs')
        chain = row['longest_path']
        require(chain and chain[0]['address'] == row['address'] and
                all(type(node['contribution_bytes']) is int and node['contribution_bytes'] >= 0 for node in chain)
                and sum(node['contribution_bytes'] for node in chain) == bound, 'Native longest-chain sum differs')
        paths[name] = dict(native_entry_debt=debt, native_bytes_excluding_outer_return=bound,
                           complete_stack_bytes=debt + bound, native_chain=chain)
    worst = max(paths, key=lambda name: paths[name]['complete_stack_bytes'])
    peak = max(240, paths[worst]['complete_stack_bytes'])
    required = 3 * peak + 4096
    capacity = assembly['stack_capacity_bytes']
    require(required <= capacity, 'Combined callback stack exceeds admitted margin')
    return dict(paths=paths, maximum_path=worst, peak_stack_bytes=peak, minimum_capacity_multiple=3,
                additional_reserve_bytes=4096, required_stack_bytes=required,
                capacity_bytes=capacity, margin_bytes=capacity - required,
                sequential_prepare_and_continuation_are_not_summed=True,
                fatal_stop_path_included=True, interrupt_and_fault_stacks_are_separate=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elf', type=Path, required=True)
    parser.add_argument('--observer-object', type=Path, required=True)
    parser.add_argument('--capture-object', type=Path, required=True)
    parser.add_argument('--observe-object', type=Path, required=True)
    parser.add_argument('--syscall-start-object', type=Path, required=True)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    paths = [args.elf, args.observer_object, args.capture_object, args.observe_object,
             args.syscall_start_object, args.native_report, Path(__file__)]
    inputs = {str(p.resolve()): identity(p) for p in paths}
    report = dict(schema='heptakernel.exec-caller117-assembly-stack.v1', status='FAIL', inputs=inputs,
                  scope='ASSEMBLY_CFG_AND_SYNCHRONOUS_NATIVE_STACK_ONLY',
                  native_subject_executions=0, guest_executions=0, live_image_commits=0,
                  default_runtime_adopted=False, runtime_qualified=False, full_linux_acceptance='HOLD',
                  full_image_120_input_binding_status='HOLD',
                  full_image_120_input_binding_completed=False,
                  pending_gate='Complete native input text/relocation/ABI/metadata binding',
                  limitations=['Synchronous syscall callback paths only; IRQ, NMI, faults and nested entry are separate.',
                               'Owner lifetime, non-reentrancy, live commit and guest behavior are not proved here.',
                               'READY enters a prepare-only held path; it never reports exec committed.'])
    try:
        image = ELF(args.elf)
        require(image.type == 2, 'Linked executable required')
        references = {export: ELF(path) for export, path in zip(REFERENCES,
            [args.capture_object, args.observe_object, args.syscall_start_object], strict=True)}
        report['assembly'] = check_assembly(image, ELF(args.observer_object), references)
        native = json.loads(args.native_report.read_bytes())
        report['stack'] = combine_native(inputs[str(args.elf.resolve())], report['assembly'], native)
        report['native_report'] = inputs[str(args.native_report.resolve())]
        require(all(identity(p) == row for p, row in inputs.items()), 'Input changed during checking')
        report['status'] = 'ASSEMBLY_NATIVE_STACK_PASS'
    except BaseException as error:
        report['error'] = repr(error)
    finally:
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    stack = report.get('stack', {})
    print(json.dumps(dict(status=report['status'], report=str(out / 'report.json'),
                         peak_stack_bytes=stack.get('peak_stack_bytes'),
                         required_stack_bytes=stack.get('required_stack_bytes'),
                         margin_bytes=stack.get('margin_bytes'),
                         full_image_120_input_binding_status=report['full_image_120_input_binding_status'],
                         error=report.get('error'))))
    return 0 if report['status'] == 'ASSEMBLY_NATIVE_STACK_PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())

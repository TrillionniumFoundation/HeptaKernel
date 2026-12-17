#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify pre-device refusal by the unchanged native disk-init CR3 owner.

Two test-only callers alter exactly one supplied argument. Every native object
and all other allocated image bytes remain bound to the verified runtime.
Neither variant is presented as satisfying the standard caller binding.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('CR3 refusal qualification requires Python assertions')

import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import ext2_fixture_support as base_fixture
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

ROOT, sha, identity, words = support.ROOT, support.sha, support.identity, support.words
ARGUMENTS = (b'paging_activate_arguments_site:\n'
             b'    leaq paging_reload_state(%rip),%rdi\n'
             b'    movl $32,%esi\n'
             b'    leaq pml4(%rip),%rdx\n'
             b'    leaq pml4(%rip),%rcx\n'
             b'    movl $32,%r8d\n'
             b'paging_activate_call_site:\n')
CASES = {
    'stale-expected-root': dict(expected_delta=4096, physical_bits=32, status=9),
    'invalid-physical-width': dict(expected_delta=0, physical_bits=31, status=6),
}


def source_paths(original):
    selected = set(support.runtime.profile(original).source_paths()) | {Path(__file__).resolve(), support.disk.USER_PROGRAM_TEMPLATE}
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                selected.add(path)
    return sorted(selected)


def argument_bytes(symbols, expected_delta, physical_bits):
    site, root = symbols['paging_activate_arguments_site'], symbols['pml4']
    return (b'\x48\x8d\x3d' + struct.pack('<i', symbols['paging_reload_state'] - (site + 7))
            + b'\xbe' + struct.pack('<I', 32)
            + b'\x48\x8d\x15' + struct.pack('<i', root + expected_delta - (site + 19))
            + b'\x48\x8d\x0d' + struct.pack('<i', root - (site + 26))
            + b'\x41\xb8' + struct.pack('<I', physical_bits))

def bind_variant(original, linked, physical, case):
    symbols = physical['symbols']
    assert symbols == original['physical_binding']['symbols'], 'caller operand changes must not move any symbol'
    site = symbols['paging_activate_arguments_site']
    before = argument_bytes(symbols, 0, 32)
    after = argument_bytes(symbols, case['expected_delta'], case['physical_bits'])
    assert len(before) == len(after) == 32 and before != after
    assert symbols['paging_activate_call_site'] == site + 32
    bindings = []
    for key in ('linked', 'image'):
        original_image = support.elf(Path(original['executable'][key]['path']).read_bytes())
        candidate_image = support.elf(Path(linked[key]['path']).read_bytes())
        original_sections = {name: section for name, section in original_image['sections'].items()
                             if section['flags'] & 2}
        candidate_sections = {name: section for name, section in candidate_image['sections'].items()
                              if section['flags'] & 2}
        assert set(candidate_sections) == set(original_sections)
        altered = []
        compared = 0
        for name, section in original_sections.items():
            other = candidate_sections[name]
            for field in ('address', 'size', 'flags', 'type'):
                assert other[field] == section[field], (key, name, field)
            expected = bytearray(section['data'])
            if name == '.text':
                at = site - section['address']
                assert expected[at:at + 32] == before
                expected[at:at + 32] = after
            assert other['data'] == expected, ('only the declared caller operand may differ', key, name)
            compared += len(expected)
            altered.extend(dict(section=name, address=section['address'] + offset, old=a, new=b)
                           for offset, (a, b) in enumerate(zip(section['data'], other['data'], strict=True)) if a != b)
        assert altered and all(site <= row['address'] < site + 32 for row in altered)
        bindings.append(dict(image=key, compared_allocated_bytes=compared, changed_bytes=altered))
    allowed_operand = range(site + 15, site + 19) if case['expected_delta'] else range(site + 28, site + 32)
    assert all(row['address'] in allowed_operand for row in bindings[0]['changed_bytes'])
    assert bindings[0]['changed_bytes'] == bindings[1]['changed_bytes']
    calls = support.runtime.call_binding(linked['linked']['path'], linked['image']['path'], symbols)
    assert calls == original['native_call_binding']
    policy = support.runtime.boot_policy_binding(linked['linked']['path'], linked['image']['path'], symbols)
    assert policy == original['native_boot_policy_binding']
    return dict(standard_caller_binding_claimed=False, test_only_caller_variant=True,
                native_objects_unchanged=True, all_other_allocated_bytes_identical=True,
                native_paging_coordinator_unchanged=True, coordinator_argument_bytes=32,
                supplied_operand_changed='expected-root-rdx' if case['expected_delta'] else 'physical-width-r8d',
                expected_root=symbols['pml4'] + case['expected_delta'], candidate_root=symbols['pml4'],
                physical_bits=case['physical_bits'], before_hex=before.hex(), after_hex=after.hex(),
                operand_address=site, images=bindings, native_call_binding=calls,
                native_boot_policy_binding=policy)


def build_variant(output, name, case, original):
    output.mkdir()
    selected_runtime = support.runtime.profile(original)
    source = selected_runtime.BOOT.read_bytes()
    assert source.count(ARGUMENTS) == 1, 'exact current HIA CR3/PIC coordinator argument block'
    replacement = ARGUMENTS
    if case['expected_delta']:
        replacement = replacement.replace(b'leaq pml4(%rip),%rdx', b'leaq pml4+4096(%rip),%rdx')
    else:
        replacement = replacement.replace(b'movl $32,%r8d', b'movl $31,%r8d')
    variant = source.replace(ARGUMENTS, replacement)
    assert variant != source and variant.replace(replacement, ARGUMENTS) == source
    source_path, observer = output / 'caller.S', output / 'caller.o'
    source_path.write_bytes(variant)
    commands = []
    command(output, 'assemble', [original['tools']['cc']['path'], '-m64', '-c', '-nostdlib',
                               '-fno-pie', source_path, '-o', observer], commands)
    executable_image = selected_runtime.native.link_native(output / 'linked', observer,
                                                          selected_runtime.LINKER, original['native'])
    physical = support.runtime.physical_binding(executable_image['linked']['path'])
    binding = bind_variant(original, executable_image, physical, case)
    result = dict(schema='heptakernel.disk-init-cr3-refusal-image.v1', variant=name,
                  test_only_caller_variant=True, standard_caller_binding_claimed=False,
                  original_boot_source=identity(selected_runtime.BOOT), caller_source=identity(source_path),
                  executable=executable_image, physical_binding=physical, argument_binding=binding,
                  native_object_sha256=original['native']['object_sha256'], commands=commands)
    support.write_json(output / 'variant.json', result)
    return result


def observe(output, candidate, fixture, machine, case):
    symbols = candidate['physical_binding']['symbols']
    start = symbols['__kernel_start']
    memory = Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()

    def at(address, size):
        assert start <= address and address + size <= start + len(memory)
        return memory[address - start:address - start + size]

    def get(name, size):
        return at(symbols[name], size)

    low = Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra = Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    handoff = support.handoff(low, extra, get('boot_request', 32), get('boot_work', 16384))
    assert handoff['result'] == 0 and not handoff['modules']
    pmm = pmm_observer.observe_pmm(get, symbols, low, extra, True)
    expected = [0] * 32
    expected[0] = int.from_bytes(b'HDKINIT1', 'little')
    expected[1], expected[2], expected[3] = 1, 2, case['status']
    expected[15], expected[16], expected[29], expected[30] = 1, 1, symbols['boot_top'], 1
    support.compare(get('runtime_state', 256), words(*expected), 'complete phase2 runtime diagnostic state')
    support.compare(get('paging_reload_state', 16), words(1, case['status']), 'native CR3 refusal call and full status')
    mappings, paging = support.observe_paging(get, symbols, candidate['physical_binding'], True, machine['cpu'],
        physical_pages=pmm['physical_pages'], claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']))
    retirement = support.observe_loader_alias_retire(get,symbols,machine['cpu'])
    allocated_memory = support.observe_allocated_user_memory(machine, pmm)
    descriptors = support.observe_descriptors(get, symbols, False)
    activation = support.observe_activation(get, symbols, machine['cpu'])
    context = support.observe_user_context(get, symbols, fixture['program'], False)
    pages = support.observe_elf_pages(get, fixture['program'], False)
    stop_report = support.observe_stop_report(get, True)
    timer = support.observe_timer(get, symbols, False, cpu=machine['cpu'])

    unchanged = []
    for name, size in (
            ('user_first', 8192), ('user_context', 192), ('captured_frame', 8),
            ('syscall_stack', 262144), ('fault_stack', 16384), ('fault_record', 256),
            ('startup', 88), ('file_stat', 48), ('load_scratch', 64),
            ('elf_page_work', 488), ('elf_pages_state', 16),
            ('user_context_state', 16), ('elf_envelope', support.ELF_MAX + 40)):
        data = get(name, size)
        support.compare(data, bytes(size), 'unpublished root at native CR3 refusal: ' + name)
        unchanged.append(dict(name=name, bytes=size, sha256=sha(data)))
    # The HIA coordinator returns on CR3 refusal before publishing PIC state.
    support.compare(get('pic_mask_state', 16), bytes(16), 'PIC terminal never invoked after CR3 refusal')
    unchanged.append(dict(name='pic_mask_state', bytes=16, sha256=sha(bytes(16))))
    vfs = support.host.namespace() + bytes(13712 - 96)
    support.compare(get('frame_bridge_context', 13712), vfs, 'whole initial frame/VFS/process context')
    untouched_resources = []
    for name in ('dma-reservation', 'context-reservation', 'snapshot-reservation'):
        row = machine['dumps'][name]
        data = Path(row['file']['path']).read_bytes()
        assert len(data) == row['bytes']
        support.compare(data, bytes(len(data)), 'untouched physical device reservation: ' + name)
        untouched_resources.append(dict(name=name, address=row['address'], bytes=len(data), sha256=sha(data)))
    immutable = 0
    image = Path(candidate['executable']['image']['path']).read_bytes()
    for segment in support.elf(image)['segments']:
        if segment['type'] == 1 and segment['flags'] == 5:
            support.compare(at(segment['physical'], segment['file_bytes']),
                            image[segment['offset']:segment['offset'] + segment['file_bytes']],
                            'complete loaded immutable caller/native bytes')
            immutable += segment['file_bytes']
    cpu = machine['cpu']
    assert cpu['cr3'] == symbols['pml4'] and cpu['cr2'] == 0
    assert cpu['cr0'] & 0x80010001 == 0x80010001
    assert cpu['cr4'] & 0x20 and not cpu['cr4'] & 0x211000
    assert not cpu['smm'] and not cpu['rfl'] & 0x600
    assert (cpu['cpl'], cpu['cs'], cpu['ss'], cpu['hlt'], cpu['efer']) == (0, 0x18, 0x10, 1, 0xd00)
    assert cpu['rsp'] == symbols['boot_top']
    assert cpu['rbx'] & 0xffffffff == handoff['actual_multiboot_info_pointer']
    assert symbols['halt_forever'] <= cpu['rip'] <= symbols['halt_forever'] + 4
    assert machine['stopped_reason'] == 'runtime-fail-stop' and machine['returncode'] == 0
    message = f'disk-init stop phase=0x{2:016x} status=0x{case["status"]:016x}\n'
    assert (output / 'debug.log').read_bytes() == message.encode()
    disk = Path(fixture['image']).read_bytes()
    assert len(disk) == support.IMAGE_BYTES and sha(disk) == fixture['image_sha256']
    return dict(status='PASS', native_refusal_status=case['status'], native_cr3_calls=1,
                exact_runtime_state_words=expected, runtime_diagnostics_bytes_compared=256,
                reload_state_words=[1, case['status']], memory_admission=handoff, native_pmm=pmm,
                native_user_memory_claim=pmm['user_memory_claim'], allocated_user_memory=allocated_memory,
                physical_mapping=mappings, native_user_paging=paging, native_loader_alias_retire=retirement,
                descriptor_tables=descriptors, native_descriptor_activation=activation,
                native_user_context=context, native_elf_pages=pages,
                native_stop_report=stop_report,
                native_timer=timer,
                actual_cr3=cpu['cr3'], expected_live_cr3=symbols['pml4'], no_cr3_change_observed=True,
                stale_root_was_not_activated=True, device_initialization_calls=0, snapshot_calls=0,
                actual_syscalls=0, completed_returns=0, untouched_roots=unchanged,
                frame_vfs_process_bytes_compared=13712, untouched_resources=untouched_resources,
                complete_immutable_load_bytes_compared=immutable, backing_disk_unchanged=True,
                backing_disk_bytes_compared=len(disk), exact_debug_message=message,
                standard_caller_binding_claimed=False, general_recovery_or_smp_claimed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    original = support.runtime.verify_runtime(args.runtime_report)
    selected_runtime = support.runtime.profile(original)
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-cr3-refusal-qualification.v1', status='FAIL',
                  output=str(output), full_linux_acceptance='HOLD', runtime_qualified=False,
                  runtime_report=identity(args.runtime_report), original_image=original['executable']['image'],
                  test_only_caller_variants=True, standard_caller_binding_claimed=False,
                  native_implementation_changed=False, variants={}, results=[])

    def save():
        support.write_json(output / 'report.json', report)

    try:
        inputs = source_paths(original)
        report['source_inputs'] = {str(path.relative_to(ROOT)): identity(path) for path in inputs}
        for path in inputs:
            copy = output / 'inputs' / path.relative_to(ROOT)
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(path.read_bytes())
        tools = {name: identity(executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update(python=identity(Path(sys.executable).resolve()), qemu=identity(args.qemu),
                     qemu_binary=identity(args.qemu_binary))
        for name in ('mke2fs', 'debugfs', 'e2fsck'):
            tools[name] = identity(base_fixture.executable(name))
        assert tools['qemu_binary']['sha256'] == QEMU_SHA256
        report['tools'] = tools
        commands = []
        version = command(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        assert '10.0.13' in version
        report['commands'] = commands
        save()
        for name, case in CASES.items():
            report['variants'][name] = build_variant(output / name, name, case, original)
            save()
        frozen = time.monotonic_ns()
        assert frozen > original['image_frozen_monotonic_ns']
        assert all(frozen > value['executable']['image_frozen_monotonic_ns'] for value in report['variants'].values())
        report['all_images_frozen_monotonic_ns'] = frozen
        program = support.user_program(output / 'program', frozen, 'a')
        fixture = support.make_disk(output / 'disk', program, 1024, frozen)
        report.update(program=program, fixture=fixture, fixture_created_after_all_images_frozen=True)
        save()
        for name, candidate in report['variants'].items():
            for board in ('pc', 'q35'):
                directory = output / (name + '-' + board)
                directory.mkdir()
                row = dict(variant=name, board=board, status='FAIL')
                report['results'].append(row)
                save()
                machine = support.run_machine(directory, board, 64, args.qemu, candidate, fixture, readonly=True)
                row['machine'] = machine
                save()
                row['observations'] = observe(directory, candidate, fixture, machine, CASES[name])
                row['status'] = 'PASS'
                support.write_json(directory / 'observations.json', row['observations'])
                save()
        support.runtime.verify_runtime(args.runtime_report)
        assert identity(args.runtime_report) == report['runtime_report']
        assert {str(path.relative_to(ROOT)): identity(path) for path in inputs} == report['source_inputs']
        for row in tools.values():
            assert identity(row['path']) == row
        for name, candidate in report['variants'].items():
            linked = candidate['executable']
            assert selected_runtime.native.linked_binding(original['native'], linked['linked']['path'], linked['image']['path']) == linked['executable_binding']
            assert support.runtime.physical_binding(linked['linked']['path']) == candidate['physical_binding']
            assert bind_variant(original, linked, candidate['physical_binding'], CASES[name]) == candidate['argument_binding']
            for key in ('linked', 'image', 'observer', 'linker'):
                assert identity(linked[key]['path']) == linked[key]
            assert identity(candidate['caller_source']['path']) == candidate['caller_source']
        assert len(report['results']) == 4 and all(row['status'] == 'PASS' for row in report['results'])
        report.update(status='PASS', actual_guest_executions=4, unchanged_native_object_count=len(original['native']['object_paths']),
                      native_cr3_refusals=4, actual_syscalls=0, device_initialization_calls=0,
                      original_runtime_reverified=True, all_sources_tools_and_images_reread=True,
                      artifact_manifest=artifact_manifest(output))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in ('status', 'actual_guest_executions',
                     'native_cr3_refusals', 'unchanged_native_object_count', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify bounded CPL3 exception-to-HIA-stop paths in one unchanged runtime.

The independently assembled disk programs execute UD2 or INT3 before their
first syscall. The existing DPL0 IDT admits #UD; a CPL3 INT3 attempts vector3
and is rejected with #GP(26). These ordinary exceptions cover normalized
frames both without and with a hardware error code. They do not qualify
fault recovery, signal delivery, restart, nested exceptions, or usercopy.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import struct
import sys
import time
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import ext2_fixture_support as fixture_tools
import test_disk_init_runtime as runtime_tests
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

ROOT, sha, identity, words = support.ROOT, support.sha, support.identity, support.words
REGISTERS = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
             'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax')
CALLEE_SAVED = ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')
CASES = (
    dict(name='ud2', instruction='ud2', opcode='0f0b', vector=6, error=0,
         software_attempt=None, hardware_error_code=False),
    dict(name='int3-dpl0', instruction='int3', opcode='cc', vector=13, error=26,
         software_attempt=3, hardware_error_code=True),
)
EVENT = re.compile(
    r'^\s*(\d+): v=([0-9a-f]+) e=([0-9a-f]+) i=(\d+) cpl=(\d+) '
    r'IP=([0-9a-f]+):([0-9a-f]+) pc=([0-9a-f]+) '
    r'SP=([0-9a-f]+):([0-9a-f]+)', re.I | re.M)


def user_program(output, frozen, case, ordinal):
    """Author the stimulus after the production image and observer are frozen."""
    assert time.monotonic_ns() > frozen
    output.mkdir()
    registers = {name: ((0xfedcba9876543210 ^ ((index + 1) * 0x0102030405060709))
                        + ordinal * 0x1000) & support.MASK
                 for index, name in enumerate(REGISTERS)}
    entry_offset = 0x100 + ordinal * 0x20
    entry = support.CODE + entry_offset
    source = ('.code64\n.section .text,"ax",@progbits\n'
              '.global _start,fault_site,fault_after\n_start:\n'
              '    pushq $0x202\n    popfq\n'
              + ''.join(f'    movabsq ${value},%{name}\n' for name, value in registers.items())
              + f'fault_site:\n    {case["instruction"]}\n'
              'fault_after:\n    pause\n    jmp fault_after\n'
              '.section .note.GNU-stack,"",@progbits\n')
    source_path, obj, linked = output / 'user.S', output / 'user.o', output / 'user-linked.elf'
    source_path.write_text(source)
    commands = []
    fixture_tools.command(output, 'assemble-user', ['as', '--64', '-o', obj, source_path], commands)
    fixture_tools.command(output, 'link-user', ['ld', '-nostdlib', '-z', 'noexecstack',
                          '-Ttext=' + hex(entry), '--entry=_start', '-o', linked, obj], commands)
    fixture_tools.command(output, 'disassemble-user', ['objdump', '-dr', linked], commands)
    parsed = support.elf(linked.read_bytes())
    code = parsed['sections']['.text']['data']
    symbols = {name: parsed['symbols'][name]['value'] for name in ('_start', 'fault_site', 'fault_after')}
    assert symbols['_start'] == entry and entry_offset + len(code) <= 4096
    assert code[:6] == bytes.fromhex('68020200009d')
    assert code[symbols['fault_site'] - entry:symbols['fault_after'] - entry] == bytes.fromhex(case['opcode'])
    assert code[symbols['fault_after'] - entry:symbols['fault_after'] - entry + 2] == b'\xf3\x90'
    image = bytearray(4352)
    image[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', image, 16, 2, 62, 1, entry, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', image, 64, 1, 5, 0, support.CODE, support.CODE,
                     entry_offset + len(code), 4096, 4096)
    struct.pack_into('<IIQQQQQQ', image, 120, 1, 6, 4096, support.DATA, support.DATA,
                     256, support.DATA_BYTES, 4096)
    image[entry_offset:entry_offset + len(code)] = code
    image[4096:] = secrets.token_bytes(256)
    assert support.disk.elf_oracle.reference(bytes(image)) == 0
    path = output / 'init.elf'
    path.write_bytes(image)
    program = dict(path=str(path), bytes=len(image), sha256=sha(image), case=case,
                   entry=entry, entry_offset=entry_offset, symbols=symbols, registers=registers,
                   initial_rsp=support.USER_RSP, initial_rflags=0x202, expected_saved_rflags=0x10202,
                   expected_fault_rip=symbols['fault_site'], expected_cr2=0,
                   token=secrets.randbits(64) | 1, actual_syscall_goal=0,
                   code_bytes=len(code), code_file_bytes=entry_offset + len(code),
                   code_sha256=sha(code), data_sha256=sha(image[4096:]),
                   source=identity(source_path), object=identity(obj), linked=identity(linked),
                   created_monotonic_ns=time.monotonic_ns(), frozen_monotonic_ns=frozen,
                   completion='ordinary CPU exception; external QMP observation and termination',
                   commands=commands)
    support.write_json(output / 'program.json', program)
    return program


def hardware_exception(path, program, cpu):
    """Use QEMU's actual CPU exception log independently from the guest record."""
    text = path.read_bytes().decode('utf-8')
    matches = list(EVENT.finditer(text))
    events = []
    for index, match in enumerate(matches):
        if int(match.group(5)) != 3:
            continue
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        snapshot = text[match.end():end]
        registers = {}
        for name in REGISTERS + ('rsp', 'rip', 'rfl', 'cr0', 'cr2', 'cr3', 'cr4'):
            item = re.search(r'\b' + name + r'\s*=([0-9a-f]+)', snapshot, re.I)
            assert item, ('hardware exception register missing', name, match.group(0))
            registers[name] = int(item.group(1), 16)
        events.append(dict(sequence=int(match.group(1)), vector=int(match.group(2), 16),
                           error=int(match.group(3), 16), software=bool(int(match.group(4))),
                           cpl=3, cs=int(match.group(6), 16), ip=int(match.group(7), 16),
                           pc=int(match.group(8), 16), ss=int(match.group(9), 16),
                           sp=int(match.group(10), 16), registers=registers))
    case = program['case']
    expected = []
    if case['software_attempt'] is not None:
        expected.append((case['software_attempt'], 0, True))
    expected.append((case['vector'], case['error'], False))
    assert [(row['vector'], row['error'], row['software']) for row in events] == expected, events
    for row in events:
        assert (row['cs'], row['ss'], row['ip'], row['pc'], row['sp']) == (
            0x43, 0x3b, program['expected_fault_rip'], program['expected_fault_rip'], support.USER_RSP)
        for name in REGISTERS:
            assert row['registers'][name] == program['registers'][name], (name, row)
        assert row['registers']['rsp'] == support.USER_RSP
        assert row['registers']['rip'] == program['expected_fault_rip']
        assert row['registers']['rfl'] == program['initial_rflags']
        for name in ('cr0', 'cr2', 'cr3', 'cr4'):
            assert row['registers'][name] == cpu[name], (name, row)
    return dict(status='PASS', raw_log=identity(path), cpl3_events=events,
                delivered_exception_count=1, guest_record_used_as_hardware_oracle=False)


def observe(output, built, fixture, machine):
    symbols = built['physical_binding']['symbols']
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

    program, cpu = fixture['program'], machine['cpu']
    case = program['case']
    packed_status = case['vector'] << 32 | case['error']
    expected_state = [0] * 32
    expected_state[0], expected_state[1] = int.from_bytes(b'HDKINIT1', 'little'), 1
    expected_state[2], expected_state[3], expected_state[15] = 15, packed_status, 1
    for index in (6, 7, 9, 12, 13, 16, 18, 30):
        expected_state[index] = 1
    expected_state[8] = 2
    expected_state[10] = expected_state[11] = expected_state[26] = 5
    expected_state[20], expected_state[21], expected_state[22] = program['bytes'], program['entry'], support.USER_RSP
    expected_state[29] = symbols['boot_top']
    support.compare(get('runtime_state', 256), words(*expected_state), 'complete first-CPL3-fault runtime state')
    stop = support.observe_stop_report(get, True)
    assert machine['stopped_reason'] == 'runtime-fail-stop' and machine['returncode'] == 0
    assert (cpu['cpl'], cpu['cs'], cpu['ss'], cpu['hlt'], cpu['smm'], cpu['efer']) == (0, 0x18, 0, 1, 0, 0xd01)
    assert cpu['cr3'] == symbols['pml4'] and cpu['cr2'] == program['expected_cr2']
    assert cpu['cr0'] & 0x80010001 == 0x80010001
    assert cpu['cr4'] & 0x20 and not cpu['cr4'] & 0x211000
    assert not cpu['rfl'] & 0x600
    assert symbols['halt_forever'] <= cpu['rip'] <= symbols['halt_forever'] + 4
    hardware = hardware_exception(output / 'hardware.log', program, cpu)

    frame = words(*(program['registers'][name] for name in REGISTERS),
                  case['vector'], case['error'], program['expected_fault_rip'], 0x43,
                  program['expected_saved_rflags'], support.USER_RSP, 0x3b)
    assert len(frame) == 176
    controls = words(cpu['cr2'], cpu['cr3'], cpu['cr0'], cpu['cr4'])
    record = frame + controls + bytes(48)
    support.compare(get('fault_record', 256), record, 'complete HIA-published raw fault record, including unused tail')
    fault_rsp = symbols['fault_top'] - len(frame)
    assert symbols['fault_top'] - symbols['fault_stack'] == 16384 and fault_rsp % 16 == 0
    assert cpu['rsp'] == fault_rsp, ('exact pre-wrapper RSP restored', cpu['rsp'], fault_rsp)
    support.compare(at(fault_rsp, 176), frame, 'original IST frame remains intact after native reporting')
    for name in CALLEE_SAVED:
        assert cpu[name] == program['registers'][name], ('halted callee-saved register', name, cpu[name])
    wrapper_call_rsp = (fault_rsp - 8) & ~15
    support.compare(at(fault_rsp - 8, 8), words(program['registers']['r12']), 'wrapper saved original R12')
    support.compare(at(wrapper_call_rsp - 8, 8), words(symbols['stop_report_call_return']),
                    'coordinator return address below its 16-byte-aligned call stack')
    support.compare(get('fault_stack', 8192), bytes(8192), 'lower half of private IST stack remains untouched')
    support.compare(get('syscall_stack', 262144), bytes(262144), 'no syscall stack use before ordinary exception')
    support.compare(get('captured_frame', 8), bytes(8), 'no captured syscall frame')
    support.compare(get('user_first', 8192), bytes(8192), 'untouched separate usercopy pages')

    # Validate the active gate policy and IST1 source without the normal-run
    # descriptor observer, which correctly requires an empty fault record.
    tss = bytearray(104)
    struct.pack_into('<Q', tss, 4, symbols['irq_top'])
    struct.pack_into('<Q', tss, 36, symbols['fault_top'])
    struct.pack_into('<H', tss, 102, 104)
    support.compare(get('tss', 104), tss, 'complete TSS with private fault IST1')
    support.compare(get('descriptor_state', 16), words(1, 0), 'native descriptor publication state')
    for vector in (3, 6, 13):
        address = symbols['trap_' + str(vector)]
        gate = struct.pack('<HHBBHII', address & 65535, 0x18, 1, 0x8e,
                           (address >> 16) & 65535, address >> 32, 0)
        support.compare(at(symbols['idt'] + vector * 16, 16), gate, 'actual DPL0 IST1 gate ' + str(vector))
    activation = support.observe_activation(get, symbols, cpu)
    mappings, paging = support.observe_paging(get, symbols, built['physical_binding'], True, cpu,
        physical_pages=pmm['physical_pages'], claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=True)
    retirement = support.observe_loader_alias_retire(get,symbols,cpu,calls=1,retired=True)
    reload = support.observe_cr3_reload(get, symbols, True, cpu)
    pic = support.observe_pic_mask(get, symbols, True, machine)
    timer = support.observe_timer(get, symbols, True, cpu=cpu)
    context = support.observe_user_context(get, symbols, program, True)
    pages = support.observe_elf_pages(get, program, True)

    image = Path(program['path']).read_bytes()
    assert len(image) == program['bytes'] == 4352 and sha(image) == program['sha256']
    stack = bytearray(support.expected_stack(program['entry']))
    struct.pack_into('<Q', stack, support.USER_RSP - support.STACK - 8, 0x202)
    allocated_memory = support.observe_allocated_user_memory(machine, pmm,
        expected_stack=stack, expected_code=image[:4096],
        expected_data=image[4096:] + bytes(support.DATA_BYTES - 256))
    contents = [Path(fixture['files'][name]['payload_path']).read_bytes()
                for name in ('/vfs/alpha.bin', '/vfs/beta.bin')]
    resident = (support.host.namespace() + bytes(224 + 4192)
                + support.host.canonical(support.host.imported_model(*contents)) + bytes(128 + 16 + 32))
    support.compare(get('frame_bridge_context', 13712), resident, 'resident VFS and process state before first syscall')
    readonly = 0
    runtime_image = Path(built['executable']['image']['path']).read_bytes()
    for segment in support.elf(runtime_image)['segments']:
        if segment['type'] == 1 and segment['flags'] == 5:
            support.compare(at(segment['physical'], segment['file_bytes']),
                            runtime_image[segment['offset']:segment['offset'] + segment['file_bytes']],
                            'complete immutable runtime and native load bytes')
            readonly += segment['file_bytes']
    expected_message = f'disk-init stop phase=0x{15:016x} status=0x{packed_status:016x}\n'
    message = (output / 'debug.log').read_bytes()
    assert len(message) == 66 and message == expected_message.encode('ascii')
    return dict(status='PASS', delivered_vector=case['vector'], hardware_error=case['error'],
                packed_status=packed_status, exact_debug_message=expected_message, debug_bytes_compared=66,
                raw_fault_record_bytes_compared=256, raw_fault_record_sha256=sha(record),
                saved_gpr_count=15, original_ist_frame_bytes_compared=176,
                original_ist_frame_sha256=sha(frame), expected_fault_rsp=fault_rsp, actual_halt_rsp=cpu['rsp'],
                wrapper_call_rsp=wrapper_call_rsp, wrapper_call_rsp_mod16=wrapper_call_rsp % 16,
                wrapper_saved_r12_compared=True, native_return_address_compared=True,
                halted_callee_saved_registers={name: cpu[name] for name in CALLEE_SAVED},
                unused_low_ist_stack_bytes_compared=8192, untouched_syscall_stack_bytes_compared=262144,
                native_stop_report=stop, hardware_exception=hardware,
                native_descriptor_activation=activation, physical_mapping=mappings,
                native_user_paging=paging,native_loader_alias_retire=retirement, native_cr3_reload=reload, native_pic_mask=pic,
                native_timer=timer, memory_admission=handoff, native_pmm=pmm,
                native_user_memory_claim=pmm['user_memory_claim'], allocated_user_memory=allocated_memory,
                native_user_context=context, native_elf_pages=pages,
                complete_runtime_state_words=expected_state, runtime_state_bytes_compared=256,
                complete_immutable_load_bytes_compared=readonly, disk_user_bytes_compared=24576,
                resident_vfs_and_process_bytes_compared=13712, actual_syscalls=0,
                completed_returns=0, general_fault_recovery_qualified=False,
                faultable_usercopy_qualified=False, nested_exceptions_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    built = support.runtime.verify_runtime(args.runtime_report)
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    assert built['stop_report_owned_by_hia'] and not built['stop_formatting_in_assembly']
    # The assembly call site now enters the HIA coordinator. Its original
    # reporting terminal remains separately bound inside the coordinator.
    stop_binding = built['native_stop_start_binding']
    assert stop_binding == built['native_stop_report_binding']
    assert (built['native_call_binding']['stop_report']['target_symbol']
            == stop_binding['native_export'] == 'native_disk_init_stop_start')
    assert stop_binding['provider_export'] == 'native_disk_init_stop_report'
    assert stop_binding['root_bytes'] == [512, 16]
    assert stop_binding['original_rsp_and_r12_restored'] and stop_binding['call_stack_alignment'] == 16
    assert stop_binding['status_argument_register'] == 'r8' and stop_binding['status_bits'] == 64
    # The existing 176-byte frame and 256-byte recorded layout are preserved
    # by the publisher after a temporary 32-byte control-register prefix.
    publication = built['native_fault_publish_binding']
    assert (built['native_call_binding']['fault_publish']['target_symbol']
            == publication['native_export'] == 'native_disk_init_fault_publish')
    assert publication['root_bytes'] == [208, 256, 512]
    assert publication['original_saved_frame_bytes'] == 176
    assert publication['temporary_control_bytes'] == 32 and publication['before_call_stack_bytes'] == 208
    assert publication['release_before_fatal_status_bytes'] == 32
    assert publication['diagnostic_unchanged_to_original_stop_start']
    assert publication['original_fatal_status_entry_debt_restored']
    assert publication['status_guard'] is False
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-stop-paths-qualification.v1', status='FAIL',
                  output=str(output), runtime_report=identity(args.runtime_report),
                  runtime_image=built['executable']['image'], full_linux_acceptance='HOLD',
                  runtime_qualified=False, bounded_cpl3_fail_stop_qualified=False,
                  one_unchanged_runtime_image=True, runtime_result_oracle=False,
                  external_qmp_observation_and_termination=True, readonly_media=True,
                  general_fault_recovery_qualified=False, faultable_usercopy_qualified=False,
                  signal_delivery_qualified=False, nested_exceptions_qualified=False, results=[])

    def save():
        support.write_json(output / 'report.json', report)

    try:
        sources = {str(path.relative_to(ROOT)): identity(path) for path in runtime_tests.source_paths()}
        assert str(Path(__file__).resolve().relative_to(ROOT)) in sources
        for name, row in sources.items():
            copy = output / 'inputs' / name
            copy.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            copy.write_bytes(raw)
        tools = {name: identity(executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update(python=identity(Path(sys.executable).resolve()), qemu=identity(args.qemu),
                     qemu_binary=identity(args.qemu_binary))
        for name in ('mke2fs', 'debugfs', 'e2fsck'):
            tools[name] = identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256'] == QEMU_SHA256
        commands = []
        version = command(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        assert '10.0.13' in version
        frozen = time.monotonic_ns()
        assert frozen > built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources, tools=tools, commands=commands,
                      all_inputs_frozen_monotonic_ns=frozen,
                      program_generation_after_runtime_and_observer_freeze=True,
                      native_call_binding=built['native_call_binding']['stop_report'],
                      native_stop_report_binding=built['native_stop_report_binding'],
                      native_stop_start_binding=stop_binding,
                      native_fault_publish_binding=publication)
        support.write_json(output / 'runtime-build-reference.json', dict(
            report=report['runtime_report'], image=report['runtime_image'],
            manifest=built['artifact_manifest'], native_sources=len(built['native']['source_inputs']),
            external_native_artifacts_must_accompany_capsule=True))
        save()
        for ordinal, (board, case) in enumerate((board, case) for board in ('pc', 'q35') for case in CASES):
            directory = output / (board + '-' + case['name'])
            directory.mkdir()
            row = dict(board=board, case=case, status='FAIL', runtime_image=built['executable']['image'])
            report['results'].append(row)
            save()
            program = user_program(directory / 'program', frozen, case, ordinal)
            fixture = support.make_disk(directory / 'disk', program, 1024 if board == 'pc' else 4096, frozen)
            before = Path(fixture['image']).read_bytes()
            row.update(program=program, fixture=fixture, disk_before_sha256=sha(before))
            save()
            machine = support.run_machine(directory, board, 64, args.qemu, built, fixture, readonly=True)
            row['machine'] = machine
            save()
            observations = observe(directory, built, fixture, machine)
            support.compare(Path(fixture['image']).read_bytes(), before, 'complete unchanged backing disk')
            row.update(status='PASS', observations=observations, disk_unchanged=True,
                       backing_disk_bytes_compared=len(before), disk_after_sha256=sha(before))
            support.write_json(directory / 'observations.json', observations)
            save()
        runtime_tests.verify_inputs(report)
        assert len(report['results']) == 4 and all(row['status'] == 'PASS' for row in report['results'])
        assert len({row['runtime_image']['sha256'] for row in report['results']}) == 1
        report.update(status='PASS', bounded_cpl3_fail_stop_qualified=True, actual_guest_executions=4,
                      delivered_exceptions=4, native_stop_report_calls=4, exact_debug_bytes_compared=264,
                      actual_syscalls=0, unchanged_native_object_count=len(built['native']['object_paths']),
                      original_runtime_reverified=True, all_sources_tools_runtime_and_disks_reread=True,
                      artifact_manifest=artifact_manifest(output))
        runtime_tests.verify_inputs(report)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in ('status', 'actual_guest_executions',
                     'native_stop_report_calls', 'exact_debug_bytes_compared',
                     'bounded_cpl3_fail_stop_qualified', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

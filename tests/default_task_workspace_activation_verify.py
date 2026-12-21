#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay saved workspace artifacts without compiling or executing a guest."""
import argparse
import json
import shutil
from pathlib import Path
import test_guest_workspace_activation as runner


def check_identity(path, recorded):
    actual = runner.identity(path)
    assert (actual['bytes'], actual['sha256']) == (recorded['bytes'], recorded['sha256']), path


def check_native(directory, source):
    assert (directory / 'source.hepta').read_bytes() == source
    raw = (directory / 'activation.o').read_bytes()
    for index in range(2):
        assert (directory / f'compile-{index}.stdout').read_bytes() == raw
        assert not (directory / f'compile-{index}.stderr').read_bytes()
        assert json.loads((directory / f'compile-{index}.command.json').read_bytes())['returncode'] == 0
    parsed = runner.elf(raw)
    assert not any(row['info'] >> 4 in (1, 2) and not row['section']
                   for name, row in parsed['symbols'].items() if name)
    assert not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9))
    return parsed


def check_binding(directory, native, binding):
    guest, image = directory / 'guest.elf', directory / 'guest32.elf'
    check_identity(guest, binding['guest'])
    check_identity(image, binding['image'])
    parsed, parsed32 = runner.elf(guest.read_bytes()), runner.elf(image.read_bytes())
    text, original = parsed['sections']['.text'], native['sections']['.text']
    assert parsed['bits'] == 64 and parsed32['bits'] == 32
    assert text['flags'] & 7 == original['flags'] & 7 == 6
    assert text['data'] == parsed32['sections']['.text']['data'] == (directory / 'guest32.text').read_bytes()
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    base = symbols['f0'] - native['symbols']['f0']['value'] + original['address']
    offset = base - text['address']
    assert 0 <= offset and offset + original['size'] <= text['size']
    assert text['data'][offset:offset + original['size']] == original['data']
    assert binding['native_complete_text_sha256'] == runner.sha(original['data'])
    assert (binding['native_text_address'], binding['native_text_bytes']) == (base, original['size'])
    assert binding['complete_native_text_identical'] and binding['elf32_elf64_complete_text_equal']
    assert binding['final_text_read_execute_only'] and binding['activation_call_exact_f0']
    at = symbols['activation_call'] - text['address']
    assert 0 <= at and at + 5 <= text['size']
    call = text['data'][at:at + 5]
    assert call[0] == 0xe8 and symbols['activation_return'] == symbols['activation_call'] + 5
    target = symbols['activation_return'] + int.from_bytes(call[1:], 'little', signed=True)
    assert target == symbols['f0'] == binding['activation_call_target']
    assert call.hex() == binding['activation_call_bytes']
    assert binding['symbols'] == {name: symbols[name] for name in binding['symbols']}
    assert symbols['tables'] >= 0x400000 and symbols['resident_end'] <= 0x5de000
    assert symbols['tables'] % 4096 == 0
    assert symbols['before_tables'] == symbols['tables'] + 24576
    assert symbols['candidate_tables'] == symbols['before_tables'] + 24576
    assert symbols['stack_top'] - symbols['stack_bottom'] == 65536


def check_machines(directory, rows, marker, image_path, qemu_path, *, control=False):
    assert [row['machine'] for row in rows] == ['pc', 'q35']
    for row in rows:
        machine = row['machine']
        saved = json.loads((directory / f'{machine}.json').read_bytes())
        assert row == saved and row['control'] is control
        assert row['status'] == ('DETECTED' if control else 'PASS')
        assert row['returncode'] == (35 if control else 33)
        assert row['stdout'].encode() == marker == (directory / f'{machine}.stdout').read_bytes()
        assert row['stderr'].encode() == (directory / f'{machine}.stderr').read_bytes()
        arguments = row['arguments']
        assert arguments and arguments[0] == qemu_path
        assert arguments.count('-kernel') == 1
        assert arguments[arguments.index('-kernel') + 1] == image_path
        for flag, value in (('-machine', machine), ('-cpu', 'qemu64'), ('-smp', '1'),
                            ('-m', '64M'), ('-accel', 'tcg')):
            assert arguments.count(flag) == 1 and arguments[arguments.index(flag) + 1] == value


def verify(evidence, objdump):
    report = json.loads((evidence / 'report.json').read_bytes())
    assert report['schema'] == runner.SCHEMA and report['status'] == 'PASS'
    actual_files = {str(path.relative_to(evidence)) for path in evidence.rglob('*')
                    if path.is_file() and path.name != 'report.json'}
    assert actual_files == set(report['artifacts'])
    for name, recorded in report['artifacts'].items():
        path = evidence / name
        assert path.resolve().is_relative_to(evidence) and not path.is_symlink()
        check_identity(path, recorded)
    for name, recorded in report['source_inputs'].items():
        check_identity(evidence / 'sources' / name, recorded)
        check_identity(runner.ROOT / name, recorded)
    source = (evidence / 'sources/src/default_task_workspace_activation.hepta').read_bytes()
    native = check_native(evidence / 'native', source)
    check_identity(evidence / 'native/activation.o', report['native_object'])
    check_identity(objdump, report['tools']['objdump'])
    replayed_stack = runner.stack_bound(native, str(objdump), source)
    for key in ('bytes', 'sha256'):
        assert replayed_stack['original_analyzer'][key] == report['stack']['original_analyzer'][key]
    replayed_stack['original_analyzer'] = report['stack']['original_analyzer']
    assert replayed_stack == report['stack']
    original_output = Path(report['native_object']['path']).parent.parent
    qemu_path = report['tools']['qemu-system-x86_64']['path']
    assert qemu_path == report['qualified_qemu_runtime']['inputs']['wrapper']['path']
    assert len(report['cases']) == len(runner.CASES)
    for row, (number, name, expected) in zip(report['cases'], runner.CASES):
        assert (row['number'], row['name'], row['expected_status']) == (number, name, expected)
        directory = evidence / 'guests' / name
        image_path = str(original_output / 'guests' / name / 'guest32.elf')
        assert row['binding']['image']['path'] == image_path
        check_binding(directory, native, row['binding'])
        marker = b'WA:REFUSE\n' if expected else b'WA:FAULT\n' if 12 <= number <= 15 else b'WA:PASS\n'
        check_machines(directory, row['machines'], marker, image_path, qemu_path)
    controls = runner.controls(source)
    assert len(report['controls']) == len(controls) == 2
    for row, (name, changed, number, expected) in zip(report['controls'], controls):
        assert row['name'] == name and row['source_sha256'] == runner.sha(changed)
        directory = evidence / 'controls' / name
        image_path = str(original_output / 'controls' / name / 'guest/guest32.elf')
        assert row['binding']['image']['path'] == image_path
        changed_native = check_native(directory / 'native', changed)
        assert changed_native['sections']['.text']['data'] != native['sections']['.text']['data']
        check_identity(directory / 'native/activation.o', row['native_object'])
        check_binding(directory / 'guest', changed_native, row['binding'])
        check_machines(directory / 'guest', row['machines'], b'WA:FAIL\n',
                       image_path, qemu_path, control=True)
    assert report['production_guest_boots'] == 2 * len(runner.CASES) == 52
    assert report['control_guest_boots'] == 4 and report['completed_production_terminal_calls'] == 54
    assert report['successful_mapping_guests'] == 14 and report['exact_hardware_fault_guests'] == 8
    assert report['refused_production_calls'] == 40 and report['native_compiler_invocations'] == 6
    assert report['physical_workspace_bytes_per_success'] == 1048576
    assert report['isolated_terminal_guest_qualified'] and report['full_linux_acceptance'] == 'HOLD'
    for name in ('runtime_qualified', 'default_runtime_changed', 'ordinary_producer_integration_qualified',
                 'physical_ram_ownership_qualified', 'exclusive_task_lease_qualified',
                 'allocation_zero_retain_qualified', 'smp_qualified',
                 'cas_interference_recovery_executed', 'poisoned_rollback_executed'):
        assert report[name] is False, name
    qualified = report['qualified_qemu_runtime']
    assert qualified['full_manifest_checked_by_exact_qualified_wrapper_on_every_execution'] is True
    manifest = evidence / 'qualified-qemu-manifest.json'
    check_identity(manifest, qualified['inputs']['manifest'])
    assert qualified['inputs']['binary']['sha256'] == runner.qualified_qemu.QEMU_SHA256
    assert qualified['inputs']['wrapper']['sha256'] == runner.sha(runner.qualified_qemu.WRAPPER.encode())
    return dict(schema='heptakernel.workspace-activation-saved-replay.v1', status='PASS',
                report=runner.identity(evidence / 'report.json'), artifacts=len(actual_files),
                production_guest_records=52, control_guest_records=4, new_guest_executions=0,
                guest_command_executable_and_image_bound=True,
                complete_native_stack_reproved=True, current_source_inputs_identical=True,
                verifier=runner.identity(Path(__file__)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--objdump', type=Path, default=Path(shutil.which('objdump') or 'objdump'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert not args.output.exists()
    assert not args.output.resolve().is_relative_to(args.evidence.resolve())
    result = verify(args.evidence.resolve(), args.objdump.resolve())
    runner.save(args.output, result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

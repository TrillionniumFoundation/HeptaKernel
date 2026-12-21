#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the separate import-start image through the original disk-init cases.

The original stimulus, QMP control and byte observers remain unchanged. This
consumer additionally checks the copied request and its enclosing padding.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start guest qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_import_start_runtime as runtime
import test_disk_init_runtime as original
import disk_init_runtime_support as support
import ext2_fixture_support as fixtures
import test_x86_virtio_blk_legacy as machine_tools

SCHEMA = 'heptakernel.disk-init-import-start-qualification.v1'
sha, identity, write_json = support.sha, support.identity, support.write_json
ORIGINAL_OBSERVER_ADDITIONS = (
    'tests/disk_init_anon_observer.py',
    'tests/disk_init_pic_observer.py',
    'tests/disk_init_pmm_observer.py',
    'tests/ext2_vfs_bridge_guest_support.py',
    'tests/ext2_vfs_disk_exec_guest_support.py',
    'tests/ext2_vfs_fixture_support.py',
    'tests/ext2_vfs_host_support.py',
    'tests/ext2_vfs_syscall_guest_support.py',
    'tests/fixtures/x86_ext2_vfs_bridge.S',
    'tests/test_disk_boot_memory.py',
    'tests/test_disk_init_pmm_reference.py',
    'tests/test_disk_init_runtime.py',
    'tests/test_disk_init_user_memory_claim_reference.py',
    'tests/usercopy_syscall_support.py',
)


def cases():
    result = []
    for board in ('pc', 'q35'):
        for variant, block_size in (('a', 1024), ('b', 4096)):
            result.append(dict(name=board + '-' + variant, board=board, variant=variant,
                block_size=block_size, kind='positive', ram_mib=64,
                module_bytes=1024 if variant == 'b' else 0))
        for kind in ('missing-second', 'bad-elf', 'bad-layout'):
            result.append(dict(name=board + '-' + kind, board=board, variant='a',
                block_size=1024, kind=kind, ram_mib=64))
    result.extend([
        dict(name='pc-low-ram', board='pc', variant='a', block_size=1024,
             kind='low-ram', ram_mib=8),
        dict(name='q35-module-overlap', board='q35', variant='a', block_size=1024,
             kind='module-overlap', ram_mib=64, module_bytes=2 * 1024 * 1024),
    ])
    assert len(result) == len({row['name'] for row in result}) == 12
    return result


def own_source_paths():
    return {Path(__file__).resolve(), Path(original.__file__).resolve(),
            Path(support.__file__).resolve(), Path(fixtures.__file__).resolve(),
            Path(machine_tools.__file__).resolve(), support.disk.USER_PROGRAM_TEMPLATE,
            *(ROOT / name for name in ORIGINAL_OBSERVER_ADDITIONS),
            *runtime.native.component.python_closure([Path(__file__)])}


def source_inputs(built):
    result = dict(built['source_inputs'])
    for path in own_source_paths():
        name = str(path.relative_to(ROOT)); row = identity(path)
        if name in result:
            assert result[name] == row
        result[name] = row
    return dict(sorted(result.items()))


def observe_import_request(built, machine):
    """Compare actual guest memory with the fully bound initial load image."""
    linked = built['native_import_start_binding']
    assert linked['status'] == 'BOUND' and linked['native_inventory_receipt_consumed'] is True
    symbols = built['physical_binding']['symbols']
    raw = Path(built['executable']['image']['path']).read_bytes()
    assert identity(built['executable']['image']['path']) == built['executable']['image']
    parsed = runtime.importing.image_reader.elf(raw)
    dump = machine['dumps']['kernel-memory']
    assert identity(dump['file']['path']) == dump['file']
    memory = Path(dump['file']['path']).read_bytes()
    assert dump['address'] == symbols['__kernel_start']
    assert dump['bytes'] == len(memory) == symbols['__kernel_end'] - dump['address']

    def at(address, size):
        offset = address - dump['address']
        assert 0 <= offset and offset + size <= len(memory)
        return memory[offset:offset + size]

    canonical, copied, end, system = (symbols[name] for name in
        ('import_request', 'import_start_request', 'import_start_control_end', 'system_context'))
    assert copied == symbols['exec_fetch_context'] + 512 and end == copied + 107
    expected = runtime.importing.loaded_bytes(parsed, raw, canonical, 107, 5)
    initial_copy = runtime.importing.loaded_bytes(parsed, raw, copied, 107, 6)
    assert expected == initial_copy
    support.compare(at(canonical, 107), expected, 'complete canonical import request')
    support.compare(at(copied, 107), expected, 'complete logical-readonly import request copy')
    assert 0 < system - end < 4096
    padding = runtime.importing.loaded_bytes(parsed, raw, end, system - end, 6)
    assert padding == bytes(len(padding))
    support.compare(at(end, len(padding)), padding, 'complete padding beyond import-start authority')
    return dict(status='PASS', canonical_request_bytes_compared=107,
        copied_request_bytes_compared=107, canonical_request_sha256=sha(expected),
        copied_request_sha256=sha(at(copied, 107)), outside_control_padding_bytes_compared=len(padding),
        outside_control_padding_sha256=sha(padding), control_bytes=619,
        existing_runtime512_checked_by_original_observer=True,
        copied_request_readonly_is_logical_borrow=True, copied_request_hardware_readonly=False,
        actual_memory_observed=True, internal_native_call_trace_claimed=False)


def verify_inputs(report, built=None):
    assert report['schema'] == SCHEMA
    assert identity(report['runtime_report']['path']) == report['runtime_report']
    built = runtime.verify_runtime(report['runtime_report']['path']) if built is None else built
    assert report['runtime_image'] == built['executable']['image']
    assert report['source_inputs'] == source_inputs(built)
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        frozen = Path(report['output']) / 'inputs' / name
        assert (len(frozen.read_bytes()), sha(frozen.read_bytes())) == (row['bytes'], row['sha256'])
    for row in report['tools'].values():
        assert identity(row['path']) == row
    assert report['tools']['qemu_binary']['sha256'] == machine_tools.QEMU_SHA256
    assert report['default_runtime_selected'] is False
    assert report['full_linux_acceptance'] == 'HOLD'
    return built


def check_manifest(report):
    row = report['artifact_manifest']; path = Path(row['path'])
    assert path == Path(report['output']) / 'artifact-manifest.json'
    raw = path.read_bytes(); assert sha(raw) == row['sha256']
    files = json.loads(raw); assert len(files) == row['files'] and row['all_artifacts_reread'] is True
    present = set()
    for item in Path(report['output']).rglob('*'):
        assert not item.is_symlink()
        if item.is_file() and item.name not in ('report.json', 'artifact-manifest.json'):
            present.add(str(item.relative_to(report['output'])))
    assert present == set(files)
    for name, expected in files.items():
        value = (Path(report['output']) / name).read_bytes()
        assert expected == dict(bytes=len(value), sha256=sha(value))


def verify_case_machine(case, result, report, built):
    machine = result['machine']
    assert result['status'] == 'PASS' and result['case'] == case
    assert result['runtime_image'] == machine['image'] == built['executable']['image']
    assert machine['readonly_media'] is report['readonly_media']
    assert machine['returncode'] == 0 and 'error' not in machine
    assert report['all_inputs_frozen_monotonic_ns'] < result['program']['created_monotonic_ns'] < machine['started_monotonic_ns']
    assert machine['started_monotonic_ns'] < machine['stopped_monotonic_ns'] <= machine['finished_monotonic_ns']
    argv = machine['command']; assert argv[0] == report['tools']['qemu']['path']
    assert argv[argv.index('-kernel') + 1] == built['executable']['image']['path']
    assert argv[argv.index('-machine') + 1] == case['board']
    assert argv[argv.index('-m') + 1] == str(case['ram_mib']) + 'M'
    media = [json.loads(argv[index + 1]) for index, value in enumerate(argv) if value == '-blockdev']
    assert len(media) == 2 and [row['driver'] for row in media] == ['file', 'raw']
    assert media[0]['filename'] == result['fixture']['image']
    assert all(row['read-only'] is report['readonly_media'] and row['auto-read-only'] is False for row in media)
    assert not any('isa-debug-exit' in value for value in argv)
    cpu = machine['cpu_registers_snapshot']
    assert identity(cpu['path']) == cpu
    assert support.cpu_registers(Path(cpu['path']).read_bytes().decode('utf-8')) == machine['cpu']
    assert result['disk_unchanged'] is True and result['external_qmp_quit'] is True
    assert result['guest_exit_service_used'] is False
    raw = Path(result['fixture']['image']).read_bytes()
    assert sha(raw) == result['disk_before_sha256'] == result['disk_after_sha256']
    assert len(raw) == result['backing_disk_bytes_compared']


def verify_saved(path, output):
    path, output = Path(path).resolve(), Path(output).resolve()
    assert not output.is_relative_to(path.parent), 'saved replay must not alter retained campaign evidence'
    receipt = identity(path); report = json.loads(path.read_bytes())
    assert path.parent == Path(report['output']).resolve()
    assert report['status'] == 'PASS' and report['runtime_qualified'] is True
    assert report['development_filtered'] is False
    built = verify_inputs(report); check_manifest(report)
    assert len(report['results']) == report['boots'] == 12
    assert report['all_sources_tools_runtime_and_disks_reread'] is True
    output.mkdir(parents=True, exist_ok=False)
    checked = []
    for case, result in zip(cases(), report['results'], strict=True):
        original_output = Path(report['output']) / case['name']
        assert json.loads((original_output / 'report.json').read_bytes()) == result
        assert json.loads((original_output / 'machine.json').read_bytes()) == result['machine']
        verify_case_machine(case, result, report, built)
        replay = output / case['name']; replay.mkdir()
        module = None if result['module'] is None else Path(result['module']['path'])
        if result['module'] is not None:
            assert identity(module) == result['module']
        observed = support.observe(replay, built, result['fixture'], result['machine'], case['kind'], module)
        assert observed == result['observations']
        imported = observe_import_request(built, result['machine'])
        assert imported == result['import_start_observations']
        checked.append(dict(name=case['name'], status='PASS', actual_syscalls=observed['actual_syscalls'],
            completed_returns=observed['completed_returns'], successful_programs=int(case['kind'] == 'positive'),
            native_layout_refusals=int(observed['native_fixed_layout_refused']),
            copied_request_bytes_compared=imported['copied_request_bytes_compared'],
            outside_control_padding_bytes_compared=imported['outside_control_padding_bytes_compared']))
    assert report['actual_syscalls'] == sum(row['actual_syscalls'] for row in checked)
    assert report['completed_returns'] == sum(row['completed_returns'] for row in checked)
    for name in ('successful_programs', 'native_layout_refusals', 'copied_request_bytes_compared',
                 'outside_control_padding_bytes_compared'):
        assert report[name] == sum(row[name] for row in checked), name
    verify_inputs(report); check_manifest(report); assert identity(path) == receipt
    result = dict(schema='heptakernel.disk-init-import-start-saved-qualification.v1', status='PASS',
        source_report=receipt, runtime_image=report['runtime_image'], checked_cases=checked,
        retained_guest_boots=12, additional_guest_executions=0, additional_native_executions=0,
        default_runtime_selected=False, full_linux_acceptance='HOLD')
    write_json(output / 'report.json', result)
    return result


def run(args):
    built = runtime.verify_runtime(args.runtime_report)
    assert built['status'] == 'BUILT' and built['native_linked_object_count'] == 102
    output = args.output; output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        runtime_report=identity(args.runtime_report), runtime_image=built['executable']['image'],
        runtime_qualified=False, default_runtime_selected=False, full_linux_acceptance='HOLD',
        readonly_media=args.readonly_media, development_filtered=False, results=[],
        independent_single_process_target=True, one_runtime_image_for_all_cases=True,
        original_stimulus_and_observer_reused=True, runtime_result_oracle=False,
        syscall_call_limit=False, external_qmp_observation_and_termination=True,
        qualification_scope='import-start fixed single-process disk-init campaign')

    def save():
        write_json(output / 'report.json', report)

    try:
        sources = source_inputs(built)
        for name, row in sources.items():
            value = (ROOT / name).read_bytes(); assert sha(value) == row['sha256']
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(value)
        tools = {name: identity(machine_tools.executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update(python=identity(Path(sys.executable).resolve()),
                     qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        for name in ('mke2fs', 'debugfs', 'e2fsck'):
            tools[name] = identity(fixtures.executable(name))
        assert tools['qemu_binary']['sha256'] == machine_tools.QEMU_SHA256
        commands = []
        version = machine_tools.command(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        assert '10.0.13' in version
        frozen = time.monotonic_ns(); assert frozen > built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources, tools=tools, commands=commands,
            all_inputs_frozen_monotonic_ns=frozen,
            program_generation_after_runtime_and_observer_freeze=True)
        save(); verify_inputs(report, built)
        for case in cases():
            destination = output / case['name']
            result = None
            try:
                result = original.run_case(destination, case, args, built, frozen)
                result['import_start_observations'] = observe_import_request(built, result['machine'])
                verify_case_machine(case, result, report, built)
            except BaseException as error:
                if result is None and (destination / 'report.json').is_file():
                    result = json.loads((destination / 'report.json').read_bytes())
                if result is not None:
                    result.update(status='FAIL', error=repr(error))
                raise
            finally:
                if result is not None:
                    write_json(destination / 'report.json', result)
                    report['results'].append(result); save()
        assert len(report['results']) == 12
        assert len({row['runtime_image']['sha256'] for row in report['results']}) == 1
        verify_inputs(report)
        report.update(status='PASS', runtime_qualified=True, boots=len(report['results']),
            actual_syscalls=sum(row['observations']['actual_syscalls'] for row in report['results']),
            completed_returns=sum(row['observations']['completed_returns'] for row in report['results']),
            successful_programs=sum(row['case']['kind'] == 'positive' for row in report['results']),
            native_layout_refusals=sum(row['observations']['native_fixed_layout_refused'] for row in report['results']),
            copied_request_bytes_compared=sum(row['import_start_observations']['copied_request_bytes_compared']
                                             for row in report['results']),
            outside_control_padding_bytes_compared=sum(row['import_start_observations']['outside_control_padding_bytes_compared']
                                                       for row in report['results']),
            all_sources_tools_runtime_and_disks_reread=True,
            artifact_manifest=machine_tools.artifact_manifest(output))
        verify_inputs(report); check_manifest(report)
    except BaseException as error:
        report.update(status='FAIL', runtime_qualified=False, error=repr(error))
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=name == 'output')
    parser.add_argument('--readonly-media', action='store_true')
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    if args.verify_only:
        report = verify_saved(args.verify_only, args.output)
        print(json.dumps(dict(status=report['status'], retained_guest_boots=report['retained_guest_boots'],
                              additional_guest_executions=0, report=str(args.output / 'report.json'))))
        return
    if any(getattr(args, name) is None for name in ('runtime_report', 'qemu', 'qemu_binary')):
        parser.error('a fresh campaign requires --runtime-report, --qemu and --qemu-binary')
    report = run(args)
    print(json.dumps(dict(status=report['status'], runtime_qualified=report['runtime_qualified'],
        default_runtime_selected=False, boots=report['boots'], actual_syscalls=report['actual_syscalls'],
        completed_returns=report['completed_returns'], report=str(args.output / 'report.json'))))


if __name__ == '__main__':
    main()

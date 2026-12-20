#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the explicit runtime101 image with unchanged normal guest observers.

The fixed campaign contains four positive disk boots, six normal process exits
and four timer boots. The broader runtime/refusal matrix remains a separate
obligation. Only the original verified runtime image is ever booted.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start guest qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_import_start_runtime as runtime
import disk_init_import_start_layout as layout
import disk_init_runtime_support as support
import test_disk_init_runtime as normal
import test_disk_init_process as process
import test_disk_init_timer as timer
import test_disk_init_import_start_runtime_metadata as metadata
import test_disk_init_import_start_transport as transport
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

SCHEMA = 'heptakernel.disk-init-import-start-normal-guest-qualification.v1'
PINNED_OBSERVERS = {
    'tests/test_disk_init_runtime.py': '39f74f8744bc22ebf74e8df6d53174cbe4126dddce29714971fad45a032e6f22',
    'tests/disk_init_runtime_support.py': 'e1fb46df3351dfe12d918cbeaefb7691042ecb307ba5428b3bceb97d58c4806c',
    'tests/test_disk_init_process.py': '2912447c3a35104047a3ff330d2859958bd6a7c01078fdb240ca7a3c762ddd45',
    'tests/test_disk_init_timer.py': 'e4b016940ed1dab6e357b311fd4f66a2dd1c53b1cd7e687ea7d09788762f2584',
}
sha, identity, write_json = support.sha, support.identity, support.write_json


def cases():
    rows = []
    for board in ('pc', 'q35'):
        for variant, block_size in (('a', 1024), ('b', 4096)):
            rows.append(dict(name='normal-' + board + '-' + variant, cohort='normal',
                board=board, variant=variant, block_size=block_size, kind='positive',
                ram_mib=64, module_bytes=1024 if variant == 'b' else 0))
        for number, status in ((60, 0), (60, 257), (231, -1)):
            rows.append(dict(name=f'process-{board}-{number}-{status}', cohort='process',
                board=board, number=number, exit_status=status))
        for variant, block_size in (('a', 1024), ('b', 4096)):
            rows.append(dict(name='timer-' + board + '-' + variant, cohort='timer',
                board=board, variant=variant, block_size=block_size))
    return rows


def source_paths():
    """Freeze every prerequisite input, including the native transport harness."""
    paths = set(runtime.source_paths()) | set(normal.source_paths())
    paths |= set(transport.source_paths())
    paths |= runtime.native.component.python_closure([Path(__file__).resolve()])
    paths |= {ROOT / 'tools/disk_init_import_start_runtime.mk',
        ROOT / '.github/workflows/native-disk-init-import-start-normal.yml',
        ROOT / 'docs/native-disk-init-import-start-normal.md'}
    return sorted(paths)


def source_contract():
    observed = {}
    for name, digest in PINNED_OBSERVERS.items():
        row = identity(ROOT / name)
        assert row['sha256'] == digest, ('retained guest observer changed', name)
        observed[name] = row
    assert support.runtime is runtime.retained
    assert normal.support is process.support is timer.support is support
    assert normal.run_case.__module__ == 'test_disk_init_runtime'
    assert process.observe.__module__ == 'test_disk_init_process'
    assert timer.run_case.__module__ == 'test_disk_init_timer'
    planned = cases()
    assert len(planned) == len({row['name'] for row in planned}) == 14
    assert Counter(row['cohort'] for row in planned) == dict(normal=4, process=6, timer=4)
    assert Counter(row['board'] for row in planned) == dict(pc=7, q35=7)
    return dict(schema='heptakernel.import-start-normal-guest-source.v1',
        original_observers=observed, case_plan=planned, guest_boots=14,
        original_verifier_and_observers_unmodified=True,
        runtime_verifier_reassigned=False, previous_runtime_cli_unchanged=True,
        full_runtime_matrix_qualified=False, runtime_qualified=False)


def admit_runtime(report):
    built = runtime.verify_runtime(report)
    assert built['schema'] == 'heptakernel.disk-init-import-start-runtime-build.v1'
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    assert built['native_linked_object_count'] == built['native']['linked_object_count'] == 101
    assert len(built['native_call_binding']) == built['production_assembly_call_sites'] == 33
    assert built['import_coordination_owned_by_hia'] is True
    assert built['assembly_direct_import_provider_calls'] == 0
    assert built['native']['import_start_report'] == identity(built['native']['import_start_report']['path'])
    return built


def observe_request(built, machine):
    """Compare both actual 107-byte request copies in the stopped guest RAM."""
    symbols = built['physical_binding']['symbols']
    row = machine['dumps']['kernel-memory']
    raw = Path(row['file']['path']).read_bytes()
    assert row['file'] == identity(row['file']['path'])
    start = symbols['__kernel_start']
    assert row['address'] == start and row['bytes'] == len(raw)
    assert len(raw) == symbols['__kernel_end'] - start
    control = symbols['import_start_control']
    copied = symbols['import_start_request_copy']
    assert control == symbols['runtime_state'] == symbols['exec_fetch_context']
    assert copied == symbols['exec_fetch_context_end'] == control + 512
    assert symbols['import_start_control_end'] == symbols['import_start_request_copy_end'] == copied + 107
    assert symbols['import_request_end'] == symbols['import_request'] + 107
    records = {}
    for name in ('import_start_request_copy', 'import_request'):
        first = symbols[name] - start
        assert 0 <= first and first + 107 <= len(raw)
        observed = raw[first:first + 107]
        support.compare(observed, layout.REQUEST, 'complete guest ' + name)
        records[name] = dict(address=symbols[name], bytes=107, sha256=sha(observed))
    return dict(status='PASS', complete_request_bytes_compared=214,
        explicit_writable_authority_bytes=107, records=records,
        private_runtime_bytes_owned_by_original_observers=True,
        internal_coordinator_entries_directly_traced=False)


def run_process_case(output, case, args, built, frozen):
    output.mkdir()
    row = dict(name=case['name'], status='FAIL', runtime_image=built['executable']['image'])
    try:
        variant = 'a' if case['number'] == 60 else 'b'
        user = support.user_program(output / 'program', frozen, variant,
            plan=process.process_plan(case['number'], case['exit_status']), observe_fstat=True)
        fixture = support.make_disk(output / 'disk', user, 1024 if variant == 'a' else 4096, frozen)
        initial = Path(fixture['image']).read_bytes()
        row.update(program=user, fixture=fixture)
        machine = support.run_machine(output, case['board'], 64, args.qemu, built, fixture)
        row['machine'] = machine
        observations = process.observe(output, built, fixture, machine)
        assert Path(fixture['image']).read_bytes() == initial
        row.update(status='PASS', observations=observations, disk_unchanged=True)
    except BaseException as error:
        row['error'] = repr(error)
        raise
    finally:
        write_json(output / 'report.json', row)
    return row


def verify_inputs(report):
    built = admit_runtime(report['runtime_report']['path'])
    assert report['runtime_report'] == identity(report['runtime_report']['path'])
    assert report['runtime_image'] == built['executable']['image']
    assert report['source_contract'] == source_contract()
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in report['source_inputs'].items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        assert identity(ROOT / name) == row
        saved = Path(report['output']) / 'inputs' / name
        assert sha(saved.read_bytes()) == row['sha256']
    for row in report['tools'].values():
        assert identity(row['path']) == row
    for name, row in report['prerequisite_reports'].items():
        assert identity(row['path']) == row, name
    return built


def run(args):
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        runtime_report=identity(args.runtime_report), runtime_qualified=False,
        normal_guest_campaign_qualified=False, full_runtime_matrix_qualified=False,
        full_linux_acceptance='HOLD', all_guest_programs_normal=True,
        changed_runtime_image_executions=0, default_runtime_unchanged=True,
        prerequisite_reports={}, results=[])
    save = lambda: write_json(output / 'report.json', report)
    try:
        built = admit_runtime(args.runtime_report)
        report.update(runtime_image=built['executable']['image'], source_contract=source_contract(),
            native_objects=101, assembly_call_sites=33, case_plan=cases())
        sources = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        tools = {name: identity(executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update(python=identity(Path(sys.executable).resolve()), qemu=identity(args.qemu),
            qemu_binary=identity(args.qemu_binary))
        for name in ('mke2fs', 'debugfs', 'e2fsck'):
            tools[name] = identity(normal.base_fixture.executable(name))
        assert tools['qemu_binary']['sha256'] == QEMU_SHA256
        commands = []
        assert '10.0.13' in command(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        report.update(source_inputs=sources, tools=tools, commands=commands)
        save()

        # These original controls are mandatory. Their changed ELF copies are
        # only parsed on the host; guest launches always use the built image.
        metadata_result = metadata.run(args.runtime_report, output / 'metadata')
        assert metadata_result['status'] == 'PASS' and metadata_result['rejected_controls'] == 56
        assert metadata_result['guest_executions'] == metadata_result['changed_image_executions'] == 0
        report['prerequisite_reports']['metadata'] = identity(output / 'metadata/report.json')
        save()
        transport_result = transport.run(Path(built['native']['import_start_report']['path']), output / 'transport')
        assert transport_result['status'] == 'PASS'
        assert transport_result['old_runtime_projection_attempts'] == 576
        assert transport_result['native_coordinator_entries'] == 128
        assert transport_result['compiled_control_calls'] == 9 and transport_result['guest_executions'] == 0
        replay = transport.verify_saved(output / 'transport/report.json')
        assert replay['status'] == 'PASS' and replay['new_native_entries'] == replay['guest_executions'] == 0
        report['prerequisite_reports']['transport'] = identity(output / 'transport/report.json')
        report['transport_saved_replay'] = replay
        save()
        verify_inputs(report)
        frozen = time.monotonic_ns()
        assert frozen > built['image_frozen_monotonic_ns']
        report['all_inputs_frozen_monotonic_ns'] = frozen
        save()

        for case in cases():
            directory = output / case['name']
            cohort = case['cohort']
            if cohort == 'normal':
                row = normal.run_case(directory, case, args, built, frozen)
                machines = [row['machine']]
                syscalls, returns = (row['observations'][key] for key in ('actual_syscalls', 'completed_returns'))
            elif cohort == 'process':
                row = run_process_case(directory, case, args, built, frozen)
                machines = [row['machine']]
                syscalls, returns = (row['observations'][key] for key in ('actual_syscalls', 'completed_returns'))
            else:
                assert cohort == 'timer'
                row = timer.run_case(directory, case['board'], case['variant'], case['block_size'], args, built, frozen)
                machines = row['machine']['snapshots']
                assert len(machines) == 2 and len(row['observer_controls']) == 8
                syscalls, returns = row['actual_syscalls'], row['completed_returns']
            assert row['status'] == 'PASS' and row['runtime_image'] == report['runtime_image']
            request_observations = [observe_request(built, machine) for machine in machines]
            receipt = dict(case=case, status='PASS', original_report=identity(directory / 'report.json'),
                request_observations=request_observations, runtime_image=report['runtime_image'],
                actual_syscalls=syscalls, completed_returns=returns)
            write_json(directory / 'runtime101-case.json', receipt)
            report['results'].append(receipt)
            save()

        verify_inputs(report)
        assert [row['case'] for row in report['results']] == cases()
        assert len({row['runtime_image']['sha256'] for row in report['results']}) == 1
        syscalls = sum(row['actual_syscalls'] for row in report['results'])
        returns = sum(row['completed_returns'] for row in report['results'])
        assert syscalls - returns == 6
        assert sum(len(row['request_observations']) for row in report['results']) == 18
        report.update(status='PASS', normal_guest_campaign_qualified=True, boots=14,
            actual_syscalls=syscalls, completed_returns=returns, normal_process_exits=6,
            normal_disk_boots=4, timer_boots=4, request_observations=18,
            complete_request_bytes_compared=18 * 214, metadata_rejected_controls=56,
            transport_attempts=576, transport_native_entries=128, transport_control_calls=9,
            all_sources_tools_runtime_and_disks_reread=True, artifact_manifest=artifact_manifest(output))
        verify_inputs(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    args.readonly_media = False
    report = run(args)
    print(json.dumps({name: report[name] for name in ('status', 'boots', 'actual_syscalls',
        'completed_returns', 'normal_guest_campaign_qualified', 'runtime_qualified',
        'full_runtime_matrix_qualified', 'changed_runtime_image_executions')}))


if __name__ == '__main__':
    main()

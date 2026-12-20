#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the explicit runtime102 image with unchanged normal guest observers.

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
    raise SystemExit('Timer-activate guest qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_timer_activate_runtime as runtime
import disk_init_import_start_layout as layout
import disk_init_runtime_support as support
import test_disk_init_runtime as normal
import test_disk_init_process as process
import test_disk_init_timer as timer
import test_disk_init_timer_activate_runtime_metadata as metadata
import test_disk_init_import_start_guest as retained_guest
import test_disk_init_timer_activate as timer_component
import test_disk_init_import_start_transport as transport
import check_disk_init_timer_activate_guest_source as retained_guest_source
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

SCHEMA = 'heptakernel.disk-init-timer-activate-normal-guest-qualification.v1'
PINNED_OBSERVERS = {
    'tests/test_disk_init_runtime.py': '39f74f8744bc22ebf74e8df6d53174cbe4126dddce29714971fad45a032e6f22',
    'tests/disk_init_runtime_support.py': 'e1fb46df3351dfe12d918cbeaefb7691042ecb307ba5428b3bceb97d58c4806c',
    'tests/test_disk_init_process.py': '2912447c3a35104047a3ff330d2859958bd6a7c01078fdb240ca7a3c762ddd45',
    'tests/test_disk_init_timer.py': 'e4b016940ed1dab6e357b311fd4f66a2dd1c53b1cd7e687ea7d09788762f2584',
}
sha, identity, write_json = support.sha, support.identity, support.write_json


cases = retained_guest.cases


def source_paths():
    """Freeze complete declared prerequisite closures and the current campaign."""
    # The pinned101 closure already includes normal and complete transport inputs.
    paths = set(retained_guest.source_paths()) | set(runtime.source_paths())
    paths |= set(timer_component.source_paths())
    paths |= runtime.native.base.component.python_closure([Path(__file__).resolve()])
    paths |= {ROOT / 'tools/disk_init_timer_activate_runtime.mk',
        ROOT / 'docs/native-disk-init-timer-activate-image.md'}
    return sorted(paths)


def source_contract():
    original = retained_guest.source_contract()
    retained_projection = retained_guest_source.check(ROOT)
    for name, digest in PINNED_OBSERVERS.items():
        assert identity(ROOT / name)['sha256'] == digest
    assert identity(Path(timer_component.__file__))['sha256'] == '9df20ae8f3695b047921caf1ac6154680ed28431116f49ecbdf34a5dcff10baa'
    assert identity(Path(transport.__file__))['sha256'] == 'dba7bbbe84169dfc251241acf09df212e5d676cc3ae967943a3ce31bd0035dbb'
    assert support.runtime is runtime.retained.retained
    assert normal.support is process.support is timer.support is support
    assert cases is retained_guest.cases and observe_request is retained_guest.observe_request
    assert run_process_case is retained_guest.run_process_case
    assert len(cases()) == 14
    assert Counter(row['cohort'] for row in cases()) == dict(normal=4, process=6, timer=4)
    return dict(schema='heptakernel.timer-activate-normal-guest-source.v1',
        original_campaign=original, retained_guest=identity(Path(retained_guest.__file__)),
        retained_guest_source_projection=retained_projection,
        original_case_plan_and_observers_reused=True, runtime_verifier_reassigned=False,
        current_image_verifier=identity(Path(runtime.__file__)),
        timer_behavior_observer=identity(Path(timer_component.__file__)),
        timer_observation_bytes=16, complete_guest_request_bytes=214,
        all_original_transport_controls_required=True, original_metadata_controls=56,
        additional_timer_metadata_controls=48, original_timer_component_cases=858,
        original_timer_component_compiled_controls=24, actual_privileged_host_terminal_calls=0,
        guest_boots=14, full_runtime_matrix_qualified=False, runtime_qualified=False)


def admit_runtime(report):
    built = runtime.verify_runtime(report)
    assert built['schema'] == 'heptakernel.disk-init-timer-activate-runtime-build.v1'
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    assert built['native_linked_object_count'] == built['native']['linked_object_count'] == 102
    assert len(built['native_call_binding']) == built['production_assembly_call_sites'] == 31
    assert built['import_coordination_owned_by_hia'] is True
    assert built['assembly_direct_import_provider_calls'] == 0
    runtime.verify_timer_activation(built)
    assert built['timer_activation_owned_by_hia'] is True
    assert built['native']['import_start_report'] == identity(built['native']['import_start_report']['path'])
    return built


observe_request = retained_guest.observe_request


run_process_case = retained_guest.run_process_case


def observe_timer(built, machine):
    """Read the exact admitted16-byte observation from each stopped guest image."""
    symbols = built['physical_binding']['symbols']
    row = machine['dumps']['kernel-memory']
    raw = Path(row['file']['path']).read_bytes()
    assert row['file'] == identity(row['file']['path'])
    first, last = symbols['__kernel_start'], symbols['__kernel_end']
    assert row['address'] == first and row['bytes'] == len(raw) == last - first
    address = symbols['timer_start_state']
    assert symbols['irq_state'] + 256 == address and symbols['pmm_init_state'] == address + 16
    assert address % 8 == 0
    at = address - first
    assert 0 <= at and at + 16 <= len(raw)
    observed = raw[at:at + 16]
    support.compare(observed, support.words(1, 0), 'complete16-byte HIA timer activation observation')
    return dict(status='PASS', address=address, bytes=16, sha256=sha(observed),
        full_u64_counter=1, full_u64_status=0, complete_root_compared=True,
        actual_internal_terminal_calls_directly_traced=False)


def qualify_timer_component(output, built, commands):
    """Run the original controlled-import functional gate; real terminal never runs on host."""
    native_report = Path(built['native']['timer_activate_report']['path'])
    destination = output / 'timer-component'
    command(output, 'timer-component-functional', [sys.executable, '-I', '-S', '-B',
        ROOT / 'tests/test_disk_init_timer_activate.py', '--native-report', native_report,
        '--output', destination], commands, timeout=1800)
    result = json.loads((destination / 'report.json').read_bytes())
    assert result['schema'] == 'heptakernel.disk-init-timer-activate-host.v1' and result['status'] == 'PASS'
    assert result['native_report'] == identity(native_report)
    assert result['actual_coordinator_calls'] == 858 and result['guarded_original_calls'] == 846
    assert result['protected_bad_shape_calls'] == 12 and result['controlled_terminal_calls'] == 840
    assert result['compiled_normal_return_controls'] == result['compiled_control_calls'] == 24
    assert result['total_native_coordinator_calls'] == 882
    assert result['actual_privileged_terminal_calls'] == result['guest_executions'] == 0
    trace = timer_component.verify_saved(destination / 'calls.jsonl.gz')
    assert trace == result['independent_trace_readback']
    return dict(report=identity(destination / 'report.json'), actual_coordinator_calls=858,
        compiled_control_calls=24, total_coordinator_calls=882, original_functional_gate_unmodified=True,
        real_privileged_terminal_in_host_test=False, saved_trace_replayed=True,
        actual_privileged_terminal_calls=0, guest_executions=0)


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
            native_objects=102, assembly_call_sites=31, case_plan=cases())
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
        assert metadata_result['status'] == 'PASS' and metadata_result['rejected_controls'] == 104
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
        timer_result = qualify_timer_component(output, built, commands)
        report['prerequisite_reports']['timer_component'] = identity(output / 'timer-component/report.json')
        report['timer_component_qualification'] = timer_result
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
            timer_observations = [observe_timer(built, machine) for machine in machines]
            receipt = dict(case=case, status='PASS', original_report=identity(directory / 'report.json'),
                request_observations=request_observations, timer_observations=timer_observations,
                runtime_image=report['runtime_image'],
                actual_syscalls=syscalls, completed_returns=returns)
            write_json(directory / 'runtime102-case.json', receipt)
            report['results'].append(receipt)
            save()

        verify_inputs(report)
        assert [row['case'] for row in report['results']] == cases()
        assert len({row['runtime_image']['sha256'] for row in report['results']}) == 1
        syscalls = sum(row['actual_syscalls'] for row in report['results'])
        returns = sum(row['completed_returns'] for row in report['results'])
        assert syscalls - returns == 6
        assert sum(len(row['request_observations']) for row in report['results']) == 18
        assert sum(len(row['timer_observations']) for row in report['results']) == 18
        report.update(status='PASS', normal_guest_campaign_qualified=True, boots=14,
            actual_syscalls=syscalls, completed_returns=returns, normal_process_exits=6,
            normal_disk_boots=4, timer_boots=4, request_observations=18,
            timer_observations=18, complete_timer_observation_bytes_compared=18 * 16,
            timer_component_actual_calls=858, timer_component_compiled_control_calls=24,
            complete_request_bytes_compared=18 * 214, metadata_rejected_controls=104,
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

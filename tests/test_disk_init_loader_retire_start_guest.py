#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run all fourteen original guests on the explicit runtime103 HIA image.

Normal disk, process-exit and timer oracles keep their original implementations.
Each of the eighteen stopped snapshots also binds the full retirement status
and receipt to the image's four-argument HIA loader-retirement owner.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retirement guest qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_loader_retire_start_runtime as runtime
import test_disk_init_timer_activate_guest as prior
import test_disk_init_timer_activate_runtime_metadata as metadata
import check_disk_init_loader_retire_start_guest_source as source_guard
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

SCHEMA = 'heptakernel.disk-init-loader-retire-start-normal-guest-qualification.v1'
support, normal, process, timer = prior.support, prior.normal, prior.process, prior.timer
transport, timer_component = prior.transport, prior.timer_component
sha, identity, write_json = support.sha, support.identity, support.write_json
cases = prior.cases
observe_request = prior.observe_request
observe_timer = prior.observe_timer
run_process_case = prior.run_process_case
qualify_timer_component = prior.qualify_timer_component


def source_paths():
    """Retain every old prerequisite and freeze the complete runtime103 closure."""
    paths = set(prior.source_paths()) | set(runtime.source_paths())
    paths |= prior.runtime.native.base.component.python_closure([Path(__file__).resolve()])
    paths |= {Path(source_guard.__file__).resolve(),
        ROOT / 'tests/test_disk_init_loader_retire_start_guest_contract.py'}
    return sorted(paths)


def source_contract():
    original = prior.source_contract()
    projection = source_guard.check(ROOT)
    assert runtime.retained is prior.runtime
    assert support.runtime is prior.runtime.retained.retained
    assert normal.support is process.support is timer.support is support
    assert cases is prior.cases and observe_request is prior.observe_request
    assert observe_timer is prior.observe_timer and run_process_case is prior.run_process_case
    assert qualify_timer_component is prior.qualify_timer_component
    assert metadata is prior.metadata
    assert len(cases()) == 14
    assert Counter(row['cohort'] for row in cases()) == dict(normal=4, process=6, timer=4)
    assert Counter(row['board'] for row in cases()) == dict(pc=7, q35=7)
    return dict(schema='heptakernel.loader-retire-start-normal-guest-source.v1',
        original_campaign=original, retained_guest=identity(Path(prior.__file__)),
        exact_retained_campaign_projection=projection,
        original_case_plan_and_observers_reused=True, runtime_verifier_reassigned=False,
        current_image_verifier=identity(Path(runtime.__file__)),
        original104_metadata_controls_required=True,
        all_original_transport_controls_required=True,
        all_original_timer_component_controls_required=True,
        complete_guest_request_bytes=214, timer_observation_bytes=16,
        retirement_observation_bytes=16, retirement_receipt_bytes=64,
        retirement_observer=identity(Path(support.__file__)),
        guest_boots=14, stopped_guest_snapshots=18,
        full_runtime_matrix_qualified=False, runtime_qualified=False)


def admit_runtime(report):
    built = runtime.verify_runtime(report)
    assert built['schema'] == 'heptakernel.disk-init-loader-retire-start-runtime-build.v1'
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    assert built['native_linked_object_count'] == built['native']['linked_object_count'] == 103
    assert len(built['native_call_binding']) == built['production_assembly_call_sites'] == 29
    assert built['import_coordination_owned_by_hia'] is True
    assert built['assembly_direct_import_provider_calls'] == 0
    assert built['timer_activation_owned_by_hia'] is True
    assert built['assembly_direct_timer_provider_calls'] == built['assembly_timer_observer_calls'] == 0
    assert built['timer_activate_full_runtime_stack_proofs_passed'] is True
    assert built['loader_retirement_start_owned_by_hia'] is True
    assert built['assembly_direct_loader_retire_provider_calls'] == 0
    assert built['assembly_loader_retire_observer_calls'] == 0
    assert built['loader_retire_start_full_runtime_stack_proofs_passed'] is True
    assert built['native']['import_start_report'] == identity(built['native']['import_start_report']['path'])
    for name in ('boot_stack_proof', 'fault_stack_proof', 'syscall_exit_stack_proof', 'callback_finish_stack_proof'):
        proof = built[name]
        assert proof['status'] == 'PASS' and proof['native_regions'] == 103
        assert proof['minimum_capacity_multiple'] == 3 and proof['additional_reserve_bytes'] == 4096
    bound = built['native_loader_alias_retire_binding']
    assert bound['native_export'] == 'native_disk_init_loader_retire_start'
    assert bound['root_bytes'] == [320, 24576, 64, 16] and bound['machine_argument_words'] == 4
    assert bound['observation_root'] == 'loader_alias_retire_state' and bound['observation_bytes'] == 16
    assert bound['status_bits'] == 64 and bound['complete_original_status_published_by_hia'] is True
    assert bound['original_retirement_helper_called_once'] is True
    assert bound['assembly_observation_publications'] is False
    assert bound['obsolete_three_call_sites_absent'] is True
    assert built['native_boot_observe_binding']['call_sites'] == 1
    assert built['native_boot_observe_binding']['retirement_hia_publication_boundaries'] == 2
    assert built['native_boot_observe_binding']['all_seven_original_boot_boundaries_bound'] is True
    return built


def observe_loader_retire(built, machine):
    """Apply the original80-byte oracle to the bound HIA publication roots."""
    symbols = built['physical_binding']['symbols']
    row = machine['dumps']['kernel-memory']
    raw = Path(row['file']['path']).read_bytes()
    assert row['file'] == identity(row['file']['path'])
    first, last = symbols['__kernel_start'], symbols['__kernel_end']
    assert row['address'] == first and row['bytes'] == len(raw) == last - first
    address = symbols['loader_alias_retire_state']
    receipt = symbols['loader_alias_retire_receipt']
    assert address % 8 == 0 and receipt == address + 16
    assert symbols['anon_init_state'] == receipt + 64
    assert symbols['pml4'] % 4096 == 0 and symbols['paging_request'] % 8 == 0
    bound = built['native_loader_alias_retire_binding']
    assert bound['native_export'] == 'native_disk_init_loader_retire_start'
    assert bound['root_bytes'] == [320, 24576, 64, 16]
    assert bound['observation_root'] == 'loader_alias_retire_state' and bound['observation_bytes'] == 16
    assert bound['status_bits'] == 64 and bound['complete_original_status_published_by_hia'] is True
    assert bound['assembly_observation_publications'] is False

    def get(name, amount):
        at = symbols[name] - first
        assert 0 <= at and at + amount <= len(raw)
        return raw[at:at + amount]

    original = support.observe_loader_alias_retire(get, symbols, machine['cpu'], calls=1, status=0, retired=True)
    assert original['status'] == 'PASS' and original['state_bytes_compared'] == 16
    assert original['receipt_bytes_compared'] == 64 and original['same_root'] is True
    return dict(status='PASS', address=address, receipt_address=receipt,
        bytes=16, receipt_bytes=64, full_u64_counter=1, full_u64_status=0,
        original_retirement_observer=original,
        publication_native_export=bound['native_export'], complete_roots_compared=True,
        publication_instruction_owner_from_full_native_image_binding=True,
        actual_internal_terminal_calls_directly_traced=False,
        physical_frame_release_or_smp_qualified=False)


def qualify_metadata(runtime_report, output):
    """Apply all original104 controls to both actual103 ELF views.

The new object has no ABI section. Old control functions consume their exact
verified prefix inventories, and separate bindings authenticate the complete
103-object inventory against the same images before and after the controls.
No original module globals, verifier or control implementation is replaced.
"""
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-loader-retire-start-runtime-metadata-controls.v1',
        status='FAIL', output=str(output), runtime_report=identity(runtime_report),
        runtime_qualified=False, full_linux_acceptance='HOLD', native_executions=0,
        guest_executions=0, changed_image_executions=0)
    try:
        built = admit_runtime(runtime_report)
        projection = source_guard.check(ROOT)
        retained_projection = metadata.retained.source_guard.check(ROOT)
        assert identity(Path(metadata.retained.__file__))['sha256'] == source_guard.RETAINED_METADATA_SHA256
        current = built['native']
        prefix102 = runtime.native.read_preserved_runtime(current)
        prefix101 = metadata.native.read_preserved_runtime(prefix102)
        layer100 = metadata.native.base.read_preserved_runtime(prefix101)
        layer99 = metadata.native.base.base.read_preserved_runtime(layer100)
        assert prefix102['linked_object_count'] == 102
        assert current['object_paths'][:102] == prefix102['object_paths']
        assert current['object_sha256'][:102] == prefix102['object_sha256']
        assert current['ordinary_graph_sizes'] == prefix102['ordinary_graph_sizes']
        added_raw = Path(current['object_paths'][102]).read_bytes()
        assert sha(added_raw) == current['object_sha256'][102]
        added = metadata.native.object_elf(added_raw)
        assert not {'.hia.abi', '.hia.babi', '.hia.tabi'} & set(added['sections'])
        assert all(not section['size'] for section in added['sections'].values() if section['type'] in (4, 9))
        paths = [Path(built['executable'][name]['path']) for name in ('linked', 'image')]
        images = [runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images] == [64, 32]
        originals = {str(path): identity(path) for path in [*paths, *map(Path, current['object_paths'])]}
        inputs = runtime.native.bootcall_inputs(current)
        assert len(inputs['object_paths']) == len(inputs['object_sha256']) == 103
        full_bootcall = metadata.native.bootcall.bind_image(inputs, images[0])
        assert full_bootcall == metadata.native.bootcall.bind_image(inputs, images[1])
        full_timer = metadata.metadata.bind_image(current['object_paths'], current['object_sha256'],
            current['timer_activate']['caller'], current['timer_activate_selected_provider'], images[0])
        assert full_timer == metadata.metadata.bind_image(current['object_paths'], current['object_sha256'],
            current['timer_activate']['caller'], current['timer_activate_selected_provider'], images[1])
        assert full_bootcall == built['executable']['executable_binding']['bootcall_aggregate']
        assert full_timer == built['executable']['executable_binding']['timer_activate_metadata_binding']
        controls = []
        old_metadata = metadata.retained.metadata_controls(prefix101, layer100, layer99,
            paths, images, output, controls)
        assert len(controls) == 50
        assert [row['name'] for row in controls] == metadata.retained.source_guard.original_case_names()
        metadata.retained.coordinator_tail_controls(prefix101, paths, images, output, controls)
        assert len(controls) == 56
        timer_metadata = metadata.timer_controls(prefix102, paths, images, output, controls)
        assert len(controls) == len({row['name'] for row in controls}) == 104
        assert all(row['status'] == 'REJECT' and row['executed'] is False for row in controls)
        assert {**timer_metadata, 'object_inventory_count': 103} == full_timer
        assert {**old_metadata, 'object_inventory_count': 103,
            'input_sha256': full_bootcall['input_sha256']} == full_bootcall
        assert identity(runtime_report) == report['runtime_report']
        assert {name: identity(name) for name in originals} == originals
        assert source_guard.check(ROOT) == projection
        assert metadata.retained.source_guard.check(ROOT) == retained_projection
        assert metadata.native.bootcall.bind_image(inputs, images[0]) == full_bootcall
        assert metadata.metadata.bind_image(current['object_paths'], current['object_sha256'],
            current['timer_activate']['caller'], current['timer_activate_selected_provider'], images[0]) == full_timer
        report.update(status='PASS', current_native_object_count=103, original_prefix_object_count=102,
            assembly_call_sites=29, original_rejected_controls=104, rejected_controls=104,
            controls=controls, original104_control_implementations_unmodified=True,
            original104_controls_applied_to_actual103_images=True,
            complete103_inventory_bound_before_and_after_controls=True,
            added_object_metadata_free=True, metadata_verifier_reassigned=False,
            timer_metadata=full_timer, retained_bootcall_metadata=full_bootcall,
            source_projection=projection, original_metadata_source_projection=retained_projection,
            original_artifacts=originals,
            whole_image_receipt_not_used_as_negative_control=True,
            all_original_sources_objects_and_images_reread=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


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
            native_objects=103, assembly_call_sites=29, case_plan=cases())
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
        metadata_result = qualify_metadata(args.runtime_report, output / 'metadata')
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
            retirement_observations = [observe_loader_retire(built, machine) for machine in machines]
            receipt = dict(case=case, status='PASS', original_report=identity(directory / 'report.json'),
                request_observations=request_observations, timer_observations=timer_observations,
                retirement_observations=retirement_observations,
                runtime_image=report['runtime_image'],
                actual_syscalls=syscalls, completed_returns=returns)
            write_json(directory / 'runtime103-case.json', receipt)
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
        assert sum(len(row['retirement_observations']) for row in report['results']) == 18
        report.update(status='PASS', normal_guest_campaign_qualified=True, boots=14,
            actual_syscalls=syscalls, completed_returns=returns, normal_process_exits=6,
            normal_disk_boots=4, timer_boots=4, request_observations=18,
            timer_observations=18, complete_timer_observation_bytes_compared=18 * 16,
            retirement_observations=18, complete_retirement_state_bytes_compared=18 * 16,
            complete_retirement_receipt_bytes_compared=18 * 64,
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

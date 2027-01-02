#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recompute all four outer-stack proofs for an exact prepared runtime image.

This reconstructed source revision is independently qualified. It never edits
or retroactively validates the lost source identities in a historical report.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared outer-stack proof requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_prepared_shared_vm_runtime_stack_v1 as author
import build_disk_init_runtime as runtime
import check_disk_init_boot_stack as boot
import check_disk_init_fault_stack as fault
import check_disk_init_syscall_exit_stack as raw_objects
import check_disk_init_prepared_shared_vm_syscall_stack_v1 as syscall
import check_disk_init_prepared_shared_vm_callback_stack_v1 as callback
from hia_python_imports import local_import_closure

sha, identity, require = author.sha, author.identity, author.require
SCHEMA = 'heptakernel.prepared-shared-vm-runtime-stack-proof.v2'
FRAME_EXPORTS = {
    'native_disk_init_vm_frame', 'native_disk_init_prepared_shared_anon_init_v1',
    'native_disk_init_prepared_shared_anon_syscall_v1', 'native_disk_init_prepared_brk_syscall_v1',
}
DISTINCT_PROVIDERS = (
    'native_disk_init_vm_frame', 'native_disk_init_prepared_anon_start_v1',
    'native_disk_init_shared_config_v2', 'native_disk_init_anon_config',
    'native_disk_init_combined_ownership', 'native_disk_init_usercopy_plan',
    'native_disk_init_usercopy', 'native_disk_init_umask_frame_v1',
    'native_disk_init_fs_umask_boot_v1', 'native_fs_umask_frame_v1',
    'native_fs_umask_owner_exchange_v1',
)
REQUIRED_EDGES = {
    'native_disk_init_prepared_anon_start_v1': {
        'native_disk_init_brk_boot_prepare_v1', 'native_disk_init_prepared_shared_anon_init_v1'},
    'native_disk_init_vm_frame': {'native_disk_init_combined_ownership', 'native_disk_init_anon_publish',
        'native_disk_init_anon_zero', 'native_disk_init_brk_prepare_v1', 'native_vfs_frame_bridge'},
    'native_disk_init_shared_config_v2': {'native_disk_init_anon_config'},
    'native_disk_init_usercopy_plan': {'native_disk_init_combined_ownership'},
    'native_disk_init_umask_frame_v1': {'native_fs_umask_frame_v1', 'native_disk_init_vm_frame',
        'native_disk_init_usercopy_plan', 'native_disk_init_usercopy'},
    'native_fs_umask_frame_v1': {'native_fs_umask_owner_exchange_v1'},
}


def source_paths():
    return (local_import_closure(ROOT, [Path(__file__).resolve()]) |
            set(boot.source_paths()) | set(fault.source_paths()) |
            set(syscall.source_paths(callback_kind='native-dispatch')) |
            set(callback.source_paths()) | {Path(__file__).resolve(), Path(author.__file__).resolve(),
                Path(runtime.__file__).resolve()} | {ROOT / name for name in author.PINS})


def inventory(executable, images, rows, bound_objects):
    """Check exclusive provider custody after complete raw-object/ELF binding."""
    count = author.selected_count(executable, rows, bound_objects)
    owners = {}
    for index, row in enumerate(bound_objects):
        for name in row['exports']:
            require(name not in owners, 'Duplicate public native owner: ' + name)
            owners[name] = index
    require(set(DISTINCT_PROVIDERS) | FRAME_EXPORTS <= set(owners), 'Prepared or retained umask provider missing')
    require(len({owners[name] for name in DISTINCT_PROVIDERS}) == len(DISTINCT_PROVIDERS),
            'Independently qualified providers were coalesced')
    frame = bound_objects[owners['native_disk_init_vm_frame']]
    require(set(frame['exports']) == FRAME_EXPORTS and
            all(owners[name] == owners['native_disk_init_vm_frame'] for name in FRAME_EXPORTS),
            'Prepared entries and VM frame lack their unique complete owner')
    require(not {'native_disk_init_anon_start', 'native_disk_init_anon_init',
                 'native_disk_init_anon_syscall'} & set(owners), 'Obsolete standalone coordinator remains')
    edges = []
    for caller, wanted in REQUIRED_EDGES.items():
        actual = {row['target'] for row in bound_objects[owners[caller]]['relocations']}
        require(wanted <= actual, 'Prepared provider dependency missing: ' + caller)
        edges.extend(dict(caller=caller, target=target, caller_object=owners[caller],
                          target_object=owners[target]) for target in sorted(wanted))
    for image in images:
        native_exports = {name: value['value'] for name, value in image['symbols'].items()
                          if value['info'] == 18 and value['section'] == image['sections']['.text']['index']
                          and value['value'] >= image['symbols']['halt_forever']['value'] + 4}
        require(native_exports == {name: row['exports'][name] for row in bound_objects for name in row['exports']},
                'Complete image export custody differs')
    return dict(selected_object_count=count, public_exports=len(owners),
                unique_prepared_frame_owner=owners['native_disk_init_vm_frame'],
                unique_combined_owner=owners['native_disk_init_combined_ownership'],
                retained_anon_config_distinct=True, retained_umask_providers_bound=True,
                required_dependencies=edges, all_selected_raw_objects_and_both_images_bound=True)


def prove(executable, symbols=None):
    derivation = author.check()
    frozen = copy.deepcopy(executable)
    source_before = {str(path.resolve()): identity(path) for path in sorted(source_paths())}
    physical = runtime.physical_binding(executable['linked']['path'])
    if symbols is not None:
        require(symbols == physical['symbols'], 'Caller did not supply exact final image symbols')
    symbols = physical['symbols']
    images, image_bytes, rows = fault.bind_images(executable, symbols)
    fault.bind_native(images, rows, symbols)
    objects = raw_objects.bind_original_objects(images, rows, symbols)
    custody = inventory(executable, images, rows, objects)
    proofs = {
        'boot_stack_proof': boot.prove(executable, symbols),
        'fault_stack_proof': fault.prove(executable, physical, expected_capture_kind='hia-fault-publish-v1'),
        'syscall_stack_proof': syscall.prove(executable, physical, callback_kind='native-dispatch'),
        'callback_stack_proof': callback.prove(executable, physical),
    }
    for name, capacity in (('boot_stack_proof', 65536), ('fault_stack_proof', 16384),
                           ('syscall_stack_proof', 262144), ('callback_stack_proof', 262144)):
        value = proofs[name]
        require(value['status'] == 'PASS' and value['native_regions'] == custody['selected_object_count'],
                'Incomplete outer-stack native coverage: ' + name)
        require(value['configured_stack_bytes'] == capacity and value['required_stack_bytes'] <= capacity,
                'Existing outer-stack capacity or margin changed: ' + name)
        require(value['minimum_capacity_multiple'] == 3 and value['additional_reserve_bytes'] == 4096,
                'Original stack safety margin changed: ' + name)
    require(executable == frozen, 'Input executable record changed during proof')
    require(set(source_before) == {str(path.resolve()) for path in source_paths()}, 'Stack source inventory changed')
    for path, row in source_before.items():
        require(identity(path) == row, 'Stack source changed during proof: ' + path)
    for row in objects:
        require(identity(row['object']['path']) == row['object'], 'Native raw object changed during proof')
    for key, raw in zip(('linked', 'image'), image_bytes, strict=True):
        require(Path(executable[key]['path']).read_bytes() == raw, 'Final image changed during proof')
    return dict(schema=SCHEMA, status='PASS', source_revision=author.REVISION,
                historical_source_identity_restored=False, historical_build_report_modified=False,
                native_object_count=custody['selected_object_count'], inventory_binding=custody,
                physical_binding=physical, source_derivation=derivation, source_inputs=source_before,
                complete_outer_runtime_stack_proved=True, original_budgets_and_margin_unchanged=True,
                actual_capture_and_assembly_caller_debt_included=True, original_checkers_modified=False,
                all_inputs_reread=True, subject_native_calls=0, privileged_host_executions=0,
                guest_executions=0, runtime_qualified=False, default_runtime_adopted=False,
                full_linux_acceptance='HOLD', **proofs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--executable', type=Path)
    group.add_argument('--build-report', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source = args.executable or args.build_report
    before = identity(source)
    value = json.loads(source.read_bytes())
    executable = value['executable'] if args.build_report else value
    result = prove(executable)
    require(identity(source) == before, 'Input record changed')
    result.update(input_record=before, historical_full_build_reader_reexecuted=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    require(not args.output.exists(), 'Output must be a new receipt')
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=result['status'], report=identity(args.output),
                         native_object_count=result['native_object_count'],
                         required_stack_bytes={key: result[key]['required_stack_bytes'] for key in
                            ('boot_stack_proof', 'fault_stack_proof', 'syscall_stack_proof', 'callback_stack_proof')},
                         guest_executions=0, full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    main()

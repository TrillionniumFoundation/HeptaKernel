#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify unchanged original cold-build execution and fully replay saved roots.

The original main runs before this adapter. Its complete execution receipt,
sources, native outputs and traces remain unchanged; this process adds zero
native calls and admits the four same-role objects in the real runtime102.
"""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-memory qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_boot_memory_support as support
import disk_init_fault_controls_boot_memory_trace as trace
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native

require = roles.require
SCHEMA = 'heptakernel.disk-init-fault-controls-boot-memory.v1'


def scope(report):
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and report['full_linux_acceptance'] == 'HOLD' and
        all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
            'full_runtime_consumer_matrix_qualified', 'historical_reports_rewritten', 'validator_functions_replaced',
            'guest_credit_transferred', 'original_make_executed', 'actual_loader_provenance',
            'physical_reclamation_qualified', 'general_memory_management_qualified', 'smp_qualified')) and
        report['original_host_component_runtime_qualified'] is True and
        report['adapter_sources_frozen_after_original_execution'] is True and
        all(type(report[key]) is int and report[key] == value for key, value in
            (('candidate_native_objects', 102), ('original_main_native_calls', 105),
             ('ordinary_native_prelink_gate_calls', 1), ('actual_hia_compiler_executions', 9),
             ('ordinary_linker_executions', 2), ('guest_executions', 0), ('adapter_native_calls', 0),
             ('adapter_hia_compiler_executions', 0))), 'Boot-memory qualification scope differs')


def oracle_files(observer, output, write=False):
    generated, contract = trace.sources(Path(observer.__file__).read_bytes())
    source, receipt = output / 'original-replay.py', output / 'original-replay-contract.json'
    if write:
        source.write_bytes(generated); receipt.write_text(json.dumps(contract, indent=2, sort_keys=True) + '\n')
    require(source.read_bytes() == generated and trace.same(roles.strict_json(receipt.read_bytes()), contract),
            'Complete original model, observer or catalog derivation differs')
    return dict(source=roles.identity(source), contract=roles.identity(receipt), derivation=contract)


def ordering(report, built, execution, original):
    require(type(report['adapter_sources_frozen_monotonic_ns']) is int and
        built['image_frozen_monotonic_ns'] < execution['started_monotonic_ns'] <
        original['native_frozen_monotonic_ns'] < execution['finished_monotonic_ns'] <
        report['adapter_sources_frozen_monotonic_ns'], 'Original image, cold build or adapter snapshot ordering differs')


def verify(value):
    identity = roles.identity(value) if isinstance(value, (str, Path)) else None
    report = roles.strict_json(roles.read_receipt(identity)) if identity else value
    scope(report)
    candidate, matrix, built, observer, selected = support.select(report['runtime_report']['path'])
    require(trace.same(report['selection'], selected) and
        report['runtime_report'] == selected['runtime_selection']['runtime_report'] and
        report['runtime_image'] == built['executable']['image'], 'Runtime or original source roles differ')
    output = Path(report['output']); original = Path(report['original_output'])
    require(output.is_absolute() and output.resolve() == output and original.is_absolute() and original.resolve() == original,
            'Noncanonical evidence root')
    support.boot.admit_output(output, selected['protected_output_roots'] + [str(original), str(Path(report['original_execution']['path']).parent)])
    execution_id, execution = support.check_execution(report['original_execution']['path'], selected, original)
    require(execution_id == report['original_execution'], 'Original execution receipt changed')
    sources = support.source_inputs(candidate, matrix, built, Path(__file__), selected)
    require(report['source_inputs'] == sources and set(report['input_snapshots']) == set(sources),
            'Full adapter source inventory differs')
    for index, (name, row) in enumerate(sources.items()):
        snapshot = report['input_snapshots'][name]
        require(snapshot['path'] == str(output / 'inputs' / ('%04d-%s' % (index, Path(name).name))) and
                roles.read_receipt(snapshot) == roles.read_receipt(row), 'Adapter source snapshot differs')
    inventory = report['source_inventory']
    require(inventory['command'] == [execution['tools']['python']['path'], '-I', '-S', '-B', '-c',
            support.INVENTORY_SCRIPT, selected['original_main']['path']] and
        inventory['cwd'] == selected['original_root'] and
        inventory['environment'] == dict(PATH='/usr/bin:/bin', TMPDIR=str(output / 'temporary')) and
        all(type(inventory[key]) is int and inventory[key] == 0 for key in
            ('returncode', 'stderr_bytes', 'new_native_calls', 'new_hia_compiler_executions')),
        'Original import-only source-inventory invocation differs')
    with tempfile.TemporaryDirectory(prefix='boot-memory-source-replay-') as temporary:
        expected_sources, observed_inventory = support.inventory(selected, execution['tools']['python']['path'], temporary)
    require(inventory['stdout_sha256'] == observed_inventory['stdout_sha256'] and
            report['original_oracle_sources'] == oracle_files(observer, output), 'Original source inventory or oracle differs')
    observed = support.check_original(observer, original, selected, expected_sources)
    require(trace.same(report['observations'], observed), 'Complete original native graph or raw-root replay changed')
    mapping = [{key: row[key] for key in ('object', 'image_object', 'full_object_bytes_equal')}
               for row in observed['whole_object_bindings']]
    require(trace.same(execution['four_object_binding'], mapping), 'Execution and independent whole-object attribution differ')
    ordering(report, built, execution, roles.strict_json(roles.read_receipt(observed['original_report'])))
    require(report['original_execution_artifacts'] == native.census(Path(execution_id['path']).parent) and
        report['artifact_files'] == native.census(output, ('report.json',)) and
        sources == support.source_inputs(candidate, matrix, built, Path(__file__), selected),
        'Complete original/adapter artifacts or source inputs changed')
    roles.read_receipt(execution_id)
    if identity: roles.read_receipt(identity)
    replay = observed['full_original_payload_replay']
    return dict(status='PASS', original_main_calls_reread=105, original_prelink_gate_receipt_reread=True,
        complete_saved_records_replayed=105, complete_ordered_original_catalog_replayed=True,
        complete_receipt_reuse_controls_replayed=23, saved_guard_preimage_bytes=replay['saved_guard_preimage_bytes'],
        saved_guard_postimage_bytes=replay['saved_guard_postimage_bytes'], exact_saved_native_argument_addresses_replayed=True,
        new_import_only_python_processes=1, new_native_calls=0, new_hia_compiler_executions=0,
        new_linker_executions=0, new_guest_executions=0, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'original-report', 'execution-report', 'output', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.original_report, args.execution_report, args.output)),
                'Saved-readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True)); return
    require(all((args.runtime_report, args.original_report, args.execution_report, args.output)), 'Missing original evidence argument')
    candidate, matrix, built, observer, selected = support.select(args.runtime_report)
    original = args.original_report.resolve().parent
    require(args.original_report.resolve() == original / 'report.json', 'Original host report path differs')
    output = support.boot.admit_output(args.output, selected['protected_output_roots'] +
        [str(original), str(args.execution_report.resolve().parent)])
    output.mkdir(parents=True, exist_ok=False); (output / 'temporary').mkdir()
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), original_output=str(original),
        runtime_report=selected['runtime_selection']['runtime_report'], runtime_image=built['executable']['image'],
        selection=selected, candidate_native_objects=102, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, historical_reports_rewritten=False, validator_functions_replaced=False,
        guest_credit_transferred=False, original_make_executed=False, actual_loader_provenance=False,
        physical_reclamation_qualified=False, general_memory_management_qualified=False, smp_qualified=False,
        original_host_component_runtime_qualified=True, adapter_sources_frozen_after_original_execution=True,
        original_main_native_calls=105, ordinary_native_prelink_gate_calls=1, actual_hia_compiler_executions=9,
        ordinary_linker_executions=2, guest_executions=0, adapter_native_calls=0, adapter_hia_compiler_executions=0,
        full_linux_acceptance='HOLD')
    def save(): candidate.write_json(output / 'report.json', report)
    try:
        execution_id, execution = support.check_execution(args.execution_report.resolve(), selected, original)
        sources = support.source_inputs(candidate, matrix, built, Path(__file__), selected)
        report.update(original_execution=execution_id, source_inputs=sources,
            input_snapshots=candidate.save_inputs(output, sources), original_oracle_sources=oracle_files(observer, output, write=True),
            adapter_sources_frozen_monotonic_ns=time.monotonic_ns())
        save()
        expected_sources, inventory = support.inventory(selected, execution['tools']['python']['path'], output / 'temporary')
        observed = support.check_original(observer, original, selected, expected_sources)
        report.update(source_inventory=inventory, observations=observed,
            original_execution_artifacts=native.census(args.execution_report.resolve().parent))
        mapping = [{key: row[key] for key in ('object', 'image_object', 'full_object_bytes_equal')}
                   for row in observed['whole_object_bindings']]
        require(trace.same(execution['four_object_binding'], mapping), 'Execution object binding differs')
        ordering(report, built, execution, roles.strict_json(roles.read_receipt(observed['original_report'])))
        require(sources == support.source_inputs(candidate, matrix, built, Path(__file__), selected), 'Adapter inputs changed')
        report.update(status='PASS', artifact_files=native.census(output, ('report.json',)))
        scope(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), artifact_files=native.census(output, ('report.json',)))
        raise
    finally: save()
    print(json.dumps({key: report[key] for key in ('status', 'original_main_native_calls',
        'ordinary_native_prelink_gate_calls', 'actual_hia_compiler_executions', 'ordinary_linker_executions',
        'guest_executions', 'adapter_native_calls', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

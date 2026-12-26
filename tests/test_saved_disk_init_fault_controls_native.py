#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Revalidate eight retained native passes against the complete runtime102 image."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Retained native qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_retained_native_support as retained

SCHEMA = 'heptakernel.disk-init-fault-controls-retained-native8.v1'
require, identity, read = roles.require, roles.identity, roles.read_receipt


def sources(candidate, matrix, built, selection):
    result = native.source_inputs(candidate, matrix, built, Path(__file__).resolve(), selection)
    for path in (Path(retained.__file__), Path(retained.objects.__file__), Path(retained.start.__file__), Path(native.__file__),
                 Path(selection['original_root']) / 'tools/disk_init_runtime.mk'):
        result[str(path.resolve())] = identity(path)
    return dict(sorted(result.items()))


def preload_observers(campaign, selection):
    """Authenticate and import all original readers before freezing sources.

    This only loads their definitions. Original mains and saved semantic
    readers are not called here; the complete source census remains intact.
    """
    indexed = campaign['results']
    require(type(indexed) is list and [row['target'] for row in indexed] ==
            [row[0] for row in retained.CONSUMERS], 'Retained observer preload catalog differs')
    result = {}
    for (target, script, _), row in zip(retained.CONSUMERS, indexed, strict=True):
        report = roles.strict_json(read(row['report']))
        require(report['status'] == 'PASS', 'Retained observer preload report is not an original pass')
        module = retained.original_module(script, selection, report)
        result[target] = dict(original_report=row['report'], original_observer=identity(module.__file__))
    return result


def scope(report):
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and
            report['full_linux_acceptance'] == 'HOLD' and report['candidate_native_objects'] == 102 and
            report['retained_original_consumers'] == 8 and
            [row['target'] for row in report['results']] == [row[0] for row in retained.CONSUMERS] and
            all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'guest_credit_transferred', 'historical_reports_rewritten',
                'validator_functions_replaced', 'original_mains_reexecuted', 'original_failed_targets_promoted')) and
            all(type(report[key]) is int and report[key] == 0 for key in ('new_native_calls', 'new_guest_executions',
                'new_compiler_executions', 'new_host_faults')), 'Retained native campaign scope differs')


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    scope(report)
    candidate, matrix, built, selection = native.select(report['runtime_report']['path'])
    require(report['runtime_report'] == selection['runtime_selection']['runtime_report'] and
            report['runtime_image'] == built['executable']['image'] and report['selection'] == selection,
            'Retained native candidate or component selection changed')
    campaign = retained.campaign_rows(report['original_campaign'], selection, built)
    require(campaign == report['campaign_binding'], 'Retained original campaign binding changed')
    require(preload_observers(campaign, selection) == report['observer_preload'],
            'Retained original observer preload changed')
    inputs = sources(candidate, matrix, built, selection)
    require(inputs == report['source_inputs'] and set(inputs) == set(report['input_snapshots']),
            'Retained native source inventory changed')
    for name, file in inputs.items():
        require(read(file) == read(report['input_snapshots'][name]), 'Retained native source snapshot changed')
    require(set(report['tools']) == {'python'}, 'Retained native interpreter inventory differs')
    read(report['tools']['python'])
    output = Path(report['output'])
    require(output.is_absolute() and type(report['readback_started_monotonic_ns']) is int and
            report['readback_started_monotonic_ns'] > built['image_frozen_monotonic_ns'] and
            report['artifact_files'] == native.census(output, ('report.json',)),
            'Retained native complete output census changed')
    for row, indexed, observed in zip(retained.CONSUMERS, campaign['results'], report['results'], strict=True):
        require(observed == retained.check_report(row, indexed['report'], selection),
                'Retained complete original native report or semantic replay changed')
    require(report['artifact_files'] == native.census(output, ('report.json',)),
            'Retained native replay changed its original output census')
    for file in inputs.values():
        read(file)
    return dict(status='PASS', retained_original_consumers=8,
        unchanged_whole_component_objects_bound_to_runtime102=True,
        all_original_reports_artifacts_and_saved_payloads_reread=True,
        original_main_executions_preserved_without_repetition=True,
        additional_native_calls=0, additional_guest_executions=0, additional_compiler_executions=0,
        additional_host_faults=0, full_runtime_consumer_matrix_qualified=False, full_linux_acceptance='HOLD')


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'campaign-report', 'output', 'verify-report'):
        result.add_argument('--' + name, type=Path)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.campaign_report, args.output)), 'Retained replay arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.campaign_report, args.output)), 'Missing retained native input')
    candidate, matrix, built, selection = native.select(args.runtime_report)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        runtime_report=selection['runtime_selection']['runtime_report'], runtime_image=built['executable']['image'],
        selection=selection, original_campaign=identity(args.campaign_report), results=[],
        candidate_native_objects=102, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, guest_credit_transferred=False,
        historical_reports_rewritten=False, validator_functions_replaced=False,
        original_mains_reexecuted=False, original_failed_targets_promoted=False,
        new_native_calls=0, new_guest_executions=0, new_compiler_executions=0, new_host_faults=0,
        full_linux_acceptance='HOLD')
    def save():
        candidate.write_json(output / 'report.json', report)
    try:
        campaign = retained.campaign_rows(report['original_campaign'], selection, built)
        report.update(campaign_binding=campaign, observer_preload=preload_observers(campaign, selection))
        inputs = sources(candidate, matrix, built, selection)
        report.update(source_inputs=inputs, input_snapshots=candidate.save_inputs(output, inputs),
            tools={'python': identity(sys.executable)}, readback_started_monotonic_ns=time.monotonic_ns())
        save()
        for row, indexed in zip(retained.CONSUMERS, campaign['results'], strict=True):
            report['results'].append(retained.check_report(row, indexed['report'], selection))
            save()
            print(row[0] + ' RETAINED_PASS_REPLAYED', flush=True)
        require(sources(candidate, matrix, built, selection) == inputs, 'Retained native sources changed during readback')
        report.update(status='PASS', retained_original_consumers=8,
                      artifact_files=native.census(output, ('report.json',)))
        report['saved_replay'] = verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), artifact_files=native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ('status', 'retained_original_consumers',
        'new_native_calls', 'new_guest_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

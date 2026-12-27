#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute both complete runtime102 entry-stack negative-control cohorts."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Entry-stack controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_entry_stack_support as support

SCHEMA = 'heptakernel.disk-init-fault-controls-entry-stack-cohorts.v1'
require, identity, read = support.require, support.identity, support.read


def source_inputs(selection):
    paths = [Path(__file__), Path(support.__file__), Path(support.roles.__file__),
             ROOT / 'tests/test_disk_init_fault_controls_entry_stack.py']
    paths.extend(Path(row['path']) for row in selection['original_observers'].values())
    paths.append(Path(selection['candidate_fault_checker']['path']))
    return {str(path.resolve()): identity(path) for path in paths}


def reread(rows):
    for row in rows.values():
        read(row)


def run(runtime_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        runtime_report=identity(runtime_report), started_monotonic_ns=time.monotonic_ns(),
        original_main_executed=False, derived_control_bodies_executed=True,
        original_source_files_changed=False, validator_functions_replaced=False,
        original_verifier_used_on_candidate=False, historical_reports_rewritten=False,
        runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, full_linux_acceptance='HOLD',
        guest_executions=0, native_executions=0, hia_compiler_executions=0,
        privileged_host_calls=0, altered_image_executions=0)
    try:
        candidate, matrix, built, checker, selection = support.select(runtime_report)
        sources = source_inputs(selection)
        report.update(selection=selection, source_inputs=sources,
            runtime_image=built['executable']['image'], candidate_native_objects=102,
            tools=dict(python=identity(Path(sys.executable).resolve())))
        cohort_root = output / 'cohorts'
        cohort_root.mkdir()
        report['cohorts'] = support.execute_cohorts(candidate, built, checker, selection, cohort_root)
        require(candidate.verify(runtime_report, rerun_stack=True, rerun_baseline=True) == built,
                'Candidate complete final verification changed')
        reread(sources)
        read(report['runtime_report'])
        report.update(status='PASS', control_invocations=97, unchanged_control_bodies=89,
            native_helper_provenance_counterparts=8,
            replaced_assembly_controls=list(support.REPLACED),
            full_syscall_control_cohort_passed=True, full_adapted_fault_control_cohort_passed=True,
            original_fault_native_effects_executed=False,
            artifacts=support.inventory(output), finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        report['error'] = repr(error)
        report['finished_monotonic_ns'] = time.monotonic_ns()
        raise
    finally:
        support.write_json(output / 'report.json', report)
    return report


def scope(report):
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and
        report['candidate_native_objects'] == 102 and report['control_invocations'] == 97 and
        report['unchanged_control_bodies'] == 89 and report['native_helper_provenance_counterparts'] == 8 and
        report['replaced_assembly_controls'] == list(support.REPLACED) and
        report['full_linux_acceptance'] == 'HOLD' and
        report['full_syscall_control_cohort_passed'] is True and
        report['full_adapted_fault_control_cohort_passed'] is True and
        report['derived_control_bodies_executed'] is True and
        all(report[key] is False for key in ('original_main_executed', 'original_source_files_changed',
            'validator_functions_replaced', 'original_verifier_used_on_candidate',
            'historical_reports_rewritten', 'runtime_qualified', 'default_profile_changed',
            'full_runtime_consumer_matrix_qualified', 'original_fault_native_effects_executed')) and
        all(type(report[key]) is int and report[key] == 0 for key in ('guest_executions',
            'native_executions', 'hia_compiler_executions', 'privileged_host_calls',
            'altered_image_executions')) and
        type(report['started_monotonic_ns']) is int and
        report['started_monotonic_ns'] < report['finished_monotonic_ns'],
        'Entry-stack campaign scope changed')
    require(set(report['cohorts']) == set(support.ORIGINALS), 'Cohort inventory changed')
    for kind in support.ORIGINALS:
        row = report['cohorts'][kind]
        require(row['target'] == support.TARGETS[kind] and row['controls'] == support.COUNTS[kind] and
            len(row['names']) == len(set(row['names'])) == support.COUNTS[kind],
            'Complete control catalog changed: ' + kind)


def projected(value, directory):
    """Ignore only output-dependent receipt hashes; every file is compared below."""
    if isinstance(value, str):
        return value.replace(str(directory), '<COHORT_OUTPUT>')
    if type(value) is list:
        return [projected(item, directory) for item in value]
    if type(value) is dict:
        result = {projected(key, directory): projected(item, directory) for key, item in value.items()}
        if isinstance(value.get('path'), str) and Path(value['path']).is_relative_to(directory):
            # Resolve the exact current bytes before normalizing the receipt.
            if set(value) == {'path', 'bytes', 'sha256'}:
                read(value)
                result['bytes'] = '<COMPARED_SEPARATELY>'
                result['sha256'] = '<COMPARED_SEPARATELY>'
        return result
    return value


def compare_cohorts(original, regenerated):
    old = support.inventory(original, ())
    new = support.inventory(regenerated, ())
    require(set(old) == set(new), 'Saved control artifact file inventory differs from regenerated cohort')
    total = 0
    for name in old:
        left, right = read(old[name]), read(new[name])
        if name.endswith('.json'):
            lhs = projected(support.roles.strict_json(left), original)
            rhs = projected(support.roles.strict_json(right), regenerated)
            require(lhs == rhs, 'Saved control JSON differs from complete replay: ' + name)
        else:
            require(left == right, 'Saved control bytes differ from complete replay: ' + name)
        total += len(left)
    return dict(files=len(old), original_bytes=total,
        every_file_compared=True, receipt_hash_normalization_requires_separate_file_comparison=True)


def verify(path):
    receipt = identity(path)
    report = support.roles.strict_json(read(receipt))
    scope(report)
    candidate, matrix, built, checker, selection = support.select(report['runtime_report']['path'])
    require(selection == report['selection'] and source_inputs(selection) == report['source_inputs'] and
        built['executable']['image'] == report['runtime_image'], 'Saved source/image selection changed')
    read(report['tools']['python'])
    require(identity(Path(sys.executable).resolve()) == report['tools']['python'],
            'Saved replay uses another Python interpreter')
    output = Path(report['output'])
    require(support.inventory(output) == report['artifacts'], 'Saved control artifact inventory changed')
    with tempfile.TemporaryDirectory(prefix='heptakernel-entry-stack-replay-') as temporary:
        fresh = Path(temporary) / 'cohorts'
        fresh.mkdir()
        regenerated = support.execute_cohorts(candidate, built, checker, selection, fresh)
        compared = compare_cohorts(output / 'cohorts', fresh)
        require(projected(report['cohorts'], output / 'cohorts') == projected(regenerated, fresh),
                'Saved complete cohort results differ from replay')
    require(candidate.verify(report['runtime_report']['path'], rerun_stack=True, rerun_baseline=True) == built,
            'Candidate changed during independent replay')
    reread(report['source_inputs'])
    require(support.inventory(output) == report['artifacts'], 'Saved files changed during replay')
    read(receipt)
    return dict(schema=SCHEMA + '.replay', status='PASS', original_report=receipt,
        candidate_native_objects=102, regenerated_control_invocations=97,
        complete_saved_file_comparison=compared,
        guest_executions=0, native_executions=0, hia_compiler_executions=0,
        altered_image_executions=0, original_main_executed=False,
        full_linux_acceptance='HOLD', runtime_qualified=False, default_profile_changed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--runtime-report', type=Path)
    group.add_argument('--verify-report', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.verify_report is not None:
        require(args.output is None, 'Saved verification does not accept an output directory')
        result = verify(args.verify_report)
        print(json.dumps(result, sort_keys=True))
    else:
        require(args.output is not None, 'A new output directory is required')
        result = run(args.runtime_report, args.output)
        print(json.dumps({key: result[key] for key in ('schema', 'status', 'output',
            'control_invocations', 'unchanged_control_bodies', 'native_helper_provenance_counterparts',
            'candidate_native_objects', 'guest_executions', 'native_executions')}, sort_keys=True))


if __name__ == '__main__':
    main()

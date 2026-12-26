#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run original ordinary-native mains bound to the verified runtime102 image."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native component qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_matrix_support as roles

SCHEMA = 'heptakernel.disk-init-fault-controls-native15.v1'
require, identity, read_receipt = roles.require, roles.identity, roles.read_receipt


def sources(candidate, matrix, built, selection):
    return native.source_inputs(candidate, matrix, built, Path(__file__).resolve(), selection)


def scope(report):
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and
            report['failed_launch'] is None and
            report['full_linux_acceptance'] == 'HOLD' and report['candidate_native_objects'] == 102 and
            all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'guest_credit_transferred', 'historical_reports_rewritten',
                'validator_functions_replaced', 'full_semantic_replay_added_by_adapter')) and
            all(type(report[key]) is int and report[key] == 0 for key in ('guest_executions', 'privileged_host_calls')),
            'Native component campaign scope differs')
    selected = native.targets(report['selected_targets'])
    require([row['target'] for row in report['results']] == [row[0] for row in selected] and
            type(report['completed_original_consumers']) is int and
            report['completed_original_consumers'] == len(selected) and
            report['full_native15_consumers_completed'] is (selected == native.targets()),
            'Native component selection or completion differs')
    return selected


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    selected = scope(report)
    candidate, matrix, built, selection = native.select(report['runtime_report']['path'])
    require(report['runtime_report'] == selection['runtime_selection']['runtime_report'] and
            report['runtime_image'] == built['executable']['image'] and report['selection'] == selection,
            'Native component candidate, baseline or provider binding changed')
    inputs = sources(candidate, matrix, built, selection)
    require(inputs == report['source_inputs'] and set(inputs) == set(report['input_snapshots']),
            'Native component source inventory changed')
    for name, row in inputs.items():
        require(read_receipt(row) == read_receipt(report['input_snapshots'][name]), 'Native component input snapshot changed')
    require(set(report['tools']) == {'python'}, 'Native campaign interpreter inventory differs')
    read_receipt(report['tools']['python'])
    output = Path(report['output'])
    require(output.is_absolute() and type(report['all_inputs_frozen_monotonic_ns']) is int and
            report['all_inputs_frozen_monotonic_ns'] > built['image_frozen_monotonic_ns'] and
            type(report['per_consumer_timeout_seconds']) is int and 0 < report['per_consumer_timeout_seconds'] <= 3600 and
            report['artifact_files'] == native.census(output, ('report.json',)),
            'Native complete artifact inventory changed')
    for chosen, result in zip(selected, report['results'], strict=True):
        directory = output / chosen[0]
        launch = result['launch']
        require(launch['command'] == native.command(chosen, selection, report['tools']['python']['path'], directory) and
                launch['cwd'] == selection['original_root'] and launch['returncode'] == 0 and
                launch['timed_out'] is False and launch['automatic_retry'] is False and
                launch['started_monotonic_ns'] > report['all_inputs_frozen_monotonic_ns'] and
                launch['finished_monotonic_ns'] > launch['started_monotonic_ns'] and
                launch['timeout_seconds'] == report['per_consumer_timeout_seconds'],
                'Original native invocation or terminal state changed')
        for stream in ('stdout', 'stderr'):
            require(launch[stream]['path'] == str(output / (chosen[0] + '.' + stream)), 'Native log role changed')
            read_receipt(launch[stream])
        require(result['observation'] == native.check_original(chosen, directory, selection),
                'Original native report, counts or artifacts changed')
    require(report['artifact_files'] == native.census(output, ('report.json',)), 'Native readback changed original artifacts')
    for row in inputs.values():
        read_receipt(row)
    return dict(status='PASS', original_consumers=len(selected), all_component_objects_bound_to_candidate=True,
        all_original_reports_and_complete_artifacts_rechecked=True, original_scope_and_count_fields_preserved=True,
        new_native_calls=0, new_guest_executions=0, new_compiler_executions=0,
        full_semantic_replay_added_by_adapter=False, full_linux_acceptance='HOLD')


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'output', 'verify-report'):
        result.add_argument('--' + name, type=Path)
    result.add_argument('--target', dest='selected_targets', action='append')
    result.add_argument('--timeout', type=int, default=1800)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.output, args.selected_targets)) and args.timeout == 1800,
                'Native saved readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(args.runtime_report and args.output and 0 < args.timeout <= 3600, 'Missing native execution input')
    selected = native.targets(args.selected_targets)
    candidate, matrix, built, selection = native.select(args.runtime_report)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), selection=selection,
        runtime_report=selection['runtime_selection']['runtime_report'], runtime_image=built['executable']['image'],
        selected_targets=args.selected_targets, results=[], failed_launch=None,
        candidate_native_objects=102, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, full_native15_consumers_completed=False,
        guest_credit_transferred=False, historical_reports_rewritten=False, validator_functions_replaced=False,
        guest_executions=0, privileged_host_calls=0, full_semantic_replay_added_by_adapter=False,
        full_linux_acceptance='HOLD', per_consumer_timeout_seconds=args.timeout)
    def save():
        candidate.write_json(output / 'report.json', report)
    try:
        inputs = sources(candidate, matrix, built, selection)
        report.update(source_inputs=inputs, input_snapshots=candidate.save_inputs(output, inputs),
            tools={'python': identity(sys.executable)}, all_inputs_frozen_monotonic_ns=time.monotonic_ns())
        save()
        for row in selected:
            directory = output / row[0]
            argv = native.command(row, selection, report['tools']['python']['path'], directory)
            launch = dict(command=argv, cwd=selection['original_root'], timeout_seconds=args.timeout,
                started_monotonic_ns=time.monotonic_ns(), timed_out=False, automatic_retry=False, returncode=None)
            report['failed_launch'] = launch
            save()
            stdout, stderr = (output / (row[0] + '.' + stream) for stream in ('stdout', 'stderr'))
            try:
                with stdout.open('xb') as out, stderr.open('xb') as err:
                    process = subprocess.Popen(argv, cwd=selection['original_root'], stdout=out, stderr=err, start_new_session=True)
                    launch['pid'] = process.pid
                    try:
                        launch['returncode'] = process.wait(timeout=args.timeout)
                    except BaseException:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait()
                        launch['returncode'] = process.returncode
                        raise
            except subprocess.TimeoutExpired:
                launch['timed_out'] = True
                raise
            finally:
                launch.update(finished_monotonic_ns=time.monotonic_ns(), stdout=identity(stdout), stderr=identity(stderr))
                save()
            require(launch['returncode'] == 0, 'Original native consumer failed: ' + row[0])
            observation = native.check_original(row, directory, selection)
            report['results'].append(dict(target=row[0], launch=launch, observation=observation))
            report['failed_launch'] = None
            save()
            print(row[0] + ' PASS', flush=True)
        require(sources(candidate, matrix, built, selection) == inputs, 'Native campaign sources changed')
        report.update(status='PASS', completed_original_consumers=len(selected),
            full_native15_consumers_completed=selected == native.targets(), artifact_files=native.census(output, ('report.json',)))
        report['saved_artifact_readback'] = verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), full_native15_consumers_completed=False,
            artifact_files=native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ('status', 'completed_original_consumers',
        'full_native15_consumers_completed', 'guest_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

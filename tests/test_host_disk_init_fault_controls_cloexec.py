#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the unchanged ioctl/cloexec caller once with runtime102 ownership."""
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
    raise SystemExit('Cloexec caller qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_cloexec_support as support

roles, native = support.roles, support.native
require, identity, read = roles.require, roles.identity, roles.read_receipt
SCHEMA = 'heptakernel.disk-init-fault-controls-cloexec-caller.v1'


def scope(report):
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and
            report['target'] == support.TARGET and report['failed_launch'] is None and
            report['candidate_native_objects'] == 102 and report['full_linux_acceptance'] == 'HOLD' and
            all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'guest_credit_transferred', 'historical_reports_rewritten',
                'validator_functions_replaced', 'full_semantic_replay_added_by_adapter')) and
            all(type(report[key]) is int and report[key] == 0 for key in
                ('guest_executions', 'privileged_host_calls', 'new_linux_executions', 'new_hia_compiler_executions')) and
            report['full_original_cloexec_caller_completed'] is True and
            report['original_consumer_main_executed'] is True and
            type(report['completed_original_consumers']) is int and report['completed_original_consumers'] == 1 and
            type(report['actual_native_caller_calls']) is int and report['actual_native_caller_calls'] == 734 and
            report['saved_verification_scope'] == 'artifact/full-case-catalog/full-blob readback',
            'Cloexec caller qualification scope differs')


def sources(candidate, matrix, built, selection):
    return support.source_inputs(candidate, matrix, built, Path(__file__).resolve(), selection)


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    scope(report)
    candidate, matrix, built, observer, reference, selection = support.select(
        report['runtime_report']['path'], report['linux_reference_report']['path'])
    require(report['selection'] == selection and report['runtime_report'] == selection['runtime_report'] and
            report['runtime_image'] == built['executable']['image'] and
            report['linux_reference_report'] == selection['linux_reference']['report'] and
            report['candidate_before'] == report['candidate_after'] ==
                dict(report=selection['runtime_report'], image=built['executable']['image']),
            'Cloexec complete candidate, original components or independent Linux reference changed')
    inputs = sources(candidate, matrix, built, selection)
    require(inputs == report['source_inputs'] and set(inputs) == set(report['input_snapshots']),
            'Cloexec frozen source inventory differs')
    for name, row in inputs.items():
        require(read(row) == read(report['input_snapshots'][name]), 'Cloexec input snapshot differs')
    require(set(report['tools']) == {'python'}, 'Cloexec driver tool inventory differs')
    read(report['tools']['python'])
    output = Path(report['output'])
    require(output.is_absolute() and output.resolve() == output and
            type(report['all_inputs_frozen_monotonic_ns']) is int and
            report['all_inputs_frozen_monotonic_ns'] > built['image_frozen_monotonic_ns'] and
            type(report['timeout_seconds']) is int and 0 < report['timeout_seconds'] <= 3600 and
            report['artifact_files'] == native.census(output, ('report.json',)),
            'Cloexec complete artifact census or chronology differs')
    directory = output / support.TARGET
    launch = report['launch']
    require(launch['command'] == support.command(selection, report['tools']['python']['path'], directory) and
            launch['cwd'] == selection['original_root'] and type(launch['returncode']) is int and launch['returncode'] == 0 and
            launch['timed_out'] is False and launch['automatic_retry'] is False and
            type(launch['pid']) is int and launch['pid'] > 0 and
            type(launch['started_monotonic_ns']) is int and type(launch['finished_monotonic_ns']) is int and
            report['all_inputs_frozen_monotonic_ns'] < launch['started_monotonic_ns'] < launch['finished_monotonic_ns'] and
            launch['timeout_seconds'] == report['timeout_seconds'], 'Cloexec original launch or terminal state changed')
    for stream in ('stdout', 'stderr'):
        require(launch[stream]['path'] == str(output / (support.TARGET + '.' + stream)), 'Cloexec terminal log role changed')
    observation = support.original_readback(observer, reference, selection, directory, inputs)
    require(report['observation'] == observation and observation['original_python'] == report['tools']['python'],
            'Cloexec original result or interpreter changed')
    support.terminal_logs(launch, observation)
    require(report['artifact_files'] == native.census(output, ('report.json',)) and
            sources(candidate, matrix, built, selection) == inputs, 'Cloexec readback changed its sources or artifacts')
    for receipt in inputs.values():
        read(receipt)
    read(report['runtime_report'])
    read(report['runtime_image'])
    read(report['linux_reference_report'])
    return dict(status='PASS', original_consumers=1, original_native_calls_reread=734,
        original_case_catalog_reread=522, complete_three_objects_bound_to_runtime102=True,
        complete_candidate_verified_after_original_main=True,
        original_linux_host_pc_q35_raw_observations_reread=738,
        saved_verification_scope='artifact/full-case-catalog/full-blob readback',
        new_native_calls=0, new_linux_executions=0, new_guest_executions=0, new_compiler_executions=0,
        full_semantic_replay_added_by_adapter=False, full_linux_acceptance='HOLD')


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'linux-reference-report', 'output', 'verify-report'):
        result.add_argument('--' + name, type=Path)
    result.add_argument('--timeout', type=int, default=1800)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.linux_reference_report, args.output)) and args.timeout == 1800,
                'Cloexec saved readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(args.runtime_report and args.linux_reference_report and args.output and 0 < args.timeout <= 3600,
            'Explicit candidate, original Linux reference and fresh output required')
    candidate, matrix, built, observer, reference, selection = support.select(args.runtime_report, args.linux_reference_report)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), target=support.TARGET, selection=selection,
        runtime_report=selection['runtime_report'], runtime_image=built['executable']['image'],
        linux_reference_report=selection['linux_reference']['report'],
        candidate_before=dict(report=selection['runtime_report'], image=built['executable']['image']),
        failed_launch=None, candidate_native_objects=102, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, full_original_cloexec_caller_completed=False,
        original_consumer_main_executed=False, guest_credit_transferred=False, historical_reports_rewritten=False,
        validator_functions_replaced=False, guest_executions=0, privileged_host_calls=0,
        new_linux_executions=0, new_hia_compiler_executions=0, full_semantic_replay_added_by_adapter=False,
        saved_verification_scope='artifact/full-case-catalog/full-blob readback',
        full_linux_acceptance='HOLD', timeout_seconds=args.timeout)
    def save():
        candidate.write_json(output / 'report.json', report)
    try:
        inputs = sources(candidate, matrix, built, selection)
        report.update(source_inputs=inputs, input_snapshots=candidate.save_inputs(output, inputs),
            tools={'python': identity(sys.executable)}, all_inputs_frozen_monotonic_ns=time.monotonic_ns())
        directory = output / support.TARGET
        command = support.command(selection, report['tools']['python']['path'], directory)
        launch = dict(command=command, cwd=selection['original_root'], timeout_seconds=args.timeout,
            started_monotonic_ns=time.monotonic_ns(), timed_out=False, automatic_retry=False, returncode=None)
        report['failed_launch'] = launch
        save()
        stdout, stderr = (output / (support.TARGET + '.' + stream) for stream in ('stdout', 'stderr'))
        try:
            with stdout.open('xb') as out, stderr.open('xb') as err:
                process = subprocess.Popen(command, cwd=selection['original_root'], stdout=out, stderr=err, start_new_session=True)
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
        require(launch['returncode'] == 0, 'Original ioctl/cloexec caller failed')
        observation = support.original_readback(observer, reference, selection, directory, inputs)
        support.terminal_logs(launch, observation)
        require(sources(candidate, matrix, built, selection) == inputs, 'Cloexec sources changed during original execution')
        report.update(status='PASS', launch=launch, observation=observation, failed_launch=None,
            completed_original_consumers=1, actual_native_caller_calls=observation['original_counts']['native_caller_calls'],
            full_original_cloexec_caller_completed=True, original_consumer_main_executed=True,
            candidate_after=dict(report=identity(report['runtime_report']['path']), image=identity(report['runtime_image']['path'])),
            artifact_files=native.census(output, ('report.json',)))
        report['saved_artifact_readback'] = verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), full_original_cloexec_caller_completed=False,
            artifact_files=native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ('status', 'completed_original_consumers', 'actual_native_caller_calls',
        'guest_executions', 'new_linux_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

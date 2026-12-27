#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run both unchanged owned-stat metadata mains with complete runtime102 binding."""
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
    raise SystemExit('Metadata qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_stat_metadata_support as support

roles, native = support.roles, support.native
require, identity, read = roles.require, roles.identity, roles.read_receipt
SCHEMA = 'heptakernel.disk-init-fault-controls-stat-metadata.v1'


def scope(report):
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and report['target'] == support.TARGET and
            report['failed_launch'] is None and report['candidate_native_objects'] == 102 and
            report['full_linux_acceptance'] == 'HOLD' and
            all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'guest_credit_transferred', 'historical_reports_rewritten',
                'validator_functions_replaced', 'original_make_invoked', 'actual_frame_normalization_qualified')) and
            all(type(report[key]) is int and report[key] == 0 for key in ('guest_executions', 'privileged_host_calls')) and
            report['host_authored_normalization'] is True and report['original_path_object_host_only'] is True and
            report['both_original_mains_executed'] is True and report['full_original_metadata_consumer_completed'] is True and
            type(report['completed_original_consumers']) is int and report['completed_original_consumers'] == 1 and
            type(report['actual_native_calls']) is int and report['actual_native_calls'] > 0 and
            type(report['original_metadata_native_calls']) is int and report['original_metadata_native_calls'] > 0 and
            type(report['reference_prelink_gate_calls']) is int and report['reference_prelink_gate_calls'] == 1 and
            report['actual_native_calls'] == report['original_metadata_native_calls'] + report['reference_prelink_gate_calls'] and
            report['actual_hia_compiler_executions'] == dict(views=2, core=1) and
            report['ordinary_tool_invocations'] == dict(ld=2, nm=4) and
            all(type(value) is int for counts in (report['actual_hia_compiler_executions'],
                report['ordinary_tool_invocations']) for value in counts.values()) and
            report['saved_verification_scope'] == 'complete saved metadata roots and original case/model/artifact readback',
            'Metadata qualification scope differs')


def sources(candidate, matrix, built, selection):
    return support.source_inputs(candidate, matrix, built, Path(__file__).resolve(), selection)


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    scope(report)
    selected = report['selection']
    candidate, matrix, built, observer, selection = support.select(report['runtime_report']['path'],
        selected['compilers']['core']['path'], Path(selected['compilers']['views']['path']).parent)
    require(report['selection'] == selection and report['runtime_report'] == selection['runtime_report'] and
            report['runtime_image'] == built['executable']['image'] and
            report['candidate_before'] == report['candidate_after'] ==
                dict(report=selection['runtime_report'], image=built['executable']['image']),
            'Metadata complete candidate, provider graph or compiler roles changed')
    inputs = sources(candidate, matrix, built, selection)
    require(inputs == report['source_inputs'] and set(inputs) == set(report['input_snapshots']),
            'Metadata frozen source inventory differs')
    support.snapshot_inputs(inputs, report['input_snapshots'], Path(report['output']))
    require(set(report['tools']) == {'python'}, 'Metadata driver interpreter inventory differs')
    read(report['tools']['python'])
    output = Path(report['output'])
    support.admit_output(output, selection, existing=True)
    require(output.is_absolute() and output.resolve() == output and
            type(report['all_inputs_frozen_monotonic_ns']) is int and
            report['all_inputs_frozen_monotonic_ns'] > built['image_frozen_monotonic_ns'] and
            type(report['timeout_seconds']) is int and 0 < report['timeout_seconds'] <= 3600 and
            report['artifact_files'] == native.census(output, ('report.json',)),
            'Metadata output census or chronology differs')
    expected = support.commands(selection, report['tools']['python']['path'], output)
    require(len(report['launches']) == len(expected) == 2, 'Metadata original main inventory differs')
    previous = report['all_inputs_frozen_monotonic_ns']
    for (stage, command), launch in zip(expected, report['launches'], strict=True):
        require(launch['stage'] == stage and launch['command'] == command and launch['cwd'] == selection['original_root'] and
                type(launch['returncode']) is int and launch['returncode'] == 0 and launch['timed_out'] is False and
                launch['automatic_retry'] is False and type(launch['pid']) is int and launch['pid'] > 0 and
                type(launch['started_monotonic_ns']) is int and type(launch['finished_monotonic_ns']) is int and
                previous < launch['started_monotonic_ns'] < launch['finished_monotonic_ns'] and
                launch['timeout_seconds'] == report['timeout_seconds'], 'Metadata original launch or order differs')
        previous = launch['finished_monotonic_ns']
        for stream in ('stdout', 'stderr'):
            require(launch[stream]['path'] == str(output / (stage + '.' + stream)), 'Metadata original log role differs')
            read(launch[stream])
    observation = support.original_readback(observer, selection, output, inputs)
    require(observation == report['observation'] and
            report['original_reference_build'] == observation['original_reference'] and
            report['original_metadata_native_calls'] == observation['original_counts']['total_native_calls'] and
            report['reference_prelink_gate_calls'] == observation['original_reference']['actual_reference_prelink_gate_calls'] and
            report['actual_hia_compiler_executions'] == observation['original_reference']['actual_hia_compiler_executions'] and
            report['ordinary_tool_invocations'] == observation['original_reference']['ordinary_tool_invocations'],
            'Metadata original result, counters or artifacts changed')
    support.terminal_logs(report['launches'], observation)
    require(sources(candidate, matrix, built, selection) == inputs and
            report['artifact_files'] == native.census(output, ('report.json',)),
            'Metadata readback changed its source or artifacts')
    for row in inputs.values():
        read(row)
    read(report['runtime_report'])
    read(report['runtime_image'])
    return dict(status='PASS', original_runtime_consumers=1, original_mains=2,
        original_metadata_native_calls_reread=report['original_metadata_native_calls'],
        original_reference_prelink_gate_calls_reread=report['reference_prelink_gate_calls'],
        original_native_calls_reread=report['actual_native_calls'],
        original_hia_compiler_executions_reread=report['actual_hia_compiler_executions'],
        original_ordinary_tool_invocations_reread=report['ordinary_tool_invocations'],
        original_fixtures_reread=observation['trace_readback']['ordered_fixtures'],
        complete_provider_objects_bound_to_runtime102=True, complete_candidate_verified_after_original_mains=True,
        saved_guard_bytes=0, saved_packet_call_outputs=0, saved_original_path_stage_outputs=0,
        new_native_calls=0, new_compiler_executions=0, new_guest_executions=0,
        host_authored_normalization=True, actual_frame_normalization_qualified=False,
        original_path_object_host_only=True, original_make_invoked=False, full_linux_acceptance='HOLD')


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'core-compiler', 'views-compiler-dir', 'output', 'verify-report'):
        result.add_argument('--' + name, type=Path)
    result.add_argument('--timeout', type=int, default=1800)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.core_compiler, args.views_compiler_dir, args.output)) and args.timeout == 1800,
                'Metadata saved verification arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.core_compiler, args.views_compiler_dir, args.output)) and 0 < args.timeout <= 3600,
            'Explicit candidate, original compiler roles and fresh output required')
    candidate, matrix, built, observer, selection = support.select(args.runtime_report, args.core_compiler, args.views_compiler_dir)
    output = support.admit_output(args.output, selection)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), target=support.TARGET, selection=selection,
        runtime_report=selection['runtime_report'], runtime_image=built['executable']['image'],
        candidate_before=dict(report=selection['runtime_report'], image=built['executable']['image']),
        failed_launch=None, launches=[], candidate_native_objects=102, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, full_original_metadata_consumer_completed=False,
        both_original_mains_executed=False, original_make_invoked=False, guest_credit_transferred=False,
        historical_reports_rewritten=False, validator_functions_replaced=False, guest_executions=0,
        privileged_host_calls=0, host_authored_normalization=True, original_path_object_host_only=True,
        actual_frame_normalization_qualified=False, full_linux_acceptance='HOLD', timeout_seconds=args.timeout,
        saved_verification_scope='complete saved metadata roots and original case/model/artifact readback')
    def save():
        candidate.write_json(output / 'report.json', report)
    try:
        inputs = sources(candidate, matrix, built, selection)
        report.update(source_inputs=inputs, input_snapshots=candidate.save_inputs(output, inputs),
            tools={'python': identity(sys.executable)}, all_inputs_frozen_monotonic_ns=time.monotonic_ns())
        save()
        for stage, command in support.commands(selection, report['tools']['python']['path'], output):
            launch = dict(stage=stage, command=command, cwd=selection['original_root'], timeout_seconds=args.timeout,
                started_monotonic_ns=time.monotonic_ns(), timed_out=False, automatic_retry=False, returncode=None)
            report['failed_launch'] = launch
            save()
            stdout, stderr = (output / (stage + '.' + stream) for stream in ('stdout', 'stderr'))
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
            require(launch['returncode'] == 0, 'Original metadata stage failed: ' + stage)
            report['launches'].append(launch)
            report['failed_launch'] = None
            if stage == 'original-path-build':
                report['original_reference_build'] = support.reference_readback(observer, selection, output / 'original-path', inputs)
            save()
        observation = support.original_readback(observer, selection, output, inputs)
        support.terminal_logs(report['launches'], observation)
        require(sources(candidate, matrix, built, selection) == inputs, 'Metadata source census changed during original mains')
        report.update(status='PASS', observation=observation, completed_original_consumers=1,
            original_metadata_native_calls=observation['original_counts']['total_native_calls'],
            reference_prelink_gate_calls=observation['original_reference']['actual_reference_prelink_gate_calls'],
            actual_native_calls=observation['original_counts']['total_native_calls'] +
                observation['original_reference']['actual_reference_prelink_gate_calls'],
            actual_hia_compiler_executions=observation['original_reference']['actual_hia_compiler_executions'],
            ordinary_tool_invocations=observation['original_reference']['ordinary_tool_invocations'],
            both_original_mains_executed=True,
            full_original_metadata_consumer_completed=True,
            candidate_after=dict(report=identity(report['runtime_report']['path']), image=identity(report['runtime_image']['path'])),
            artifact_files=native.census(output, ('report.json',)))
        report['saved_readback'] = verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), full_original_metadata_consumer_completed=False,
            artifact_files=native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ('status', 'completed_original_consumers', 'original_metadata_native_calls',
        'reference_prelink_gate_calls', 'actual_native_calls', 'actual_hia_compiler_executions', 'ordinary_tool_invocations',
        'guest_executions', 'original_make_invoked', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

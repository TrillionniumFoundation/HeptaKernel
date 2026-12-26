#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and replay the original boot-stack controls on complete runtime102."""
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
    raise SystemExit('Boot-stack campaign requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_boot_stack_support as support
roles, native, require = support.roles, support.native, support.require
SCHEMA = 'heptakernel.disk-init-fault-controls-boot-stack.v1'


def inputs(candidate, matrix, built, selection):
    return support.sources(candidate, matrix, built, selection, Path(__file__).resolve())


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and
            report['target'] == support.TARGET and report['candidate_native_objects'] == 102 and
            report['original_main_executed'] is True and report['failed_launch'] is None and
            report['full_linux_acceptance'] == 'HOLD' and
            all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'original_make_recipe_executed',
                'original_profile_wrapper_executed', 'validator_functions_replaced')) and
            all(type(report[key]) is int and report[key] == 0 for key in
                ('guest_executions', 'native_executions', 'hia_compiler_executions', 'privileged_host_calls')) and
            report['fixture_assembler_executions'] == 42 and report['rejected_controls'] == 48 and
            report['positive_controls'] == 5, 'Boot-stack campaign scope differs')
    candidate, matrix, built, observer, selection = support.select(report['runtime_report']['path'])
    require(report['selection'] == selection and report['runtime_report'] == selection['runtime_selection']['runtime_report'] and
            report['runtime_image'] == built['executable']['image'], 'Boot-stack candidate binding changed')
    sources = inputs(candidate, matrix, built, selection)
    require(sources == report['source_inputs'], 'Boot-stack source inventory changed')
    output = Path(report['output'])
    support.publication.input_snapshots(sources, report['input_snapshots'], output)
    require(set(report['tools']) == {'python'}, 'Boot-stack driver tool inventory differs')
    roles.read_receipt(report['tools']['python'])
    require(report['artifact_files'] == native.census(output, ('report.json',)) and
            type(report['inputs_frozen_monotonic_ns']) is int and
            report['inputs_frozen_monotonic_ns'] > built['image_frozen_monotonic_ns'],
            'Boot-stack artifact inventory or chronology changed')
    directory, launch = output / support.TARGET, report['launch']
    require(launch['command'] == support.command(selection, report['tools']['python']['path'], directory) and
            launch['cwd'] == selection['original_root'] and type(launch['returncode']) is int and launch['returncode'] == 0 and
            launch['automatic_retry'] is False and launch['timed_out'] is False and
            report['inputs_frozen_monotonic_ns'] < launch['started_monotonic_ns'] < launch['finished_monotonic_ns'] and
            type(launch['pid']) is int and launch['pid'] > 0 and
            type(report['timeout_seconds']) is int and 0 < report['timeout_seconds'] <= 3600 and
            launch['timeout_seconds'] == report['timeout_seconds'], 'Original boot-stack launch differs')
    for stream in ('stdout', 'stderr'):
        require(launch[stream]['path'] == str(output / (support.TARGET + '.' + stream)), 'Boot-stack log role changed')
    require(not roles.read_receipt(launch['stderr']), 'Original boot-stack main emitted diagnostics')
    observation = support.original_readback(observer, built, selection, directory)
    require(observation == report['observation'] and
            [roles.strict_json(row) for row in roles.read_receipt(launch['stdout']).splitlines()] ==
            [observation['original_stdout_summary']], 'Original boot-stack semantic replay or terminal output differs')
    require(inputs(candidate, matrix, built, selection) == sources and
            native.census(output, ('report.json',)) == report['artifact_files'], 'Boot-stack replay changed retained evidence')
    return dict(status='PASS', original_main_count=1, complete_candidate_native_objects=102,
        positive_fixtures_replayed=5, assembled_refusals_replayed=37, image_and_boundary_refusals_replayed=11,
        new_assembler_executions=0, new_native_calls=0, new_guest_executions=0, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'output', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--timeout', type=int, default=1800)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not args.runtime_report and not args.output and args.timeout == 1800, 'Saved boot-stack arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(args.runtime_report and args.output and 0 < args.timeout <= 3600, 'Candidate and new output are required')
    candidate, matrix, built, observer, selection = support.select(args.runtime_report)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', target=support.TARGET, output=str(output), selection=selection,
        runtime_report=selection['runtime_selection']['runtime_report'], runtime_image=built['executable']['image'],
        candidate_native_objects=102, original_main_executed=False, original_make_recipe_executed=False,
        original_profile_wrapper_executed=False, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, validator_functions_replaced=False,
        guest_executions=0, native_executions=0, hia_compiler_executions=0, privileged_host_calls=0,
        full_linux_acceptance='HOLD', timeout_seconds=args.timeout, failed_launch=None)
    def save():
        candidate.write_json(output / 'report.json', report)
    try:
        sources = inputs(candidate, matrix, built, selection)
        report.update(source_inputs=sources, input_snapshots=candidate.save_inputs(output, sources),
            tools={'python': roles.identity(sys.executable)}, inputs_frozen_monotonic_ns=time.monotonic_ns())
        directory = output / support.TARGET
        launch = dict(command=support.command(selection, report['tools']['python']['path'], directory),
            cwd=selection['original_root'], timeout_seconds=args.timeout, started_monotonic_ns=time.monotonic_ns(),
            automatic_retry=False, timed_out=False, returncode=None)
        report['failed_launch'] = launch
        save()
        stdout, stderr = (output / (support.TARGET + '.' + stream) for stream in ('stdout', 'stderr'))
        try:
            with stdout.open('xb') as out, stderr.open('xb') as err:
                process = subprocess.Popen(launch['command'], cwd=launch['cwd'], stdout=out, stderr=err, start_new_session=True)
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
            launch.update(finished_monotonic_ns=time.monotonic_ns(), stdout=roles.identity(stdout), stderr=roles.identity(stderr))
            save()
        require(launch['returncode'] == 0, 'Original boot-stack main failed')
        observation = support.original_readback(observer, built, selection, directory)
        report.update(status='PASS', original_main_executed=True, launch=launch, failed_launch=None,
            observation=observation, fixture_assembler_executions=42, rejected_controls=48, positive_controls=5,
            artifact_files=native.census(output, ('report.json',)))
        report['saved_semantic_replay'] = verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), artifact_files=native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ('status', 'rejected_controls', 'positive_controls',
        'fixture_assembler_executions', 'guest_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

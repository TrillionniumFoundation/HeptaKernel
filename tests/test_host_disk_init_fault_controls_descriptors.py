#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the original descriptor main and replay complete saved payloads."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor evidence requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import disk_init_fault_controls_descriptors_support as support
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native

SCHEMA = 'heptakernel.disk-init-fault-controls-descriptors.v1'
require = roles.require


def verify(value):
    report = roles.strict_json(Path(value).read_bytes()) if isinstance(value, (str, Path)) else value
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and report['target'] == support.TARGET and
            report['candidate_native_objects'] == 102 and report['actual_native_calls'] == 5497 and
            report['actual_hia_compiler_executions'] == 12 and report['ordinary_linker_executions'] == 6 and
            report['failed_launch'] is None and report['full_linux_acceptance'] == 'HOLD' and
            all(report[k] is False for k in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'validator_functions_replaced', 'guest_credit_transferred')) and
            type(report['guest_executions']) is int and report['guest_executions'] == 0,
            'Descriptor campaign scope differs')
    candidate, matrix, built, observer, selected = support.select(report['runtime_report']['path'])
    require(report['selection'] == selected and report['runtime_report'] == selected['runtime_selection']['runtime_report'] and
            report['runtime_image'] == built['executable']['image'], 'Descriptor selected runtime changed')
    sources = support.source_inputs(candidate, matrix, built, Path(__file__), selected)
    require(report['source_inputs'] == sources and set(report['input_snapshots']) == set(sources),
            'Descriptor complete source inventory changed')
    output = Path(report['output'])
    require(output.is_absolute() and output.resolve() == output, 'Descriptor output root is not canonical')
    support.admit_output(output, selected['protected_output_roots'])
    for index, (name, row) in enumerate(sources.items()):
        snapshot = report['input_snapshots'][name]
        expected = output/'inputs'/('%04d-%s' % (index, Path(name).name))
        require(snapshot['path'] == str(expected) and roles.read_receipt(row) == roles.read_receipt(snapshot),
                'Descriptor source snapshot or path role differs')
    require(set(report['tools']) == {'python', 'ld'}, 'Descriptor tool roles differ')
    for row in report['tools'].values():
        roles.read_receipt(row)
    directory = output/support.TARGET
    launch = report['launch']
    require(type(report['timeout_seconds']) is int and 0 < report['timeout_seconds'] <= 3600 and
            all(type(launch[k]) is int for k in ('returncode', 'started_monotonic_ns', 'finished_monotonic_ns')) and
            set(launch['environment']) == {'PATH', 'TMPDIR'} and
            all(type(v) is str for v in launch['environment'].values()) and
            Path(launch['environment']['TMPDIR']).is_absolute() and
            str(Path(shutil.which('ld', path=launch['environment']['PATH'])).resolve()) == report['tools']['ld']['path'],
            'Descriptor process types or linker environment differ')
    require(launch['command'] == support.command(selected, report['tools']['python']['path'], directory) and
            launch['cwd'] == selected['original_root'] and launch['returncode'] == 0 and
            launch['timed_out'] is False and launch['automatic_retry'] is False and
            type(report['inputs_frozen_monotonic_ns']) is int and
            built['image_frozen_monotonic_ns'] < report['inputs_frozen_monotonic_ns'] <
                launch['started_monotonic_ns'] < launch['finished_monotonic_ns'] and
            launch['timeout_seconds'] == report['timeout_seconds'], 'Descriptor original process record differs')
    for stream in ('stdout', 'stderr'):
        require(launch[stream]['path'] == str(output/(support.TARGET+'.'+stream)), 'Descriptor log role differs')
        roles.read_receipt(launch[stream])
    support.process_result(launch)
    require(report['artifact_files'] == native.census(output, ('report.json',)), 'Descriptor artifact inventory changed')
    require(report['observation'] == support.check_original(observer, directory, selected),
            'Descriptor original observations or independent replay differ')
    require(support.source_inputs(candidate, matrix, built, Path(__file__), selected) == sources and
            report['artifact_files'] == native.census(output, ('report.json',)), 'Descriptor readback modified inputs')
    return dict(status='PASS', original_main_calls_reread=5497, complete_payload_calls_replayed=5482,
        complete_payload_bytes_replayed=35084800, compiled_control_output_hashes_replayed=6,
        saved_canary_bytes=0, new_native_calls=0, new_hia_compiler_executions=0,
        new_linker_executions=0, new_guest_executions=0, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'output', 'verify-report'):
        parser.add_argument('--'+name, type=Path)
    parser.add_argument('--timeout', type=int, default=1800)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not args.runtime_report and not args.output and args.timeout == 1800,
                'Descriptor readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True)); return
    require(args.runtime_report and args.output and 0 < args.timeout <= 3600, 'Missing descriptor execution inputs')
    candidate, matrix, built, observer, selected = support.select(args.runtime_report)
    output = support.admit_output(args.output, selected['protected_output_roots'])
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', target=support.TARGET, output=str(output), selection=selected,
        runtime_report=selected['runtime_selection']['runtime_report'], runtime_image=built['executable']['image'],
        failed_launch=None, candidate_native_objects=102, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, validator_functions_replaced=False,
        guest_credit_transferred=False, guest_executions=0, full_linux_acceptance='HOLD', timeout_seconds=args.timeout)
    def save():
        candidate.write_json(output/'report.json', report)
    try:
        sources = support.source_inputs(candidate, matrix, built, Path(__file__), selected)
        report.update(source_inputs=sources, input_snapshots=candidate.save_inputs(output, sources),
            tools={'python': roles.identity(sys.executable), 'ld': roles.identity(shutil.which('ld'))},
            inputs_frozen_monotonic_ns=time.monotonic_ns())
        save()
        directory = output/support.TARGET
        environment = dict(PATH=os.environ['PATH'], TMPDIR=os.environ.get('TMPDIR', '/tmp'))
        launch = dict(command=support.command(selected, report['tools']['python']['path'], directory),
            cwd=selected['original_root'], environment=environment, timeout_seconds=args.timeout,
            started_monotonic_ns=time.monotonic_ns(), timed_out=False, automatic_retry=False, returncode=None)
        report['failed_launch'] = launch; save()
        stdout, stderr = (output/(support.TARGET+'.'+stream) for stream in ('stdout', 'stderr'))
        launch_original(launch, stdout, stderr, save)
        require(launch['returncode'] == 0, 'Original descriptor main failed')
        observation = support.check_original(observer, directory, selected)
        report.update(status='PASS', failed_launch=None, launch=launch, observation=observation,
            actual_native_calls=observation['actual_native_calls_in_original_main'],
            actual_hia_compiler_executions=observation['original_hia_compiler_executions'],
            ordinary_linker_executions=observation['ordinary_control_linker_executions'],
            artifact_files=native.census(output, ('report.json',)))
        report['saved_readback'] = verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), artifact_files=native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({k: report[k] for k in ('status', 'actual_native_calls', 'actual_hia_compiler_executions',
        'ordinary_linker_executions', 'guest_executions', 'full_linux_acceptance')}, sort_keys=True))


def launch_original(launch, stdout, stderr, save):
    try:
        with stdout.open('xb') as out, stderr.open('xb') as err:
            child = subprocess.Popen(launch['command'], cwd=launch['cwd'], env=launch['environment'],
                stdout=out, stderr=err, start_new_session=True)
            launch['pid'] = child.pid
            try:
                launch['returncode'] = child.wait(timeout=launch['timeout_seconds'])
            except BaseException:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(); launch['returncode'] = child.returncode
                raise
    except subprocess.TimeoutExpired:
        launch['timed_out'] = True
        raise
    finally:
        launch.update(finished_monotonic_ns=time.monotonic_ns(),
            stdout=roles.identity(stdout), stderr=roles.identity(stderr))
        save()


if __name__ == '__main__':
    main()

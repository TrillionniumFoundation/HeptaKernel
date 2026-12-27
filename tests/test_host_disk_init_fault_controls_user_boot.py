#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute unchanged paging/context mains and replay their complete observations."""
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
    raise SystemExit('User-boot evidence requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_user_boot_support as support
import disk_init_fault_controls_user_boot_trace as trace
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native

SCHEMA = 'heptakernel.disk-init-fault-controls-user-boot.v1'
require = roles.require


def scope(report):
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and
            report['full_linux_acceptance'] == 'HOLD' and report['failed_launches'] is None and
            type(report['candidate_native_objects']) is int and report['candidate_native_objects'] == 102 and
            all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'validator_functions_replaced', 'guest_credit_transferred',
                'original_make_executed', 'physical_page_contents_accessed', 'physical_reclamation_qualified',
                'general_memory_management_qualified', 'smp_or_concurrent_allocation_qualified')),
            'User-boot campaign scope differs')
    require(set(report['launches']) == set(report['observations']) == {row[0] for row in support.CONSUMERS},
            'Original native main inventory differs')
    totals = dict(actual_native_calls=sum(row['original_main_native_calls'] for row in report['observations'].values()),
        actual_hia_compiler_executions=12, ordinary_linker_executions=6, guest_executions=0,
        saved_canary_bytes=0)
    require(all(type(report[key]) is int and report[key] == value for key, value in totals.items()) and
            totals['actual_native_calls'] > 0, 'User-boot execution totals differ')


def oracle_files(observers, output, write=False):
    result = {}
    directory = output / 'replay-sources'
    if write:
        directory.mkdir()
    for kind, observer in observers.items():
        source, contract = trace.sources(kind, Path(observer.__file__).read_bytes())
        path = directory / (kind + '-original-functions.py')
        contract_path = directory / (kind + '-contract.json')
        if write:
            path.write_bytes(source)
            contract_path.write_text(json.dumps(contract, sort_keys=True, indent=2) + '\n')
        require(path.read_bytes() == source and trace.same(roles.strict_json(contract_path.read_bytes()), contract),
                'Complete original observer derivation or retained contract changed')
        result[kind] = dict(source=roles.identity(path), contract=roles.identity(contract_path), derivation=contract)
    return result


def verify(value):
    original = roles.identity(value) if isinstance(value, (str, Path)) else None
    report = roles.strict_json(roles.read_receipt(original)) if original else value
    scope(report)
    candidate, matrix, built, observers, selected = support.select(report['runtime_report']['path'])
    require(trace.same(report['selection'], selected) and
            report['runtime_report'] == selected['boot_selection']['runtime_selection']['runtime_report'] and
            report['runtime_image'] == built['executable']['image'], 'Selected runtime or original graph changed')
    sources = support.source_inputs(candidate, matrix, built, Path(__file__), selected)
    require(report['source_inputs'] == sources and set(report['input_snapshots']) == set(sources),
            'Source inventory differs')
    output = Path(report['output'])
    require(output.is_absolute() and output.resolve() == output, 'Noncanonical evidence root')
    support.boot.admit_output(output, selected['protected_output_roots'])
    for index, (name, row) in enumerate(sources.items()):
        snapshot = report['input_snapshots'][name]
        require(snapshot['path'] == str(output / 'inputs' / ('%04d-%s' % (index, Path(name).name))) and
                roles.read_receipt(row) == roles.read_receipt(snapshot), 'Input snapshot or exact source role differs')
    require(set(report['tools']) == {'python', 'ld'} and report['tools']['ld'] == selected['control_linker'] and
            report['original_oracle_sources'] == oracle_files(observers, output), 'Tools or oracle inventory differs')
    for row in report['tools'].values():
        roles.read_receipt(row)
    require(type(report['timeout_seconds']) is int and 0 < report['timeout_seconds'] <= 3600 and
            type(report['inputs_frozen_monotonic_ns']) is int and
            built['image_frozen_monotonic_ns'] < report['inputs_frozen_monotonic_ns'], 'Input freeze ordering differs')
    observed = {}
    for row in support.CONSUMERS:
        kind, target, *_ = row
        launch = report['launches'][kind]; directory = output / target
        require(all(type(launch[key]) is int for key in ('returncode', 'started_monotonic_ns', 'finished_monotonic_ns')) and
                launch['returncode'] == 0 and launch['timed_out'] is False and launch['automatic_retry'] is False and
                launch['cwd'] == selected['original_root'] and
                launch['command'] == support.command(row, selected, report['tools']['python']['path'], directory) and
                launch['timeout_seconds'] == report['timeout_seconds'] and
                report['inputs_frozen_monotonic_ns'] < launch['started_monotonic_ns'] < launch['finished_monotonic_ns'] and
                set(launch['environment']) == {'PATH', 'TMPDIR'} and
                type(launch['environment']['PATH']) is str and bool(launch['environment']['PATH']) and
                launch['environment']['TMPDIR'] == str(output / 'temporary' / kind) and
                str(Path(shutil.which('ld', path=launch['environment']['PATH'])).resolve()) == report['tools']['ld']['path'],
                'Original native main launch or environment differs')
        for stream in ('stdout', 'stderr'):
            require(launch[stream]['path'] == str(output / (target + '.' + stream)), 'Original process log role differs')
            roles.read_receipt(launch[stream])
        observed[kind] = support.check_original(row, observers[kind], directory, selected)
        require(trace.same(report['observations'][kind], observed[kind]), 'Complete original user-boot replay changed')
        support.process_result(launch, observed[kind]['original_terminal_summary'])
    require(report['artifact_files'] == native.census(output, ('report.json',)) and
            sources == support.source_inputs(candidate, matrix, built, Path(__file__), selected),
            'Source or complete output inventory changed during replay')
    if original:
        roles.read_receipt(original)
    return dict(status='PASS', original_main_calls_reread=sum(row['original_main_native_calls'] for row in observed.values()),
        complete_saved_records_replayed=sum(row['payload_semantic_replay']['complete_saved_records_replayed'] for row in observed.values()),
        complete_ordered_original_catalogs_replayed=2, protected_original_child_cases_bound=7,
        compiled_control_hashes_replayed=6, saved_canary_bytes=0,
        raw_protected_child_postimages_saved=False, raw_compiled_control_postimages_saved=False, new_native_calls=0,
        new_hia_compiler_executions=0, new_linker_executions=0, new_guest_executions=0,
        full_linux_acceptance='HOLD')


def execute_originals(report, output, save):
    children = []
    try:
        for row in support.CONSUMERS:
            kind, target, *_ = row
            launch = report['launches'][kind]
            stdout, stderr = (output / (target + '.' + name) for name in ('stdout', 'stderr'))
            with stdout.open('xb') as out, stderr.open('xb') as err:
                launch['started_monotonic_ns'] = time.monotonic_ns()
                child = subprocess.Popen(launch['command'], cwd=launch['cwd'], env=launch['environment'],
                    stdout=out, stderr=err, start_new_session=True)
            launch['pid'] = child.pid
            children.append((child, launch, stdout, stderr))
            save()
        for child, launch, _, _ in children:
            remaining = launch['timeout_seconds'] - (time.monotonic_ns() - launch['started_monotonic_ns']) / 1e9
            try:
                launch['returncode'] = child.wait(timeout=max(0, remaining))
            except subprocess.TimeoutExpired:
                launch['timed_out'] = True
                raise
            launch['finished_monotonic_ns'] = time.monotonic_ns()
            require(launch['returncode'] == 0, 'Original paging/context main failed')
    finally:
        for child, launch, stdout, stderr in children:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
            launch['returncode'] = child.returncode
            launch.setdefault('finished_monotonic_ns', time.monotonic_ns())
            launch.update(stdout=roles.identity(stdout), stderr=roles.identity(stderr))
        save()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('runtime-report', 'output', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--timeout', type=int, default=3300)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not args.runtime_report and not args.output and args.timeout == 3300, 'Readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(args.runtime_report and args.output and 0 < args.timeout <= 3600, 'Missing original-main execution inputs')
    candidate, matrix, built, observers, selected = support.select(args.runtime_report)
    output = support.boot.admit_output(args.output, selected['protected_output_roots'])
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), selection=selected,
        runtime_report=selected['boot_selection']['runtime_selection']['runtime_report'], runtime_image=built['executable']['image'],
        candidate_native_objects=102, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, validator_functions_replaced=False,
        guest_credit_transferred=False, original_make_executed=False, physical_page_contents_accessed=False,
        physical_reclamation_qualified=False, general_memory_management_qualified=False,
        smp_or_concurrent_allocation_qualified=False, guest_executions=0, saved_canary_bytes=0,
        full_linux_acceptance='HOLD', timeout_seconds=args.timeout, launches={}, failed_launches={})
    def save():
        candidate.write_json(output / 'report.json', report)
    try:
        sources = support.source_inputs(candidate, matrix, built, Path(__file__), selected)
        report.update(source_inputs=sources, input_snapshots=candidate.save_inputs(output, sources),
            tools={'python': roles.identity(sys.executable), 'ld': roles.identity(shutil.which('ld'))},
            original_oracle_sources=oracle_files(observers, output, write=True),
            inputs_frozen_monotonic_ns=time.monotonic_ns())
        require(report['tools']['ld'] == selected['control_linker'], 'Original control linker differs from the admitted runtime tool')
        for row in support.CONSUMERS:
            kind, target, *_ = row
            temporary = output / 'temporary' / kind
            temporary.mkdir(parents=True)
            report['launches'][kind] = dict(command=support.command(row, selected, report['tools']['python']['path'], output / target),
                cwd=selected['original_root'], environment=dict(PATH=os.environ['PATH'], TMPDIR=str(temporary)),
                timeout_seconds=args.timeout, timed_out=False, automatic_retry=False)
        report['failed_launches'] = report['launches']
        save()
        execute_originals(report, output, save)
        observations = {row[0]: support.check_original(row, observers[row[0]], output / row[1], selected)
                        for row in support.CONSUMERS}
        for kind, observed in observations.items():
            support.process_result(report['launches'][kind], observed['original_terminal_summary'])
        require(sources == support.source_inputs(candidate, matrix, built, Path(__file__), selected),
                'Source inputs changed during original native execution')
        for row in report['tools'].values():
            roles.read_receipt(row)
        require(candidate.verify(args.runtime_report, rerun_stack=True, rerun_baseline=True) == built,
                'Candidate changed during original user-boot execution')
        report.update(status='PASS', failed_launches=None, observations=observations,
            actual_native_calls=sum(row['original_main_native_calls'] for row in observations.values()),
            actual_hia_compiler_executions=sum(row['actual_hia_compiler_executions'] for row in observations.values()),
            ordinary_linker_executions=sum(row['ordinary_linker_executions'] for row in observations.values()),
            artifact_files=native.census(output, ('report.json',)))
        scope(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), artifact_files=native.census(output, ('report.json',)))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ('status', 'actual_native_calls', 'actual_hia_compiler_executions',
        'ordinary_linker_executions', 'guest_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

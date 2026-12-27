#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently qualify saved original exec-fetch/prepare execution.

This runs no HIA caller, compiler, linker or guest. It verifies the complete
selected image and original component graphs, then reads every saved native
result through the original models and ordered catalogs. Its only new native
external processes are explicitly counted read-only debugfs references.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec acquisition qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'heptakernel.runtime102-exec-acquire-qualification.v1'
PRODUCER = 'tests/run_host_disk_init_fault_controls_exec_acquire.py'
READER = 'tools/disk_init_fault_controls_exec_acquire_trace.py'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'Repeated JSON member')
            result[key] = value
        return result
    def constant(value):
        raise ValueError('Nonfinite JSON number: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def load(name, path):
    require(name not in sys.modules, 'Qualification module is already loaded')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def bootstrap(path):
    raw = Path(path).read_bytes()
    report = strict_json(raw)
    require(report['schema'] == 'heptakernel.runtime102-exec-acquire-producer.v1' and
            report['status'] == 'EXECUTED', 'An actually completed original producer is required')
    rows = [row for row in report['source_inputs'].values() if row['path'].endswith('/' + PRODUCER)]
    require(len(rows) == 1, 'Missing or ambiguous original producer source')
    selected = Path(rows[0]['path']).resolve(strict=True)
    require(selected.read_bytes() == (ROOT / PRODUCER).read_bytes() and
            hashlib.sha256(selected.read_bytes()).hexdigest() == rows[0]['sha256'],
            'Selected original producer differs from reviewed source')
    frozen = selected.parents[1]
    sys.path[:0] = [str(frozen / 'tools'), str(frozen / 'tests')]
    producer = load('_qualified_original_exec_acquire_producer', selected)
    reader = load('_qualified_exec_acquire_trace', ROOT / READER)
    roles = producer.roles
    require(roles.ROOT == frozen and roles.strict_json(raw) == report,
            'Qualification source-root roles differ')
    return producer, reader, roles, report


def original_launches(producer, reader, roles, report, base, original, modules, reports):
    directory = Path(report['output'])
    compilers, tools = report['compilers'], report['tools']
    baseline = report['selection']['baseline_report']['path']
    common = ['--runtime-report', baseline, '--core-compiler', compilers['core']['path'],
              '--disjoint-compiler-dir', str(Path(compilers['disjoint']['path']).parent)]
    entries = (
        ('fetch', producer.SCRIPTS[0], [*common, '--output', str(directory / 'fetch')], True, 'fetch'),
        ('prepare-build', producer.SCRIPTS[1], [*common, '--views-compiler-dir',
            str(Path(compilers['views']['path']).parent), '--output', str(directory / 'prepare-native')], False, 'prepare-native'),
        ('prepare-host', producer.SCRIPTS[2], ['--native-report', str(directory / 'prepare-native' / 'report.json'),
            '--output', str(directory / 'prepare-host')], True, 'prepare-host'),
    )
    require(set(report['launches']) == {row[0] for row in entries}, 'Original three-stage launch inventory differs')
    wrapper = sys.modules['_exec_acquire_original_wrapper']
    for label, script, arguments, wrapped, component in entries:
        launch = report['launches'][label]
        command = [tools['python']['path'], '-I', '-S', '-B']
        if wrapped:
            command += [str(original / producer.native.ORIGINAL_WRAPPER), '--profile', 'frozen-open',
                        '--profile-report', baseline, '--']
        command += [str(original / script), *arguments]
        require(launch['command'] == command and launch['cwd'] == str(original) and
                launch['execution_mode'] == ('original-frozen-open-wrapper' if wrapped else 'original-direct-builder') and
                type(launch['returncode']) is int and launch['returncode'] == 0 and
                type(launch['pid']) is int and launch['pid'] > 0 and
                launch['timed_out'] is False and launch['automatic_retry'] is False and
                'cancelled_by_producer' not in launch and
                all(type(launch[k]) is int for k in ('timeout_seconds', 'started_monotonic_ns', 'finished_monotonic_ns')) and
                launch['timeout_seconds'] == 2400 and
                report['inputs_frozen_monotonic_ns'] < launch['started_monotonic_ns'] <
                launch['finished_monotonic_ns'] < report['finished_monotonic_ns'] and
                set(launch['environment']) == {'PATH', 'TMPDIR'} and
                type(launch['environment']['PATH']) is str and bool(launch['environment']['PATH']) and
                type(launch['environment']['TMPDIR']) is str and Path(launch['environment']['TMPDIR']).is_absolute(),
                'Original command, process, environment, chronology or exit differs')
        for stream in ('stdout', 'stderr'):
            require(launch[stream]['path'] == str(directory / (label + '.' + stream)), 'Process log role differs')
        require(roles.read_receipt(launch['stderr']) == b'', 'Original process stderr is not empty')
        stdout = roles.read_receipt(launch['stdout'])
        require(stdout.endswith(b'\n') and len(stdout.splitlines()) == (2 if wrapped else 1),
                'Original terminal summary count differs')
        lines = [roles.strict_json(line) for line in stdout.splitlines()]
        part = reports[component]
        if label == 'fetch':
            fields = ('status', 'total_cases', 'real_parser_cases', 'controlled_parser_cases', 'complete_root_bytes_compared')
            expected = {key: part[key] for key in fields}
        elif label == 'prepare-host':
            fields = ('status', 'native_calls', 'real_coordinator_calls', 'controlled_coordinator_calls',
                      'successful_real_cases', 'real_load_refusals', 'real_layout_refusals', 'shape_or_size_refusals')
            expected = {key: part[key] for key in fields}
        else:
            expected = dict(status='COMPILED', native_objects=3, preserved_provider_objects=2,
                            caller_text_bytes=part['caller']['text_bytes'])
        require(reader.same_json(lines[0], expected), 'Original terminal summary differs from saved observations')
        if not wrapped:
            continue
        require(reader.same_json(lines[1], dict(schema='heptakernel.disk-init-runtime-profile-consumer.v1',
            status='PASS', profile='frozen-open', consumer_status='PASS', runtime_qualified=False,
            guest_credit_transferred=False)), 'Original frozen-open wrapper terminal scope differs')
        wrapper_report = roles.strict_json((directory / (component + '-selection.json')).read_bytes())
        expected_wrapper = dict(schema='heptakernel.disk-init-runtime-profile-consumer.v1', status='PASS',
            profile='frozen-open', consumer=roles.identity(original / script), argv=[str(original / script), *arguments],
            output=str(directory / component), profile_report=report['selection']['baseline_report'],
            runtime_report=report['selection']['baseline_report'], image=base['executable']['image'],
            native_linked_object_count=101, selection=None, selected_open=None,
            argument_binding=wrapper.bind_arguments(original / script, arguments, Path(baseline), base),
            consumer_report=report['original_reports'][component], consumer_status='PASS',
            consumer_runtime_qualified=False, full_runtime_preflight_and_readback=True,
            selection_restored=True, consumer_sources_and_argument_receipts_reread=True,
            runtime_qualified=False, guest_credit_transferred=False, original_consumer_main_executed=True,
            validator_functions_replaced=False, historical_receipts_rewritten=False,
            consumer_artifact_manifest_modified=False, full_linux_acceptance='HOLD')
        require(set(wrapper_report) == set(expected_wrapper) | {'source_inputs'} and
                all(reader.same_json(wrapper_report[key], value) for key, value in expected_wrapper.items()),
                'Complete original frozen-open wrapper receipt differs')
        for row in wrapper_report['source_inputs'].values():
            roles.read_receipt(row)


def source_snapshots(roles, report):
    require(set(report['source_inputs']) == set(report['input_snapshots']), 'Source snapshot inventory differs')
    output = Path(report['output'])
    for index, (name, row) in enumerate(report['source_inputs'].items()):
        snapshot = report['input_snapshots'][name]
        require(snapshot['path'] == str(output / 'inputs' / ('%04d-%s' % (index, Path(name).name))) and
                roles.read_receipt(row) == roles.read_receipt(snapshot), 'Producer source snapshot differs')


def qualify(path, output):
    producer, reader, roles, report = bootstrap(path)
    source_receipt = roles.identity(path)
    require(report['original_mains_executed'] is True and
            all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
                'full_runtime_consumer_matrix_qualified', 'native_catalog_independently_qualified',
                'original_make_executed', 'validator_functions_replaced', 'historical_reports_rewritten')) and
            report['full_linux_acceptance'] == 'HOLD' and type(report['guest_executions']) is int and
            report['guest_executions'] == 0 and type(report['actual_original_processes']) is int and
            report['actual_original_processes'] == 3 and
            type(report['inputs_frozen_monotonic_ns']) is int and type(report['finished_monotonic_ns']) is int,
            'Original execution scope differs')
    candidate, matrix, built, base, original, binding, modules, recipes, compilers, sources = \
        producer.select(report['runtime_report']['path'])
    require(report['selection'] == binding and report['recipes'] == recipes and report['compilers'] == compilers and
            report['runtime_report'] == binding['runtime_report'] and report['runtime_image'] == built['executable']['image'] and
            report['source_inputs'] == sources, 'Original selection, recipe, source inventory or image differs')
    source_snapshots(roles, report)
    require(set(report['tools']) == {'cc', 'ld', 'mke2fs', 'debugfs', 'e2fsck', 'python'}, 'Producer tool inventory differs')
    for row in report['tools'].values():
        roles.read_receipt(row)
    directory = Path(report['output'])
    require(directory.is_absolute() and directory.resolve() == directory, 'Producer output is not canonical')
    require(set(report['original_reports']) == {'fetch', 'prepare-native', 'prepare-host'}, 'Original report inventory differs')
    reports = {}
    for name, receipt in report['original_reports'].items():
        require(receipt['path'] == str(directory / name / 'report.json'), 'Original component report role differs')
        reports[name] = roles.strict_json(roles.read_receipt(receipt))
    fetch, prepare, host = (reports[name] for name in ('fetch', 'prepare-native', 'prepare-host'))
    require(fetch['runtime_report'] == binding['baseline_report'] and
            fetch['native_report'] == roles.identity(directory / 'fetch/native/report.json') and
            fetch['native'] == roles.strict_json(roles.read_receipt(fetch['native_report'])) and
            host['native_report'] == report['original_reports']['prepare-native'], 'Original component input roles differ')
    modules[producer.SCRIPTS[0]].native.verify_coordinator(fetch['native'], base['native'])
    modules[producer.SCRIPTS[1]].verify(prepare)
    whole = built['executable']['executable_binding']['images'][0]['native']
    expected_graphs = {}
    for label, component, count in (('fetch', fetch['native'], 2), ('prepare', prepare, 3)):
        objects = producer.native.bind_component(component['graph'], 'usercopy_providers_report', whole)
        require(len(objects) == count, 'Original exec component graph size differs')
        expected_graphs[label] = dict(objects=objects, shared_library=component['shared_library'])
    require(report['new_graph_bindings'] == expected_graphs, 'Whole candidate object binding differs')
    for name in ('fetch', 'prepare-host'):
        part = reports[name]
        for relative, row in part['source_inputs'].items():
            require(row['path'] == str(original / relative) and
                    roles.read_receipt(row) == (directory / name / 'inputs' / relative).read_bytes(),
                    'Original observer source snapshot differs')
        for key, row in part['tools'].items():
            require(row == report['tools'][key], 'Original component tool role differs')
            roles.read_receipt(row)
    require(roles.read_receipt(host['controlled_source']) == modules[producer.SCRIPTS[2]].DOUBLES.encode(),
            'Original preparation control provider source differs')
    roles.read_receipt(host['controlled_library']); roles.read_receipt(fetch['parser_double'])
    require(host['controlled_source']['path'] == str(directory / 'prepare-host/provider-controls.c') and
            host['controlled_library']['path'] == str(directory / 'prepare-host/caller-controls.so') and
            fetch['parser_double']['path'] == str(directory / 'fetch/parser-double.so'),
            'Original controlled-library output role differs')
    fetch_command = roles.strict_json((directory / 'fetch/link-parser-double.command.json').read_bytes())
    descriptor = fetch_command['argv'][-1]
    require(re.fullmatch(r'/proc/self/fd/[0-9]+', descriptor) is not None and
            reader.same_json(fetch_command, dict(argv=[fetch['tools']['cc']['path'], '-shared', '-fPIC',
                '-O2', '-Werror', '-Wall', '-Wextra', '-Wl,-z,noexecstack', '-o', fetch['parser_double']['path'],
                str(original / 'tests/fixtures/disk_init_exec_fetch_parser_double.c'), descriptor],
                returncode=0, empty_path=False)), 'Original fetch controlled-provider link command differs')
    require(all((directory / ('fetch/link-parser-double.' + stream)).read_bytes() == b''
                for stream in ('stdout', 'stderr')), 'Fetch control linker emitted diagnostics')
    controls_object = directory / 'prepare-host/provider-controls.o'
    require(host['controlled_link_sealed_inputs'] == dict(
        object_sha256=[prepare['caller']['object_sha256'], roles.identity(controls_object)['sha256']], seals=15),
        'Original controlled link input sealing differs')
    require(len(host['commands']) == 2, 'Original control-provider command inventory differs')
    for index, command in enumerate(host['commands']):
        if index == 0:
            expected = [host['tools']['cc']['path'], '-O2', '-fPIC', '-fno-stack-protector', '-c',
                        host['controlled_source']['path'], '-o', str(controls_object)]
        else:
            inputs = command['argv'][-2:]
            require(len(set(inputs)) == 2 and all(re.fullmatch(r'/proc/self/fd/[0-9]+', p) for p in inputs),
                    'Controlled linker inputs are not distinct sealed descriptors')
            expected = [host['tools']['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                        '-o', host['controlled_library']['path'], *inputs]
        require(command['argv'] == expected and type(command['returncode']) is int and command['returncode'] == 0,
                'Original control-provider compiler or linker command differs')
        for stream in ('stdout', 'stderr'):
            require(command[stream]['path'] == str(directory / 'prepare-host' / f'command-{index}.{stream}'),
                    'Original control command log role differs')
            require(roles.read_receipt(command[stream]) == b'', 'Original control command emitted diagnostics')
    original_launches(producer, reader, roles, report, base, original, modules, reports)
    require(producer.native.census(directory, ('report.json',)) == report['artifact_files'],
            'Complete producer artifact inventory differs')
    protected = producer.roots.protected_output_roots(built, base, sources, compilers)
    output = producer.roots.admit_output(output, protected + [str(directory), str(ROOT)])
    output.mkdir(parents=True, exist_ok=False)
    new_sources = {str(p.resolve()): roles.identity(p) for p in (Path(__file__), ROOT / READER, ROOT / PRODUCER)}
    result = dict(schema=SCHEMA, status='FAIL', output=str(output), producer_report=source_receipt,
        runtime_image=report['runtime_image'], source_inputs=new_sources, full_linux_acceptance='HOLD',
        runtime_qualified=False, full_runtime_consumer_matrix_qualified=False, default_profile_changed=False,
        original_mains_executed_in_this_qualification=False, original_make_executed=False,
        historical_reports_rewritten=False, validator_functions_replaced=False,
        new_hia_native_calls=0, new_hia_compiler_executions=0, new_linker_executions=0, new_guest_executions=0,
        started_monotonic_ns=time.monotonic_ns())
    def save():
        candidate.write_json(output / 'report.json', result)
    try:
        observations = {}
        observations['prepare'], prepare_source = reader.prepare_readback(
            modules[producer.SCRIPTS[2]], host, directory / 'prepare-host')
        observations['fetch'], fetch_source = reader.fetch_readback(
            modules[producer.SCRIPTS[0]], fetch, directory / 'fetch', output / 'readonly-ext2')
        for name, content in (('prepare', prepare_source), ('fetch', fetch_source)):
            (output / (name + '-original-observer.py')).write_bytes(content)
        source_snapshots(roles, report)
        for row in (*new_sources.values(), *report['tools'].values(), *compilers.values()):
            roles.read_receipt(row)
        require(roles.identity(path) == source_receipt and
                producer.native.census(directory, ('report.json',)) == report['artifact_files'],
                'Producer evidence changed during complete readback')
        total = sum(row['complete_ordered_records'] for row in observations.values())
        result.update(status='PASS', observations=observations, actual_original_component_calls=total,
            original_real_fetch_parser_calls=fetch['real_parser_cases'],
            original_controlled_fetch_parser_calls=fetch['controlled_parser_cases'],
            original_real_prepare_calls=host['real_coordinator_calls'],
            original_controlled_prepare_calls=host['controlled_coordinator_calls'],
            original_whole_candidate_component_objects={'fetch': 2, 'prepare': 3},
            saved_root_postimage_bytes_replayed=sum(row['saved_root_postimage_bytes'] for row in observations.values()),
            saved_import_observation_bytes_replayed=observations['fetch']['saved_import_observation_bytes'],
            saved_canary_bytes=0, saved_fetch_disk_postimage_bytes=0,
            new_debugfs_reference_processes=observations['fetch']['independent_ext2_readback']['new_debugfs_reference_processes'],
            finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        result['artifact_files'] = producer.native.census(output, ('report.json',))
        save()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--producer-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, 'Use -I -S -B')
    result = qualify(args.producer_report, args.output)
    fields = ('status', 'actual_original_component_calls', 'saved_root_postimage_bytes_replayed',
              'saved_import_observation_bytes_replayed', 'new_debugfs_reference_processes',
              'new_hia_native_calls', 'new_hia_compiler_executions', 'new_guest_executions', 'full_linux_acceptance')
    print(json.dumps({key: result[key] for key in fields}, sort_keys=True))


if __name__ == '__main__':
    main()

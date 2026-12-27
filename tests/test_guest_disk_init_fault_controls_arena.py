#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the complete original arena fixture/oracle against retained runtime102 owners."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Arena qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_arena_support as support

SCHEMA = 'heptakernel.disk-init-fault-controls-arena-campaign.v1'
require, identity, read = support.require, support.identity, support.read


def source_inputs(selection):
    paths = [Path(__file__), Path(support.__file__), Path(support.roles.__file__),
             ROOT / 'tests/test_disk_init_fault_controls_arena.py',
             Path(selection['original_observer']['path'])]
    return {str(path.resolve()): identity(path) for path in paths}


def verify_legacy(module, directory, key, record, compiler, tools):
    """Read both real empty-PATH compilations and replay whole-object alias proof."""
    raw = (directory / 'compile-0.stdout').read_bytes()
    require(raw == (directory / 'compile-1.stdout').read_bytes() == (directory / 'native.o').read_bytes(),
            'Arena legacy repeated native compilation bytes differ')
    source = module.layout.terminal_source(key, module.layout.LEGACY_PROFILE)
    require((directory / 'source.hepta').read_bytes() == source, 'Legacy arena control source changed')
    export = 'native_vfs_syscall_gs' if key == 'gs' else 'native_syscall_setup'
    expected = dict(path=str(directory / 'named.o'),
        object_sha256=support.sha((directory / 'named.o').read_bytes()),
        native=identity(directory / 'native.o'), source=identity(directory / 'source.hepta'),
        compiler=compiler, export=export,
        native_binding=module.native.disk.native_binding(raw, (directory / 'named.o').read_bytes(), export),
        empty_path_identical_compiles=2, adaptation='public ELF symbol name only')
    require(record == expected, 'Legacy native profile receipt or complete alias proof changed')
    commands = [('compile-0', [compiler['path']], True), ('compile-1', [compiler['path']], True),
        ('undefined', [tools['nm']['path'], '-u', str(directory / 'native.o')], False),
        ('rename', [tools['objcopy']['path'], '--redefine-sym', 'f0=' + export,
                    str(directory / 'native.o'), str(directory / 'named.o')], False)]
    for name, argv, empty_path in commands:
        saved = support.roles.strict_json((directory / (name + '.command.json')).read_bytes())
        require(saved == dict(argv=argv, returncode=0, empty_path=empty_path),
                'Legacy HIA compilation or object alias command changed')
        require(not (directory / (name + '.stderr')).read_bytes(), 'Legacy native command stderr changed')
        if name in ('undefined', 'rename'):
            require(not (directory / (name + '.stdout')).read_bytes().strip(),
                    'Legacy native undefined-symbol or alias output differs')
    return dict(hia_compiler_executions=2, original_native_object=expected['native'],
                named_native_object=identity(directory / 'named.o'), complete_alias_proof_replayed=True)


def fixture_commands(module, directory, profile, objects, tools, rows):
    observer, linked, image = (directory / name for name in ('collector.o', 'guest.elf', 'guest32.elf'))
    commands = [
        ('assemble', [tools['cc']['path'], '-c', '-m64', '-nostdlib', '-fno-pie',
            '-DCASE_COUNT=' + str(len(rows)), str(module.BOOT), '-o', str(observer)], 0),
        ('link', [tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z',
            'max-page-size=0x1000', '-T', str(module.LINKER), '-o', str(linked),
            str(observer), *(objects[k]['path'] for k in ('gs', 'setup'))], 0),
        ('convert', [tools['objcopy']['path'], '-O', 'elf32-i386', str(linked), str(image)], 0)]
    for board in ('pc', 'q35'):
        commands.append((board, [tools['qemu']['path'], '-machine', board, '-cpu', 'qemu64',
            '-smp', '1', '-m', '32M', '-accel', 'tcg', '-display', 'none', '-serial', 'none',
            '-monitor', 'none', '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
            '-debugcon', 'stdio', '-global', 'isa-debugcon.iobase=0xe9', '-kernel', str(image)], 33))
    return [dict(argv=argv, cwd=str(directory), returncode=code,
        stdout=identity(directory / (name + '.stdout')), stderr=identity(directory / (name + '.stderr')))
        for name, argv, code in commands]


def check_fixture(module, built, objects, selection, fixture):
    """Independently consume all four raw records with the complete original oracle."""
    fixture = Path(fixture).resolve()
    before = identity(fixture / 'report.json')
    report = support.roles.strict_json(read(before))
    require(report['schema'] == support.SCHEMA and report['status'] == 'PASS' and
        report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD' and
        report['default_runtime_execution_claimed'] is False and report['host_privileged_executions'] == 0 and
        report['bounded_owner_contract_qualified'] is True and report['all_inputs_tools_reports_reread'] is True and
        report['same_arena_owner_objects_as_candidate_runtime'] is True and
        report['arguments_contain_expected_results'] is False and
        report['boots'] == 4 and report['native_calls'] == 196 and
        report['observed_registers'] == ['rbx', 'rbp', 'r12', 'r13', 'r14', 'r15', 'rsp', 'IF'],
        'Derived arena observer scope changed')
    require(report['runtime_report'] == selection['runtime_selection']['runtime_report'] and
            report['runtime_image'] == built['executable']['image'], 'Arena fixture candidate changed')
    profiles = ((module.layout.LEGACY_PROFILE, 0x400000), (module.layout.ARENA_PROFILE, 0x5df000))
    rows = module.cases()
    require(len(rows) == 49 and report['cases'] == rows and report['layout'] == module.layout.binding(),
            'Complete original case catalog or resource layout changed')
    require(set(report['native_profiles']) == {profile for profile, _ in profiles} and
            report['native_profiles'][module.layout.ARENA_PROFILE] == objects,
            'Fixture arena objects are not the actual candidate owners')
    tools = report['tools']
    require(set(tools) == {'cc', 'ld', 'nm', 'objcopy', 'python', 'qemu', 'qemu_binary'} and
            tools['qemu_binary']['sha256'] == module.QEMU_SHA256 and
            tools['python'] == identity(Path(sys.executable).resolve()), 'Arena tool inventory differs')
    for receipt in tools.values():
        read(receipt)
    compiler = objects['gs']['compiler']
    require(compiler == objects['setup']['compiler'] == report['compiler'] and
            module.native.kernel.validate_compiler(Path(compiler['path']).parent) == report['compiler_qualification'],
            'Arena compiler qualification changed')
    read(compiler)
    expected_sources = {str(path.resolve()): identity(path) for path in
        set(module.runtime.source_paths()) | {module.BOOT, module.LINKER,
            Path(selection['original_observer']['path']), Path(module.support.__file__).resolve()}}
    require(report['source_inputs'] == expected_sources, 'Arena observer source inventory changed')
    for name, receipt in expected_sources.items():
        require((fixture / 'inputs' / support.snapshot_name(name)).read_bytes() == read(receipt),
                'Arena original source snapshot changed')
    expected_results, expected_commands, negatives, legacy_proofs = [], [], [], {}
    for profile, limit in profiles:
        directory = fixture / profile
        native = report['native_profiles'][profile]
        require(set(native) == {'gs', 'setup'}, 'Arena profile owner inventory changed')
        if profile == module.layout.LEGACY_PROFILE:
            legacy_proofs = {key: verify_legacy(module, directory / key, key, native[key], compiler, tools)
                             for key in ('gs', 'setup')}
        for key, row in native.items():
            require(read(row['source']) == module.layout.terminal_source(key, profile),
                    'Native profile source differs from exact literal derivation')
            require(identity(row['path'])['sha256'] == row['object_sha256'], 'Native profile object changed')
        require((directory / 'cases.bin').read_bytes() == b''.join(struct.pack('<5Q', *r['arguments']) for r in rows),
                'Fixture input arguments changed')
        linked, image = directory / 'guest.elf', directory / 'guest32.elf'
        binding = module.image_binding(native, linked.read_bytes(), image.read_bytes())
        symbols = module.elf(linked.read_bytes())['symbols']
        expected_commands.extend(fixture_commands(module, directory, profile, native, tools, rows))
        for board in ('pc', 'q35'):
            raw = (directory / (board + '.stdout')).read_bytes()
            observed = module.observe_saved(raw, rows, profile, limit, symbols)
            expected_results.append(dict(profile=profile, board=board, status='PASS', native_calls=len(rows),
                raw_sha256=support.sha(raw), raw_bytes=len(raw), image=identity(image),
                native_objects={key: identity(native[key]['path']) for key in ('gs', 'setup')},
                image_binding=binding, observations=observed))
            negatives.append(dict(profile=profile, board=board, original_raw=identity(directory / (board + '.stdout')),
                controls=support.oracle_controls(module, raw, rows, profile, limit, symbols)))
    require(report['commands'] == expected_commands, 'Actual fixture command journal differs')
    require(report['results'] == expected_results, 'Original full raw-record replay differs from saved results')
    read(before)
    return dict(original_fixture_report=before, raw_records=196, raw_streams=4,
        raw_observation_bytes=sum(row['raw_bytes'] for row in expected_results),
        original_complete_oracle_replayed=True, original_complete_image_binding_replayed=True,
        compiler_proofs=legacy_proofs, saved_trace_rejection_controls=508,
        rejection_controls=negatives, new_replay_guest_executions=0, new_replay_hia_compilations=0)


def run(runtime_report, qemu, qemu_binary, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        runtime_report=identity(runtime_report), started_monotonic_ns=time.monotonic_ns(),
        original_target='test-disk-init-arena-entry', original_main_executed=False,
        derived_original_observer_executed=True, original_validator_functions_replaced=False,
        original_source_files_changed=False, original_verifier_used_on_candidate=False,
        historical_reports_rewritten=False, runtime_qualified=False, default_profile_changed=False,
        full_runtime_consumer_matrix_qualified=False, full_linux_acceptance='HOLD',
        candidate_image_boots=0, privileged_host_calls=0, prior_guest_credit_transferred=False)
    try:
        candidate, matrix, built, objects, selection = support.select(runtime_report)
        sources = source_inputs(selection)
        module, derived = support.load_derived(candidate, built, objects, selection, output / 'source')
        report.update(selection=selection, source_inputs=sources, runtime_image=built['executable']['image'],
            candidate_native_objects=102, derivation=derived['contract'],
            derived_sources={name: identity(output / 'source' / name)
                for name in ('derived-arena.py', 'saved-oracle.py', 'derivation.json')})
        command = [selection['original_observer']['path'], '--runtime-report', str(Path(runtime_report).resolve()),
            '--qemu', str(Path(qemu).resolve()), '--qemu-binary', str(Path(qemu_binary).resolve()),
            '--output', str(output / 'fixture')]
        report['derived_main_argv'] = command
        previous_argv = sys.argv
        try:
            sys.argv = command
            module.main()
        finally:
            sys.argv = previous_argv
        report['complete_saved_readback'] = check_fixture(module, built, objects, selection, output / 'fixture')
        require(support.bind_objects(candidate, built)[1] == selection['actual_candidate_owner_bindings'],
                'Actual candidate arena objects changed after fixture execution')
        for receipt in sources.values():
            read(receipt)
        read(report['runtime_report'])
        report.update(status='PASS', fixture_boots=4, native_calls=196,
            candidate_retained_arena_calls=98, separate_legacy_control_calls=98,
            actual_hia_compiler_executions=4, saved_trace_rejection_controls=508,
            saved_trace_mutants_executed_in_guest=0, candidate_objects_recompiled=0,
            complete_original_case_catalog_executed=True,
            artifacts=support.census(output, ('report.json',)), finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        report.update(error=repr(error), finished_monotonic_ns=time.monotonic_ns())
        raise
    finally:
        support.write_json(output / 'report.json', report)
    return report


def scope(report):
    require(report['schema'] == SCHEMA and report['status'] == 'PASS' and
        report['original_target'] == 'test-disk-init-arena-entry' and
        report['full_linux_acceptance'] == 'HOLD' and report['derived_original_observer_executed'] is True and
        report['complete_original_case_catalog_executed'] is True and
        all(report[key] is False for key in ('original_main_executed', 'original_validator_functions_replaced',
            'original_source_files_changed', 'original_verifier_used_on_candidate', 'historical_reports_rewritten',
            'runtime_qualified', 'default_profile_changed', 'full_runtime_consumer_matrix_qualified',
            'prior_guest_credit_transferred')),
        'Arena campaign scope changed')
    counts = dict(candidate_native_objects=102, fixture_boots=4, native_calls=196,
        candidate_retained_arena_calls=98, separate_legacy_control_calls=98, actual_hia_compiler_executions=4,
        saved_trace_rejection_controls=508, saved_trace_mutants_executed_in_guest=0,
        candidate_objects_recompiled=0, candidate_image_boots=0, privileged_host_calls=0)
    require(all(type(report[key]) is int and report[key] == value for key, value in counts.items()),
            'Arena campaign execution counts changed')


def verify(path):
    receipt = identity(path)
    report = support.roles.strict_json(read(receipt))
    scope(report)
    candidate, matrix, built, objects, selection = support.select(report['runtime_report']['path'])
    require(selection == report['selection'] and source_inputs(selection) == report['source_inputs'] and
        built['executable']['image'] == report['runtime_image'], 'Saved arena selection changed')
    output = Path(report['output'])
    require(support.census(output, ('report.json',)) == report['artifacts'], 'Saved arena artifact inventory changed')
    module, derived = support.load_derived(candidate, built, objects, selection)
    require(derived['contract'] == report['derivation'] and
        read(report['derived_sources']['derived-arena.py']) == derived['derived'] and
        read(report['derived_sources']['saved-oracle.py']) == derived['saved'] and
        support.roles.strict_json(read(report['derived_sources']['derivation.json'])) == derived['contract'],
        'Complete arena source derivation changed')
    fixture_report = support.roles.strict_json((output / 'fixture/report.json').read_bytes())
    expected_argv = [selection['original_observer']['path'], '--runtime-report', report['runtime_report']['path'],
        '--qemu', fixture_report['tools']['qemu']['path'], '--qemu-binary', fixture_report['tools']['qemu_binary']['path'],
        '--output', str(output / 'fixture')]
    require(report['derived_main_argv'] == expected_argv, 'Saved derived arena command changed')
    observed = check_fixture(module, built, objects, selection, output / 'fixture')
    require(observed == report['complete_saved_readback'], 'Complete saved arena replay changed')
    require(candidate.verify(report['runtime_report']['path'], rerun_stack=True, rerun_baseline=True) == built,
            'Candidate changed during saved arena replay')
    for source in report['source_inputs'].values():
        read(source)
    require(support.census(output, ('report.json',)) == report['artifacts'], 'Arena files changed during replay')
    read(receipt)
    return dict(schema=SCHEMA + '.replay', status='PASS', original_report=receipt,
        original_target='test-disk-init-arena-entry', original_complete_oracle_replayed=True,
        original_complete_image_binding_replayed=True, raw_records=196, raw_streams=4,
        saved_trace_rejection_controls=508, new_guest_executions=0, new_native_calls=0,
        new_hia_compilations=0, original_main_executed=False, candidate_image_boots=0,
        runtime_qualified=False, default_profile_changed=False, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--runtime-report', type=Path)
    group.add_argument('--verify-report', type=Path)
    for name in ('qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify_report is not None:
        require(args.qemu is args.qemu_binary is args.output is None, 'Saved arena replay accepts no producer options')
        result = verify(args.verify_report)
    else:
        require(all(value is not None for value in (args.qemu, args.qemu_binary, args.output)),
                'Explicit arena QEMU wrapper, binary and new output are required')
        report = run(args.runtime_report, args.qemu, args.qemu_binary, args.output)
        result = {key: report[key] for key in ('schema', 'status', 'output', 'fixture_boots', 'native_calls',
            'candidate_retained_arena_calls', 'separate_legacy_control_calls', 'candidate_image_boots',
            'actual_hia_compiler_executions', 'saved_trace_rejection_controls')}
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

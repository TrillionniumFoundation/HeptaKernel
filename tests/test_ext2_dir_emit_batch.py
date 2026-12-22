#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded single HIA call, full-context oracle and retained native replay."""
from __future__ import annotations
import argparse, ctypes as C, json, lzma, platform, struct, sys, time
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('coordinator native tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_emit_batch_support as native
import ext2_dir_emit_batch_reference as reference
from test_ext2_dir_linear import artifact_inventory
model = reference.model
SCHEMA = 'heptakernel.native-ext2-dir-emit-batch.v1'
MASK = (1 << 64) - 1

def record_call(function, case, report, store, log, *, target='coordinator', expect_match=True):
    kind = 'control' if target.startswith('control:') else 'coordinator'
    expected = reference.expected(case)
    observed = native.observe(function, case['image'], case['context'], case['output'], expected,
                              report, kind, request_readonly=False)
    row = dict(target=target, ordinal=report[kind + '_calls_completed'], name=case['name'], origin=case['origin'],
        image=store.put(case['image']), context=store.put(case['context']), output=store.put(case['output']),
        expected_linear_return=case['linear_return'], expected_linear_payload=store.put(case['linear_payload']),
        expected_return=expected[0], expected_context=store.put(expected[1]), expected_output=store.put(expected[2]),
        actual_return=observed['actual_return'], context_after=store.put(observed['request_after']),
        output_after=store.put(observed['output_after']), image_unchanged=observed['input_unchanged'],
        guarded_memory=observed['guarded_memory'], whole_buffer_oracle_matches=observed['whole_buffer_oracle_matches'],
        expected_to_match=expect_match)
    if len(case['context']) == reference.CONTEXT:
        before, after = case['context'], observed['request_after']
        row['authoritative_other_words_and_reserved_unchanged'] = before[:8] == after[:8] and before[16:32] == after[16:32]
        row['context_padding_unchanged'] = before[120:128] == after[120:128]
    log.write(json.dumps(row, sort_keys=True) + '\n'); log.flush()
    assert row['image_unchanged'], case['name']
    if len(case['context']) == reference.CONTEXT:
        assert row['authoritative_other_words_and_reserved_unchanged'] and row['context_padding_unchanged']
    assert row['whole_buffer_oracle_matches'] is expect_match, (case['name'], expected[0], row['actual_return'])
    return row

def walk(function, name, image, payload, inode, report, store, log, *, listing=None):
    expected = reference.live_records(image, payload)
    tombstones = None
    if listing is not None:
        listed = []; tombstones = 0
        for line in listing.splitlines():
            if not line:
                continue
            fields = line.split(b'/')
            assert len(fields) == 8 and fields[0] == fields[-1] == b''
            if int(fields[1]) == 0:
                tombstones += 1; continue
            listed.append((int(fields[1]), fields[5], (int(fields[2], 8) >> 12) & 15))
        assert [(row['inode'], model.decoded(row['name']), row['dtype']) for row in expected] == listed
    state = reference.context(inode=inode, capacity=0); entries = []
    start = report['coordinator_calls_completed']; failures = 0; ordinals = []
    for index in range(8192):
        available = (0, 23, 24, 64, 4096)[index % 5]
        state = state[:16] + struct.pack('<Q', available) + state[24:]
        case = reference.case(name + '-call-' + str(index), image, payload,
            before_context=state, output=reference.poison(available + 17, index & 255),
            origin='single-HIA-complete-directory-walk:' + name)
        row = record_call(function, case, report, store, log); ordinals.append(row['ordinal'])
        state = store.get(row['context_after']); returned = row['actual_return']
        if returned >= 1 << 63:
            assert returned == (-22) & MASK
            failures += 1; continue
        if returned == 0:
            assert struct.unpack_from('<Q', state, 8)[0] == len(payload)
            break
        entries.extend(model.parse_dirents(store.get(row['output_after']), returned))
    else:
        raise AssertionError('bounded single-call walk did not reach EOF')
    assert entries == expected
    return dict(name=name, directory_bytes=len(payload), live_records=len(entries),
        coordinator_calls=report['coordinator_calls_completed'] - start, call_ordinals=ordinals,
        capacity_refusals=failures, complete_context_compared_every_call=True,
        final_cursor=struct.unpack_from('<Q', state, 8)[0], actual_returned_cookie_consumed=True,
        debugfs_listing_sha256=native.sha(listing) if listing is not None else None,
        debugfs_tombstones=tombstones, all_debugfs_inode_name_types_match=listing is not None,
        composed=entries)

def exercise(function, report, store, log):
    names = []
    for case in reference.selected_cases():
        names.append(case['name']); record_call(function, case, report, store, log)
    assert len(names) == len(set(names)) == 76
    report['selected_cases'] = names
    image, payload, _ = reference.linear.maximum_image()
    report['maximum_walk'] = walk(function, 'permuted-maximum', image, payload, 2, report, store, log)
    fixtures, provenance = native.linear.image_reference()
    report['image_reference'] = provenance; report['fixtures'] = []
    for fixture in fixtures:
        walked = walk(function, fixture['name'], fixture['image'], fixture['directory'], fixture['inode'],
                      report, store, log, listing=fixture['listing'])
        walked.update(original_raw_receipt=fixture['metadata']['raw'], original_inode=fixture['inode'],
                      original_inode_stat_sha256=fixture['inode_stat_sha256'])
        report['fixtures'].append(walked)

def mutation_sources():
    source = native.SOURCE.read_text()
    changes = {
        'commit_snapshot_end': ('v109:u64 = const() {"value":104}', 'v109:u64 = const() {"value":48}'),
        'keep_initial_tombstone': ('v129:bool = compare.ne(v127,v128)', 'v129:bool = compare.ge(v127,v128)'),
        'do_not_commit_eof': ('v79:u64 = const() {"value":48}', 'v79:u64 = const() {"value":8}'),
    }
    result = {}
    for name, (old, new) in changes.items():
        assert source.count(old) == 1
        result[name] = source.replace(old, new).encode()
    return result

def build_controls(gate, compiler, providers, output, report):
    handles = {}; report['controls'] = []
    for name, source in mutation_sources().items():
        directory = output / name; directory.mkdir(parents=True, exist_ok=False)
        compiled = native.compile_twice(compiler, directory / 'objects', source, name)
        library, function, linked = native.admit_link(gate, compiled, providers, directory / 'admission', report)
        report['controls'].append(dict(name=name, compiled=compiled, linked=linked))
        handles['control:' + name] = (library, function)
    return handles

def exercise_controls(functions, report, store, log):
    cases = reference.control_cases(); report['control_observations'] = []
    assert set(cases) == set(mutation_sources())
    for name, case in cases.items():
        row = record_call(functions['control:' + name], case, report, store, log,
                          target='control:' + name, expect_match=False)
        report['control_observations'].append(dict(name=name, case=case['name'], ordinal=row['ordinal'],
            expected_return=row['expected_return'], actual_return=row['actual_return'],
            discrepancy_detected=not row['whole_buffer_oracle_matches'],
            expected_cursor=struct.unpack_from('<Q', store.get(row['expected_context']), 8)[0],
            actual_cursor=struct.unpack_from('<Q', store.get(row['context_after']), 8)[0]))

def initial_report(output, mode):
    report = dict(schema=SCHEMA, status='RUNNING', mode=mode, output=str(output), started_unix=time.time(),
        argv=sys.argv, host=list(platform.uname()), native_gate_call_attempts=0, actual_native_gate_calls=0,
        actual_guest_executions=0, new_linux_ext2_mount_or_syscall_calls=0, new_e2fsprogs_commands=0,
        new_toolchain_bootstraps=0, default_runtime_integrated=False, full_linux_acceptance='HOLD',
        internal_hia_provider_calls_independently_instrumented=False, native_counts_finalized=False,
        prior_campaign_or_diagnostic_counts_included=False)
    for kind in ('coordinator', 'control'):
        report[kind + '_call_attempts'] = report[kind + '_calls_completed'] = 0
    for kind in ('coordinator', 'linear', 'snapshot', 'emitter', 'control', 'gate'):
        report['actual_' + kind + '_compilations'] = None
    return report

def verify_counts(report):
    for kind in ('coordinator', 'control'):
        assert report[kind + '_call_attempts'] == report[kind + '_calls_completed']
    assert report['native_gate_call_attempts'] == report['actual_native_gate_calls'] == 4
    assert report['control_calls_completed'] == 3 and len(report['selected_cases']) == 76
    assert report['maximum_walk']['live_records'] == 1026 and report['maximum_walk']['directory_bytes'] == 1048576
    assert len(report['fixtures']) == 6 and sum(row['live_records'] for row in report['fixtures']) == 249
    assert report['coordinator_calls_completed'] == 76 + report['maximum_walk']['coordinator_calls'] + sum(row['coordinator_calls'] for row in report['fixtures'])

def campaign(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = initial_report(output, 'new-native-campaign'); native.write_json(output / 'report.json', report)
    journal = output / 'native-cases.jsonl.xz'
    try:
        built, handles = native.build(args.core_compiler, args.views_compiler_dir, args.disjoint_compiler_dir,
                                      output / 'build', report)
        report['build_report'] = native.identity(output / 'build/build-report.json')
        providers = [built[name + '_compiled'] for name, *_ in native.linear.modules()]
        handles.update(build_controls(handles['gate'][1], Path(args.disjoint_compiler_dir).resolve() / 'compiler-rebuilt-2',
                                      providers, output / 'controls', report))
        functions = {name: values[1] for name, values in handles.items()}
        store = native.BufferStore(output)
        with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
            exercise(functions['coordinator'], report, store, log)
            exercise_controls(functions, report, store, log)
        verify_counts(report); native.verify_build(built)
        report.update(status='PASS', complete_context_and_output_oracle=True, actual_single_hia_coordinator=True,
            complete_four_object_rel32_and_loaded_text_bound=True, all_six_original_fixture_walks_complete=True,
            maximum_directory_bytes_tested=1048576, maximum_live_records_walked=1026)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        if journal.is_file():
            report['case_journal'] = native.identity(journal)
        report.update(native.compilation_counts(output)); report['artifacts'] = artifact_inventory(output)
        report.update(finished_unix=time.time(), seconds=time.time() - report['started_unix'], native_counts_finalized=True)
        native.write_json(output / 'report.json', report)
    return report

def saved_verify(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = initial_report(output, 'saved-native-replay'); native.write_json(output / 'report.json', report)
    journal = output / 'native-cases.jsonl.xz'
    try:
        original_path = args.verify_only.resolve(); original_receipt = native.identity(original_path)
        original = json.loads(original_path.read_bytes())
        assert original['schema'] == SCHEMA and original['status'] == 'PASS' and original['mode'] == 'new-native-campaign'
        assert original['native_counts_finalized'] and original['artifacts'] == artifact_inventory(original['output'])
        assert all(original['actual_' + name + '_compilations'] == 2 for name in ('coordinator', 'linear', 'snapshot', 'emitter'))
        assert original['actual_control_compilations'] == 6 and original['actual_gate_compilations'] == 1
        assert original['actual_guest_executions'] == 0 and not original['default_runtime_integrated']
        verify_counts(original)
        assert native.identity(original['build_report']['path']) == original['build_report']
        assert native.identity(original['case_journal']['path']) == original['case_journal']
        built = json.loads(Path(original['build_report']['path']).read_bytes()); native.verify_build(built)
        report['original'] = original_receipt
        gate_library, gate, binding = native.common.load_shared(built['gate']['shared']['path'],
            built['gate']['object']['path'], 'f0', C.c_uint32)
        assert binding == built['gate']['binding']
        handles = dict(gate=(gate_library, gate)); report['gate_replays'] = []
        providers = [built[name + '_compiled'] for name, *_ in native.linear.modules()]
        objects = native.verify_linked(built['linked'], built['coordinator_compiled'], providers)
        report['gate_replays'].append(native.replay_gate(gate, built['linked'], output / 'gate-coordinator', report))
        library, function, binding = native.load_bundle(built['linked']['shared']['path'], objects)
        assert binding == built['linked']['binding']; handles['coordinator'] = (library, function)
        mutations = mutation_sources(); assert [row['name'] for row in original['controls']] == list(mutations)
        for control in original['controls']:
            name, compiled, linked = control['name'], control['compiled'], control['linked']
            native.verify_compiled(compiled, mutations[name]); assert compiled['compiler'] == built['toolchains']['disjoint_binary']
            objects = native.verify_linked(linked, compiled, providers)
            report['gate_replays'].append(native.replay_gate(gate, linked, output / ('gate-' + name), report))
            library, function, binding = native.load_bundle(linked['shared']['path'], objects)
            assert binding == linked['binding']; handles['control:' + name] = (library, function)
        functions = {name: values[1] for name, values in handles.items()}; store = native.BufferStore(output)
        with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
            exercise(functions['coordinator'], report, store, log)
            exercise_controls(functions, report, store, log)
        with lzma.open(original['case_journal']['path'], 'rb') as old:
            with lzma.open(journal, 'rb') as new:
                assert old.read() == new.read()
        verify_counts(report)
        for field in ('selected_cases', 'maximum_walk', 'image_reference', 'fixtures', 'control_observations'):
            assert report[field] == original[field]
        assert native.identity(original_path) == original_receipt
        assert original['artifacts'] == artifact_inventory(original['output']); native.verify_build(built)
        report.update(status='PASS', complete_saved_replay=True, original_stream_all_bytes_equal=True,
            source_derived_inputs_and_oracles_regenerated=True, all_saved_calls_reexecuted=True,
            arbitrary_report_author_authentication_claimed=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        if journal.is_file():
            report['case_journal'] = native.identity(journal)
        report.update(native.compilation_counts(output)); report['artifacts'] = artifact_inventory(output)
        report.update(finished_unix=time.time(), seconds=time.time() - report['started_unix'], native_counts_finalized=True)
        native.write_json(output / 'report.json', report)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--disjoint-compiler-dir', type=Path)
    parser.add_argument('--verify-only', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.verify_only:
        if args.core_compiler or args.views_compiler_dir or args.disjoint_compiler_dir:
            parser.error('saved replay uses retained qualified tools')
        report = saved_verify(args)
    else:
        if not args.core_compiler or not args.views_compiler_dir or not args.disjoint_compiler_dir:
            parser.error('new campaign requires Core, Views and Disjoint compilers')
        report = campaign(args)
    print(json.dumps({key: report[key] for key in ('status', 'mode', 'coordinator_calls_completed',
        'control_calls_completed', 'actual_native_gate_calls', 'actual_guest_executions')}, sort_keys=True))

if __name__ == '__main__':
    main()

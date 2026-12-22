#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual guarded native image-to-directory-to-linux_dirent64 qualification."""
from __future__ import annotations
import argparse, ctypes as C, json, lzma, platform, stat, struct, sys, time
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('ext2 linear tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_linear_support as native
import ext2_dir_linear_reference as reference
import test_ext2_dir_snapshot as model
SCHEMA = 'heptakernel.native-ext2-dir-linear.v1'
MASK = (1 << 64) - 1
SLOT = 4128

def artifact_inventory(output):
    output = Path(output).resolve()
    rows = []
    for path in sorted(output.rglob('*')):
        assert not path.is_symlink(), str(path)
        if not path.is_file() or path == output / 'report.json' or path.name.endswith('.new'):
            continue
        raw = path.read_bytes()
        rows.append(dict(path=str(path.relative_to(output)), bytes=len(raw),
                         sha256=native.sha(raw), mode=stat.S_IMODE(path.stat().st_mode)))
    return rows

def record_call(function, target, name, origin, first, state, before, expected,
                report, store, log, *, parents=None, expect_match=True):
    counter = 'control' if target.startswith('control:') else target
    observed = native.observe(function, first, state, before, expected, report, counter,
                              request_readonly=counter in ('linear', 'control'))
    row = dict(target=target, ordinal=report[counter + '_calls_completed'], name=name, origin=origin,
        first=store.put(first), request=store.put(state), before=store.put(before),
        expected_return=expected[0], expected_request=store.put(expected[1]), expected_output=store.put(expected[2]),
        actual_return=observed['actual_return'], request_after=store.put(observed['request_after']),
        output_after=store.put(observed['output_after']), input_unchanged=observed['input_unchanged'],
        request_unchanged=observed['request_unchanged'], guarded_memory=observed['guarded_memory'],
        whole_buffer_oracle_matches=observed['whole_buffer_oracle_matches'], expected_to_match=expect_match,
        parents=parents or {})
    log.write(json.dumps(row, sort_keys=True) + '\n'); log.flush()
    assert row['input_unchanged'], name
    if counter in ('linear', 'control'):
        assert row['request_unchanged'], name
    assert row['whole_buffer_oracle_matches'] is expect_match, (name, expected[0], row['actual_return'])
    return row

def linear_call(function, case, report, store, log, *, target='linear', origin='synthetic', expect_match=True):
    return record_call(function, target, case['name'], origin, case['image'], case['request'], case['output'],
        (case['expected_return'], case['request'], case['expected_output']), report, store, log,
        expect_match=expect_match)

def walk(snapshot_function, emitter_function, parent, block, inode_limit, feature,
         report, store, log, *, listing=None):
    assert parent['target'] == 'linear' and 0 < parent['actual_return'] <= 1048576
    name = parent['name']; data = store.get(parent['output_after'])[:parent['actual_return']]
    parsed = model.parse_directory(data, block, inode_limit)
    live = [row for row in parsed if row['inode']]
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
        assert [(row['inode'], row['name'], model.dtype(row['raw_type'], feature)) for row in live] == listed
    expected = [dict(inode=row['inode'], name=model.encoded(row['name']), dtype=model.dtype(row['raw_type'], feature),
                     cookie=live[i + 1]['offset'] if i + 1 < len(live) else len(data)) for i, row in enumerate(live)]
    state = model.request(block, inodes=inode_limit, feature=feature, capacity=1)
    entries = []; snapshot_start = report['snapshot_calls_completed']; emitter_start = report['emitter_calls_completed']
    for batch in range(2048):
        capacity = (1, 2, 7, 64, 3)[batch % 5]
        state = state[:32] + struct.pack('<Q', capacity) + state[40:]
        before = model.poison(capacity * SLOT, batch & 255)
        expected_snapshot = model.oracle(data, state, before)
        snapshot_row = record_call(snapshot_function, 'snapshot', name + '-batch-' + str(batch),
            'three-stage:' + name, data, state, before, expected_snapshot, report, store, log,
            parents=dict(linear_ordinal=parent['ordinal']))
        count = snapshot_row['actual_return']; assert count <= capacity
        snapshot_bytes = store.get(snapshot_row['output_after'])[:count * SLOT]
        selected = model.selected_rows(data, state, count)
        cookie = struct.unpack_from('<Q', state, 8)[0]
        emit_state = struct.pack('<QQQQ', count, 0, cookie, 0)
        for step in range(512):
            done = struct.unpack_from('<Q', emit_state, 8)[0] == count
            available = 0 if done else (0, 23, 24, 32, 64, 280, 4096)[step % 7]
            emit_state = emit_state[:24] + struct.pack('<Q', available)
            emit_before = model.poison(available + 17, step & 255)
            expected_emitter = model.direct_dirent_oracle(selected, emit_state, emit_before)
            emitted = record_call(emitter_function, 'emitter', name + '-batch-' + str(batch) + '-emit-' + str(step),
                'three-stage:' + name, snapshot_bytes, emit_state, emit_before, expected_emitter, report, store, log,
                parents=dict(linear_ordinal=parent['ordinal'], snapshot_ordinal=snapshot_row['ordinal']))
            returned = emitted['actual_return']
            if returned >= 1 << 63:
                assert returned == (-22) & MASK
                continue
            emit_state = store.get(emitted['request_after'])
            if returned == 0:
                assert done
                break
            entries.extend(model.parse_dirents(store.get(emitted['output_after']), returned))
        else:
            raise AssertionError('bounded emitter drain did not finish')
        state = store.get(snapshot_row['request_after'])
        if count == 0:
            assert struct.unpack_from('<Q', state, 8)[0] == len(data)
            break
    else:
        raise AssertionError('bounded snapshot walk did not reach EOF')
    assert entries == expected
    return dict(name=name, linear_ordinal=parent['ordinal'], directory_bytes=len(data), live_records=len(live),
        snapshot_calls=report['snapshot_calls_completed'] - snapshot_start,
        emitter_calls=report['emitter_calls_completed'] - emitter_start,
        debugfs_listing_sha256=native.sha(listing) if listing is not None else None,
        debugfs_tombstones=tombstones, all_debugfs_inode_name_types_match=listing is not None,
        all_composed_records_match=True, actual_linear_output_consumed=True,
        each_actual_snapshot_drained_before_cursor_advance=True, composed=entries)

def malformed_record_case():
    image, payload, sites = reference.maximum_image()
    changed = bytearray(image); expected = bytearray(payload)
    struct.pack_into('<H', changed, sites['data'][0] * reference.BLOCK + 4, 0)
    struct.pack_into('<H', expected, 4, 0)
    before = b'\xA7' * (reference.LIMIT + 19)
    return dict(name='mapper-preserves-invalid-directory-record', image=bytes(changed),
        request=struct.pack('<Q', 2), output=before, expected_return=reference.LIMIT,
        expected_output=bytes(expected) + before[reference.LIMIT:], kind='record-validation-is-downstream')

def exercise(functions, report, store, log):
    maximum = None; names = []
    for case in reference.synthetic_cases():
        names.append(case['name'])
        row = linear_call(functions['linear'], case, report, store, log)
        if case['name'] == 'permuted-maximum-direct-single-double':
            maximum = row
    assert len(names) == len(set(names)) == 33 and maximum is not None
    report['synthetic_linear_cases'] = names
    report['maximum_composition'] = walk(functions['snapshot'], functions['emitter'], maximum, 1024, 32, 1,
                                         report, store, log)
    fixtures, provenance = native.image_reference(); report['image_reference'] = provenance
    report['fixtures'] = []
    for fixture in fixtures:
        meta = fixture['metadata']; before = model.poison(len(fixture['directory']) + 31)
        case = dict(name=fixture['name'], image=fixture['image'], request=struct.pack('<Q', fixture['inode']),
                    output=before, expected_return=len(fixture['directory']),
                    expected_output=fixture['directory'] + before[len(fixture['directory']):])
        row = linear_call(functions['linear'], case, report, store, log, origin='original-e2fsprogs-image')
        walked = walk(functions['snapshot'], functions['emitter'], row, meta['block_bytes'], meta['inode_count'],
                      int(meta['has_filetype']), report, store, log, listing=fixture['listing'])
        walked.update(original_raw_receipt=meta['raw'], original_inode=fixture['inode'],
                      original_inode_stat_sha256=fixture['inode_stat_sha256'])
        report['fixtures'].append(walked)
    case = malformed_record_case()
    row = linear_call(functions['linear'], case, report, store, log, origin=case['kind'])
    data = store.get(row['output_after'])[:row['actual_return']]
    state = model.request(capacity=1); before = model.poison(SLOT)
    expected = model.oracle(data, state, before); assert expected[0] == (-5) & MASK
    rejected = record_call(functions['snapshot'], 'snapshot', case['name'] + '-snapshot-refusal', case['kind'],
        data, state, before, expected, report, store, log, parents=dict(linear_ordinal=row['ordinal']))
    report['downstream_record_refusal'] = dict(linear_ordinal=row['ordinal'], snapshot_ordinal=rejected['ordinal'],
        linear_return=row['actual_return'], snapshot_return=rejected['actual_return'], emitter_called=False)

def mutation_sources():
    source = native.SOURCE.read_text()
    changes = {
        'allow_directory_hole': ('nonzero_valid:bool = compare.ne(nonzero_physical,nonzero_zero)',
                                 'nonzero_valid:bool = compare.ge(nonzero_physical,nonzero_zero)'),
        'ignore_declared_volume': ('geometry_valid:bool = bool.and(geometry_shape,geometry_within_volume)',
                                  'geometry_valid:bool = bool.and(geometry_shape,geometry_shape)'),
        'repeat_first_logical_block': ('v12:u64 = call(chunk_im,chunk_inode,v11) {"function":"edl_map_block"}',
                                       'v12:u64 = call(chunk_im,chunk_inode,v6) {"function":"edl_map_block"}')}
    result = {}
    for name, (old, new) in changes.items():
        assert source.count(old) == 1
        result[name] = source.replace(old, new).encode()
    return result

def control_cases():
    wanted = {'hole-last-data': 'allow_directory_hole',
              'directory-exceeds-declared-volume': 'ignore_declared_volume',
              'permuted-maximum-direct-single-double': 'repeat_first_logical_block'}
    cases = {}
    for case in reference.synthetic_cases():
        if case['name'] in wanted:
            cases[wanted[case['name']]] = case
    assert len(cases) == 3
    return cases

def build_controls(gate, compiler, output, report):
    handles = {}; report['controls'] = []
    for name, source in mutation_sources().items():
        directory = output / name; directory.mkdir(parents=True, exist_ok=False)
        compiled = native.compile_twice(compiler, directory / 'objects', source, name)
        library, function, linked = native.snapshot.admit_link(gate, compiled, directory / 'admission', report)
        report['controls'].append(dict(name=name, compiled=compiled, linked=linked))
        handles['control:' + name] = (library, function)
    return handles

def exercise_controls(functions, report, store, log):
    cases = control_cases()
    report['control_observations'] = []
    for name in mutation_sources():
        row = linear_call(functions['control:' + name], cases[name], report, store, log,
                          target='control:' + name, origin='compiled-source-mutation', expect_match=False)
        report['control_observations'].append(dict(name=name, case=cases[name]['name'], ordinal=row['ordinal'],
            actual_return=row['actual_return'], expected_return=row['expected_return'],
            discrepancy_detected=not row['whole_buffer_oracle_matches']))

def initial_report(output, mode):
    report = dict(schema=SCHEMA, status='RUNNING', mode=mode, output=str(output), started_unix=time.time(),
        argv=sys.argv, host=list(platform.uname()), actual_native_gate_calls=0,
        actual_guest_executions=0, new_linux_ext2_mount_or_syscall_calls=0, new_e2fsprogs_commands=0,
        default_runtime_integrated=False, full_linux_acceptance='HOLD', native_counts_finalized=False,
        source_checkpoint_claims_rewritten=False, diagnostic_compilations_included=False,
        existing_downstream_source_recompiled=mode == 'new-native-campaign',
        new_toolchain_bootstraps=0)
    for kind in ('linear', 'snapshot', 'emitter', 'control'):
        report[kind + '_call_attempts'] = report[kind + '_calls_completed'] = 0
    for kind in ('linear', 'snapshot', 'emitter', 'control', 'gate'):
        report['actual_' + kind + '_compilations'] = None
    return report

def verify_counts(report):
    for kind in ('linear', 'snapshot', 'emitter', 'control'):
        assert report[kind + '_call_attempts'] == report[kind + '_calls_completed']
    assert report['linear_calls_completed'] == 40 and report['control_calls_completed'] == 3
    assert report['actual_native_gate_calls'] == 6
    assert report['maximum_composition']['live_records'] == 1026
    assert len(report['fixtures']) == 6 and sum(r['live_records'] for r in report['fixtures']) == 249
    assert report['snapshot_calls_completed'] == 1 + report['maximum_composition']['snapshot_calls'] + sum(r['snapshot_calls'] for r in report['fixtures'])
    assert report['emitter_calls_completed'] == report['maximum_composition']['emitter_calls'] + sum(r['emitter_calls'] for r in report['fixtures'])

def campaign(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = initial_report(output, 'new-native-campaign'); native.write_json(output / 'report.json', report)
    journal = output / 'native-cases.jsonl.xz'
    try:
        built, handles = native.build(args.core_compiler, args.views_compiler_dir, output / 'build', report)
        report['build_report'] = native.identity(output / 'build/build-report.json')
        handles.update(build_controls(handles['gate'][1], Path(args.views_compiler_dir).resolve() / 'compiler-rebuilt-2',
                                      output / 'controls', report))
        functions = {name: values[1] for name, values in handles.items()}
        store = native.BufferStore(output)
        with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
            exercise(functions, report, store, log)
            exercise_controls(functions, report, store, log)
        verify_counts(report); native.verify_build(built)
        report.update(status='PASS', whole_buffer_oracle=True, actual_three_hia_composition=True,
            complete_text_bound=True, all_six_original_fixture_walks_complete=True,
            maximum_directory_bytes_tested=1048576, maximum_logical_blocks_tested=1024,
            maximum_mapping_tiers_tested=['direct', 'single', 'double'])
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        if journal.is_file():
            report['case_journal'] = native.identity(journal)
        report.update(native.compilation_counts(output))
        report['artifacts'] = artifact_inventory(output)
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
        assert original['actual_linear_compilations'] == original['actual_snapshot_compilations'] == original['actual_emitter_compilations'] == 2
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
        for name, source, exported, parameters in native.modules():
            compiled, linked = built[name + '_compiled'], built[name + '_linked']
            report['gate_replays'].append(model.replay_gate(gate, compiled, linked, output / ('gate-' + name), report))
            library, function, binding = native.common.load_shared(linked['shared']['path'], compiled['object']['path'], exported)
            assert binding == linked['binding']; handles[name] = (library, function)
        mutations = mutation_sources(); assert len(original['controls']) == len(mutations) == 3
        assert [row['name'] for row in original['controls']] == list(mutations)
        for control in original['controls']:
            name = control['name']; compiled = control['compiled']; linked = control['linked']
            native.verify_compiled(compiled, mutations[name])
            assert compiled['compiler'] == built['toolchains']['views_binary']
            for field in ('shared', 'bundle', 'gate_output', 'gate_workspace'):
                assert native.identity(linked[field]['path']) == linked[field]
            report['gate_replays'].append(model.replay_gate(gate, compiled, linked, output / ('gate-' + name), report))
            library, function, binding = native.common.load_shared(linked['shared']['path'], compiled['object']['path'], native.EXPORT)
            assert binding == linked['binding']; handles['control:' + name] = (library, function)
        functions = {name: values[1] for name, values in handles.items()}
        store = native.BufferStore(output)
        with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
            exercise(functions, report, store, log)
            exercise_controls(functions, report, store, log)
        # Source-derived inputs and independent expected bytes are regenerated;
        # the entire retained stream, including native outputs, must agree.
        with lzma.open(original['case_journal']['path'], 'rb') as old:
            with lzma.open(journal, 'rb') as new:
                assert old.read() == new.read()
        verify_counts(report)
        for field in ('synthetic_linear_cases', 'maximum_composition', 'image_reference', 'fixtures',
                      'downstream_record_refusal', 'control_observations'):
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
        report.update(native.compilation_counts(output))
        report['artifacts'] = artifact_inventory(output)
        report.update(finished_unix=time.time(), seconds=time.time() - report['started_unix'], native_counts_finalized=True)
        native.write_json(output / 'report.json', report)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--verify-only', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.verify_only:
        if args.core_compiler or args.views_compiler_dir:
            parser.error('saved replay uses the retained qualified tools, not replacement compilers')
        report = saved_verify(args)
    else:
        if not args.core_compiler or not args.views_compiler_dir:
            parser.error('new native qualification requires Core and Views compilers')
        report = campaign(args)
    print(json.dumps({key: report[key] for key in ('status', 'mode', 'linear_calls_completed',
        'snapshot_calls_completed', 'emitter_calls_completed', 'control_calls_completed',
        'actual_native_gate_calls', 'actual_guest_executions')}, sort_keys=True))

if __name__ == '__main__':
    main()

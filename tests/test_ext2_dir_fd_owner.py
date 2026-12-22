#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded typed directory-FD lifecycle, complete-state oracle and saved replay."""
from __future__ import annotations
import argparse, ctypes as C, json, lzma, platform, struct, sys, time
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('directory FD native tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_fd_owner_support as native
import ext2_dir_fd_owner_reference as reference
from test_ext2_dir_linear import artifact_inventory
model = reference.coordinator.model
SCHEMA = 'heptakernel.native-ext2-dir-fd-owner.v1'
MASK = reference.MASK

def record_call(functions, case, report, store, log, *, target='owner', expect_match=True):
    kind = 'control' if target.startswith('control:') else 'owner'
    expected = reference.expected(case); exported = case['exported']
    report['entry_call_attempts'][exported] += 1
    observed = native.observe(functions[exported], case['image'], case['context'], case['output'], expected,
                              report, kind, request_readonly=False)
    report['entry_calls_completed'][exported] += 1
    row = dict(target=target, exported=exported, ordinal=report[kind + '_calls_completed'],
        name=case['name'], origin=case['origin'], image=store.put(case['image']),
        context=store.put(case['context']), output=store.put(case['output']),
        expected_linear_return=case['linear_return'],
        expected_linear_payload=None if case['linear_payload'] is None else store.put(case['linear_payload']),
        expected_return=expected[0], expected_context=store.put(expected[1]), expected_output=store.put(expected[2]),
        actual_return=observed['actual_return'], context_after=store.put(observed['request_after']),
        output_after=store.put(observed['output_after']), image_unchanged=observed['input_unchanged'],
        guarded_memory=observed['guarded_memory'], whole_buffer_oracle_matches=observed['whole_buffer_oracle_matches'],
        expected_to_match=expect_match)
    if len(case['context']) == reference.CONTEXT:
        before, after = case['context'], observed['request_after']
        row['request_unchanged'] = before[:128] == after[:128]
        row['unused_scratch_unchanged'] = before[18784:19200] == after[18784:19200]
        row['canonical_inodes_unchanged'] = before[reference.STATE + 768:reference.STATE + 8992] == after[reference.STATE + 768:reference.STATE + 8992]
    log.write(json.dumps(row, sort_keys=True) + '\n'); log.flush()
    assert row['image_unchanged'], case['name']
    if len(case['context']) == reference.CONTEXT:
        assert row['request_unchanged'] and row['unused_scratch_unchanged'] and row['canonical_inodes_unchanged']
    assert row['whole_buffer_oracle_matches'] is expect_match, (case['name'], expected[0], row['actual_return'])
    return row

def state_summary(raw):
    state = reference.decode(raw[reference.STATE:reference.STATE + reference.STATE_BYTES])
    return dict(fds=state['fd'], flags=state['flags'], ofds=state['ofd'],
                typed=[list(struct.unpack_from('<8Q', raw, reference.ROWS + i * 64)) for i in range(8)])

def lifecycle_trace(functions, report, store, log):
    payload = reference.coordinator.tombstone_payload(); image = reference.coordinator.with_payload(payload)
    before = reference.context(reference.canonical([dict(fd=5, object=3, inode=2, mode=3, cloexec=1)]))
    steps = [(reference.INIT, 0, 0, 0, 0, 0),
             (reference.OPEN, 0, 2, 524288, 0, 0),
             (reference.DISPATCH, 217, 0, 0, 0, -22),
             (reference.DISPATCH, 32, 0, 0, 0, 1),
             (reference.DISPATCH, 72, 0, 1, 0, 1),
             (reference.DISPATCH, 72, 1, 1, 0, 0),
             (reference.DISPATCH, 217, 1, 0, 24, 24),
             (reference.DISPATCH, 8, 0, 0, 1, 1036),
             (reference.DISPATCH, 8, 1, 0, 0, 0),
             (reference.DISPATCH, 33, 0, 2, 0, 2),
             (reference.DISPATCH, 292, 2, 5, 524288, 5),
             (reference.DISPATCH, 72, 5, 1, 0, 1),
             (reference.DISPATCH, 33, 0, 0, 0, 0),
             (reference.DISPATCH, 292, 0, 0, 0, -22),
             (reference.OPEN, 0, 2, 0, 0, 3),
             (reference.DISPATCH, 217, 0, 0, 4096, 80),
             (reference.DISPATCH, 8, 3, 0, 1, 0),
             (reference.DISPATCH, 8, 2, 0, 0, 0),
             (reference.DISPATCH, 217, 5, 0, 24, 24),
             (reference.DISPATCH, 3, 0, 0, 0, 0),
             (reference.DISPATCH, 3, 2, 0, 0, 0),
             (reference.DISPATCH, 3, 5, 0, 0, 0),
             (reference.DISPATCH, 8, 1, 0, 1, 1036),
             (reference.DISPATCH, 3, 1, 0, 0, 0),
             (reference.OPEN, 0, 2, 0, 0, 0),
             (reference.DISPATCH, 8, 0, 0, 1, 0),
             (reference.DISPATCH, 0, 0, 0, 0, -21),
             (reference.DISPATCH, 0, 5, 0, 0, -9),
             (reference.DISPATCH, 217, 0, 0, 4096, 80),
             (reference.DISPATCH, 217, 0, 0, 0, 0),
             (reference.DISPATCH, 3, 0, 0, 0, 0),
             (reference.DISPATCH, 3, 3, 0, 0, 0)]
    rows = []
    for index, (entry, nr, fd, argument, count, code) in enumerate(steps):
        before = reference.request(before, nr, fd, argument, count)
        case = reference.case('lifecycle-step-' + str(index), entry, image, payload, before_context=before,
                              origin='persistent-native-lifecycle-trace')
        row = record_call(functions, case, report, store, log)
        assert row['actual_return'] == code & MASK
        before = store.get(row['context_after'])
        rows.append(dict(ordinal=row['ordinal'], entry=entry, nr=nr, fd=fd, argument=argument, count=count,
                         result=row['actual_return'], state=state_summary(before)))
    assert reference.bound(before)
    assert not any(before[reference.ROWS:reference.STATE])
    return dict(calls=len(rows), steps=rows, shared_cursor_seen=1036, independent_open_cursor_seen=0,
                all_bindings_reclaimed=True, original_regular_binding_replaced_and_reclaimed=True)

def exhaustion_trace(functions, report, store, log):
    payload = reference.coordinator.tombstone_payload(); image = reference.coordinator.with_payload(payload)
    before = reference.context(); steps = [(reference.INIT, 0, 0, 0)]
    steps += [(reference.OPEN, 0, 2, i) for i in range(8)]
    steps += [(reference.OPEN, 0, 2, -24), (reference.DISPATCH, 32, 0, -24),
              (reference.DISPATCH, 3, 4, 0), (reference.OPEN, 0, 2, 4)]
    rows = []
    for index, (entry, nr, fd, expected) in enumerate(steps):
        before = reference.request(before, nr, fd, 0, 0)
        row = record_call(functions, reference.case('exhaustion-step-' + str(index), entry, image, payload,
            before_context=before, origin='persistent-native-capacity-trace'), report, store, log)
        assert row['actual_return'] == expected & MASK
        before = store.get(row['context_after']); rows.append(dict(ordinal=row['ordinal'], result=row['actual_return']))
    state = reference.decode(before[reference.STATE:reference.STATE + reference.STATE_BYTES])
    assert all(row[1] for row in state['fd']) and all(row[5] == 1 for row in state['ofd'])
    assert reference.bound(before)
    return dict(calls=len(rows), steps=rows, final_state=state_summary(before),
                both_tables_reach_eight_live_rows=True, freed_slot_reused=4,
                orphan_live_ofd_with_free_fd_reachable_under_graph=False)

def walk(functions, name, image, payload, inode, report, store, log, *, listing=None):
    expected = reference.coordinator.live_records(image, payload)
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
    state = reference.context(); entries = []; ordinals = []; failures = 0
    start = report['owner_calls_completed']
    def step(entry, nr=0, fd=0, argument=0, count=0, index=0):
        nonlocal state
        state = reference.request(state, nr, fd, argument, count)
        case = reference.case(name + '-call-' + str(len(ordinals)), entry, image, payload,
            before_context=state, output=reference.poison(reference.OUTPUT, index & 255),
            origin='persistent-native-directory-walk:' + name)
        row = record_call(functions, case, report, store, log)
        state = store.get(row['context_after']); ordinals.append(row['ordinal'])
        return row
    assert step(reference.INIT)['actual_return'] == 0
    assert step(reference.OPEN, fd=inode, argument=524288)['actual_return'] == 0
    assert step(reference.DISPATCH, 32, 0)['actual_return'] == 1
    for index in range(8192):
        available = (0, 23, 24, 64, 4096)[index % 5]
        row = step(reference.DISPATCH, 217, index % 2, count=available, index=index)
        returned = row['actual_return']
        if returned >= 1 << 63:
            assert returned == -22 & MASK
            failures += 1; continue
        canonical = reference.decode(state[reference.STATE:reference.STATE + reference.STATE_BYTES])
        assert canonical['fd'][0][1] == canonical['fd'][1][1]
        if returned == 0:
            assert canonical['ofd'][0][2] == len(payload)
            break
        entries.extend(model.parse_dirents(store.get(row['output_after']), returned))
    else:
        raise AssertionError('bounded directory FD walk did not reach EOF')
    assert entries == expected
    assert step(reference.DISPATCH, 8, 0, count=1)['actual_return'] == len(payload)
    assert step(reference.DISPATCH, 3, 0)['actual_return'] == 0
    assert step(reference.DISPATCH, 8, 1, count=1)['actual_return'] == len(payload)
    assert step(reference.DISPATCH, 3, 1)['actual_return'] == 0
    assert not any(state[reference.ROWS:reference.STATE]) and reference.bound(state)
    return dict(name=name, directory_bytes=len(payload), live_records=len(entries),
        owner_calls=report['owner_calls_completed'] - start, call_ordinals=ordinals,
        capacity_refusals=failures, complete_context_compared_every_call=True,
        final_directory_cursor=len(payload), actual_canonical_cursor_consumed=True,
        shared_cursor_walk_uses_alternating_aliases=True, final_close_clears_binding=True,
        debugfs_listing_sha256=native.sha(listing) if listing is not None else None,
        debugfs_tombstones=tombstones, all_debugfs_inode_name_types_match=listing is not None,
        composed=entries)

def exercise(functions, report, store, log):
    names = []
    for case in reference.selected_cases():
        names.append(case['name']); row = record_call(functions, case, report, store, log)
        if case['name'] == 'dup2-replaces-directory-last-alias':
            after = store.get(row['context_after'])
            assert after[reference.ROWS + 64:reference.ROWS + 128] == bytes(64)
            report['dup2_replaced_directory_binding_cleared'] = True
    assert len(names) == len(set(names)) == 215
    report['selected_cases'] = names
    report['lifecycle_trace'] = lifecycle_trace(functions, report, store, log)
    report['exhaustion_trace'] = exhaustion_trace(functions, report, store, log)
    image, payload, _ = reference.coordinator.linear.maximum_image()
    report['maximum_walk'] = walk(functions, 'permuted-maximum', image, payload, 2, report, store, log)
    fixtures, provenance = native.linear.image_reference()
    report['image_reference'] = provenance; report['fixtures'] = []
    for fixture in fixtures:
        walked = walk(functions, fixture['name'], fixture['image'], fixture['directory'], fixture['inode'],
                      report, store, log, listing=fixture['listing'])
        walked.update(original_raw_receipt=fixture['metadata']['raw'], original_inode=fixture['inode'],
                      original_inode_stat_sha256=fixture['inode_stat_sha256'])
        report['fixtures'].append(walked)

def mutation_sources():
    """Three bounded semantic controls, each derived from one author expression."""
    source = Path(native.author.__file__).read_text()
    changes = {
        'drop_cursor_commit': (
            "committed=h.call('dfo_commit_cursor',[c,index,position])",
            "committed=h.call('dfo_commit_cursor',[c,index,h.read(c,h.add(ob,16))])"),
        'publish_before_generation': (
            "committed=h.call('dfo_commit_cursor',[c,index,position])",
            "h.call('dfo_commit_output',[c,o],'u32');committed=h.call('dfo_commit_cursor',[c,index,position])"),
        'retain_final_binding': (
            "h.call('dfo_clear_span',[c,at,h.const(ROW_BYTES)],'u32')",
            "h.call('dfo_clear_span',[c,at,h.const(0)],'u32')"),
    }
    result = {}
    for name, (old, new) in changes.items():
        assert source.count(old) == 1
        derived = source.replace(old, new)
        namespace = dict(__file__=str(native.author.__file__), __name__='owner_control_' + name)
        exec(compile(derived, str(native.author.__file__) + ':' + name, 'exec'), namespace)
        raw, authored = namespace['author']()
        assert raw != native.SOURCE.read_bytes() and authored['unchanged_complete_inverse_helpers'] == 92
        result[name] = dict(source=raw, author_source=derived.encode(), changed_from=old, changed_to=new)
    return result

def build_controls(gate, compiler, providers, output, report):
    handles = {}; report['controls'] = []
    for name, change in mutation_sources().items():
        directory = output / name; directory.mkdir(parents=True, exist_ok=False)
        (directory / 'derived-author.py').write_bytes(change['author_source'])
        compiled = native.compile_twice(compiler, directory / 'objects', change['source'], name)
        library, functions, linked = native.admit_link(gate, compiled, providers, directory / 'admission', report)
        report['controls'].append(dict(name=name, compiled=compiled, linked=linked,
            derived_author=native.identity(directory / 'derived-author.py'),
            changed_from=change['changed_from'], changed_to=change['changed_to']))
        handles['control:' + name] = (library, functions)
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
            expected_context_sha256=row['expected_context']['sha256'], actual_context_sha256=row['context_after']['sha256'],
            expected_output_sha256=row['expected_output']['sha256'], actual_output_sha256=row['output_after']['sha256']))

def initial_report(output, mode):
    report = dict(schema=SCHEMA, status='RUNNING', mode=mode, output=str(output), started_unix=time.time(),
        argv=sys.argv, host=list(platform.uname()), native_gate_call_attempts=0, actual_native_gate_calls=0,
        actual_guest_executions=0, new_linux_ext2_mount_or_syscall_calls=0, new_e2fsprogs_commands=0,
        new_toolchain_bootstraps=0, default_runtime_integrated=False, full_linux_acceptance='HOLD',
        internal_hia_provider_calls_independently_instrumented=False, native_counts_finalized=False,
        prior_campaign_or_diagnostic_counts_included=False,
        entry_call_attempts={name: 0 for name in native.EXPORTS},
        entry_calls_completed={name: 0 for name in native.EXPORTS})
    for kind in ('owner', 'control'):
        report[kind + '_call_attempts'] = report[kind + '_calls_completed'] = 0
    for kind in ('owner', *native.PROVIDERS, 'control', 'gate'):
        report['actual_' + kind + '_compilations'] = None
    return report

def verify_counts(report):
    for kind in ('owner', 'control'):
        assert report[kind + '_call_attempts'] == report[kind + '_calls_completed']
    assert report['entry_call_attempts'] == report['entry_calls_completed']
    assert sum(report['entry_calls_completed'].values()) == report['owner_calls_completed'] + report['control_calls_completed']
    assert all(report['entry_calls_completed'][name] > 0 for name in native.EXPORTS)
    assert report['native_gate_call_attempts'] == report['actual_native_gate_calls'] == 4
    assert report['control_calls_completed'] == 3 and len(report['selected_cases']) == 215
    assert report['dup2_replaced_directory_binding_cleared'] is True
    assert report['lifecycle_trace']['calls'] == 32 and report['exhaustion_trace']['calls'] == 13
    assert report['maximum_walk']['live_records'] == 1026 and report['maximum_walk']['directory_bytes'] == 1048576
    assert len(report['fixtures']) == 6 and sum(row['live_records'] for row in report['fixtures']) == 249
    assert report['owner_calls_completed'] == (215 + 32 + 13 + report['maximum_walk']['owner_calls']
                                              + sum(row['owner_calls'] for row in report['fixtures']))

def campaign(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = initial_report(output, 'new-native-campaign'); native.write_json(output / 'report.json', report)
    journal = output / 'native-cases.jsonl.xz'
    try:
        built, handles = native.build(args.core_compiler, args.views_compiler_dir, args.disjoint_compiler_dir,
                                      output / 'build', report)
        report['build_report'] = native.identity(output / 'build/build-report.json')
        providers = [built[name + '_compiled'] for name in native.PROVIDERS]
        handles.update(build_controls(handles['gate'][1], Path(args.disjoint_compiler_dir).resolve() / 'compiler-rebuilt-2',
                                      providers, output / 'controls', report))
        functions = {name: values[1] for name, values in handles.items()}
        store = native.BufferStore(output)
        with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
            exercise(functions['owner'], report, store, log)
            exercise_controls(functions, report, store, log)
        verify_counts(report); native.verify_build(built)
        report.update(status='PASS', complete_context_and_output_oracle=True, actual_typed_fd_owner_entries=True,
            complete_five_object_rel32_and_loaded_text_bound=True, all_six_original_fixture_walks_complete=True,
            maximum_directory_bytes_tested=1048576, maximum_live_records_walked=1026,
            canonical_abi_bytes=8992, context_bytes=1336192, full_linux_getdents64_claimed=False)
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
        assert all(original['actual_' + name + '_compilations'] == 2 for name in ('owner', *native.PROVIDERS))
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
        providers = [built[name + '_compiled'] for name in native.PROVIDERS]
        objects = native.verify_linked(built['linked'], built['owner_compiled'], providers)
        report['gate_replays'].append(native.replay_gate(gate, built['linked'], output / 'gate-owner', report))
        library, functions, binding = native.load_bundle(built['linked']['shared']['path'], objects)
        assert binding == built['linked']['binding']; handles['owner'] = (library, functions)
        mutations = mutation_sources(); assert [row['name'] for row in original['controls']] == list(mutations)
        for control in original['controls']:
            name, compiled, linked = control['name'], control['compiled'], control['linked']
            change = mutations[name]
            native.verify_compiled(compiled, change['source'])
            assert compiled['compiler'] == built['toolchains']['disjoint_binary']
            assert native.identity(control['derived_author']['path']) == control['derived_author']
            assert Path(control['derived_author']['path']).read_bytes() == change['author_source']
            assert all(control[field] == change[field] for field in ('changed_from', 'changed_to'))
            objects = native.verify_linked(linked, compiled, providers)
            report['gate_replays'].append(native.replay_gate(gate, linked, output / ('gate-' + name), report))
            library, functions, binding = native.load_bundle(linked['shared']['path'], objects)
            assert binding == linked['binding']; handles['control:' + name] = (library, functions)
        functions = {name: values[1] for name, values in handles.items()}; store = native.BufferStore(output)
        with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
            exercise(functions['owner'], report, store, log)
            exercise_controls(functions, report, store, log)
        with lzma.open(original['case_journal']['path'], 'rb') as old:
            with lzma.open(journal, 'rb') as new:
                assert old.read() == new.read()
        verify_counts(report)
        for field in ('selected_cases', 'dup2_replaced_directory_binding_cleared', 'lifecycle_trace', 'exhaustion_trace', 'maximum_walk',
                      'image_reference', 'fixtures', 'control_observations', 'entry_calls_completed'):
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
    print(json.dumps({key: report[key] for key in ('status', 'mode', 'owner_calls_completed',
        'control_calls_completed', 'actual_native_gate_calls', 'actual_guest_executions')}, sort_keys=True))

if __name__ == '__main__':
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary DIRFLD02 native buffers, retained seams, and file-only saved readback."""
from __future__ import annotations
import argparse
import ast
import ctypes as C
import json
import mmap
import platform
import shutil
import struct
import sys
import time
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit('field-plan v2 checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_ext2_dir_owned_field_plan as legacy
import author_ext2_dir_owned_field_plan_v2 as author
import ext2_dir_owned_field_plan_v2_reference as reference

common = legacy.common
identity, sha, write_json = common.identity, common.sha, common.write_json
Buffers = legacy.Buffers
SCHEMA = 'heptakernel.ext2-dir-owned-field-plan-native.v2'
EXPORT = 'native_ext2_dir_owned_field_plan_v2'
SOURCE = ROOT / 'src/ext2_dir_owned_field_plan_v2.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-owned-field-plan-v2-abi.json'
SALTS = (137, 151, 173)


def source_paths():
    paths = set(legacy.source_paths()) | {
        SOURCE, ABI, Path(__file__).resolve(), Path(author.__file__).resolve(), Path(reference.__file__).resolve(),
        ROOT / 'tools/ext2_dir_owned_field_plan_v2.mk', ROOT / 'docs/native-ext2-dir-owned-field-plan-v2.md',
    }
    pending = [p for p in paths if p.suffix == '.py']
    seen = set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        tree = ast.parse(path.read_bytes(), filename=str(path))
        modules = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.append(node.module)
        for module in modules:
            relative = module.replace('.', '/') + '.py'
            for directory in (ROOT / 'tests', ROOT / 'tools', ROOT):
                candidate = directory / relative
                if candidate.is_file() and candidate not in paths:
                    paths.add(candidate)
                    pending.append(candidate)
    return sorted(p.resolve() for p in paths)


def check_contract():
    raw, abi = author.author()
    assert SOURCE.read_bytes() == raw and json.loads(ABI.read_bytes()) == abi
    assert abi['export'] == EXPORT and abi['parameter_codes'] == [6, 6, 7]
    assert (abi['register_words'], abi['result'], abi['effects'], abi['contract']) == (6, 1, 14, 1)
    assert abi['roots'] == dict(stage=4096, slots=264192, plan=320)
    assert abi['response']['previous_address'] == 88 and abi['response']['magic'] == reference.MAGIC
    assert abi['continuation']['checked_previous_end_equals_user_base'] is True
    assert abi['canonical_user_limit_exclusive'] == 1 << 47 and abi['address_alignment_required'] is False
    assert abi['order'] == ['previous_d_off', 'd_ino', 'd_reclen', 'd_type', 'name_NUL', 'name_body']
    assert abi['snapshot_type_flags_maximum'] == 15 and len(abi['preserved_helpers']) == 3
    assert abi['default_runtime_integrated'] is False and abi['full_linux_acceptance'] == 'HOLD'
    return dict(source=identity(SOURCE), abi=identity(ABI), complete_author_match=True,
                preserved_helpers=abi['preserved_helpers'])


def qualify(core, views, compiler):
    result = legacy.qualify(core, views, compiler)
    result['python'] = dict(executable=identity(sys.executable), version=sys.version)
    result['host_tools'] = {name: identity(shutil.which(name)) for name in ('ld', 'nm')}
    return result


def check_object(path):
    parsed = common.elf(Path(path).read_bytes())
    records = common.abi_records(path)
    assert len(records) == 1
    row = records[0]
    assert (row['kind'], row['name'], row['parameters'], row['result'], row['effects'], row['register_words'],
            row['calls'], row['contract']) == (2, EXPORT, [6, 6, 7], 1, 14, 6, 0, 1)
    assert parsed['records'][row['symbol']]['name'] == EXPORT
    assert {n for n, r in parsed['symbols'].items() if r['info'] == 18 and r['section'] == 1} == {EXPORT}
    assert all(row['size'] == 0 for name, row in parsed['sections'].items() if name.startswith('.rel'))
    return parsed, records


def compile_twice(compiler, output):
    output.mkdir(parents=True, exist_ok=False)
    raw = SOURCE.read_bytes()
    source = output / 'subject.hepta'
    source.write_bytes(raw)
    objects = [common.run_logged(output, 'subject.compile-' + str(i), [compiler], stdin=raw, env={'PATH': ''}) for i in range(2)]
    assert objects[0] == objects[1] and objects[0].startswith(b'\x7fELF')
    obj = output / 'subject.o'
    obj.write_bytes(objects[0])
    parsed, records = check_object(obj)
    return dict(source=identity(source), object=identity(obj), compiler=identity(compiler), abi=records,
        identical_real_compilations=2, text_bytes=len(parsed['sections']['.text']['data']),
        text_sha256=sha(parsed['sections']['.text']['data']),
        commands=[identity(output / ('subject.compile-' + str(i) + '.command.json')) for i in range(2)],
        statuses=[identity(output / ('subject.compile-' + str(i) + '.status.json')) for i in range(2)],
        outputs=[identity(output / ('subject.compile-' + str(i) + '.stdout')) for i in range(2)])


def progress(report):
    write_json(Path(report['output']) / 'report.json', report)


def admit_link(gate, compiled, directory, report):
    directory.mkdir(parents=True, exist_ok=False)
    obj = Path(compiled['object']['path'])
    with common.sealed_objects([obj], [compiled['object']['sha256']]) as sealed:
        payload = common.bundle(sealed['payloads'])
        (directory / 'bundle.bin').write_bytes(payload)
        report['native_gate_calls_attempted'] += 1
        progress(report)
        code, result, workspace, memory = common.gate_call_guarded(gate, payload)
        report['native_gate_calls_completed'] += 1
        progress(report)
        (directory / 'gate-output.bin').write_bytes(result)
        (directory / 'gate-workspace.bin').write_bytes(workspace)
        write_json(directory / 'gate-memory.json', memory)
        assert code == 0 and result == b'HIALVO01' + struct.pack('<QQQQ', 1, 1, 0, 0) + bytes(216)
        shared = directory / 'subject.so'
        assert not common.run_logged(directory, 'subject.nm-object', ['nm', '-u', sealed['paths'][0]], pass_fds=sealed['descriptors']).strip()
        common.run_logged(directory, 'subject.link', ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
            '-o', shared, sealed['paths'][0]], pass_fds=sealed['descriptors'])
        common.verify_originals([obj], sealed['payloads'])
    assert not common.run_logged(directory, 'subject.nm-shared', ['nm', '-u', shared]).strip()
    library, function, binding = common.load_shared(shared, obj, EXPORT)
    return library, function, dict(shared=identity(shared), binding=binding,
        text_binding=legacy.text_binding(shared, obj, EXPORT), gate_code=code,
        bundle=identity(directory / 'bundle.bin'), gate_output=identity(directory / 'gate-output.bin'),
        gate_workspace=identity(directory / 'gate-workspace.bin'), gate_memory=identity(directory / 'gate-memory.json'),
        admitted_objects=1, admitted_abi_records=1, admitted_external_calls=0,
        same_sealed_bytes_admitted_and_linked=True)


def snapshot_sources(output):
    rows = []
    for source in source_paths():
        relative = source.relative_to(ROOT)
        target = output / 'inputs' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.read_bytes())
        rows.append(dict(original=identity(source), snapshot=identity(target), relative=str(relative)))
    return rows


def verify_sources(rows, output):
    assert [row['original']['path'] for row in rows] == [str(path) for path in source_paths()]
    for row in rows:
        source, snapshot = ROOT / row['relative'], output / 'inputs' / row['relative']
        assert identity(source) == row['original'] and identity(snapshot) == row['snapshot']
        assert source.read_bytes() == snapshot.read_bytes()


def artifacts(output):
    result = {}
    for path in sorted(output.rglob('*')):
        if path.is_file() and path != output / 'report.json':
            assert not path.is_symlink()
            result[str(path.relative_to(output))] = dict(bytes=path.stat().st_size, sha256=sha(path.read_bytes()),
                                                        mode=path.stat().st_mode & 0o7777)
    return result


def observe(name, values, function, report, store, log, ordinal, kind, history=None, step=None):
    expected_code, expected_roots = reference.expected(values)
    views = [common.GuardedView(raw, readonly=i < 2, salt=SALTS[i], guard_end=True) for i, raw in enumerate(values)]
    try:
        roots = [dict(before=store.put(bytes(view.initial)), logical_bytes=view.length, mapped_bytes=view.accessible_size,
                      offset=view.offset, readonly=i < 2, guard_end=True, salt=SALTS[i]) for i, view in enumerate(views)]
        common_row = dict(ordinal=ordinal, name=name, kind=kind, history=history, step=step,
                          expected_code=expected_code, expected_plan=store.put(expected_roots[2]))
        legacy.append(log, dict(common_row, event='before', roots=roots))
        report['subject_calls_attempted'] += 1
        progress(report)
        actual = int(function(*(word for view in views for word in (view.address, view.length))))
        report['subject_calls_completed'] += 1
        progress(report)
        observed = []
        for i, view in enumerate(views):
            whole = bytes(view.mapping[view.prefix:view.prefix + view.accessible_size])
            raw = whole[view.offset:view.offset + view.length]
            expected_whole = bytearray(view.initial)
            expected_whole[view.offset:view.offset + view.length] = raw
            roots[i].update(after=store.put(whole), canaries_unchanged=whole == expected_whole)
            observed.append(raw)
        match = actual == expected_code and tuple(observed) == expected_roots
        legacy.append(log, dict(common_row, event='after', roots=roots, actual_code=actual, oracle_matches=match))
        assert all(root['canaries_unchanged'] for root in roots), (name, 'canary')
        assert tuple(observed[:2]) == values[:2], (name, 'read root changed')
        assert match, (name, actual, expected_code, 'complete root mismatch')
        if actual:
            assert tuple(observed) == values, (name, 'refusal changed a root')
        else:
            assert observed[2][:64] == values[2][:64], (name, 'request changed')
        return dict(name=name, kind=kind, history=history, step=step, actual_code=actual, oracle_matches=True,
                    compared_mapping_bytes=sum(row['mapped_bytes'] for row in roots),
                    complete_buffer_bytes=sum(map(len, values))), tuple(observed)
    finally:
        for view in views:
            view.close()


def initial(output, mode):
    return dict(schema=SCHEMA, status='RUNNING', mode=mode, output=str(output), started_unix=time.time(),
        subject_calls_attempted=0, subject_calls_completed=0, native_gate_calls_attempted=0, native_gate_calls_completed=0,
        control_calls_attempted=0, control_calls_completed=0, actual_guest_executions=0,
        user_addresses_dereferenced=False, actual_user_writes=False, final_d_off_patch=False,
        outer_authority=False, architectural_publication=False, default_runtime_integrated=False,
        full_linux_acceptance='HOLD')


def finalize(report, output):
    report['finished_unix'] = time.time()
    report.update(common.compilation_counts(output))
    values = [report[name] for name in ('actual_subject_hia_compilations', 'actual_control_hia_compilations', 'actual_core_gate_compilations')]
    report['actual_native_compilations'] = None if None in values else sum(values)
    report['artifacts'] = artifacts(output)
    progress(report)


def campaign(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = initial(output, 'new-native-campaign')
    progress(report)
    try:
        assert sys.platform == 'linux' and platform.machine() == 'x86_64' and mmap.PAGESIZE == 4096
        report['contract'] = check_contract()
        report['sources'] = snapshot_sources(output)
        report['model_only'] = reference.model_checks()
        report['toolchains'] = qualify(args.core_compiler, args.views_compiler_dir, args.disjoint_compiler_dir)
        compiler = Path(report['toolchains']['disjoint_binary']['path'])
        report['subject'] = compile_twice(compiler, output / 'build/subject')
        gate_library, gate, report['gate'] = common.make_gate(args.core_compiler.resolve(), output / 'build/gate')
        library, function, report['subject_link'] = admit_link(gate, report['subject'], output / 'build/linked', report)
        store, rows = Buffers(output), []
        journal = output / 'cases.jsonl'
        with journal.open('x') as log:
            for name, values in reference.cases():
                row, _ = observe(name, values, function, report, store, log, len(rows), 'focused')
                rows.append(row)
            report['focused_calls'] = len(rows)
            histories = reference.retained_histories()
            for history in histories:
                actual_after = []
                for index in range(len(history['steps'])):
                    values = reference.retained_case(history, index, actual_after)
                    name = history['name'] + '/' + str(index)
                    row, observed = observe(name, values, function, report, store, log, len(rows),
                                            'retained', history['name'], index)
                    rows.append(row)
                    actual_after.append(observed)
        report['retained_histories'] = histories
        report['retained_calls'] = len(rows) - report['focused_calls']
        report['cases'], report['case_journal'] = rows, identity(journal)
        report['loaded_text_after_campaign'] = dict(
            subject=legacy.loaded_text(function, report['subject']['object']['path'], EXPORT),
            gate=legacy.loaded_text(gate, report['gate']['object']['path'], 'f0'))
        verify_sources(report['sources'], output)
        assert report['subject_calls_attempted'] == report['subject_calls_completed'] == len(rows)
        assert report['native_gate_calls_attempted'] == report['native_gate_calls_completed'] == 1
        assert report['model_only']['counts']['focused_case_predictions'] == report['focused_calls']
        assert report['model_only']['counts']['retained_history_predictions'] == report['retained_calls']
        report.update(status='PASS', complete_buffer_and_canary_comparison=True,
            actual_prior_response_feeds_retained_predecessor=True,
            compared_mapping_bytes=sum(row['compared_mapping_bytes'] for row in rows))
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        finalize(report, output)
    return report


def verify_compiled(row, compiler):
    source, obj = legacy.verify_identity(row['source']), legacy.verify_identity(row['object'])
    legacy.verify_identity(row['compiler'])
    assert source.read_bytes() == SOURCE.read_bytes() and row['compiler'] == identity(compiler)
    parsed, records = check_object(obj)
    assert records == row['abi'] and row['identical_real_compilations'] == 2
    assert row['text_bytes'] == len(parsed['sections']['.text']['data'])
    assert row['text_sha256'] == sha(parsed['sections']['.text']['data'])
    for index in range(2):
        name = 'subject.compile-' + str(index)
        for field, suffix in (('commands', 'command.json'), ('statuses', 'status.json'), ('outputs', 'stdout')):
            assert legacy.verify_identity(row[field][index]) == source.parent / (name + '.' + suffix)
        legacy.verify_command(source.parent, name, compiler, SOURCE.read_bytes(), obj.read_bytes())


def verify_link_commands(directory, prefix, shared):
    commands = {}
    for suffix in ('nm-object', 'link', 'nm-shared'):
        name = prefix + '.' + suffix
        command = json.loads((directory / (name + '.command.json')).read_bytes())
        status = json.loads((directory / (name + '.status.json')).read_bytes())
        assert command['cwd'] == str(ROOT) and command['stdin_bytes'] is command['stdin_sha256'] is None
        assert command['environment'] is None and command['timeout_seconds'] == 90
        assert status['status'] == 'PASS' and status['exit_code'] == 0 and status['process_started'] is True
        assert status['timed_out'] is False and status['output_capture_complete'] is True
        for stream in ('stdout', 'stderr'):
            assert status[stream + '_bytes'] == len((directory / (name + '.' + stream)).read_bytes())
        if suffix != 'link':
            assert not (directory / (name + '.stdout')).read_bytes().strip()
        commands[suffix] = command
    descriptors = commands['link']['inherited_fds']
    assert len(descriptors) == 1 and isinstance(descriptors[0], int) and descriptors[0] >= 0
    sealed = '/proc/self/fd/' + str(descriptors[0])
    assert commands['nm-object']['inherited_fds'] == descriptors
    assert commands['nm-object']['argv'] == ['nm', '-u', sealed]
    assert commands['link']['argv'] == ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack', '-o', str(shared), sealed]
    assert commands['nm-shared']['inherited_fds'] == []
    assert commands['nm-shared']['argv'] == ['nm', '-u', str(shared)]


def verify_link(row, compiled):
    obj, shared = legacy.verify_identity(compiled['object']), legacy.verify_identity(row['shared'])
    assert row['text_binding'] == legacy.text_binding(shared, obj, EXPORT)
    assert row['binding'] == dict(object_sha256=sha(obj.read_bytes()), complete_text_sha256=compiled['text_sha256'],
                                 linked_complete_text_unchanged=True, loaded_complete_text_unchanged=True)
    assert row['gate_code'] == 0
    assert (row['admitted_objects'], row['admitted_abi_records'], row['admitted_external_calls']) == (1, 1, 0)
    assert row['same_sealed_bytes_admitted_and_linked'] is True
    bundle, result = legacy.verify_identity(row['bundle']).read_bytes(), legacy.verify_identity(row['gate_output']).read_bytes()
    workspace = legacy.verify_identity(row['gate_workspace']).read_bytes()
    memory = json.loads(legacy.verify_identity(row['gate_memory']).read_bytes())
    assert bundle == common.bundle([obj.read_bytes()])
    assert result == b'HIALVO01' + struct.pack('<QQQQ', 1, 1, 0, 0) + bytes(216) and len(workspace) == 65536
    for key, before, after, readonly in (('input', bundle, bundle, True),
            ('output', b'\xa5' * 256, result, False), ('scratch', b'\x5a' * 65536, workspace, False)):
        legacy.verify_gate_memory(memory[key], before, after, readonly)
    verify_link_commands(shared.parent, 'subject', shared)


def replay_journal(original, directory):
    path = legacy.verify_identity(original['case_journal'])
    events = [json.loads(line) for line in path.read_text().splitlines()]
    store, ordinal, compared = Buffers(directory), 0, 0
    assert len(events) == 2 * len(original['cases'])

    def replay_one(name, values, kind, history=None, step=None):
        nonlocal ordinal, compared
        summary = original['cases'][ordinal]
        before, after = events[2 * ordinal:2 * ordinal + 2]
        code, expected_roots = reference.expected(values)
        fields = dict(ordinal=ordinal, name=name, kind=kind, history=history, step=step, expected_code=code)
        assert {k: before[k] for k in fields} == {k: after[k] for k in fields} == fields
        assert before['event'] == 'before' and after['event'] == 'after'
        assert after['actual_code'] == code and after['oracle_matches'] is True
        assert store.get(before['expected_plan']) == store.get(after['expected_plan']) == expected_roots[2]
        assert len(before['roots']) == len(after['roots']) == 3
        observed, case_bytes = [], 0
        for index, (row0, row1, raw, expected_raw) in enumerate(zip(before['roots'], after['roots'], values, expected_roots)):
            size = ((len(raw) + 64 + 4095) // 4096) * 4096
            offset, prefix = size - len(raw), bytes([SALTS[index]]) * (size - len(raw))
            metadata = dict(logical_bytes=len(raw), mapped_bytes=size, offset=offset, readonly=index < 2, guard_end=True, salt=SALTS[index])
            assert {k: row0[k] for k in metadata} == {k: row1[k] for k in metadata} == metadata
            assert row0['before'] == row1['before'] and row1['canaries_unchanged'] is True
            assert store.get(row0['before']) == prefix + raw
            complete_after = store.get(row1['after'])
            assert complete_after == prefix + expected_raw
            observed.append(complete_after[offset:offset + len(raw)])
            case_bytes += size
        assert summary == dict(name=name, kind=kind, history=history, step=step, actual_code=code, oracle_matches=True,
                               compared_mapping_bytes=case_bytes, complete_buffer_bytes=sum(map(len, values)))
        compared += case_bytes
        ordinal += 1
        return tuple(observed)

    for name, values in reference.cases():
        replay_one(name, values, 'focused')
    focused = ordinal
    assert original['retained_histories'] == reference.retained_histories()
    for history in reference.retained_histories():
        actual_after = []
        for index in range(len(history['steps'])):
            values = reference.retained_case(history, index, actual_after)
            observed = replay_one(history['name'] + '/' + str(index), values, 'retained', history['name'], index)
            actual_after.append(observed)
    assert ordinal == len(original['cases']) and compared == original['compared_mapping_bytes']
    assert original['focused_calls'] == focused and original['retained_calls'] == ordinal - focused
    return dict(historical_subject_calls=ordinal, historical_focused_calls=focused,
                historical_retained_calls=ordinal - focused, historical_gate_calls=1, historical_compilations=3,
                complete_mapping_bytes_rechecked=compared, full_buffers_and_canaries_rechecked=True,
                recorded_actual_roots_feed_retained_steps=True, independent_byte_oracle_recomputed=True,
                loaded_native_library=False, new_native_calls=0, new_native_compilations=0)


def saved_verify(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = initial(output, 'saved-no-call-readback')
    try:
        path = args.verify_only.resolve()
        receipt = identity(path)
        original = json.loads(path.read_bytes())
        directory = Path(original['output'])
        assert original['schema'] == SCHEMA and original['status'] == 'PASS' and original['mode'] == 'new-native-campaign'
        for key in ('user_addresses_dereferenced', 'actual_user_writes', 'final_d_off_patch', 'outer_authority',
                    'architectural_publication', 'default_runtime_integrated'):
            assert original[key] is False
        assert original['full_linux_acceptance'] == 'HOLD' and original['actual_guest_executions'] == 0
        assert path == directory / 'report.json' and original['artifacts'] == artifacts(directory)
        assert original['contract'] == check_contract()
        verify_sources(original['sources'], directory)
        assert original['model_only'] == reference.model_checks()
        q = original['toolchains']
        core, views, compiler = Path(q['core_binary']['path']), Path(q['views_binary']['path']).parent, Path(q['disjoint_binary']['path'])
        assert qualify(core, views, compiler.parent) == q
        verify_compiled(original['subject'], compiler)
        verify_link(original['subject_link'], original['subject'])
        gate = original['gate']
        gate_obj, gate_shared = legacy.verify_identity(gate['object']), legacy.verify_identity(gate['shared'])
        assert legacy.verify_identity(gate['source']) == common.GATE_SOURCE and gate['actual_core_gate_compilations'] == 1
        assert (gate_obj.parent / 'gate.hepta').read_bytes() == common.GATE_SOURCE.read_bytes()
        legacy.verify_command(gate_obj.parent, 'gate.compile', core, common.GATE_SOURCE.read_bytes(), gate_obj.read_bytes())
        gate_text = common.elf(gate_obj.read_bytes())['sections']['.text']['data']
        legacy.text_binding(gate_shared, gate_obj, 'f0')
        assert gate['binding'] == dict(object_sha256=sha(gate_obj.read_bytes()), complete_text_sha256=sha(gate_text),
                                      linked_complete_text_unchanged=True, loaded_complete_text_unchanged=True)
        verify_link_commands(gate_shared.parent, 'gate', gate_shared)
        expected_loaded = dict(subject=dict(bytes=original['subject']['text_bytes'], sha256=original['subject']['text_sha256'],
                                            complete_loaded_text_unchanged=True),
                               gate=dict(bytes=len(gate_text), sha256=sha(gate_text), complete_loaded_text_unchanged=True))
        assert original['loaded_text_after_campaign'] == expected_loaded
        counts = common.compilation_counts(directory)
        assert all(original[key] == value for key, value in counts.items())
        assert (counts['actual_subject_hia_compilations'], counts['actual_control_hia_compilations'],
                counts['actual_core_gate_compilations']) == (2, 0, 1)
        assert original['actual_native_compilations'] == 3
        report['historical_readback'] = replay_journal(original, directory)
        total = report['historical_readback']['historical_subject_calls']
        assert original['subject_calls_attempted'] == original['subject_calls_completed'] == total
        assert original['control_calls_attempted'] == original['control_calls_completed'] == 0
        assert original['native_gate_calls_attempted'] == original['native_gate_calls_completed'] == 1
        assert original['complete_buffer_and_canary_comparison'] is True
        assert original['actual_prior_response_feeds_retained_predecessor'] is True
        assert identity(path) == receipt and original['artifacts'] == artifacts(directory)
        verify_sources(original['sources'], directory)
        report.update(status='PASS', original=receipt, complete_saved_readback=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        finalize(report, output)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler', 'views-compiler-dir', 'disjoint-compiler-dir', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.verify_only:
        if args.core_compiler or args.views_compiler_dir or args.disjoint_compiler_dir:
            parser.error('saved readback accepts no compiler or native replacement')
        report = saved_verify(args)
    else:
        if not args.core_compiler or not args.views_compiler_dir or not args.disjoint_compiler_dir:
            parser.error('native qualification requires Core, Views and Disjoint paths')
        report = campaign(args)
    keys = ('status', 'mode', 'subject_calls_completed', 'native_gate_calls_completed', 'actual_native_compilations', 'actual_guest_executions')
    print(json.dumps({key: report[key] for key in keys}, sort_keys=True))


if __name__ == '__main__':
    main()

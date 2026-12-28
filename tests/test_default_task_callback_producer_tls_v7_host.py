#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute callback production/completion against independent complete-root expectations."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import re
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback producer checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import default_task_callback_producer_tls_v7_build_support as native
import default_task_callback_producer_tls_v7_oracle as model
import default_task_callback_producer_tls_v7_cases as catalog
from hia_link_views_support import GuardedView

SCHEMA = 'heptakernel.default-task-callback-producer-tls-v7-host.v1'
SEED = b'HeptaKernel-callback-producer-v7-20261228'


def protected_cases():
    result = []
    for operation in ('produce', 'complete'):
        for index, wanted in enumerate(model.SIZES[operation]):
            for wrong in (0, wanted - 1, wanted + 1, 1 << 32, 1 << 63, model.MASK):
                lengths = list(model.SIZES[operation]); lengths[index] = wrong
                result.append((operation, lengths))
    return result


def protected_shape_calls(functions):
    roots = [GuardedView(b'', guard_end=True) for _ in range(3)]
    observations = []
    try:
        assert len({r.address for r in roots}) == 3
        for operation, lengths in protected_cases():
            args = [value for pair in zip((r.address for r in roots), lengths, strict=True) for value in pair]
            actual = functions[operation](*args)
            assert actual == -22 & model.MASK
            observations.append(dict(operation=operation, lengths=lengths, addresses=[r.address for r in roots],
                                     actual=actual, roots_start_at_prot_none=True))
            for root in roots: root.check(b'')
    finally:
        for root in roots: root.close()
    return observations


def control_sources():
    source = native.author.SOURCE.read_bytes()
    start, stop = source.index(b'block binding('), source.index(b'block tls(')
    section = source[start:stop]
    wrong = re.sub(rb'^  branch [A-Za-z0-9_]+ tls\(bi,ba,br\) stale\(\)$',
        b'  skip_capture:bool = const() {"value":true}\n  branch skip_capture tls(bi,ba,br) stale()',
        section, flags=re.M)
    assert wrong != section
    skip_binding = source[:start] + wrong + source[stop:]
    start = source.index(b'fn cp7_frame_equal(')
    stop = source.index(b'\nend\n', start) + len(b'\nend\n')
    wrong = b'''fn cp7_frame_equal(input:readbuf,authority:readbuf) -> (bool) effects(read,trap) entry(start)
block start(input:readbuf,authority:readbuf)
  skip_frame:bool = const() {"value":true}
  ret(skip_frame)
end
'''
    skip_frame = source[:start] + wrong + source[stop:]
    start, stop = source.index(b'block end_check('), source.index(b'block end_mismatch(')
    section = source[start:stop]
    match = re.search(rb'(?P<at>v7_[0-9]+):usize = const\(\) {"value":304}\n  (?P<value>v7_[0-9]+):u64 = call\(ei,(?P=at)\)', section)
    assert match
    original = match['value']
    line_end = section.index(b'\n', match.end()) + 1
    before, after = section[:line_end], section[line_end:]
    extra = b'  truncate_mask:u64 = const() {"value":4294967295}\n  truncated_end:u64 = bit.and(' + original + b',truncate_mask)\n'
    wrong = before + extra + re.sub(rb'\b' + original + rb'\b', b'truncated_end', after)
    truncation = source[:start] + wrong + source[stop:]
    return (('skip-capture-binding', skip_binding, 'delegate-produce-wide-24-0'),
            ('skip-nonrax-frame', skip_frame, 'delegate-produce-input-byte-64'),
            ('truncate-end-u64', truncation, 'produce-end-result-4294967296'))


def execute_controls(qualification, rows, output):
    output.mkdir(); result = []
    by_name = {row['name']: row for row in rows}
    for name, source, case_name in control_sources():
        directory = output / name; directory.mkdir()
        original = Path(qualification['objects'][-1]['identity']['path'])
        obj = directory / original.name
        obj.with_suffix('.hepta').write_bytes(source)
        run = subprocess.run([qualification['compiler']['path']], input=source, env={'PATH': ''},
                             capture_output=True, timeout=60)
        obj.with_suffix('.stdout').write_bytes(run.stdout); obj.with_suffix('.stderr').write_bytes(run.stderr)
        assert run.returncode == 0 and not run.stderr and run.stdout[:4] == b'\x7fELF'
        obj.write_bytes(run.stdout)
        paths = [r['identity']['path'] for r in qualification['objects'][:-1]] + [str(obj)]
        identities = [native.identity(p)['sha256'] for p in paths]
        library_path = directory / 'control.so'
        with native.prelink.admitted_objects(directory / 'admission', paths, identities,
                                             qualification['core_compiler']['path']) as admitted:
            command = [shutil.which('ld'), '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                       '-o', str(library_path), *map(str, admitted['paths'])]
            linked = subprocess.run(command, pass_fds=admitted['descriptors'], capture_output=True, timeout=60)
            (directory / 'link.stdout').write_bytes(linked.stdout); (directory / 'link.stderr').write_bytes(linked.stderr)
            (directory / 'link-command.json').write_text(json.dumps(command) + '\n')
            assert linked.returncode == 0 and not linked.stderr
            binding = native.bind_text(admitted['payloads'], library_path)
            inventory = admitted['inventory']
        library, functions, unchanged = loaded(library_path)
        row = by_name[case_name]; expected_status, expected = model.whole(row['operation'], row['before'], row['lengths'])
        roots = [GuardedView(raw, readonly=i < 2, guard_end=True) for i, raw in enumerate(row['before'])]
        try:
            args = [value for pair in zip((r.address for r in roots), row['lengths'], strict=True) for value in pair]
            actual = functions['produce'](*args)
            after = tuple(C.string_at(r.address, r.length) for r in roots)
            assert actual != expected_status or after != expected
            assert actual == 0 and expected_status != 0 and after[:2] == row['before'][:2]
            for root, raw in zip(roots, after, strict=True): root.check(raw)
            assert unchanged()
            result.append(dict(name=name, case_name=case_name, source=native.identity(obj.with_suffix('.hepta')),
                object=native.inspect_object(obj), library=native.identity(library_path), inventory=inventory,
                text_binding=binding, before=[r.hex() for r in row['before']], after=[r.hex() for r in after],
                actual=actual, expected=expected_status, detected=True,
                actual_compiler_invocations=1, actual_gate_compiler_invocations=1,
                actual_admission_calls=1, incorrect_implementation_calls=1))
        finally:
            for root in roots: root.close()
    return result


def loaded(path):
    library = C.CDLL(str(Path(path).resolve()))
    parsed = native.prelink.elf(Path(path).read_bytes())
    functions = {operation: getattr(library, name) for operation, name in
                 zip(('produce', 'complete'), native.author.EXPORTS, strict=True)}
    for function in functions.values():
        function.argtypes = [C.c_void_p, C.c_uint64] * 3
        function.restype = C.c_uint64
    entry = native.author.PRODUCE
    base = C.cast(functions['produce'], C.c_void_p).value - parsed['symbols'][entry]['value']
    text = parsed['sections']['.text']
    assert C.string_at(base + text['address'], text['size']) == text['data']
    for name in native.author.EXPORTS:
        assert C.cast(getattr(library, name), C.c_void_p).value == base + parsed['symbols'][name]['value']
    return library, functions, lambda: C.string_at(base + text['address'], text['size']) == text['data']


def reset_root(root, payload):
    assert len(payload) == root.length
    if root.readonly:
        assert root.system.mprotect(root.accessible_base, root.accessible_size, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    C.memmove(root.address, payload, len(payload))
    if root.readonly:
        assert root.system.mprotect(root.accessible_base, root.accessible_size, mmap.PROT_READ) == 0


def execute(native_report, output):
    qualified = native.verify(json.loads(Path(native_report).read_bytes()))
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        native_report=native.identity(native_report), seed_hex=SEED.hex(), subject_calls=0,
        privileged_calls=0, full_bridge_executions=0, guest_executions=0,
        default_runtime_connected=False, full_linux_acceptance='HOLD')
    retained = {}
    try:
        library, functions, unchanged = loaded(qualified['library']['path'])
        rows = catalog.cases(SEED)
        needed = {row['previous'] for row in rows if row['previous'] is not None}
        counts, statuses, reused = Counter(), Counter(), 0
        comparison_bytes = 0
        with gzip.open(output / 'observations.jsonl.gz', 'wt', encoding='utf-8') as stream:
            for index, row in enumerate(rows):
                status, expected = model.whole(row['operation'], row['before'], row['lengths'])
                if row['previous'] is None:
                    roots = [GuardedView(raw, readonly=(i == 0 or i == 1 and row['operation'] == 'produce'),
                                         salt=0xa5 ^ (i * 17), guard_end=True)
                             for i, raw in enumerate(row['before'])]
                else:
                    roots, last = retained.pop(row['previous'])
                    for root, old, raw in zip(roots, last, row['before'], strict=True):
                        root.check(old)
                        reset_root(root, raw)
                    reused += 1
                intervals = sorted((r.base, r.base + len(r.mapping)) for r in roots)
                assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
                args = [value for pair in zip((r.address for r in roots), row['lengths'], strict=True) for value in pair]
                # A flushed ENTER journal remains evidence if a native call traps.
                with (output / 'boundary.jsonl').open('a') as journal:
                    journal.write(json.dumps(dict(event='ENTER', index=index, name=row['name'], args=args)) + '\n')
                    journal.flush()
                    actual = functions[row['operation']](*args)
                    journal.write(json.dumps(dict(event='RETURN', index=index, result=actual)) + '\n')
                after = tuple(C.string_at(root.address, root.length) for root in roots)
                assert actual == status and after == expected, (row['name'], actual, status)
                observed = [root.check(wanted) for root, wanted in zip(roots, expected, strict=True)]
                comparison_bytes += sum(item['mapped_bytes'] for item in observed)
                record = dict(index=index, name=row['name'], operation=row['operation'], previous=row['previous'],
                    lengths=list(row['lengths']), addresses=[r.address for r in roots], actual=actual,
                    before=[raw.hex() for raw in row['before']], after=[raw.hex() for raw in after],
                    complete_mappings=observed)
                stream.write(json.dumps(record, sort_keys=True) + '\n')
                counts[row['operation']] += 1; statuses[str(actual)] += 1
                if row['name'] in needed:
                    retained[row['name']] = roots, after
                else:
                    for root in roots: root.close()
                report['subject_calls'] = index + 1
        assert not retained and unchanged()
        protected = protected_shape_calls(functions)
        controls = execute_controls(qualified, rows, output / 'controls')
        assert unchanged()
        report.update(status='PASS', operations=dict(counts), statuses=dict(statuses), reused_allocation_calls=reused,
            complete_mapping_bytes_compared=comparison_bytes, loaded_text_unchanged=True,
            observations=native.identity(output / 'observations.jsonl.gz'), boundary=native.identity(output / 'boundary.jsonl'),
            native_component_calls_are_ordinary=True, source_inputs=qualified['source_inputs'],
            protected_shape_calls=protected, protected_shape_call_count=len(protected),
            compiled_controls=controls, incorrect_implementation_calls=len(controls),
            production_native_calls=len(rows) + len(protected),
            artifacts={str(p.relative_to(output)): native.identity(p) for p in sorted(output.rglob('*')) if p.is_file()})
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        for roots, _ in retained.values():
            for root in roots: root.close()
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    assert native.identity(report['native_report']['path']) == report['native_report']
    qualification = native.verify(json.loads(Path(report['native_report']['path']).read_bytes()))
    assert report['source_inputs'] == qualification['source_inputs']
    assert report['seed_hex'] == SEED.hex()
    for field in ('observations', 'boundary'): assert native.identity(report[field]['path']) == report[field]
    rows = catalog.cases(SEED)
    counts, statuses, reused, mapping_bytes = Counter(), Counter(), 0, 0
    addresses, lifetime_initial = {}, {}
    with gzip.open(report['observations']['path'], 'rt', encoding='utf-8') as stream:
        for index, (row, line) in enumerate(zip(rows, stream, strict=True)):
            seen = json.loads(line)
            assert type(seen['index']) is int and seen['index'] == index
            assert seen['name'] == row['name'] and seen['operation'] == row['operation']
            assert seen['previous'] == row['previous']
            assert all(type(v) is int for v in seen['lengths']) and seen['lengths'] == list(row['lengths'])
            before = tuple(bytes.fromhex(x) for x in seen['before'])
            assert before == row['before']
            status, expected = model.whole(row['operation'], before, row['lengths'])
            assert type(seen['actual']) is int and seen['actual'] == status
            assert tuple(bytes.fromhex(x) for x in seen['after']) == expected
            assert all(type(v) is int and v > 0 for v in seen['addresses'])
            if row['previous'] is not None:
                assert seen['addresses'] == addresses[row['previous']]
                reused += 1
                initial = lifetime_initial[row['previous']]
            else:
                initial = before
            addresses[row['name']] = seen['addresses']; lifetime_initial[row['name']] = initial
            for i, (raw, memory) in enumerate(zip(expected, seen['complete_mappings'], strict=True)):
                mapped = ((len(raw) + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
                prefix = bytes([0xa5 ^ (i * 17)]) * (mapped - len(raw))
                expected_memory = dict(logical_bytes=len(raw), mapped_bytes=mapped,
                    readonly_mapping=(i == 0 or i == 1 and row['operation'] == 'produce'),
                    initial_complete_mapping_sha256=native.sha(prefix + initial[i]),
                    observed_complete_mapping_sha256=native.sha(prefix + raw),
                    expected_complete_mapping_sha256=native.sha(prefix + raw), complete_mapping_matches=True,
                    payload_hex=raw.hex(), canaries_unchanged=True, exact_logical_end_has_prot_none_page=True)
                assert memory == expected_memory
                assert type(memory['mapped_bytes']) is int and type(memory['logical_bytes']) is int
                mapping_bytes += memory['mapped_bytes']
            counts[row['operation']] += 1; statuses[str(status)] += 1
    journal = [json.loads(line) for line in Path(report['boundary']['path']).read_text().splitlines()]
    assert len(journal) == 2 * len(rows)
    for index, row in enumerate(rows):
        entry, returned = journal[2 * index:2 * index + 2]
        assert entry['event'] == 'ENTER' and returned['event'] == 'RETURN'
        assert entry['index'] == returned['index'] == index and entry['name'] == row['name']
        assert entry['args'][1::2] == list(row['lengths']) and entry['args'][::2] == addresses[row['name']]
        assert type(returned['result']) is int and returned['result'] == model.whole(row['operation'], row['before'], row['lengths'])[0]
    assert type(report['subject_calls']) is int and report['subject_calls'] == len(rows)
    assert report['operations'] == dict(counts) and report['statuses'] == dict(statuses)
    assert report['reused_allocation_calls'] == reused and report['complete_mapping_bytes_compared'] == mapping_bytes
    assert report['loaded_text_unchanged'] is True and report['native_component_calls_are_ordinary'] is True
    protected = protected_cases()
    assert report['protected_shape_call_count'] == len(protected) == 36
    for item, (operation, lengths) in zip(report['protected_shape_calls'], protected, strict=True):
        assert item['operation'] == operation and item['lengths'] == lengths
        assert all(type(value) is int for value in item['lengths'])
        assert type(item['actual']) is int and item['actual'] == -22 & model.MASK
        assert item['roots_start_at_prot_none'] is True and len(set(item['addresses'])) == 3
        assert all(type(value) is int and value > 0 for value in item['addresses'])
    by_name = {row['name']: row for row in rows}
    for control, (name, source, case_name) in zip(report['compiled_controls'], control_sources(), strict=True):
        assert (control['name'], control['case_name']) == (name, case_name)
        assert native.identity(control['source']['path']) == control['source']
        assert Path(control['source']['path']).read_bytes() == source
        path = Path(control['object']['identity']['path'])
        assert native.inspect_object(path) == control['object']
        assert path.with_suffix('.stdout').read_bytes() == path.read_bytes()
        assert path.with_suffix('.stderr').read_bytes() == b''
        assert native.identity(control['library']['path']) == control['library']
        raws = [Path(item['identity']['path']).read_bytes() for item in qualification['objects'][:-1]] + [path.read_bytes()]
        directory = path.parent
        assert (directory / 'admission/objects.bundle').read_bytes() == native.prelink.bundle(raws)
        inventory = native.prelink.inspect_order(raws, (directory / 'admission/gate-output.bin').read_bytes())
        assert inventory == control['inventory']
        assert native.bind_text([raws[i] for i in inventory['order']], control['library']['path']) == control['text_binding']
        row = by_name[case_name]; before = row['before']
        expected, _ = model.whole(row['operation'], before, row['lengths'])
        assert type(control['actual']) is int and control['actual'] == 0
        assert type(control['expected']) is int and control['expected'] == expected != 0
        assert control['before'] == [r.hex() for r in before]
        wrong_receipt = b'DTCBRC06' + model.packed(6, model.word(before[1], 16), model.word(before[1], 24),
                                                0, 1, 0, 1) + before[0][64:256]
        assert tuple(bytes.fromhex(r) for r in control['after']) == (before[0], before[1], wrong_receipt + before[2][256:])
        assert control['detected'] is True
        for field in ('actual_compiler_invocations', 'actual_gate_compiler_invocations',
                      'actual_admission_calls', 'incorrect_implementation_calls'):
            assert type(control[field]) is int and control[field] == 1
    assert report['incorrect_implementation_calls'] == 3
    assert report['production_native_calls'] == len(rows) + len(protected)
    output = Path(report['output'])
    assert set(report['artifacts']) == {str(p.relative_to(output)) for p in output.rglob('*')
                                       if p.is_file() and p.name != 'report.json'}
    for name, item in report['artifacts'].items(): assert native.identity(output / name) == item
    assert report['privileged_calls'] == report['full_bridge_executions'] == report['guest_executions'] == 0
    assert report['default_runtime_connected'] is False and report['full_linux_acceptance'] == 'HOLD'
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--native-report', type=Path); parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path); args = parser.parse_args()
    if args.verify: report = verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.native_report and args.output
        report = execute(args.native_report, args.output)
    print(json.dumps(dict(status=report['status'], subject_calls=report['subject_calls'], operations=report['operations'],
        reused_allocation_calls=report['reused_allocation_calls'], guest_executions=0,
        protected_shape_calls=report['protected_shape_call_count'], compiled_controls=report['incorrect_implementation_calls'],
        saved_replay_new_subject_calls=0 if args.verify else None), sort_keys=True))


if __name__ == '__main__': main()

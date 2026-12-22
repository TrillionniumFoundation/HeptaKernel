#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Five-object native admission and complete code binding for directory owners."""
from __future__ import annotations
import ctypes as C
import json
from pathlib import Path
import struct
import sys
if not __debug__ or sys.flags.optimize:
    raise SystemExit('directory owner verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_vfs_directory_ofd as author
import ext2_dir_emit_batch_support as batch
common = batch.common
identity, sha, write_json, run_logged, elf = batch.identity, batch.sha, batch.write_json, batch.run_logged, batch.elf
SOURCE = ROOT / 'src/vfs_directory_ofd.hepta'
EXPORT = author.EXPORT


def compile_twice(compiler, source, output):
    output.mkdir(parents=True, exist_ok=False)
    (output / 'subject.hepta').write_bytes(source)
    objects = [run_logged(output, 'compile-' + str(i), [compiler], stdin=source, env={'PATH': ''}) for i in range(2)]
    assert objects[0] == objects[1] and objects[0].startswith(b'\x7fELF')
    path = output / 'subject.o'; path.write_bytes(objects[0])
    records = batch.abi_records(path)
    assert len(records) == 2
    for row, kind, name, calls in zip(records, (2, 1), (EXPORT, batch.EXPORT), (0, 1)):
        assert row['kind'] == kind and row['name'] == name and row['parameters'] == [6, 7, 7]
        assert row['result'] == 1 and row['effects'] == 14 and row['contract'] == 1
        assert row['calls'] == calls and row['register_words'] == 6
    parsed = elf(objects[0]); rel = parsed['sections']['.rela.text']['data']
    assert len(rel) == 24
    at, info, addend = struct.unpack('<QQq', rel)
    assert info & 0xffffffff == 4 and addend == -4
    assert parsed['records'][info >> 32]['name'] == batch.EXPORT
    assert parsed['sections']['.text']['data'][at - 1:at + 4] == b'\xe8\0\0\0\0'
    return dict(source=identity(output / 'subject.hepta'), object=identity(path), compiler=identity(compiler),
        abi=records, identical_real_compilations=2, text_bytes=len(parsed['sections']['.text']['data']))


def bind_text(shared, objects):
    final = elf(Path(shared).read_bytes()); text = final['sections']['.text']
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    bindings, intervals = [], []
    for path in objects:
        raw = Path(path).read_bytes(); original = elf(raw)
        exports = [(n, row) for n, row in original['symbols'].items() if row['info'] == 18 and row['section'] == 1]
        assert len(exports) == 1
        name, entry = exports[0]
        base = final['symbols'][name]['value'] - entry['value']
        expected = bytearray(original['sections']['.text']['data']); calls = []
        for section, row in original['sections'].items():
            if section.startswith('.rel') and section != '.rela.text': assert row['size'] == 0
        rel = original['sections']['.rela.text']['data']; assert len(rel) % 24 == 0
        for at in range(0, len(rel), 24):
            offset, info, addend = struct.unpack_from('<QQq', rel, at)
            target = original['records'][info >> 32]['name']
            assert info & 0xffffffff == 4 and addend == -4
            assert expected[offset - 1:offset + 4] == b'\xe8\0\0\0\0'
            displacement = final['symbols'][target]['value'] + addend - base - offset
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', expected, offset, displacement)
            calls.append(dict(offset=offset, target=target, displacement=displacement))
        start = base - text['address']; stop = start + len(expected)
        assert 0 <= start <= stop <= text['size'] and text['data'][start:stop] == expected
        assert all(stop <= a or b <= start for a, b in intervals); intervals.append((start, stop))
        bindings.append(dict(export=name, object=identity(path), linked_text_offset=start,
            text_bytes=len(expected), original_text_sha256=sha(original['sections']['.text']['data']),
            linked_text_sha256=sha(expected), only_declared_rel32_changed=True, calls=calls))
    assert len(bindings) == 5 and sum(len(row['calls']) for row in bindings) == 4
    assert {row['export'] for row in bindings} == {EXPORT, batch.EXPORT, *(n for n, _ in batch.IMPORTS)}
    library = C.CDLL(str(Path(shared).resolve())); function = getattr(library, EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3; function.restype = C.c_uint64
    base = C.cast(function, C.c_void_p).value - final['symbols'][EXPORT]['value']
    assert C.string_at(base + text['address'], text['size']) == text['data']
    return library, function, dict(objects=bindings, complete_loaded_text_equal=True,
        final_text_bytes=text['size'], final_text_sha256=sha(text['data']))


def link(gate, candidate, original, output, activity):
    output.mkdir(parents=True, exist_ok=False)
    records = [candidate, original['coordinator_compiled'], *[original[n + '_compiled'] for n, *_ in batch.linear.modules()]]
    paths = [Path(row['object']['path']) for row in records]
    with common.sealed_objects(paths, [row['object']['sha256'] for row in records]) as sealed:
        payload = common.bundle(sealed['payloads']); (output / 'bundle.bin').write_bytes(payload)
        code, result, workspace, memory = common.gate_call_guarded(gate, payload)
        activity['actual_native_gate_calls'] += 1
        (output / 'gate-output.bin').write_bytes(result); (output / 'gate-workspace.bin').write_bytes(workspace)
        write_json(output / 'gate-status.json', dict(returned=code, memory=memory))
        assert code == 0 and result[:8] == b'HIALVO01'
        assert struct.unpack_from('<QQQ', result, 8) == (5, 9, 4)
        order = list(struct.unpack_from('<5Q', result, 32))
        assert sorted(order) == list(range(5)) and result[72:] == bytes(184)
        assert order.index(1) < order.index(0)
        assert all(order.index(i) < order.index(1) for i in (2, 3, 4))
        shared = output / 'directory-ofd.so'
        run_logged(output, 'link', ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack', '-o', shared, *sealed['paths']], pass_fds=sealed['descriptors'])
        common.verify_originals(paths, sealed['payloads'])
    assert not run_logged(output, 'nm-shared', ['nm', '-u', shared]).strip()
    library, function, binding = bind_text(shared, paths)
    return library, function, dict(shared=identity(shared), binding=binding,
        exact_sealed_admitted_objects=5, abi_records=9, external_calls=4, gate_order=order,
        gate_output=identity(output / 'gate-output.bin'), gate_workspace=identity(output / 'gate-workspace.bin'),
        gate_status=identity(output / 'gate-status.json'), bundle=identity(output / 'bundle.bin'))


def build(core, views, disjoint, output, activity):
    expected, authorship = author.author(); assert SOURCE.read_bytes() == expected
    output.mkdir(parents=True, exist_ok=False)
    originals, handles = batch.build(core, views, disjoint, output / 'original-batch', activity)
    candidate = compile_twice(Path(disjoint).resolve() / 'compiler-rebuilt-2', expected, output / 'candidate')
    library, function, linked = link(handles['gate'][1], candidate, originals, output / 'admission', activity)
    record = dict(originals=originals, candidate=candidate, linked=linked, authorship=authorship)
    write_json(output / 'report.json', record)
    handles['owner'] = library, function
    return record, handles


def restore(record):
    source, authorship = author.author()
    assert SOURCE.read_bytes() == source and record['authorship'] == authorship
    batch.verify_build(record['originals'])
    candidate = record['candidate']
    assert Path(candidate['source']['path']).read_bytes() == source
    for name in ('source', 'object', 'compiler'):
        assert identity(candidate[name]['path']) == candidate[name]
    folder = Path(candidate['source']['path']).parent
    for i in range(2):
        assert (folder / ('compile-%d.stdout' % i)).read_bytes() == Path(candidate['object']['path']).read_bytes()
        status = json.loads((folder / ('compile-%d.status.json' % i)).read_bytes())
        assert status['process_started'] and status['exit_code'] == 0 and status['output_capture_complete']
    linked = record['linked']
    for name in ('shared', 'gate_output', 'gate_workspace', 'gate_status', 'bundle'):
        assert identity(linked[name]['path']) == linked[name]
    objects = [candidate['object'], record['originals']['coordinator_compiled']['object'],
        *[record['originals'][n + '_compiled']['object'] for n, *_ in batch.linear.modules()]]
    assert Path(linked['bundle']['path']).read_bytes() == common.bundle([Path(row['path']).read_bytes() for row in objects])
    gate_output = Path(linked['gate_output']['path']).read_bytes()
    assert gate_output[:8] == b'HIALVO01' and struct.unpack_from('<QQQ', gate_output, 8) == (5, 9, 4)
    assert list(struct.unpack_from('<5Q', gate_output, 32)) == linked['gate_order'] and gate_output[72:] == bytes(184)
    assert json.loads(Path(linked['gate_status']['path']).read_bytes())['returned'] == 0
    library, function, binding = bind_text(linked['shared']['path'], [row['path'] for row in objects])
    assert binding == linked['binding']
    return library, function

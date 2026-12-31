#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the frame adapter with its unchanged owner through the native link gate."""
from __future__ import annotations
import argparse
import json
import shutil
import struct
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import fs_umask_owner_v1_build_support as owner
import author_fs_umask_frame_v1 as author
from hia_link_views_support import abi_records
prior = owner.prior
sha, identity, elf = prior.sha, prior.identity, prior.elf
EXPORT = author.EXPORT
SCHEMA = 'heptakernel.fs-umask-frame-native-build.v1'
SOURCES = {'frame': author.SOURCE, 'owner': author.PROVIDER}
RECORDS = {'frame': {EXPORT: (2, [7, 7, 7], 0), owner.EXPORT: (1, [6, 7, 7], 1)},
           'owner': {owner.EXPORT: (2, [6, 7, 7], 0)}}

def variants(raw):
    edits = {
        'wrong-syscall': (b'"value":95}', b'"value":96}'),
        'wrong-code-selector': (b'"value":67}', b'"value":51}'),
        'missing-required-flags': (b'"value":514}', b'"value":2}'),
    }
    result = {'correct': raw}
    for name, (old, new) in edits.items():
        assert old in raw
        result[name] = raw.replace(old, new, 1)
    return result

def source_paths():
    return sorted(set(owner.source_paths()) | {ROOT / path for path in
        (author.SOURCE, author.ABI, author.HELPERS, 'src/x86_vfs_syscall_frame.hepta',
         'tools/author_fs_umask_frame_v1.py', 'tests/fs_umask_frame_v1_build_support.py',
         'tests/test_fs_umask_frame_v1.py')})

def inspect(role, row, source):
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256'] and row['source_sha256'] == sha(source)
    assert Path(row['path']).with_suffix('.hepta').read_bytes() == source
    assert row['empty_PATH_identical_compiles'] == 2
    obj = elf(raw)
    assert raw[:7] == b'\x7fELF\x02\x01\x01' and struct.unpack_from('<HH', raw, 16) == (1, 62)
    records = abi_records(row['path']); found = {r['name']: r for r in records}
    assert len(found) == len(records) == len(RECORDS[role]) and set(found) == set(RECORDS[role])
    for name, (kind, parameters, calls) in RECORDS[role].items():
        r = found[name]
        assert (r['kind'], r['parameters'], r['result'], r['effects'], r['register_words'],
                r['calls'], r['contract']) == (kind, parameters, 1, 14, 6, calls, 1)
    section = obj['sections']['.text']
    exports = {name: r for name, r in obj['symbols'].items()
               if r['info'] == 18 and r['section'] == section['index']}
    assert set(exports) == ({EXPORT} if role == 'frame' else {owner.EXPORT})
    assert all(0 <= r['value'] < r['value'] + r['size'] <= section['size'] for r in exports.values())
    assert all(not r['size'] or name == '.rela.text' for name, r in obj['sections'].items() if r['type'] in (4, 9))
    assert obj['sections'].get('.rela.text', {'size': 0})['size'] == (24 if role == 'frame' else 0)
    return obj, exports, records

def executable_bytes(raw, address, size):
    """Resolve a complete range through actual ELF64 executable load headers."""
    assert len(raw) >= 64 and raw[:7] == b'\x7fELF\x02\x01\x01'
    offset = struct.unpack_from('<Q', raw, 32)[0]
    stride, count = struct.unpack_from('<HH', raw, 54)
    assert stride == 56 and count > 0 and offset + stride * count <= len(raw)
    matches = []
    for index in range(count):
        kind, flags, file_at, virtual, physical, file_size, memory_size, alignment = struct.unpack_from(
            '<IIQQQQQQ', raw, offset + index * stride)
        if kind != 1 or flags != 5:
            continue
        assert file_size <= memory_size and file_at + file_size <= len(raw)
        if virtual <= address and address + size <= virtual + file_size:
            start = file_at + address - virtual
            matches.append(raw[start:start + size])
    assert len(matches) == 1 and len(matches[0]) == size
    return matches[0]

def text_bindings(rows, sources, library):
    raw = Path(library).read_bytes(); final = elf(raw); text = final['sections']['.text']
    result, intervals = {}, []
    for role in SOURCES:
        obj, exports, records = inspect(role, rows[role], sources[role])
        section = obj['sections']['.text']
        bases = {final['symbols'][name]['value'] - row['value'] for name, row in exports.items()}
        assert len(bases) == 1
        base = bases.pop(); wanted = bytearray(section['data']); relocations = []
        rela = obj['sections'].get('.rela.text', {'data': b''})['data']
        for index in range(0, len(rela), 24):
            at, info, addend = struct.unpack_from('<QQq', rela, index)
            assert info & 0xffffffff == 4 and addend == -4 and 1 <= at and at + 4 <= len(wanted)
            assert wanted[at - 1] == 0xe8 and wanted[at:at + 4] == bytes(4)
            name = obj['records'][info >> 32]['name']
            assert role == 'frame' and name == owner.EXPORT
            target = final['symbols'][name]['value']
            delta = target + addend - base - at
            assert -(1 << 31) <= delta < (1 << 31)
            struct.pack_into('<i', wanted, at, delta)
            relocations.append({'at': at, 'target': name, 'address': target, 'delta': delta})
        offset = base - text['address']
        assert 0 <= offset and text['data'][offset:offset + len(wanted)] == wanted
        assert executable_bytes(raw, base, len(wanted)) == wanted
        result[role] = {'object_sha256': rows[role]['object_sha256'], 'text_base': base,
                        'text_bytes': len(wanted), 'original_text_sha256': sha(section['data']),
                        'linked_text_sha256': sha(wanted), 'relocations': relocations, 'abi_records': records}
        intervals.append((base, base + len(wanted)))
    intervals.sort()
    assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
    assert final['sections']['.hia.abi']['data'] == b''.join(
        elf(Path(rows[role]['path']).read_bytes())['sections']['.hia.abi']['data'] for role in SOURCES)
    return result

def measure_stack(library):
    before = identity(library); parsed = elf(Path(library).read_bytes())
    section = parsed['sections']['.text']; symbols = {name: r['value'] for name, r in parsed['symbols'].items()}
    decoder = Path(shutil.which('objdump')).resolve(); decoder_id = identity(decoder)
    instructions = prior.stack.decode(section['data'], section['address'], decoder)
    analyzer = prior.stack.Analyzer(instructions, [(section['address'], section['address'] + section['size'])], symbols, -1, 65536)
    policy = prior.stack.load_policy(); proof = {}
    for name in (EXPORT, owner.EXPORT):
        row = analyzer.function(symbols[name]); peak = row['bytes'] + 8
        required = peak * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
        assert required <= 65536, (name, required)
        proof[name] = {'function_bytes': row['bytes'], 'entry_call_bytes': 8,
                       'required_bytes': required, 'fixed_capacity': 65536, 'critical_chain': row['chain']}
    assert identity(library) == before and identity(decoder) == decoder_id
    return {'exports': proof, 'policy': identity(prior.stack.POLICY), 'decoder': decoder_id,
            'maximum_required_bytes': max(r['required_bytes'] for r in proof.values()),
            'actual_syscall_stack_qualified': False}

def build(output, *, core_compiler, disjoint_compiler_dir):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    result = {'schema': SCHEMA, 'status': 'FAIL', 'output': str(output), 'modules': {},
              'subject_calls': 0, 'guest_executions': 0, 'default_runtime_adopted': False}
    try:
        raw = author.generate()
        assert (ROOT / author.SOURCE).read_bytes() == raw
        contract = json.loads((ROOT / author.ABI).read_bytes())
        assert sha(raw) == contract['source_sha256']
        owner.source_binding()
        result['source_inputs'] = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name, row in result['source_inputs'].items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            data = (ROOT / name).read_bytes(); assert sha(data) == row['sha256']; target.write_bytes(data)
        core = Path(core_compiler).resolve(); profile = Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes()) == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        result['compiler_qualification'] = prior.disjoint.validate_compiler(profile)
        compiler = profile / 'compiler-rebuilt-2'
        result['compilers'] = {'core': identity(core), 'disjoint': identity(compiler)}
        for variant, frame in variants(raw).items():
            directory = output / variant; directory.mkdir()
            sources = {'frame': frame, 'owner': (ROOT / author.PROVIDER).read_bytes()}
            rows = {role: prior.compile_source(directory / 'objects', compiler, source, name='umask-' + role)
                    for role, source in sources.items()}
            for role in SOURCES:
                inspect(role, rows[role], sources[role])
            admission = directory / 'admission'; admission.mkdir()
            graph = prior.unified.admit_and_link(core, admission, [Path(rows[r]['path']) for r in SOURCES],
                        exported=EXPORT, expected_object_sha256=[rows[r]['object_sha256'] for r in SOURCES])
            gate = graph['prelink']
            assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 3, 1, 24, 0)
            library = graph['linked']['path']
            result['modules'][variant] = {'objects': rows, 'graph': graph, 'library': identity(library),
                'text_bindings': text_bindings(rows, sources, library), 'stack': measure_stack(library),
                'gate_files': {name: identity(admission / name) for name in ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')},
                'compile_files': {p.name: identity(p) for p in sorted((directory / 'objects').iterdir()) if p.is_file()}}
            prior.write_json(output / 'report.json', result)
        result['status'] = 'COMPILED'
        for name, row in result['source_inputs'].items():
            assert identity(ROOT / name) == row
        for row in result['compilers'].values():
            assert identity(row['path']) == row
    except BaseException as error:
        result.update(status='FAIL', error=repr(error)); raise
    finally:
        prior.write_json(output / 'report.json', result)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler', 'disjoint-compiler-dir', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps({'status': result['status'], 'modules': len(result['modules']),
        'maximum_required_stack': max(m['stack']['maximum_required_bytes'] for m in result['modules'].values())}))

if __name__ == '__main__':
    main()

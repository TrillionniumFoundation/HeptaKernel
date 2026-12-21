#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the complete import-start graph with both original providers."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_prepare_build_support as prepare
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_compact as compact
import compact_frames
import author_disk_init_import_start_compact as derivation
import qualified_compact_source as compact_source
from hia_link_views_support import abi_records

sha, identity, elf = prepare.sha, prepare.identity, prepare.elf
disjoint, stack, unified = prepare.disjoint, prepare.stack, prepare.unified
write_json = prepare.write_json
SOURCE = ROOT / 'src/disk_init_import_start.hepta'
ABI = ROOT / 'compatibility/disk-init-import-start-abi.json'
IMPORT_SOURCE = ROOT / 'src/ext2_vfs_import.hepta'
IMPORT_ABI = ROOT / 'compatibility/ext2-vfs-import-abi.json'
EXPORT, PREPARE, IMPORT = 'native_disk_init_import_start', prepare.EXPORT, 'ext2_vfs_import'
ROOT_BYTES = (4194304, 619, 9024)
SCHEMA = 'heptakernel.disk-init-import-start-native.v1'
CALL_TARGETS = {EXPORT: [PREPARE, IMPORT], PREPARE: [], IMPORT: []}
# The import call is in the entry function; preparation lives in the following
# helper. Relocation file order is not the semantic provider invocation order.
RELOCATION_TARGETS = {EXPORT: [IMPORT, PREPARE], PREPARE: [], IMPORT: []}
SIGNATURES = {EXPORT: ([6, 7, 7], 1, 14), PREPARE: ([7], 1, 14), IMPORT: ([6, 6, 7], 1, 14)}
PROVIDER_PINS = {
    PREPARE: ('src/disk_init_import_prepare.hepta', 'd3303260b5ef288f3b7566e902bca10cb4d377a139d81e87b71b715fe21f9957',
              'compatibility/disk-init-import-prepare-abi.json', '4d5e05934a9a52781e1b290c92e71da0aaeae3a16d8151cbf6745ff8c5dfd36a'),
    IMPORT: ('src/ext2_vfs_import.hepta', '63811423240006faa71a8116b81e0e918575970f61d03e4e7f01300de1e71ea7',
             'compatibility/ext2-vfs-import-abi.json', '1346a3907d044088008fd2d629ec00c53f1b36851215ae83ae254d646c067b4d'),
}


def python_closure(starts):
    seen, pending = set(), list(starts)
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + a.name for a in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return seen


def source_paths():
    return sorted({SOURCE, ABI, IMPORT_SOURCE, IMPORT_ABI, ROOT / 'src/ext2_readonly.hepta',
        derivation.FIXTURE, compact.LOCK, *compact.input_paths(),
        *python_closure([Path(__file__)]), *prepare.source_paths(),
        *subviews.input_paths(), *disjoint.input_paths(), *unified.prelink_input_paths(),
        *stack.source_paths(), ROOT / 'compatibility/hia-toolchain-lock.json'})


def source_binding():
    raw = SOURCE.read_bytes()
    c = json.loads(ABI.read_bytes())
    assert c['schema'] == 'heptakernel.disk-init-import-start-abi.v1'
    assert c['source'] == str(SOURCE.relative_to(ROOT)) and c['source_sha256'] == sha(raw)
    assert c['profile'] == 'hepta.hia.program.compact.v1' and c['export'] == EXPORT
    compact_lock = json.loads(compact.LOCK.read_bytes())
    assert c['caller_compiler'] == dict(toolchain_lock=str(compact.LOCK.relative_to(ROOT)),
        toolchain_lock_sha256=sha(compact.LOCK.read_bytes()),
        compiler_sha256=compact_lock['compiler_sha256'], maximum_values=4,
        maximum_scalar_results=1, preserved_provider_compilers=True)
    assert c['source_derivation'] == dict(original_source_commit='5ef5eadcb69b38609e2066ecf2e33da772d1dc32',
        original_source_sha256=derivation.ORIGINAL_SHA256,
        original_fixture=str(derivation.FIXTURE.relative_to(ROOT)),
        author='tools/author_disk_init_import_start_compact.py',
        shape_checks_moved_to_sequential_prepare_helper=True,
        original_import_and_refusal_blocks_preserved=True)
    source_derivation = derivation.verify(raw)
    assert c['parameters'] == ['readbuf', 'mutbuf', 'mutbuf'] and c['result'] == 'u64'
    assert c['effects'] == ['read', 'write', 'trap'] and c['public_register_words'] == 6
    assert c['exact_root_bytes'] == list(ROOT_BYTES)
    assert c['control_regions'] == dict(runtime=[0, 512], request_copy=[512, 107])
    assert c['provider_call_order'] == CALL_TARGETS[EXPORT]
    assert c['status_bits'] == c['length_bits'] == 64
    assert (c['success'], c['shape_refusal']) == (0, -22)
    assert c['closed_graph'] == dict(objects=3, abi_records=5, rel32_calls=2, exports=3,
                                    native_gate_capacity=24, metadata_bytes=1696)
    assert c['stack'] == dict(capacity_bytes=65536, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, one_call_return_bytes=8, all_exports_required=True)
    for name in ('prepare_success_requires_exact_u64_zero', 'provider_nonzero_returns_preserved_full_u64',
                 'shape_refusal_before_content_or_call', 'shape_refusal_preserves_complete_roots',
                 'readonly_disk', 'readonly_request_copy', 'all_three_public_roots_physically_disjoint_required',
                 'original_provider_source_and_object_bytes_preserved', 'request_copy_is_explicit_new_authority'):
        assert c[name] is True
    for name in ('complete_data_bytes_equal', 'request_address_preserved', 'overlapping_old_authorities_permitted',
                 'root_contains_active_stack', 'privileged_operations', 'address_extraction', 'failure_rollback',
                 'runtime_qualified'):
        assert c[name] is False
    assert c['guest_executions'] == 0 and c['full_linux_acceptance'] == 'HOLD'
    assert len(c['caller_preconditions']) == 7 and all(c['caller_preconditions'])
    for name, (source, digest, abi, abi_digest) in PROVIDER_PINS.items():
        assert sha((ROOT / source).read_bytes()) == digest
        assert sha((ROOT / abi).read_bytes()) == abi_digest
        declared = c['providers'][name]
        assert (declared['source'], declared['source_sha256'], declared['abi'], declared['abi_sha256']) == (
            source, digest, abi, abi_digest)
        assert declared['effects'] == ['read', 'write', 'trap'] and declared['result'] == 'u64'
        assert declared['parameters'] == (['mutbuf'] if name == PREPARE else ['readbuf', 'readbuf', 'mutbuf'])
        assert declared['profile'] == ('hepta.hia.program.disjoint.v1' if name == PREPARE else 'hepta.hia.program.subviews.v1')
    original_prepare = prepare.source_binding()
    original_import = json.loads(IMPORT_ABI.read_bytes())
    assert original_import['source_sha256'] == sha(IMPORT_SOURCE.read_bytes())
    parser = (ROOT / 'src/ext2_readonly.hepta').read_bytes()
    assert sha(parser) == original_import['source_closure']['parser_sha256']
    body = parser.split(b'\n', 2)[2]
    assert len(body) == original_import['source_closure']['retained_body_bytes']
    suffix = body.replace(b'fn f0(', b'fn ext2_import_probe(', 1)
    assert IMPORT_SOURCE.read_bytes().endswith(suffix)
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.compact.v1 selfhost_elf\nexports(' + EXPORT.encode() + b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(', raw, re.M) == [EXPORT.encode(), b'import_start_prepare']
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(', raw, re.M) == [n.encode() for n in CALL_TARGETS[EXPORT]]
    assert all(raw.count(b'"function":"' + n.encode() + b'"') == 1 for n in CALL_TARGETS[EXPORT])
    assert all(token not in raw for token in (b'x86.', b'buffer.address', b'borrow.address', b'buffer.store'))
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=c,
                source_derivation=source_derivation, compact_toolchain_lock=identity(compact.LOCK),
                original_prepare=original_prepare, original_import_abi=identity(IMPORT_ABI),
                complete_original_ext2_parser_body_preserved=True)


def bind_object(row, name, source, compiler):
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256']
    assert Path(row['path']).with_suffix('.hepta').read_bytes() == source
    assert row['source_sha256'] == sha(source) and row['compiler_sha256'] == identity(compiler)['sha256']
    assert row['empty_PATH_identical_compiles'] == 2
    parsed = elf(raw)
    assert (parsed['sections']['.text']['size'], sha(parsed['sections']['.text']['data'])) == (
        row['text_bytes'], row['text_sha256'])
    records = abi_records(Path(row['path']))
    assert records == row['abi']
    wanted = [(name, 2, 0)] + [(target, 1, 1) for target in CALL_TARGETS[name]]
    assert len(records) == len(wanted)
    for record, (symbol, kind, calls) in zip(records, wanted, strict=True):
        params, returned, effects = SIGNATURES[symbol]
        assert {k: record[k] for k in ('name', 'kind', 'parameters', 'result', 'effects',
            'register_words', 'contract', 'calls')} == dict(name=symbol, kind=kind,
            parameters=params, result=returned, effects=effects,
            register_words=sum(2 if t in (6, 7) else 1 for t in params), contract=1, calls=calls)
    obj = Path(row['path'])
    for i in range(2):
        assert obj.with_name(obj.stem + f'.compile-{i}.stdout').read_bytes() == raw
        assert obj.with_name(obj.stem + f'.compile-{i}.stderr').read_bytes() == b''
    return records


def text_bindings(rows, library, *, original_providers=True):
    final = elf(Path(library).read_bytes())
    assert set(rows) == (set(CALL_TARGETS) if original_providers else {EXPORT})
    result, intervals, metadata = {}, [], []
    for name, row in rows.items():
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        parsed = elf(raw)
        section = parsed['sections']['.text']
        exports = {n: v for n, v in parsed['symbols'].items()
                   if v['info'] == 18 and v['section'] == section['index']}
        assert set(exports) == {name}
        address = final['symbols'][name]['value'] - exports[name]['value']
        wanted, calls = bytearray(section['data']), []
        relocation = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
        assert relocation['size'] == 24 * len(CALL_TARGETS[name])
        assert all(not v['size'] or n == '.rela.text' for n, v in parsed['sections'].items() if v['type'] in (4, 9))
        for at in range(0, relocation['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
            assert info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= len(wanted)
            assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
            target = parsed['records'][info >> 32]['name']
            assert target in CALL_TARGETS[name]
            destination = final['symbols'][target]['value']
            assert final['symbols'][target]['section'] == final['sections']['.text']['index']
            displacement = destination + addend - address - offset
            assert -(1 << 31) <= displacement < (1 << 31)
            struct.pack_into('<i', wanted, offset, displacement)
            calls.append(dict(offset=offset, target=target, address=destination, displacement=displacement))
        assert [r['target'] for r in calls] == RELOCATION_TARGETS[name]
        loaded = final['sections']['.text']
        start = address - loaded['address']
        assert start >= 0 and loaded['data'][start:start + len(wanted)] == wanted
        intervals.append((address, address + len(wanted)))
        abi = parsed['sections']['.hia.abi']['data']
        metadata.append(abi)
        result[name] = dict(object_sha256=sha(raw), text_base=address, text_bytes=len(wanted),
            original_text_sha256=sha(section['data']), loaded_text_sha256=sha(wanted),
            relocations=calls, metadata_bytes=len(abi), metadata_sha256=sha(abi))
    intervals.sort()
    assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
    assert final['sections']['.hia.abi']['data'] == b''.join(metadata)
    assert sum(len(raw) for raw in metadata) == (1696 if original_providers else 992)
    return result


def measure_stack(library):
    library = Path(library).resolve()
    before = identity(library)
    parsed = elf(library.read_bytes())
    section = parsed['sections']['.text']
    symbols = {n: r['value'] for n, r in parsed['symbols'].items()}
    decoder = Path(shutil.which('objdump') or '').resolve()
    decoder_id = identity(decoder)
    instructions = stack.decode(section['data'], section['address'], decoder)
    analyzer = stack.Analyzer(instructions, [(section['address'], section['address'] + section['size'])],
                              symbols, -1, 65536)
    policy = stack.load_policy()
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    exports = {}
    for name in CALL_TARGETS:
        measured = analyzer.function(symbols[name])
        required = 3 * (measured['bytes'] + 8) + 4096
        assert required <= 65536, (name, measured, required)
        exports[name] = dict(export_stack_bytes=measured['bytes'], with_one_call_return_bytes=measured['bytes'] + 8,
                             required_stack_bytes=required, critical_chain=measured['chain'])
    assert identity(library) == before and identity(decoder) == decoder_id
    return dict(library=before, checker=identity(Path(stack.__file__)), policy=identity(stack.POLICY),
        decoder=decoder_id, exports=exports, required_stack_bytes=max(r['required_stack_bytes'] for r in exports.values()),
        fixed_stack_bytes=65536, all_exports_measured=True, reachable_functions=len(analyzer.functions),
        standalone_only=True, full_runtime_stack_proof_required=True)


def gate_files(directory):
    return {name: identity(Path(directory) / name) for name in ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')}


def verify_gate(graph, files, counts):
    gate = graph['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (*counts, 24, 0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals'] == 15 and gate['output_bytes'] == 256
    assert set(files) == {'bundle.bin', 'gate-output.bin', 'gate-workspace.bin'}
    for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'), ('gate-workspace.bin', 'workspace_sha256')):
        assert identity(files[name]['path']) == files[name] and files[name]['sha256'] == gate[field]
    linked = graph['linked']
    assert linked['admitted_objects_match_linked_objects'] and linked['complete_loaded_text_unchanged']
    assert linked['ctypes_result_bits'] == 64 and linked['undefined_symbols'] == [] and linked['native_observations'] == []


def build(output, *, core_compiler, disjoint_compiler_dir, subviews_compiler_dir,
          compact_compiler_dir, compact_source_root=ROOT):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_qualified=False,
                  native_entries=0, guest_executions=0, full_linux_acceptance='HOLD')
    try:
        binding = source_binding()
        inputs = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        core = Path(core_compiler).resolve()
        assert identity(core)['sha256'] == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        dd, sd = Path(disjoint_compiler_dir).resolve(), Path(subviews_compiler_dir).resolve()
        cd = Path(compact_compiler_dir).resolve()
        retained_compact_source = compact_source.snapshot(cd, compact_source_root,
                                                         output / 'compact-release-source')
        qualifications = dict(disjoint=disjoint.validate_compiler(dd), subviews=subviews.validate_compiler(sd),
                              compact=compact_source.validate_compiler(cd, output / 'compact-release-source'))
        compilers = dict(core=identity(core), disjoint=identity(dd / 'compiler-rebuilt-2'),
                         subviews=identity(sd / 'compiler-rebuilt-2'), compact=identity(cd / 'compiler-rebuilt-2'))
        original_prepare = prepare.build(output / 'original-prepare', core_compiler=core, disjoint_compiler_dir=dd)
        original_dir = output / 'original-importer'
        original_dir.mkdir()
        original_obj = unified.strict.compile_twice(sd / 'compiler-rebuilt-2', original_dir, 'importer', IMPORT_SOURCE.read_bytes())
        admission = original_dir / 'admission'
        admission.mkdir()
        importer_graph = unified.admit_and_link(core, admission, [Path(original_obj['path'])], exported=IMPORT,
                                               expected_object_sha256=[original_obj['object_sha256']])
        original_importer = dict(caller=original_obj, graph=dict(object_paths=[original_obj['path']],
            object_sha256=[original_obj['object_sha256']], **importer_graph), gate_files=gate_files(admission),
            shared_library=identity(importer_graph['linked']['path']))
        objects = output / 'objects'
        objects.mkdir()
        caller = unified.strict.compile_twice(cd / 'compiler-rebuilt-2', objects, 'import-start', SOURCE.read_bytes())
        caller_frames = compact_frames.inspect(Path(caller['path']).read_bytes(), SOURCE.read_bytes(), compact=True)
        assert caller_frames['functions'][0]['frame_bytes'] == 320
        assert caller_frames['exports'][EXPORT]['frame_bytes'] == 64
        providers = {
            PREPARE: unified.strict.compile_twice(dd / 'compiler-rebuilt-2', objects, 'import-prepare', prepare.SOURCE.read_bytes()),
            IMPORT: unified.strict.compile_twice(sd / 'compiler-rebuilt-2', objects, 'importer', IMPORT_SOURCE.read_bytes())}
        assert Path(providers[PREPARE]['path']).read_bytes() == Path(original_prepare['caller']['path']).read_bytes()
        assert Path(providers[IMPORT]['path']).read_bytes() == Path(original_obj['path']).read_bytes()
        rows = [caller, *providers.values()]
        paths, hashes = [r['path'] for r in rows], [r['object_sha256'] for r in rows]
        admission = output / 'admission'
        admission.mkdir()
        graph = unified.admit_and_link(core, admission, list(map(Path, paths)), exported=EXPORT, expected_object_sha256=hashes)
        result.update(status='COMPILED', binding=binding, source_inputs=inputs, compilers=compilers,
            compiler_qualifications=qualifications, compact_release_source=retained_compact_source,
            original_prepare=original_prepare,
            original_prepare_report=identity(Path(original_prepare['output']) / 'report.json'),
            original_importer=original_importer, caller=caller, providers=providers,
            graph=dict(object_paths=paths, object_sha256=hashes, **graph), gate_files=gate_files(admission),
            shared_library=identity(graph['linked']['path']), native_object_count=3, ordinary_export_count=3,
            original_provider_objects_byte_identical=True, subject_object_compiles=10,
            native_gate_calls_with_subject_objects=3,
            compact_caller_frames=caller_frames,
            native_text_binding=text_bindings({EXPORT: caller, **providers}, graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', result)
    return result


def verify(result):
    if isinstance(result, (str, Path)):
        result = json.loads(Path(result).read_bytes())
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['binding'] == source_binding()
    assert {str(p.relative_to(ROOT)) for p in source_paths()} == set(result['source_inputs'])
    for name, row in result['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert sha((Path(result['output']) / 'inputs' / name).read_bytes()) == row['sha256']
    assert set(result['compilers']) == {'core', 'disjoint', 'subviews', 'compact'}
    for row in result['compilers'].values():
        assert identity(row['path']) == row
    compilers = result['compilers']
    released_source = result['compact_release_source']['retained']
    released_root = Path(result['output']) / 'compact-release-source'
    compact_directory = Path(compilers['compact']['path']).parent
    assert released_source == compact_source.inspect(compact_directory, released_root)
    original_source = result['compact_release_source']['origin']
    assert original_source == compact_source.inspect(compact_directory, original_source['source_root'])
    assert result['compiler_qualifications'] == dict(
        disjoint=disjoint.validate_compiler(Path(compilers['disjoint']['path']).parent),
        subviews=subviews.validate_compiler(Path(compilers['subviews']['path']).parent),
        compact=compact_source.validate_compiler(compact_directory, released_root))
    original = result['original_prepare']
    prepare.verify(original)
    assert identity(result['original_prepare_report']['path']) == result['original_prepare_report']
    assert json.loads(Path(result['original_prepare_report']['path']).read_bytes()) == original
    assert original['compilers']['core'] == compilers['core'] and original['compilers']['disjoint'] == compilers['disjoint']
    imported = result['original_importer']
    bind_object(imported['caller'], IMPORT, IMPORT_SOURCE.read_bytes(), compilers['subviews']['path'])
    assert imported['graph']['object_paths'] == [imported['caller']['path']]
    assert imported['graph']['object_sha256'] == [imported['caller']['object_sha256']]
    verify_gate(imported['graph'], imported['gate_files'], (1, 1, 0))
    assert imported['shared_library'] == identity(imported['graph']['linked']['path'])
    assert imported['shared_library']['sha256'] == imported['graph']['linked']['shared_sha256']
    rows = {name: result['caller'] if name == EXPORT else result['providers'][name]
            for name in CALL_TARGETS}
    assert set(result['providers']) == {PREPARE, IMPORT}
    for name, row in rows.items():
        source = SOURCE if name == EXPORT else ROOT / PROVIDER_PINS[name][0]
        compiler = compilers['compact' if name == EXPORT else 'subviews' if name == IMPORT else 'disjoint']['path']
        bind_object(row, name, source.read_bytes(), compiler)
    for name, prior in ((PREPARE, original['caller']), (IMPORT, imported['caller'])):
        assert Path(rows[name]['path']).read_bytes() == Path(prior['path']).read_bytes()
    graph = result['graph']
    assert graph['object_paths'] == [row['path'] for row in rows.values()]
    assert graph['object_sha256'] == [row['object_sha256'] for row in rows.values()]
    verify_gate(graph, result['gate_files'], (3, 5, 2))
    assert result['shared_library'] == identity(graph['linked']['path'])
    assert result['shared_library']['sha256'] == graph['linked']['shared_sha256']
    assert result['native_text_binding'] == text_bindings(rows, graph['linked']['path'])
    assert result['compact_caller_frames'] == compact_frames.inspect(
        Path(rows[EXPORT]['path']).read_bytes(), SOURCE.read_bytes(), compact=True)
    assert result['stack'] == measure_stack(graph['linked']['path'])
    assert (result['native_object_count'], result['ordinary_export_count'], result['subject_object_compiles'],
            result['native_gate_calls_with_subject_objects']) == (3, 3, 10, 3)
    assert result['original_provider_objects_byte_identical'] is True
    assert result['runtime_qualified'] is False and result['native_entries'] == result['guest_executions'] == 0
    assert result['full_linux_acceptance'] == 'HOLD'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-only', type=Path)
    for name in ('core-compiler', 'disjoint-compiler-dir', 'subviews-compiler-dir', 'compact-compiler-dir', 'output'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--compact-source-root', type=Path,
                        help='Original released 53-file source tree; the current runtime checker stays unchanged')
    args = parser.parse_args()
    if args.verify_only:
        assert all(getattr(args, n) is None for n in ('core_compiler', 'disjoint_compiler_dir', 'subviews_compiler_dir', 'compact_compiler_dir', 'output'))
        assert args.compact_source_root is None
        report = verify(args.verify_only)
    else:
        assert all(getattr(args, n) is not None for n in ('core_compiler', 'disjoint_compiler_dir', 'subviews_compiler_dir', 'compact_compiler_dir', 'output'))
        report = build(args.output, core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir,
                       subviews_compiler_dir=args.subviews_compiler_dir, compact_compiler_dir=args.compact_compiler_dir,
                       compact_source_root=args.compact_source_root or ROOT)
    print(json.dumps(dict(status=report['status'], objects=3, records=5, relocations=2, exports=3,
        required_stack_bytes=report['stack']['required_stack_bytes'], native_entries=0, guest_executions=0,
        runtime_qualified=False)))


if __name__ == '__main__':
    main()

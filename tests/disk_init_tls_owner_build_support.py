#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and bind the ordinary TLS owner with the original FS/GS plan validator."""
from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import struct
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS owner qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_tls_owner as author
import disk_init_arch_prctl_plan_build_support as planner

sha, identity, elf = planner.sha, planner.identity, planner.elf
disjoint, stack, unified = planner.disjoint, planner.stack, planner.unified
abi_records = planner.abi_records
SOURCE, ABI = author.SOURCE, author.ABI
DOC = ROOT / 'docs/native-disk-init-tls-owner.md'
EXPORTS = author.EXPORTS
ALL_EXPORTS = EXPORTS + planner.EXPORTS
SCHEMA = 'heptakernel.disk-init-tls-owner-native.v1'


def source_paths():
    paths = set(planner.source_paths()) | {SOURCE, ABI, DOC, Path(author.__file__).resolve(),
                                         Path(__file__).resolve()}
    pending = [Path(__file__).resolve()]
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(paths | seen)


def source_binding():
    raw, contract = author.compose()
    assert SOURCE.read_bytes() == raw
    assert ABI.read_bytes() == (json.dumps(contract, indent=2, sort_keys=True) + '\n').encode()
    assert contract['graph'] == dict(objects=2, ordinary_contract=1, abi_records=8,
                                   external_relocations=1, native_gate_capacity=24)
    assert re.findall(rb'^import ([A-Za-z0-9_]+)\(', raw, re.M) == [author.PROVIDER.encode()]
    assert raw.count(('"function":"' + author.PROVIDER + '"').encode()) == 1
    assert not any(token in raw for token in (b'x86.', b'buffer.address', b'borrow.address', b'mmio.'))
    return dict(source=identity(SOURCE), abi=identity(ABI), author=identity(Path(author.__file__)),
                contract=contract, original_planner=planner.source_binding())


def expected_records(role):
    if role == 'owner':
        exports = [[name, 2, [6, 6, 6 if i == 2 else 7], 1, 10 if i == 2 else 14, 6, 0, 1]
                   for i, name in enumerate(EXPORTS)]
        return exports + [[author.PROVIDER, 1, [6, 6, 6], 1, 10, 6, 1, 1]]
    assert role == 'planner'
    return [[name, 2, [6, 6, 7] if i == 0 else [6, 6, 6], 1, 14 if i == 0 else 10, 6, 0, 1]
            for i, name in enumerate(planner.EXPORTS)]


def inspect(row, role):
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256']
    assert raw[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    parsed = elf(raw)
    text = parsed['sections']['.text']
    assert (text['size'], sha(text['data'])) == (row['text_bytes'], row['text_sha256'])
    exports = {name: symbol for name, symbol in parsed['symbols'].items()
               if symbol['info'] == 18 and symbol['section'] == text['index']}
    assert set(exports) == set(EXPORTS if role == 'owner' else planner.EXPORTS)
    undefined = {name for name, symbol in parsed['symbols'].items() if name and symbol['section'] == 0}
    assert undefined == ({author.PROVIDER} if role == 'owner' else set())
    records = abi_records(Path(row['path']))
    assert records == row['abi']
    fields = ('name', 'kind', 'parameters', 'result', 'effects', 'register_words', 'calls', 'contract')
    assert [[record[key] for key in fields] for record in records] == expected_records(role)
    relocations = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
    assert relocations['size'] == (24 if role == 'owner' else 0)
    assert all(not section['size'] or name == '.rela.text'
               for name, section in parsed['sections'].items() if section['type'] in (4, 9))
    return parsed, exports, records


def text_bindings(objects, library):
    final = elf(Path(library).read_bytes())
    result, intervals, metadata = {}, [], []
    for role in ('owner', 'planner'):
        row = objects[role]
        parsed, exports, records = inspect(row, role)
        section = parsed['sections']['.text']
        bases = {final['symbols'][name]['value'] - symbol['value'] for name, symbol in exports.items()}
        assert len(bases) == 1
        base = bases.pop()
        expected = bytearray(section['data'])
        relocations = []
        raw_relocations = parsed['sections'].get('.rela.text', dict(data=b''))['data']
        for offset, info, addend in struct.iter_unpack('<QQq', raw_relocations):
            assert info & 0xffffffff == 4 and addend == -4 and offset >= 1
            assert expected[offset - 1] == 0xe8 and expected[offset:offset + 4] == bytes(4)
            target = parsed['records'][info >> 32]['name']
            assert role == 'owner' and target == author.PROVIDER
            address = final['symbols'][target]['value']
            displacement = address + addend - base - offset
            assert -(1 << 31) <= displacement < (1 << 31)
            struct.pack_into('<i', expected, offset, displacement)
            relocations.append(dict(offset=offset, target=target, address=address, displacement=displacement))
        actual = planner.prior.fetch.disk.block.section_bytes_at(final, base, len(expected))
        assert actual == expected
        for name, symbol in exports.items():
            assert final['symbols'][name]['info'] == 18
            assert final['symbols'][name]['size'] == symbol['size']
        intervals.append((base, base + len(expected)))
        metadata.append(parsed['sections']['.hia.abi']['data'])
        result[role] = dict(object_sha256=sha(Path(row['path']).read_bytes()), text_base=base,
                            text_bytes=len(expected), original_text_sha256=sha(section['data']),
                            linked_text_sha256=sha(expected), relocations=relocations, abi_records=records,
                            exports={name: final['symbols'][name]['value'] for name in exports})
    intervals.sort()
    assert intervals[0][1] <= intervals[1][0]
    complete_metadata = b''.join(metadata)
    assert final['sections']['.hia.abi']['data'] == complete_metadata
    assert not any(section['size'] for section in final['sections'].values() if section['type'] in (4, 9))
    return dict(objects=result, complete_original_texts_bound=True, only_declared_rel32_changed=True,
                provider_complete_object_preserved=True, metadata_bytes=len(complete_metadata),
                metadata_sha256=sha(complete_metadata), metadata_order=['owner', 'planner'],
                metadata_contract=1, mixed_privileged_prelink_claim=False)


def measure_stack(library):
    library = Path(library).resolve()
    before = identity(library)
    parsed = elf(library.read_bytes())
    section = parsed['sections']['.text']
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    decoder = Path(shutil.which('objdump') or '').resolve()
    assert decoder.is_file()
    decoder_identity = identity(decoder)
    instructions = stack.decode(section['data'], section['address'], decoder)
    policy = stack.load_policy()
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    bounds = {}
    for name in ALL_EXPORTS:
        analyzer = stack.Analyzer(instructions, [(section['address'], section['address'] + section['size'])],
                                  symbols, -1, 65536)
        measured = analyzer.function(symbols[name])
        assert measured['return_sites'] > 0 and not analyzer.handoff_sites
        total = measured['bytes'] + 8
        required = total * 3 + 4096
        assert required <= 65536, (name, required)
        bounds[name] = dict(export_stack_bytes=measured['bytes'], with_one_call_return_bytes=total,
                            required_stack_bytes=required, critical_chain=measured['chain'],
                            reachable_native_functions=len(analyzer.functions))
    assert identity(library) == before and identity(decoder) == decoder_identity
    return dict(exports=bounds, required_stack_bytes=max(row['required_stack_bytes'] for row in bounds.values()),
                fixed_stack_bytes=65536, minimum_capacity_multiple=3, additional_reserve_bytes=4096,
                decoder=decoder_identity, checker=identity(Path(stack.__file__)),
                standalone_only=True, actual_syscall_stack_qualified=False)


def build(output, *, core_compiler, disjoint_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output),
                  runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        binding = source_binding()
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        core = Path(core_compiler).resolve()
        directory = Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes()) == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualification = disjoint.validate_compiler(directory)
        compiler = directory / 'compiler-rebuilt-2'
        object_dir = output / 'objects'
        object_dir.mkdir()
        objects = {role: unified.strict.compile_twice(compiler, object_dir, role, source.read_bytes())
                   for role, source in (('owner', SOURCE), ('planner', planner.SOURCE))}
        for role, row in objects.items():
            inspect(row, role)
        admission = output / 'admission'
        admission.mkdir()
        paths = [Path(objects[role]['path']) for role in ('owner', 'planner')]
        hashes = [objects[role]['object_sha256'] for role in ('owner', 'planner')]
        graph = unified.admit_and_link(core, admission, paths, exported=EXPORTS[0], expected_object_sha256=hashes)
        result.update(status='COMPILED', binding=binding, source_inputs=inputs, objects=objects,
                      compiler_qualification=qualification, compilers=dict(core=identity(core), disjoint=identity(compiler)),
                      graph=dict(object_paths=list(map(str, paths)), object_sha256=hashes, **graph),
                      shared_library=identity(graph['linked']['path']),
                      gate_files={name: identity(admission / name) for name in
                                  ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')},
                      compile_files={path.name: identity(path) for path in sorted(object_dir.iterdir()) if path.is_file()},
                      native_text_binding=text_bindings(objects, graph['linked']['path']),
                      stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        planner.write_json(output / 'report.json', result)
    return result


def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['binding'] == source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()} == set(result['source_inputs'])
    for name, row in result['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert sha((Path(result['output']) / 'inputs' / name).read_bytes()) == row['sha256']
    for row in result['compilers'].values():
        assert identity(row['path']) == row
    assert result['compiler_qualification'] == disjoint.validate_compiler(
        Path(result['compilers']['disjoint']['path']).parent)
    assert result['compilers']['core']['sha256'] == json.loads(
        (ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    for role, source in (('owner', SOURCE), ('planner', planner.SOURCE)):
        row = result['objects'][role]
        inspect(row, role)
        assert row['source_sha256'] == sha(source.read_bytes())
        assert row['empty_PATH_identical_compiles'] == 2
        assert row['compiler_sha256'] == result['compilers']['disjoint']['sha256']
        path = Path(row['path'])
        assert path.with_suffix('.hepta').read_bytes() == source.read_bytes()
        for generation in range(2):
            assert path.with_name(f'{role}.compile-{generation}.stdout').read_bytes() == path.read_bytes()
            assert path.with_name(f'{role}.compile-{generation}.stderr').read_bytes() == b''
    for row in result['compile_files'].values():
        assert identity(row['path']) == row
    graph = result['graph']
    assert graph['object_paths'] == [result['objects'][role]['path'] for role in ('owner', 'planner')]
    assert graph['object_sha256'] == [result['objects'][role]['object_sha256'] for role in ('owner', 'planner')]
    gate = graph['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 8, 1, 24, 0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals'] == 15
    for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'),
                        ('gate-workspace.bin', 'workspace_sha256')):
        row = result['gate_files'][name]
        assert identity(row['path']) == row and row['sha256'] == gate[field]
    assert result['shared_library'] == identity(graph['linked']['path'])
    assert result['native_text_binding'] == text_bindings(result['objects'], graph['linked']['path'])
    assert result['stack'] == measure_stack(graph['linked']['path'])
    assert result['runtime_qualified'] is False and result['full_linux_acceptance'] == 'HOLD'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler', 'disjoint-compiler-dir', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    report = build(args.output, core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=report['status'], objects=2,
                          owner_text_bytes=report['objects']['owner']['text_bytes'],
                          required_stack_bytes=report['stack']['required_stack_bytes'])))


if __name__ == '__main__':
    main()

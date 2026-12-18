#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build one HMAC owner with the unchanged streaming and compression objects."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('HMAC qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import sha256_stream_build_support as stream
from hia_link_views_support import abi_records

sha, identity, elf = stream.sha, stream.identity, stream.elf
disjoint, stack = stream.disjoint, stream.stack
unified, write_json = stream.unified, stream.write_json
SOURCE = ROOT / 'src/hmac_sha256.hepta'
ABI = ROOT / 'compatibility/hmac-sha256-abi.json'
EXPORT = 'native_hmac_sha256'
SCHEMA = 'heptakernel.hmac-sha256-native.v1'
WORKSPACE_BYTES = 608
IMPORTS = stream.EXPORTS
CALL_TARGETS = [IMPORTS[0], IMPORTS[1], IMPORTS[1], IMPORTS[1],
                IMPORTS[2], IMPORTS[2], IMPORTS[2]]
PROVIDER_HASHES = {
    'src/sha256_stream.hepta': 'b951a261e77ae0c27fb5b88be24380e96626c51075a502ca4082fcdfa7c92630',
    'src/sha256_compress.hepta': '8a66298c99a8e9293c98e15997b8776af773a26dc7b2ffa4edb9794bc02fc929'}


def contract():
    return dict(schema='heptakernel.hmac-sha256-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(SOURCE.read_bytes()),
        profile='hepta.hia.program.disjoint.v1', export=EXPORT,
        parameters=['readbuf', 'readbuf', 'mutbuf'], parameter_names=['key', 'message', 'workspace'],
        register_words=6, result='u64', effects=['read', 'write', 'trap'],
        workspace_bytes=WORKSPACE_BYTES,
        workspace_regions=dict(tag=[0, 32], context=[32, 384], normalized_key=[416, 64],
            pad=[480, 64], inner_digest=[544, 32], staged_tag=[576, 32]),
        tag_bytes=32, tag_encoding='complete SHA-256 HMAC, big-endian digest words',
        maximum_key_bytes=str((1 << 61) - 1), maximum_message_bytes=str((1 << 61) - 65),
        status=dict(success=0, shape_refusal=-22, length_overflow=-75),
        external_imports=list(IMPORTS), provider_source_sha256=PROVIDER_HASHES,
        closed_graph=dict(objects=3, abi_records=9, rel32_calls=8, native_gate_capacity=24),
        short_key='zero-pad keys of at most 64 bytes to one SHA-256 block',
        long_key='hash keys longer than 64 bytes, then zero-pad the 32-byte digest',
        computation='SHA256((normalized_key xor 0x5c) || SHA256((normalized_key xor 0x36) || message))',
        publication='copy the complete staged tag to [0,32) only after all providers return zero',
        scratch='clear workspace[32:608] before work and before every accepted-call return',
        provider_failure='stop at the first nonzero full-u64 provider result, preserve tag, clear scratch, return unchanged status',
        outer_refusal='shape precedes lengths; reject before root reads, writes or imports; preserve complete workspace',
        key_and_message_unchanged=True, arbitrary_key_bytes_supported=True,
        full_tag_only=True, scratch_cleared_on_success_and_provider_failure=True,
        stack_and_register_secret_erasure_claimed=False, concurrent_atomic_tag_publication_claimed=False,
        physical_disjointness_is_caller_precondition=True, caller_owned_workspace_serialization_required=True,
        provider_bodies_unchanged=True, borrowed_views_end_in_same_block=True,
        specification=dict(definition='https://www.rfc-editor.org/rfc/rfc2104.txt',
            definition_section='2', vectors='https://www.rfc-editor.org/rfc/rfc4231.txt',
            vector_sections=['4.2', '4.3', '4.4', '4.5', '4.6', '4.7', '4.8']),
        privileged_operations=False, runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', security_certification_claimed=False, constant_time_verified=False)


def source_paths():
    return sorted({SOURCE, ABI, Path(__file__).resolve(), *stream.source_paths()})


def source_binding():
    raw = SOURCE.read_bytes()
    expected = contract()
    assert json.loads(ABI.read_bytes()) == expected
    assert {name: sha((ROOT / name).read_bytes()) for name in PROVIDER_HASHES} == PROVIDER_HASHES
    assert raw.startswith(('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
                           'exports(' + EXPORT + ')\n').encode())
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(', raw, re.M) == [n.encode() for n in IMPORTS]
    functions = re.findall(rb'^fn ([A-Za-z_0-9]+)\(', raw, re.M)
    assert len(functions) == len(set(functions)) == 14 and functions[0] == EXPORT.encode()
    for name in IMPORTS:
        assert raw.count(b'"function":"' + name.encode() + b'"') == CALL_TARGETS.count(name)
    assert all(token not in raw for token in (b'x86.', b'buffer.address', b'borrow.address'))
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=expected,
                original_stream=stream.source_binding())


def caller_text_binding(row, library):
    """Check the complete caller text after resolving its seven declared sites."""
    final = elf(Path(library).read_bytes())
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256']
    parsed = elf(raw)
    section = parsed['sections']['.text']
    exports = {n: v for n, v in parsed['symbols'].items()
               if v['info'] == 18 and v['section'] == section['index']}
    assert set(exports) == {EXPORT}
    address = final['symbols'][EXPORT]['value'] - exports[EXPORT]['value']
    wanted = bytearray(section['data'])
    relocation = parsed['sections']['.rela.text']
    assert relocation['size'] == 24 * len(CALL_TARGETS)
    assert all(not v['size'] or name == '.rela.text'
               for name, v in parsed['sections'].items() if v['type'] in (4, 9))
    calls = []
    for at in range(0, relocation['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
        assert info & 0xffffffff == 4 and addend == -4
        assert 1 <= offset and offset + 4 <= len(wanted)
        assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
        target = parsed['records'][info >> 32]['name']
        destination = final['symbols'][target]['value']
        displacement = destination + addend - address - offset
        assert -(1 << 31) <= displacement < 1 << 31
        struct.pack_into('<i', wanted, offset, displacement)
        calls.append(dict(offset=offset, target=target, address=destination, displacement=displacement))
    assert [call['target'] for call in calls] == CALL_TARGETS
    assert stream.compression.prior.fetch.disk.block.section_bytes_at(final, address, len(wanted)) == wanted
    return dict(object_sha256=sha(raw), text_base=address, text_bytes=len(wanted),
        original_text_sha256=sha(section['data']), loaded_text_sha256=sha(wanted), relocations=calls)


def text_bindings(rows, library):
    result = stream.text_bindings({'stream': rows['stream'], stream.PROVIDER: rows['compression']}, library)
    result['hmac'] = caller_text_binding(rows['hmac'], library)
    intervals = sorted((row['text_base'], row['text_base'] + row['text_bytes']) for row in result.values())
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    return result


def measure_stack(library):
    library = Path(library).resolve()
    before = identity(library)
    parsed = elf(library.read_bytes())
    section = parsed['sections']['.text']
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    decoder = Path(shutil.which('objdump') or '').resolve()
    assert decoder.is_file()
    decoder_id = identity(decoder)
    instructions = stack.decode(section['data'], section['address'], decoder)
    analyzer = stack.Analyzer(instructions,
        [(section['address'], section['address'] + section['size'])], symbols, -1, 65536)
    measured = analyzer.function(symbols[EXPORT])
    policy = stack.load_policy()
    with_return = measured['bytes'] + 8
    required = with_return * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
    assert identity(library) == before and identity(decoder) == decoder_id
    return dict(library=before, checker=identity(Path(stack.__file__)), policy=identity(stack.POLICY),
        decoder=decoder_id, export_stack_bytes=measured['bytes'],
        with_one_call_return_bytes=with_return, required_stack_bytes=required,
        fixed_stack_bytes=65536, runtime_stack_binding_qualified=False,
        reachable_functions=len(analyzer.functions), critical_chain=measured['chain'])


def build(output, *, core_compiler, disjoint_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output),
                  runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD')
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
        lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes()) == lock['compiler_sha256']
        directory = Path(disjoint_compiler_dir).resolve()
        qualification = disjoint.validate_compiler(directory)
        compilers = dict(core=identity(core), disjoint=identity(directory / 'compiler-rebuilt-2'))
        objects = output / 'objects'
        objects.mkdir()
        rows = {}
        for name, source in (('hmac', SOURCE), ('stream', stream.SOURCE), ('compression', stream.PROVIDER_SOURCE)):
            rows[name] = unified.strict.compile_twice(directory / 'compiler-rebuilt-2', objects,
                                                      name, source.read_bytes())
        paths = [Path(row['path']) for row in rows.values()]
        hashes = [row['object_sha256'] for row in rows.values()]
        admission = output / 'admission'
        admission.mkdir()
        graph = unified.admit_and_link(core, admission, paths, exported=EXPORT, expected_object_sha256=hashes)
        result.update(status='COMPILED', binding=binding, source_inputs=inputs, objects=rows,
            compilers=compilers, compiler_qualification=qualification,
            graph=dict(object_paths=list(map(str, paths)), object_sha256=hashes, **graph),
            native_object_count=3, original_provider_count=2,
            shared_library=identity(graph['linked']['path']),
            gate_files={name: identity(admission / name) for name in
                        ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')},
            compile_files={path.name: identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            native_text_binding=text_bindings(rows, graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', result)
    return result


def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['binding'] == source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()} == set(result['source_inputs'])
    for name, row in result['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert sha((Path(result['output']) / 'inputs' / name).read_bytes()) == row['sha256']
    assert set(result['compilers']) == {'core', 'disjoint'}
    for row in result['compilers'].values():
        assert identity(row['path']) == row
    lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256'] == lock['compiler_sha256']
    assert result['compiler_qualification'] == disjoint.validate_compiler(
        Path(result['compilers']['disjoint']['path']).parent)
    rows = result['objects']
    assert set(rows) == {'hmac', 'stream', 'compression'}
    for name, source in (('hmac', SOURCE), ('stream', stream.SOURCE), ('compression', stream.PROVIDER_SOURCE)):
        row = rows[name]
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256'] and row['empty_PATH_identical_compiles'] == 2
        text = elf(raw)['sections']['.text']['data']
        assert (len(text), sha(text)) == (row['text_bytes'], row['text_sha256'])
        assert abi_records(Path(row['path'])) == row['abi']
        assert row['source_sha256'] == sha(source.read_bytes())
        assert Path(row['path']).with_suffix('.hepta').read_bytes() == source.read_bytes()
        assert row['compiler_sha256'] == result['compilers']['disjoint']['sha256']
        for generation in range(2):
            stdout = result['compile_files'][f'{name}.compile-{generation}.stdout']
            stderr = result['compile_files'][f'{name}.compile-{generation}.stderr']
            assert Path(stdout['path']).read_bytes() == raw and stderr['bytes'] == 0
    ordered = [rows[name] for name in ('hmac', 'stream', 'compression')]
    graph = result['graph']
    assert graph['object_paths'] == [row['path'] for row in ordered]
    assert graph['object_sha256'] == [row['object_sha256'] for row in ordered]
    gate = graph['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (3, 9, 8, 24, 0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'),
                        ('gate-workspace.bin', 'workspace_sha256')):
        row = result['gate_files'][name]
        assert identity(row['path']) == row and row['sha256'] == gate[field]
    for row in result['compile_files'].values():
        assert identity(row['path']) == row
    assert result['shared_library'] == identity(graph['linked']['path'])
    assert result['shared_library']['sha256'] == graph['linked']['shared_sha256']
    assert result['native_text_binding'] == text_bindings(rows, graph['linked']['path'])
    assert result['stack'] == measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes'] <= result['stack']['fixed_stack_bytes'] == 65536
    assert (result['native_object_count'], result['original_provider_count']) == (3, 2)
    assert result['runtime_qualified'] is False and result['guest_executions'] == 0
    assert result['full_linux_acceptance'] == 'HOLD'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler', 'disjoint-compiler-dir', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'], objects=result['native_object_count'],
        caller_text_bytes=result['objects']['hmac']['text_bytes'],
        standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))


if __name__ == '__main__':
    main()

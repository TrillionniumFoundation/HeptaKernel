#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and bind all three streaming exports to the original SHA-256 provider."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('SHA-256 streaming qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import sha256_compress_build_support as compression
from hia_link_views_support import abi_records

sha, identity, elf = compression.sha, compression.identity, compression.elf
disjoint, stack = compression.disjoint, compression.stack
unified, write_json = compression.unified, compression.write_json
SOURCE = ROOT / 'src/sha256_stream.hepta'
ABI = ROOT / 'compatibility/sha256-stream-abi.json'
PROVIDER_SOURCE = compression.SOURCE
EXPORTS = ('native_sha256_stream_init', 'native_sha256_stream_update',
           'native_sha256_stream_final')
EXPORT = EXPORTS[0]
PROVIDER = 'native_sha256_compress'
SCHEMA = 'heptakernel.sha256-stream-native.v1'
CONTEXT_BYTES = 384
MAGIC = int.from_bytes(b'HSH256S1', 'little')


def contract():
    return dict(
        schema='heptakernel.sha256-stream-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(SOURCE.read_bytes()),
        profile='hepta.hia.program.disjoint.v1',
        exports={
            EXPORTS[0]: dict(parameters=['mutbuf'], register_words=2, result='u64'),
            EXPORTS[1]: dict(parameters=['readbuf', 'mutbuf'], register_words=4, result='u64'),
            EXPORTS[2]: dict(parameters=['mutbuf', 'mutbuf'], register_words=4, result='u64')},
        effects=['read', 'write', 'trap'], context_bytes=CONTEXT_BYTES,
        context_regions=dict(block=[0, 64], state=[64, 32], schedule=[96, 256],
            total_bytes=[352, 8], buffered_bytes=[360, 8], magic=[368, 8], phase=[376, 8]),
        context_encoding='little-endian chaining u32 words and metadata u64 words',
        magic=hex(MAGIC), phases=dict(active=1, finalized=2, failed=3),
        digest_bytes=32, digest_encoding='8 big-endian u32 chaining words',
        maximum_message_bytes=str((1 << 61) - 1),
        status=dict(success=0, shape_or_metadata_refusal=-22, length_overflow=-75),
        active_metadata='magic matches, phase == 1, total < 2^61, buffered == total % 64',
        init='exact context shape; clear all 384 bytes, install SHA-256 IV, magic and ACTIVE',
        update='validate shape, active metadata and cumulative length before message reads or writes; '
               'empty update is an exact no-op; retain partial block and cumulative byte count',
        final='validate shapes and active metadata; append 0x80, zero padding and big-endian u64 '
              'bit length; publish digest only after every compression succeeds; set FINALIZED',
        provider=PROVIDER, provider_source=str(PROVIDER_SOURCE.relative_to(ROOT)),
        provider_source_sha256='8a66298c99a8e9293c98e15997b8776af773a26dc7b2ffa4edb9794bc02fc929',
        provider_views=dict(block=[0, 64], state=[64, 32], schedule=[96, 256]),
        provider_failure='propagate the complete nonzero u64 result; keep staged block and provider '
                         'writes, retain pre-call byte counts, leave FAILED; init is required to reuse',
        borrowed_views_end_in_same_block=True, original_provider_body_unchanged=True,
        message_unchanged=True, digest_unchanged_on_refusal=True,
        shape_refusal_before_any_root_read_or_write=True,
        metadata_refusal_before_any_write_or_message_read=True,
        overflow_refusal_before_any_write_or_message_read=True,
        physical_disjointness_is_caller_precondition=True,
        caller_owned_context_serialization_required=True,
        context_is_not_authenticated=True,
        finalization_and_failure_require_init_before_reuse=True,
        closed_graph=dict(objects=2, abi_records=5, rel32_calls=1, native_gate_capacity=24),
        specification=dict(publisher='NIST', publication='FIPS PUB 180-4, August 2015',
            url='https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf',
            sections=['5.1.1', '5.3.3', '6.2.2']),
        privileged_operations=False, runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', security_certification_claimed=False,
        constant_time_verified=False)


def source_paths():
    return sorted({SOURCE, ABI, Path(__file__).resolve(), *compression.source_paths()})


def source_binding():
    raw = SOURCE.read_bytes()
    expected = contract()
    assert json.loads(ABI.read_bytes()) == expected
    assert expected['provider_source_sha256'] == sha(PROVIDER_SOURCE.read_bytes())
    assert raw.startswith(('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
                           'exports(' + ','.join(EXPORTS) + ')\n').encode())
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(', raw, re.M) == [PROVIDER.encode()]
    assert raw.count(b'"function":"' + PROVIDER.encode() + b'"') == 1
    functions = re.findall(rb'^fn ([A-Za-z_0-9]+)\(', raw, re.M)
    assert len(functions) == len(set(functions)) == 12
    assert set(functions[:3]) == {name.encode() for name in EXPORTS}
    assert all(token not in raw for token in (b'x86.', b'buffer.address', b'borrow.address'))
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=expected,
                original_compression=compression.source_binding())


def text_bindings(rows, library):
    """Bind complete objects, including every public wrapper and private body."""
    final = elf(Path(library).read_bytes())
    result, intervals = {}, []
    for name, row in rows.items():
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        parsed = elf(raw)
        section = parsed['sections']['.text']
        exports = {n: value for n, value in parsed['symbols'].items()
                   if value['info'] == 18 and value['section'] == section['index']}
        expected_exports = set(EXPORTS) if name == 'stream' else {PROVIDER}
        expected_calls = [PROVIDER] if name == 'stream' else []
        assert set(exports) == expected_exports
        bases = {final['symbols'][symbol]['value'] - row['value']
                 for symbol, row in exports.items()}
        assert len(bases) == 1
        address = bases.pop()
        wanted = bytearray(section['data'])
        calls = []
        relocations = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
        assert relocations['size'] == 24 * len(expected_calls)
        assert all(not value['size'] or n == '.rela.text'
                   for n, value in parsed['sections'].items() if value['type'] in (4, 9))
        for at in range(0, relocations['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocations['data'], at)
            assert info & 0xffffffff == 4 and addend == -4
            assert 1 <= offset and offset + 4 <= len(wanted)
            assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
            target = parsed['records'][info >> 32]['name']
            assert target in expected_calls
            destination = final['symbols'][target]['value']
            displacement = destination + addend - address - offset
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', wanted, offset, displacement)
            calls.append(dict(offset=offset, target=target,
                              address=destination, displacement=displacement))
        assert [call['target'] for call in calls] == expected_calls
        assert compression.prior.fetch.disk.block.section_bytes_at(final, address, len(wanted)) == wanted
        intervals.append((address, address + len(wanted)))
        result[name] = dict(object_sha256=sha(raw), exports=sorted(exports), text_base=address,
            text_bytes=len(wanted), original_text_sha256=sha(section['data']),
            loaded_text_sha256=sha(wanted), relocations=calls)
    intervals.sort()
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
    policy = stack.load_policy()
    observed = {}
    for name in EXPORTS:
        analyzer = stack.Analyzer(instructions,
            [(section['address'], section['address'] + section['size'])], symbols, -1, 65536)
        measured = analyzer.function(symbols[name])
        with_return = measured['bytes'] + 8
        required = (with_return * policy['minimum_capacity_multiple'] +
                    policy['additional_reserve_bytes'])
        observed[name] = dict(export_stack_bytes=measured['bytes'],
            with_one_boot_call_return_bytes=with_return, required_stack_bytes=required,
            reachable_functions=len(analyzer.functions), critical_chain=measured['chain'])
    assert identity(library) == before and identity(decoder) == decoder_id
    return dict(library=before, checker=identity(Path(stack.__file__)),
        policy=identity(stack.POLICY), decoder=decoder_id, exports=observed,
        required_stack_bytes=max(row['required_stack_bytes'] for row in observed.values()),
        fixed_stack_bytes=65536, runtime_stack_binding_qualified=False, standalone_exports_only=True)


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
        caller = unified.strict.compile_twice(directory / 'compiler-rebuilt-2', objects,
                                              'sha256-stream', SOURCE.read_bytes())
        provider = unified.strict.compile_twice(directory / 'compiler-rebuilt-2', objects,
                                                PROVIDER, PROVIDER_SOURCE.read_bytes())
        paths = [Path(row['path']) for row in (caller, provider)]
        hashes = [row['object_sha256'] for row in (caller, provider)]
        admission = output / 'admission'
        admission.mkdir()
        graph = unified.admit_and_link(core, admission, paths, exported=EXPORT,
                                       expected_object_sha256=hashes)
        result.update(status='COMPILED', binding=binding, source_inputs=inputs,
            caller=caller, providers={PROVIDER: provider}, compilers=compilers,
            compiler_qualification=qualification,
            graph=dict(object_paths=list(map(str, paths)), object_sha256=hashes, **graph),
            native_object_count=2, original_provider_count=1,
            shared_library=identity(graph['linked']['path']),
            gate_files={name: identity(admission / name) for name in
                        ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')},
            compile_files={path.name: identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            native_text_binding=text_bindings({'stream': caller, PROVIDER: provider}, graph['linked']['path']),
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
    assert set(result['providers']) == {PROVIDER}
    caller, provider, graph = result['caller'], result['providers'][PROVIDER], result['graph']
    for name, row, source in (('sha256-stream', caller, SOURCE), (PROVIDER, provider, PROVIDER_SOURCE)):
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        assert row['empty_PATH_identical_compiles'] == 2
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
    rows = [caller, provider]
    assert graph['object_paths'] == [row['path'] for row in rows]
    assert graph['object_sha256'] == [row['object_sha256'] for row in rows]
    gate = graph['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'],
            gate['object_capacity'], gate['code']) == (2, 5, 1, 24, 0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'),
                        ('gate-workspace.bin', 'workspace_sha256')):
        row = result['gate_files'][name]
        assert identity(row['path']) == row and row['sha256'] == gate[field]
    for row in result['compile_files'].values():
        assert identity(row['path']) == row
    assert result['shared_library'] == identity(graph['linked']['path'])
    assert result['shared_library']['sha256'] == graph['linked']['shared_sha256']
    assert result['native_text_binding'] == text_bindings(
        {'stream': caller, PROVIDER: provider}, graph['linked']['path'])
    assert result['stack'] == measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes'] <= result['stack']['fixed_stack_bytes'] == 65536
    assert (result['native_object_count'], result['original_provider_count']) == (2, 1)
    assert result['runtime_qualified'] is False and result['guest_executions'] == 0
    assert result['full_linux_acceptance'] == 'HOLD'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler', 'disjoint-compiler-dir', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, core_compiler=args.core_compiler,
                   disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'], objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],
        standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))


if __name__ == '__main__':
    main()

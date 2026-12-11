#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind one composed HIA read/write dispatcher without changing the old release.

The published coordinator, compiler and privileged-import rules are inputs to
this separate graph contract.  The checked-in source is a complete HIA program
and must equal the original with only its exports line replaced and one typed
function appended.  All four original bodies remain mechanically identical.
"""
from __future__ import annotations

from pathlib import Path
import re
import struct
import subprocess
import tempfile

import kernel_views_contract as original

ROOT = original.ROOT
SOURCE = ROOT / 'src/x86_vfs_usercopy_dispatch.hepta'
BASE_SOURCE = original.SOURCE
LOCK = ROOT / 'compatibility/hia-vfs-usercopy-dispatch-lock.json'
DISPATCH_EXPORT = 'native_vfs_usercopy_dispatch'
EXPORTS = (*original.EXPORTS, DISPATCH_EXPORT)
IMPORTS = dict(original.IMPORTS)
PROFILE, SECTION, MAGIC, CONTRACT = original.PROFILE, original.SECTION, original.MAGIC, original.CONTRACT
sha, elf = original.sha, original.elf


def source_components():
    """Bind the complete source to the original and its extracted new function."""
    original.source_binding()
    base, combined = BASE_SOURCE.read_bytes(), SOURCE.read_bytes()
    old_exports = ('exports(' + ','.join(original.EXPORTS) + ')\n').encode()
    new_exports = ('exports(' + ','.join(EXPORTS) + ')\n').encode()
    header = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\n').encode()
    assert base.splitlines(keepends=True)[0] == combined.splitlines(keepends=True)[0] == header
    assert base.splitlines(keepends=True)[1] == old_exports and base.count(old_exports) == 1
    assert combined.splitlines(keepends=True)[1] == new_exports and combined.count(new_exports) == 1
    assert base.endswith(b'\n') and combined.endswith(b'\n')
    all_bodies, old_bodies = original.functions(combined.decode()), original.functions(base.decode())
    assert len(old_bodies) == 4 and list(all_bodies) == [*old_bodies, DISPATCH_EXPORT]
    assert all(all_bodies[name] == body for name, body in old_bodies.items())
    assert re.findall(r'^import .*$', combined.decode(), re.M) == re.findall(r'^import .*$', base.decode(), re.M)
    function = all_bodies[DISPATCH_EXPORT].encode()
    assert combined == base.replace(old_exports, new_exports, 1) + function
    return base, combined, function


def composed_source():
    """Return the checked-in, complete and mechanically bound compiler input."""
    return source_components()[1]


def dispatcher_function():
    """Extract the sole added function without treating the full source as a fragment."""
    return source_components()[2]


def source_binding():
    base, combined, function = source_components()
    fragment = function.decode()
    declaration = ('fn ' + DISPATCH_EXPORT + '(request:mutbuf,stage:mutbuf,state:mutbuf) -> (u64) '
                   'effects(privilege,read,write,trap) entry(start)')
    assert fragment.splitlines()[0] == declaration
    for statement in (
        '  q_size:usize = const() {"value":136}\n',
        '  d_size:usize = const() {"value":4096}\n',
        '  s_size:usize = const() {"value":9024}\n',
        '  branch all_exact decode(request,stage,state) malformed()\n',
        '  request_view:readbuf = borrow.read(decode_request)\n',
        '  number_at:usize = const() {"value":0}\n',
        '  number:u64 = call(request_view,number_at) {"function":"read_request_u64"}\n',
        '  _ = loan.end(request_view)\n',
        '  read_number:u64 = const() {"value":0}\n',
        '  is_read:bool = compare.eq(number,read_number)\n',
        '  write_one:u64 = const() {"value":1}\n',
        '  is_write:bool = compare.eq(write_number,write_one)\n',
        '  unsupported_result:u64 = const() {"value":18446744073709551578}\n',
        '  ret(unsupported_result)\n',
        '  internal_error:u64 = const() {"value":18446744073709551611}\n',
    ):
        assert fragment.count(statement) == 1, statement
    calls = re.findall(r'\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}', fragment)
    assert calls == ['read_request_u64', *original.EXPORTS]
    assert fragment.index('loan.end(request_view)') < fragment.index('block read_call(')
    assert not any(operation in fragment for operation in ('buffer.store', 'int.cast', 'borrow.mut', 'native_usercopy'))
    return dict(original_source=str(BASE_SOURCE.relative_to(ROOT)),
                original_source_sha256=sha(base),
                complete_source=str(SOURCE.relative_to(ROOT)), complete_source_sha256=sha(combined),
                complete_source_bytes=len(combined), complete_source_is_compiler_input=True,
                dispatcher_function_name=DISPATCH_EXPORT, dispatcher_function_sha256=sha(function),
                dispatcher_function_bytes=len(function), dispatcher_function_offset=len(combined) - len(function),
                combined_source_sha256=sha(combined), combined_source_bytes=len(combined),
                composition='complete source equals original with exact export line replaced plus extracted dispatcher function',
                original_function_sha256={name: sha(body.encode()) for name, body in original.functions(base.decode()).items()},
                original_header_unchanged=True, complete_source_reconstruction_verified=True,
                original_function_bodies_unchanged=True, original_imports_unchanged=True,
                exports=list(EXPORTS), imports=list(IMPORTS), root_bytes=[136, 4096, 9024],
                syscall_number_bits=64, public_result_bits=64, effects=30,
                dispatch_numbers=[0, 1], unsupported_full_u64=(1 << 64) - 38,
                malformed_full_u64=(1 << 64) - 5, temporary_read_loan_ends_before_mutable_call=True,
                dispatcher_direct_writes=False, new_external_privileged_imports=False)


def calls_in_range(raw, start, end):
    """Decode actual instruction boundaries, then bind every direct call's bytes."""
    parsed = elf(raw)
    text = parsed['sections']['.text']['data']
    assert 0 <= start < end <= len(text)
    with tempfile.TemporaryDirectory(prefix='hepta-dispatch-object-') as directory:
        path = Path(directory) / 'subject.o'
        path.write_bytes(raw)
        process = subprocess.run(['objdump', '-d', '-w', '--start-address=' + str(start),
                                  '--stop-address=' + str(end), str(path)],
                                 capture_output=True, timeout=30)
        assert process.returncode == 0, process.stderr
    rows, cursor = [], start
    for line in process.stdout.decode().splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$', line)
        if not match:
            continue
        offset, octets, operation = int(match[1], 16), bytes.fromhex(match[2]), match[3].strip()
        if not start <= offset < end:
            continue
        assert offset == cursor and offset + len(octets) <= end
        assert text[offset:offset + len(octets)] == octets
        cursor += len(octets)
        if re.match(r'^callq?\s', operation):
            assert len(octets) == 5 and octets[0] == 0xE8, 'indirect or nonrel32 call'
            target = offset + 5 + struct.unpack_from('<i', octets, 1)[0]
            rows.append(dict(offset=offset, target=target, instruction_hex=octets.hex()))
    assert cursor == end, ('incomplete function disassembly', start, cursor, end)
    return rows


def public_wrappers(raw, names):
    """The frozen compiler lowers each exported six-word ABI through one thunk."""
    parsed = elf(raw)
    text, result, template = parsed['sections']['.text']['data'], {}, None
    for name in names:
        symbol = parsed['symbols'][name]
        start, size = symbol['value'], symbol['size']
        assert size == 99
        calls = calls_in_range(raw, start, start + size)
        assert len(calls) == 1
        call = calls[0]
        assert call['offset'] - start == 85
        normalized = bytearray(text[start:start + size])
        normalized[86:90] = bytes(4)
        if template is not None:
            assert bytes(normalized) == template
        template = bytes(normalized)
        result[name] = dict(offset=start, bytes=size, internal_target=call['target'], call=call)
    return result


def inspect_object(raw):
    parsed = elf(raw)
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    sections = parsed['sections']
    assert set(sections) == {'', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack', '.rela.text', SECTION}
    assert '.hia.abi' not in sections
    text, metadata = sections['.text']['data'], sections[SECTION]
    assert metadata['type'] == 1 and metadata['flags'] == 0 and metadata['alignment'] == 8
    data, count = metadata['data'], len(EXPORTS) + len(IMPORTS)
    assert data[:8] == MAGIC and struct.unpack_from('<3Q', data, 8) == (1, count, 320)
    assert len(data) == 32 + count * 320
    records = []
    for index in range(count):
        at = 32 + index * 320
        kind, length, arity, result, effects = struct.unpack_from('<5Q', data, at)
        assert 0 < length <= 128 and arity <= 6
        slots = struct.unpack_from('<16Q', data, at + 40)
        assert not any(slots[arity:])
        name_bytes = data[at + 168:at + 296]
        assert not any(name_bytes[length:])
        name = name_bytes[:length].decode()
        symbol_index, calls, contract = struct.unpack_from('<3Q', data, at + 296)
        assert contract == CONTRACT and symbol_index < len(parsed['records'])
        symbol = parsed['records'][symbol_index]
        assert symbol['name'] == name and symbol['info'] == 18 and symbol['other'] == 0
        params = list(slots[:arity])
        words = sum(2 if value in (6, 7) else 1 for value in params)
        assert words <= 6
        if kind == 2:
            assert name in EXPORTS and params == [7, 7, 7] and result == 1 and effects == 30 and calls == 0
            assert symbol['section'] == 1 and 0 <= symbol['value'] < symbol['value'] + symbol['size'] <= len(text)
        else:
            assert kind == 1 and name in IMPORTS and (params, result, effects, calls) == IMPORTS[name]
            assert symbol['section'] == symbol['value'] == symbol['size'] == 0
        records.append(dict(name=name, kind=kind, parameters=params, result=result, effects=effects,
                            calls=calls, contract=contract, symbol=symbol_index, register_words=words))
    assert {row['name'] for row in records} == {*EXPORTS, *IMPORTS}
    assert len(parsed['records']) == count + 2
    assert {name for name, row in parsed['symbols'].items() if row['info'] == 18} == {*EXPORTS, *IMPORTS}
    relocations, rel = [], sections['.rela.text']
    assert rel['type'] == 4 and rel['size'] == 6 * 24 and rel['stride'] == 24
    dispatcher = parsed['symbols'][DISPATCH_EXPORT]
    wrappers = public_wrappers(raw, EXPORTS)
    body_start = wrappers[DISPATCH_EXPORT]['internal_target']
    body_end = min(row['offset'] for row in wrappers.values())
    assert wrappers[original.EXPORTS[0]]['internal_target'] == 0
    assert 0 < wrappers[original.EXPORTS[1]]['internal_target'] < body_start < body_end
    assert [wrappers[name]['offset'] for name in EXPORTS] == [body_end + 99 * i for i in range(3)]
    assert body_end + 297 == len(text)
    for at in range(0, rel['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', rel['data'], at)
        assert 1 <= offset and offset + 4 <= body_start
        assert info & 0xFFFFFFFF == 4 and addend == -4
        assert text[offset - 1] == 0xE8 and text[offset:offset + 4] == bytes(4)
        symbol = parsed['records'][info >> 32]
        assert symbol['name'] in IMPORTS and symbol['section'] == 0
        relocations.append(dict(offset=offset, target=symbol['name'], addend=addend))
    assert len({row['offset'] for row in relocations}) == 6
    assert all(sum(row['target'] == name for row in relocations) == spec[3] for name, spec in IMPORTS.items())
    calls = calls_in_range(raw, body_start, body_end)
    assert len(calls) == 3
    assert wrappers[original.EXPORTS[1]]['internal_target'] < calls[0]['target'] < body_start
    for call, name in zip(calls[1:], original.EXPORTS):
        assert call['target'] == wrappers[name]['internal_target']
    local_calls = [dict(call, target_name=name, target_kind='internal-hia-body') for call, name in
                   zip(calls, ('read_request_u64', *original.EXPORTS))]
    return dict(object_sha256=sha(raw), text_sha256=sha(text), text_bytes=len(text),
                metadata_section=SECTION, metadata_magic=MAGIC.decode(), contract=CONTRACT,
                records=records, relocations=relocations, local_dispatch_calls=local_calls,
                dispatcher_offset=dispatcher['value'], dispatcher_bytes=dispatcher['size'],
                dispatcher_body_offset=body_start, dispatcher_body_bytes=body_end - body_start,
                public_wrappers=wrappers,
                ordinary_abi_present=False, rawcopy_import_requires_privilege=True,
                new_external_imports=False)


def original_binding(raw, original_raw):
    before, after = original.inspect_object(original_raw), inspect_object(raw)
    base, combined = elf(original_raw), elf(raw)
    old_text, new_text = base['sections']['.text']['data'], combined['sections']['.text']['data']
    wrappers = public_wrappers(original_raw, original.EXPORTS)
    body_end = min(row['offset'] for row in wrappers.values())
    assert new_text[:body_end] == old_text[:body_end]
    assert after['dispatcher_body_offset'] == body_end
    assert after['relocations'] == before['relocations']
    relocated_wrappers = []
    for name in original.EXPORTS:
        old_wrapper, new_wrapper = wrappers[name], after['public_wrappers'][name]
        assert old_wrapper['internal_target'] == new_wrapper['internal_target']
        assert all(base['symbols'][name][key] == combined['symbols'][name][key]
                   for key in ('name', 'info', 'other', 'section', 'size'))
        old_start, new_start, size = old_wrapper['offset'], new_wrapper['offset'], old_wrapper['bytes']
        expected = bytearray(old_text[old_start:old_start + size])
        displacement = old_wrapper['internal_target'] - new_wrapper['call']['offset'] - 5
        struct.pack_into('<i', expected, 86, displacement)
        assert new_text[new_start:new_start + size] == expected
        relocated_wrappers.append(dict(name=name, original_offset=old_start, combined_offset=new_start,
                                       bytes=size, unchanged_internal_target=old_wrapper['internal_target'],
                                       sole_adjustment='decoded rel32 call displacement',
                                       original_sha256=sha(old_text[old_start:old_start + size]),
                                       combined_sha256=sha(bytes(expected))))
    external_offsets = {row['offset'] - 1 for row in before['relocations']}
    read_target, write_target = (wrappers[name]['internal_target'] for name in original.EXPORTS)
    read_calls = [call for call in calls_in_range(original_raw, read_target, write_target)
                  if call['offset'] not in external_offsets]
    write_calls = [call for call in calls_in_range(original_raw, write_target, body_end)
                   if call['offset'] not in external_offsets]
    assert len(read_calls) == len(write_calls) == 2
    assert read_calls[0]['target'] == write_calls[0]['target'] == after['local_dispatch_calls'][0]['target']
    return dict(original_object_sha256=before['object_sha256'], original_text_sha256=before['text_sha256'],
                original_text_bytes=len(old_text), original_internal_body_bytes=body_end,
                original_internal_body_sha256=sha(old_text[:body_end]), unchanged_original_internal_body_prefix=True,
                complete_old_text_is_unchanged_prefix=False, relocated_original_export_thunks=relocated_wrappers,
                unchanged_original_export_abi=list(original.EXPORTS), unchanged_external_relocations=6,
                original_request_reader_target=read_calls[0]['target'],
                dispatch_local_calls=after['local_dispatch_calls'])


bind_provider_signatures = original.bind_provider_signatures


def linked_binding(raw, linked):
    observed = inspect_object(raw)
    source, final = elf(raw), elf(Path(linked).read_bytes())
    assert final['sections'][SECTION]['data'] == source['sections'][SECTION]['data']
    bases = {final['symbols'][name]['value'] - source['symbols'][name]['value'] for name in EXPORTS}
    assert len(bases) == 1
    base = bases.pop()
    expected, calls = bytearray(source['sections']['.text']['data']), []
    for row in observed['relocations']:
        target = final['symbols'][row['target']]['value']
        displacement = target - 4 - (base + row['offset'])
        assert -(1 << 31) <= displacement < 1 << 31
        struct.pack_into('<i', expected, row['offset'], displacement)
        calls.append(dict(**row, address=base + row['offset'] - 1, target_address=target, displacement=displacement))
    text = final['sections']['.text']
    start = base - text['address']
    assert start >= 0 and text['data'][start:start + len(expected)] == expected
    local_calls = []
    for row in observed['local_dispatch_calls']:
        address, target = base + row['offset'], base + row['target']
        if row['target_name'] in original.EXPORTS:
            assert target == base + observed['public_wrappers'][row['target_name']]['internal_target']
        at = address - text['address']
        assert text['data'][at:at + 5] == bytes.fromhex(row['instruction_hex'])
        local_calls.append(dict(**row, address=address, target_address=target))
    return dict(base=base, object_sha256=sha(raw), linked_text_sha256=sha(bytes(expected)),
                bytes=len(expected), calls=calls, local_dispatch_calls=local_calls,
                public_wrapper_calls={name: dict(row, address=base + row['offset'],
                                                 target_address=base + row['internal_target'])
                                      for name, row in observed['public_wrappers'].items()},
                only_declared_external_calls_relocated=True,
                local_dispatch_rel32_bytes_unchanged=True, original_privilege_metadata_preserved=True)

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read and bind the separate kernel-view coordinator object contract.

This is a host structural observer, not the ordinary native .hia.abi gate.
The raw copier remains a separately qualified fixed object with no promotion
to an ordinary provider. All executable bytes still come from native HIA.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from hia_link_scalar_support import elf

SOURCE = ROOT / 'src/x86_vfs_usercopy_coordinator.hepta'
HELPER_SOURCE = ROOT / 'src/x86_vfs_write_commit.hepta'
PROFILE = 'hepta.hia.program.kviews.v1'
SECTION = '.hia.kabi'
MAGIC = b'HIAKVW01'
CONTRACT = 2
EXPORTS = ('native_vfs_read_usercopy', 'native_vfs_write_usercopy')
IMPORTS = {
    'vfs_write_preflight': ([6, 7], 1, 10, 1),
    'vfs_read_stage': ([6, 7, 7], 1, 14, 1),
    'native_vfs_write_commit': ([7, 7, 7], 1, 14, 1),
    'vfs_read_commit': ([7, 7, 7], 1, 14, 1),
    'native_usercopy': ([1, 7, 1], 1, 30, 2),
}
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def functions(text):
    rows = re.findall(r'^(fn ([A-Za-z_][A-Za-z_0-9]*)\(.*?^end\n)', text, re.M | re.S)
    assert len(rows) == len({name for _, name in rows})
    return {name: body for body, name in rows}


def source_binding():
    raw = SOURCE.read_bytes()
    text = raw.decode()
    assert text.startswith('hia-asm.v1 ' + PROFILE + ' selfhost_elf\n')
    assert text.splitlines()[1] == 'exports(' + ','.join(EXPORTS) + ')'
    declared = re.findall(r'^import (.*)$', text, re.M)
    type_names = {1: 'u64', 6: 'readbuf', 7: 'mutbuf'}
    effect_names = {10: 'read,trap', 14: 'read,write,trap', 30: 'privilege,read,write,trap'}
    expected = [name + '(' + ','.join(type_names[t] for t in params) + ') -> (u64) effects(' + effect_names[effects] + ')'
                for name, (params, _, effects, _) in IMPORTS.items()]
    assert declared == expected
    bodies = functions(text)
    helpers = functions(HELPER_SOURCE.read_text())
    assert set(bodies) == {*EXPORTS, 'read_request_u64', 'lc_write_u64'}
    assert all(bodies[name] == helpers[name] for name in ('read_request_u64', 'lc_write_u64'))
    for name, direction in zip(EXPORTS, (1, 0)):
        body = bodies[name]
        assert body.splitlines()[0] == ('fn ' + name + '(request:mutbuf,stage:mutbuf,state:mutbuf) -> (u64) '
                                       'effects(privilege,read,write,trap) entry(start)')
        assert body.count('  direction:u64 = const() {"value":' + str(direction) + '}\n') == 1
        assert body.count('  copied:u64 = call(user,prefix,direction) {"function":"native_usercopy"}\n') == 1
        assert body.index('  _ = loan.end(prefix)\n') < body.index('block publish(')
        assert body.index('compare.le(copied,locate_admitted)') < body.index('block publish(')
        assert body.count('  prefix:mutbuf = borrow.mut_range(locate_stage,prefix_start,prefix_count)\n') == 1
    return dict(source_sha256=sha(raw), helper_source_sha256=sha(HELPER_SOURCE.read_bytes()),
                unchanged_helpers=['read_request_u64', 'lc_write_u64'], exports=list(EXPORTS),
                imports=list(IMPORTS), root_bytes=[136, 4096, 9024], direction_values=[1, 0],
                public_result_bits=64, privilege_transitive=True, query_mode_not_called=True,
                prefix_loan_ends_before_parent_stage_commit=True,
                raw_errors_return_before_prefix_publication=True,
                resident_disjoint_exclusive_roots_required=True,
                fixed_window_physical_nonalias_required=True)


def inspect_object(raw):
    parsed = elf(raw)
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    sections = parsed['sections']
    assert set(sections) == {'', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack', '.rela.text', SECTION}
    assert '.hia.abi' not in sections
    text = sections['.text']['data']
    metadata = sections[SECTION]
    assert metadata['type'] == 1 and metadata['flags'] == 0 and metadata['alignment'] == 8
    data = metadata['data']
    assert data[:8] == MAGIC and struct.unpack_from('<3Q', data, 8) == (1, 7, 320)
    assert len(data) == 32 + 7 * 320
    records = []
    for index in range(7):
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
            assert kind == 1 and name in IMPORTS
            assert (params, result, effects, calls) == IMPORTS[name]
            assert symbol['section'] == symbol['value'] == symbol['size'] == 0
        records.append(dict(name=name, kind=kind, parameters=params, result=result, effects=effects,
                            calls=calls, contract=contract, symbol=symbol_index, register_words=words))
    assert {row['name'] for row in records} == {*EXPORTS, *IMPORTS}
    assert len(parsed['records']) == 9
    assert {name for name, row in parsed['symbols'].items() if row['info'] == 18} == {*EXPORTS, *IMPORTS}
    relocations = []
    rel = sections['.rela.text']
    assert rel['type'] == 4 and rel['size'] == 6 * 24 and rel['stride'] == 24
    for at in range(0, rel['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', rel['data'], at)
        assert 1 <= offset and offset + 4 <= len(text)
        assert info & 0xffffffff == 4 and addend == -4
        assert text[offset - 1] == 0xe8 and text[offset:offset + 4] == bytes(4)
        symbol = parsed['records'][info >> 32]
        assert symbol['name'] in IMPORTS and symbol['section'] == 0
        relocations.append(dict(offset=offset, target=symbol['name'], addend=addend))
    assert len({row['offset'] for row in relocations}) == 6
    assert all(sum(row['target'] == name for row in relocations) == spec[3] for name, spec in IMPORTS.items())
    return dict(object_sha256=sha(raw), text_sha256=sha(text), text_bytes=len(text),
                metadata_section=SECTION, metadata_magic=MAGIC.decode(), contract=CONTRACT,
                records=records, relocations=relocations, ordinary_abi_present=False,
                rawcopy_import_requires_privilege=True)


def bind_provider_signatures(coordinator, ordinary_records):
    """Only the four named nonprivileged edges cross into contract-one code."""
    exports = {record['name']: record for record in ordinary_records if record['kind'] == 2}
    result = []
    for row in coordinator['records']:
        if row['kind'] != 1 or row['name'] == 'native_usercopy':
            continue
        target = exports[row['name']]
        assert target['contract'] == 1 and not target['effects'] & 16
        for field in ('parameters', 'result', 'effects', 'register_words'):
            assert row[field] == target[field], (row['name'], field)
        result.append(dict(name=row['name'], caller_contract=2, target_contract=1,
                           parameters=row['parameters'], result=row['result'], effects=row['effects']))
    assert len(result) == 4
    return result


def linked_binding(raw, linked):
    contract = inspect_object(raw)
    original, final = elf(raw), elf(Path(linked).read_bytes())
    assert final['sections'][SECTION]['data'] == original['sections'][SECTION]['data']
    bases = {final['symbols'][name]['value'] - original['symbols'][name]['value'] for name in EXPORTS}
    assert len(bases) == 1
    base = bases.pop()
    expected = bytearray(original['sections']['.text']['data'])
    calls = []
    for row in contract['relocations']:
        target = final['symbols'][row['target']]['value']
        displacement = target - 4 - (base + row['offset'])
        assert -(1 << 31) <= displacement < 1 << 31
        struct.pack_into('<i', expected, row['offset'], displacement)
        calls.append(dict(**row, address=base + row['offset'] - 1,
                          target_address=target, displacement=displacement))
    text = final['sections']['.text']
    start = base - text['address']
    assert start >= 0 and text['data'][start:start + len(expected)] == expected
    return dict(base=base, object_sha256=sha(raw), linked_text_sha256=sha(bytes(expected)),
                bytes=len(expected), calls=calls, only_declared_calls_relocated=True,
                original_privilege_metadata_preserved=True)

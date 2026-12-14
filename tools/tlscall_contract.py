#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict structural observer for TLS-call contract 9, separate from native gates.

This observer never promotes privileged records into ordinary .hia.abi and
does not establish physical ownership or a general mixed-profile linker gate.
Expected records must be supplied independently of the inspected native object.
Matching a terminal declaration here is not a provider-object or physical-view
proof. The mixed graph must separately bind each original provider's complete
object, its own metadata contract and every relocated call target.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS-call contract binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from hia_link_scalar_support import elf

PROFILE = 'hepta.hia.program.tlscall.v1'
SECTION, MAGIC, CONTRACT = '.hia.tcabi', b'HIATLC01', 9
TERMINALS = {
    'native_x86_tls_snapshot': ([7], 1, 28),
    'native_x86_tls_set_commit': ([6, 7, 3, 1], 1, 62),
    'native_disk_init_usercopy': ([6, 6, 7], 1, 30),
}
SCALARS = (1, 2, 3, 4, 5, 10, 11, 12, 13, 14, 15)

sha = lambda value: hashlib.sha256(value).hexdigest()


def inspect_object(raw, *, imports, exports):
    """Compare every metadata/symbol/relocation field with authored signatures.

    Each signature is (parameter_types, result_type, effects, call_sites).
    Export call_sites must be zero; import counts bind actual relocations.
    """
    expected = {**imports, **exports}
    assert expected and not set(imports) & set(exports)
    parsed = elf(raw)
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    sections = parsed['sections']
    assert set(sections) == {'', '.text', '.symtab', '.strtab', '.shstrtab',
                             '.note.GNU-stack', '.rela.text', SECTION}
    text = sections['.text']['data']
    metadata = sections[SECTION]
    assert (metadata['type'], metadata['flags'], metadata['alignment']) == (1, 0, 8)
    data = metadata['data']
    assert data[:8] == MAGIC
    assert struct.unpack_from('<3Q', data, 8) == (1, len(expected), 320)
    assert len(data) == 32 + len(expected) * 320
    assert len(parsed['records']) == len(expected) + 2
    records = []
    for index in range(len(expected)):
        at = 32 + index * 320
        kind, length, arity, result, effects = struct.unpack_from('<5Q', data, at)
        assert 0 < length <= 128 and arity <= 6
        slots = struct.unpack_from('<16Q', data, at + 40)
        assert not any(slots[arity:])
        name_bytes = data[at + 168:at + 296]
        assert not any(name_bytes[length:])
        name = name_bytes[:length].decode()
        assert name in expected and all(row['name'] != name for row in records)
        symbol_index, calls, contract = struct.unpack_from('<3Q', data, at + 296)
        assert contract == CONTRACT and symbol_index < len(parsed['records'])
        symbol = parsed['records'][symbol_index]
        assert (symbol['name'], symbol['info'], symbol['other']) == (name, 18, 0)
        params = list(slots[:arity])
        assert all(t in (1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15) for t in params)
        register_words = sum(2 if t in (6, 7) else 1 for t in params)
        assert register_words <= 6
        assert (params, result, effects, calls) == expected[name]
        assert result in (0, *SCALARS)
        assert effects & ~62 == 0
        if name in exports:
            assert kind == 2 and calls == 0
            assert symbol['section'] == 1 and 0 <= symbol['value'] < symbol['value'] + symbol['size'] <= len(text)
        else:
            assert kind == 1 and symbol['section'] == symbol['value'] == symbol['size'] == 0
            if name in TERMINALS:
                assert (params, result, effects) == TERMINALS[name]
            else:
                assert effects & 48 == 0
        records.append(dict(name=name, kind=kind, parameters=params, result=result,
                            effects=effects, calls=calls, contract=contract,
                            symbol=symbol_index, register_words=register_words))
    assert {row['name'] for row in records} == set(expected)
    assert {name for name, row in parsed['symbols'].items() if row['info'] == 18} == set(expected)
    rel = sections['.rela.text']
    total = sum(spec[3] for spec in imports.values())
    assert rel['type'] == 4 and rel['size'] == total * 24 and rel['stride'] == 24
    relocations = []
    for at in range(0, rel['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', rel['data'], at)
        assert 1 <= offset and offset + 4 <= len(text)
        assert info & 0xffffffff == 4 and addend == -4
        assert text[offset - 1] == 0xe8 and text[offset:offset + 4] == bytes(4)
        symbol = parsed['records'][info >> 32]
        assert symbol['name'] in imports and symbol['section'] == 0
        relocations.append(dict(offset=offset, target=symbol['name'], addend=addend))
    assert len({row['offset'] for row in relocations}) == total
    assert all(sum(row['target'] == name for row in relocations) == spec[3] for name, spec in imports.items())
    return dict(object_sha256=sha(raw), text_sha256=sha(text), text_bytes=len(text),
                metadata_section=SECTION, metadata_magic=MAGIC.decode(), contract=CONTRACT,
                records=records, relocations=relocations,
                exact_privileged_imports_only=True, ordinary_abi_present=False,
                native_prelink_gate=False, physical_ownership_proved=False)


def bind_ordinary_providers(caller, ordinary_records):
    """Bind only nonprivileged, nonatomic imports to contract-one providers."""
    exports = {row['name']: row for row in ordinary_records if row['kind'] == 2}
    bindings = []
    for row in caller['records']:
        if row['kind'] != 1 or row['name'] in TERMINALS:
            continue
        target = exports[row['name']]
        assert target['contract'] == 1 and target['effects'] & 48 == 0
        for field in ('parameters', 'result', 'effects', 'register_words'):
            assert row[field] == target[field], (row['name'], field)
        bindings.append(dict(name=row['name'], caller_contract=CONTRACT, provider_contract=1,
                             parameters=row['parameters'], result=row['result'], effects=row['effects']))
    return bindings


def linked_binding(raw, linked, *, imports, exports):
    contract = inspect_object(raw, imports=imports, exports=exports)
    original, final = elf(raw), elf(Path(linked).read_bytes())
    assert final['sections'][SECTION]['data'] == original['sections'][SECTION]['data']
    bases = {final['symbols'][name]['value'] - original['symbols'][name]['value'] for name in exports}
    assert len(bases) == 1
    base = bases.pop()
    expected = bytearray(original['sections']['.text']['data'])
    for row in contract['relocations']:
        target = final['symbols'][row['target']]['value']
        displacement = target - 4 - (base + row['offset'])
        assert -(1 << 31) <= displacement < 1 << 31
        struct.pack_into('<i', expected, row['offset'], displacement)
    section = final['sections']['.text']
    start = base - section['address']
    assert start >= 0 and section['data'][start:start + len(expected)] == expected
    return dict(base=base, object_sha256=sha(raw), bytes=len(expected),
                linked_text_sha256=sha(bytes(expected)), only_declared_calls_relocated=True,
                original_privilege_metadata_preserved=True)

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the runtime99 timer caller and its existing original timer provider.

This is a contract-ten structural observer, not a native prelink gate.
The owning runtime must authenticate the original 98-object prefix and the
published coordinator/producer before supplying this exact 99-object inventory.
Final images are already parsed by the runtime's ELF64/ELF32 image reader.
No native object or image is loaded or executed.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime timercall binding requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import timercall_contract as contract

SCHEMA = 'heptakernel.disk-init-timercall-runtime-inputs.v1'
PROOF_SCHEMA = 'heptakernel.disk-init-timercall-runtime-binding.v1'
EXPORT = 'native_disk_init_timer_activate'
TIMER = 'native_disk_init_timer_start'
BASE_OBJECTS, OBJECTS, CALLER_INDEX = 98, 99, 98
SECTION, MAGIC, CONTRACT = '.hia.tabi', b'HIATMW01', 10
METADATA_BYTES = 672
IMPORTS = {TIMER: ([1, 1, 1], 1, 30, 1)}
EXPORTS = {EXPORT: ([7, 1, 1, 1], 1, 30, 0)}
NATIVE_FIELDS = ('path', 'object_sha256', 'text_base', 'text_bytes',
                 'original_text_sha256', 'loaded_text_sha256',
                 'exports', 'relocations')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def source_paths():
    """Repository inputs used by this observer, without importing a runtime."""
    return {Path(__file__).resolve(), ROOT / 'tools/timercall_contract.py',
            ROOT / 'tests/hia_link_scalar_support.py'}


def _fingerprint(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def _signature_rows(rows):
    return {name: [list(parameters), result, effects, calls]
            for name, (parameters, result, effects, calls) in rows.items()}


def _identity(row):
    assert isinstance(row, dict)
    path, digest = row['path'], row['object_sha256']
    assert isinstance(path, str) and isinstance(digest, str)
    path = str(Path(path).resolve())
    assert re.fullmatch(r'[0-9a-f]{64}', digest)
    return path, digest


def make_inputs(object_paths, object_sha256, caller, provider):
    """Normalize report rows; the caller is object 98, the provider is older.

    Caller/provider report rows may contain extra report fields. The returned
    inventory has only independently authored, canonical specifications.
    """
    assert isinstance(object_paths, (list, tuple))
    assert isinstance(object_sha256, (list, tuple))
    paths, hashes = list(object_paths), list(object_sha256)
    assert len(paths) == len(hashes) == len(set(paths)) == OBJECTS
    assert all(isinstance(path, str) and path == str(Path(path).resolve())
               for path in paths)
    assert all(isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest)
               for digest in hashes)
    caller_path, caller_hash = _identity(caller)
    provider_path, provider_hash = _identity(provider)
    assert paths[CALLER_INDEX] == caller_path
    assert hashes[CALLER_INDEX] == caller_hash
    assert caller_hash not in hashes[:BASE_OBJECTS]
    provider_index = paths.index(provider_path)
    assert 0 <= provider_index < BASE_OBJECTS
    assert hashes[provider_index] == provider_hash
    assert provider_path != caller_path
    return dict(schema=SCHEMA, base_native_object_count=BASE_OBJECTS,
        new_native_object_count=1, object_paths=paths, object_sha256=hashes,
        caller=dict(path=caller_path, object_sha256=caller_hash,
                    object_index=CALLER_INDEX,
                    imports=_signature_rows(IMPORTS),
                    exports=_signature_rows(EXPORTS)),
        provider=dict(path=provider_path, object_sha256=provider_hash,
                      object_index=provider_index, export=TIMER,
                      parameters=[1, 1, 1], result=1, effects=30,
                      profile='hepta.hia.program.kernel-tlb.v1'))


def validate_inputs(inputs):
    assert isinstance(inputs, dict)
    assert set(inputs) == {'schema', 'base_native_object_count',
        'new_native_object_count', 'object_paths', 'object_sha256',
        'caller', 'provider'}
    assert inputs['schema'] == SCHEMA
    expected = make_inputs(inputs['object_paths'], inputs['object_sha256'],
                           inputs['caller'], inputs['provider'])
    assert inputs == expected
    return inputs


def _object(raw):
    assert isinstance(raw, bytes) and len(raw) >= 64
    assert raw[:7] == b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    return contract.elf(raw)


def _text(parsed):
    text = parsed['sections']['.text']
    assert (text['type'], text['flags']) == (1, 6)
    assert isinstance(text['data'], bytes)
    assert len(text['data']) == text['size'] > 0
    return text


def _symbol(parsed, name):
    records = [row for row in parsed['records'] if row['name'] == name]
    assert len(records) == 1
    row = records[0]
    assert row == parsed['symbols'][name]
    assert (row['info'], row['other']) == (18, 0)
    text = _text(parsed)
    assert row['section'] == text['index']
    assert 0 <= row['value'] < row['value'] + row['size'] <= text['size']
    return row


def _provider_shape(parsed):
    """The unchanged renamed kernel provider is closed and has no ABI section."""
    sections = parsed['sections']
    required = {'', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack'}
    assert required <= set(sections) <= required | {'.rela.text'}
    assert not any(row['size'] and row['flags'] & 2 and name != '.text'
                   for name, row in sections.items())
    if '.rela.text' in sections:
        row = sections['.rela.text']
        assert (row['type'], row['flags'], row['address'], row['size'],
                row['alignment'], row['stride']) == (4, 0, 0, 0, 8, 24)
        assert row['data'] == b''
        assert row['link'] == sections['.symtab']['index']
        assert row['info'] == sections['.text']['index']
    assert all(row['size'] == 0 and row['data'] == b''
               for row in sections.values() if row['type'] in (4, 9))
    public = [row for row in parsed['records'] if row['info'] >> 4 in (1, 2)]
    assert len(public) == 1 and public[0]['name'] == TIMER
    return _symbol(parsed, TIMER)


def _symbol_record(row):
    return {field: row[field] for field in
            ('name', 'info', 'other', 'section', 'value', 'size')}


def _linked_symbol(parsed, final, name):
    before = _symbol(parsed, name)
    after = final['symbols'][name]
    assert (after['info'], after['other'], after['size']) == (
        before['info'], before['other'], before['size'])
    text = _text(final)
    assert after['section'] == text['index']
    assert text['address'] <= after['value']
    assert after['value'] + after['size'] <= text['address'] + text['size']
    address = after['value'] - before['value']
    assert address >= text['address']
    assert address + _text(parsed)['size'] <= text['address'] + text['size']
    return before, after, address


def _section_bytes(final, address, length):
    text = _text(final)
    offset = address - text['address']
    assert length > 0 and 0 <= offset and offset + length <= text['size']
    return text['data'][offset:offset + length]


def _native_row(spec, parsed, final, name, relocated):
    before, after, address = _linked_symbol(parsed, final, name)
    original = _text(parsed)['data']
    assert len(relocated) == len(original)
    assert _section_bytes(final, address, len(relocated)) == relocated
    # The exact per-image numeric section index was checked above. Record its
    # section name so the complete proof is equal across ELF64/ELF32 containers.
    final_symbol = dict(name=name, **{field: after[field] for field in
                        ('info', 'other', 'value', 'size')}, section='.text')
    return dict(path=spec['path'], object_sha256=spec['object_sha256'],
        text_base=address, text_bytes=len(original),
        original_text_sha256=sha(original), loaded_text_sha256=sha(relocated),
        exports={name: after['value']}, relocations=[],
        original_symbol=_symbol_record(before), final_symbol=final_symbol,
        final_symbol_section_index_checked=True,
        original_text_section_index=parsed['sections']['.text']['index'])


def bind_image(inputs, final):
    """Bind all inventory identities and the sole timer metadata contributor.

    'final' is the runtime image_elf representation, for either ELF64 or the
    ELF32 Multiboot container. The ELF64-only contract.linked_binding is not used.
    """
    validate_inputs(inputs)
    assert (contract.SECTION, contract.MAGIC, contract.CONTRACT) == (
        SECTION, MAGIC, CONTRACT)
    assert contract.TERMINALS == {TIMER: ([1, 1, 1], 1, 30)}
    assert isinstance(final, dict) and type(final['bits']) is int
    assert final['bits'] in (64, 32)
    _text(final)
    before_fingerprint = _fingerprint(inputs)
    caller_spec, provider_spec = inputs['caller'], inputs['provider']
    contributors, definitions = [], {EXPORT: [], TIMER: []}
    selected = {}
    for index, (path, digest) in enumerate(zip(
            inputs['object_paths'], inputs['object_sha256'], strict=True)):
        raw = Path(path).read_bytes()
        assert sha(raw) == digest, ('runtime object identity', index, path)
        parsed = _object(raw)
        if SECTION in parsed['sections']:
            contributors.append(index)
            assert index == CALLER_INDEX, 'unaccounted runtime timercall metadata contributor'
        for row in parsed['records']:
            if row['name'] in definitions and row['info'] >> 4 in (1, 2) and row['section']:
                definitions[row['name']].append(index)
        if index in (CALLER_INDEX, provider_spec['object_index']):
            selected[index] = (raw, parsed)
    assert contributors == [CALLER_INDEX]
    assert definitions == {EXPORT: [CALLER_INDEX], TIMER: [provider_spec['object_index']]}
    caller_raw, caller_object = selected[CALLER_INDEX]
    provider_raw, provider_object = selected[provider_spec['object_index']]
    observed = contract.inspect_object(caller_raw, imports=IMPORTS, exports=EXPORTS)
    assert len(observed['records']) == 2 and len(observed['relocations']) == 1
    assert observed['object_sha256'] == caller_spec['object_sha256']
    metadata = caller_object['sections'][SECTION]
    assert (metadata['type'], metadata['flags'], metadata['alignment']) == (1, 0, 8)
    assert len(metadata['data']) == metadata['size'] == METADATA_BYTES
    assert metadata['data'][:8] == MAGIC
    assert struct.unpack_from('<3Q', metadata['data'], 8) == (1, 2, 320)
    loaded = final['sections'][SECTION]
    assert (loaded['type'], loaded['flags'], loaded['alignment']) == (1, 0, 8)
    assert len(loaded['data']) == loaded['size'] == METADATA_BYTES
    assert loaded['data'] == metadata['data']

    _provider_shape(provider_object)
    provider_text = _text(provider_object)['data']
    provider = _native_row(provider_spec, provider_object, final, TIMER, provider_text)
    assert sha(provider_raw) == provider['object_sha256']
    provider.update(object_index=provider_spec['object_index'],
        provider_profile='hepta.hia.program.kernel-tlb.v1',
        complete_original_text_preserved=True, external_call_sites=0)
    _, _, caller_base = _linked_symbol(caller_object, final, EXPORT)
    relocation = observed['relocations'][0]
    offset, target, addend = relocation['offset'], relocation['target'], relocation['addend']
    assert target == TIMER and addend == -4
    destination = provider['exports'][TIMER]
    assert destination == final['symbols'][TIMER]['value']
    wanted = bytearray(_text(caller_object)['data'])
    assert 1 <= offset and offset + 4 <= len(wanted)
    assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
    displacement = destination + addend - caller_base - offset
    assert -(1 << 31) <= displacement < (1 << 31)
    struct.pack_into('<i', wanted, offset, displacement)
    caller = _native_row(caller_spec, caller_object, final, EXPORT, bytes(wanted))
    caller['relocations'] = [dict(offset=offset, target=TIMER, address=destination,
                                  displacement=displacement)]
    caller.update(object_index=CALLER_INDEX, metadata_section=SECTION,
        metadata_offset=0, metadata_bytes=METADATA_BYTES,
        metadata_sha256=sha(metadata['data']), metadata_magic=MAGIC.decode(),
        contract=CONTRACT, abi_records=observed['records'],
        complete_original_text_bound=True, only_declared_call_relocated=True)
    spans = sorted((row['text_base'], row['text_base'] + row['text_bytes'])
                   for row in (caller, provider))
    assert spans[0][1] <= spans[1][0]
    for index, (path, digest) in enumerate(zip(
            inputs['object_paths'], inputs['object_sha256'], strict=True)):
        assert sha(Path(path).read_bytes()) == digest, ('runtime object reread', index, path)
    assert _fingerprint(inputs) == before_fingerprint

    block = dict(object_index=CALLER_INDEX, path=caller_spec['path'],
        object_sha256=caller_spec['object_sha256'], offset=0, end=METADATA_BYTES,
        bytes=METADATA_BYTES, sha256=sha(metadata['data']), magic=MAGIC.decode(),
        version=1, records=2, record_bytes=320, contract=CONTRACT,
        exports=[EXPORT], imports=[TIMER], external_call_sites=1)
    return dict(schema=PROOF_SCHEMA, input_sha256=before_fingerprint,
        validated_image_bits=final['bits'], object_inventory_count=OBJECTS,
        base_native_object_count=BASE_OBJECTS, new_native_object_count=1,
        metadata_section=SECTION, metadata_magic=MAGIC.decode(), contract=CONTRACT,
        metadata_bytes=METADATA_BYTES, metadata_sha256=sha(metadata['data']),
        metadata_blocks=[block], metadata_records=2, external_call_sites=1,
        contributing_objects=1, callers=[caller], providers=[provider],
        provider_object_index=provider_spec['object_index'],
        exact_input_inventory_order_bound=True,
        sole_metadata_contributor_bound=True, complete_metadata_section_bound=True,
        no_unaccounted_metadata_bytes=True, original_metadata_header_preserved=True,
        complete_caller_text_bound=True, only_declared_call_relocated=True,
        complete_existing_provider_text_bound=True,
        provider_export_unique_in_original_prefix=True,
        caller_provider_text_spans_disjoint=True, every_original_object_reread=True,
        independently_authored_signatures=True, ordinary_abi_not_substituted=True,
        predecessor_source_and_prefix_authentication_required=True,
        existing_metadata_gates_required=True, existing_metadata_gates_modified=False,
        ordinary_graphs_added=0,
        mixed_profile_native_prelink_gate_claimed=False,
        runtime_qualified=False, subject_calls=0, guest_executions=0,
        privileged_host_executions=0, full_linux_acceptance='HOLD')


def _standard_binding(binding, key, export):
    assert binding['schema'] == PROOF_SCHEMA
    rows = binding[key]
    assert len(rows) == 1 and set(rows[0]['exports']) == {export}
    return {name: rows[0][name] for name in NATIVE_FIELDS}


def caller_binding(binding):
    """Return the standard native row that the runtime may append."""
    return _standard_binding(binding, 'callers', EXPORT)


def provider_binding(binding):
    """Return the standard native row to compare with the original prefix."""
    return _standard_binding(binding, 'providers', TIMER)

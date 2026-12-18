#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind ordered runtime bootcall metadata without changing the released compiler.

Each contributing object keeps its original contract-six header and records.
The runtime owner authenticates the complete object inventory and supplies
independently authored signatures. This is not a mixed native prelink gate.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime bootcall aggregate binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootcall_contract as contract

SCHEMA = 'heptakernel.disk-init-bootcall-runtime-inputs.v1'
PROOF_SCHEMA = 'heptakernel.disk-init-bootcall-runtime-aggregate.v1'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def source_paths():
    return {Path(__file__).resolve()}


def _signatures(signatures):
    result = {}
    assert isinstance(signatures, dict)
    for name, signature in signatures.items():
        assert isinstance(name, str) and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name)
        assert isinstance(signature, (list, tuple)) and len(signature) == 4
        parameters, returned, effects, calls = signature
        assert isinstance(parameters, (list, tuple))
        assert all(type(value) is int for value in (*parameters, returned, effects, calls))
        assert calls >= 0 and 0 <= effects <= 30
        result[name] = [list(parameters), returned, effects, calls]
    return result


def caller_spec(row, *, imports, exports):
    path = str(Path(row['path']).resolve())
    digest = row['object_sha256']
    assert re.fullmatch(r'[0-9a-f]{64}', digest)
    imports, exports = _signatures(imports), _signatures(exports)
    assert exports and not set(imports) & set(exports)
    assert all(signature[3] == 0 for signature in exports.values())
    return dict(path=path, object_sha256=digest, imports=imports, exports=exports)


def make_inputs(object_paths, object_sha256, callers):
    """Create an exact serializable inventory; callers must follow link order."""
    paths, hashes = list(object_paths), list(object_sha256)
    assert paths and len(paths) == len(hashes) == len(set(paths))
    assert all(isinstance(path, str) and path == str(Path(path).resolve()) for path in paths)
    assert all(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) for value in hashes)
    normalized, positions = [], []
    for row in callers:
        assert set(row) == {'path', 'object_sha256', 'imports', 'exports'}
        spec = caller_spec(row, imports=row['imports'], exports=row['exports'])
        assert row == spec
        position = paths.index(spec['path'])
        assert hashes[position] == spec['object_sha256']
        normalized.append(spec)
        positions.append(position)
    assert normalized and positions == sorted(set(positions))
    return dict(schema=SCHEMA, object_paths=paths, object_sha256=hashes, callers=normalized)


def validate_inputs(inputs):
    assert set(inputs) == {'schema', 'object_paths', 'object_sha256', 'callers'}
    assert inputs['schema'] == SCHEMA
    assert inputs == make_inputs(inputs['object_paths'], inputs['object_sha256'], inputs['callers'])
    return inputs


def require_extension(original, supplied):
    """A newer owner cannot move, replace or reinterpret any predecessor input."""
    validate_inputs(original)
    validate_inputs(supplied)
    count, callers = len(original['object_paths']), len(original['callers'])
    assert len(supplied['object_paths']) >= count
    assert supplied['object_paths'][:count] == original['object_paths']
    assert supplied['object_sha256'][:count] == original['object_sha256']
    assert supplied['callers'][:callers] == original['callers']
    assert all(supplied['object_paths'].index(row['path']) >= count
               for row in supplied['callers'][callers:])
    return supplied


def _section_bytes(final, address, length):
    section = final['sections']['.text']
    at = address - section['address']
    assert length > 0 and at >= 0 and at + length <= section['size']
    assert len(section['data']) == section['size']
    return section['data'][at:at + length]


def _text_binding(raw, parsed, observed, spec, final, metadata_offset):
    section = parsed['sections']['.text']
    exports = {name: row for name, row in parsed['symbols'].items()
               if row['info'] == 18 and row['section'] == section['index']}
    assert set(exports) == set(spec['exports'])
    bases = set()
    for name, row in exports.items():
        after = final['symbols'][name]
        assert (after['info'], after['other'], after['size']) == (row['info'], row['other'], row['size'])
        assert after['section'] == final['sections']['.text']['index']
        bases.add(after['value'] - row['value'])
    assert len(bases) == 1
    address = bases.pop()
    wanted, calls = bytearray(section['data']), []
    for relocation in observed['relocations']:
        at, target, addend = relocation['offset'], relocation['target'], relocation['addend']
        assert target in spec['imports'] and addend == -4
        after = final['symbols'][target]
        assert after['info'] == 18 and after['other'] == 0
        assert after['section'] == final['sections']['.text']['index']
        destination = after['value']
        assert final['sections']['.text']['address'] <= destination < final['sections']['.text']['address'] + final['sections']['.text']['size']
        displacement = destination + addend - address - at
        assert -(1 << 31) <= displacement < (1 << 31)
        assert 1 <= at and at + 4 <= len(wanted)
        assert wanted[at - 1] == 0xe8 and wanted[at:at + 4] == bytes(4)
        struct.pack_into('<i', wanted, at, displacement)
        calls.append(dict(offset=at, target=target, address=destination, displacement=displacement))
    assert _section_bytes(final, address, len(wanted)) == wanted
    metadata = parsed['sections'][contract.SECTION]
    return dict(path=spec['path'], object_sha256=sha(raw), text_base=address, text_bytes=len(wanted),
        original_text_sha256=sha(section['data']), loaded_text_sha256=sha(wanted),
        exports={name: final['symbols'][name]['value'] for name in exports}, relocations=calls,
        metadata_section=contract.SECTION, metadata_offset=metadata_offset, metadata_bytes=metadata['size'],
        metadata_sha256=sha(metadata['data']), metadata_magic=contract.MAGIC.decode(),
        contract=contract.CONTRACT, abi_records=observed['records'])


def bind_image(inputs, final):
    """Read every original object and bind the full ordered section and callers."""
    validate_inputs(inputs)
    before = sha(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode())
    specs = {row['path']: row for row in inputs['callers']}
    chunks, blocks, callers, contributors = [], [], [], []
    offset, exports = 0, set()
    for index, (path, digest) in enumerate(zip(inputs['object_paths'], inputs['object_sha256'], strict=True)):
        raw = Path(path).read_bytes()
        assert sha(raw) == digest
        parsed = contract.elf(raw)
        if contract.SECTION not in parsed['sections']:
            assert path not in specs
            continue
        assert path in specs, 'unaccounted runtime bootcall metadata contributor'
        spec = specs[path]
        observed = contract.inspect_object(raw,
            imports={name: tuple(value) for name, value in spec['imports'].items()},
            exports={name: tuple(value) for name, value in spec['exports'].items()})
        assert not exports & set(spec['exports'])
        exports.update(spec['exports'])
        metadata = parsed['sections'][contract.SECTION]
        assert len(metadata['data']) == metadata['size'] and metadata['size'] % 8 == offset % 8 == 0
        assert metadata['size'] == 32 + 320 * len(observed['records'])
        chunks.append(metadata['data'])
        blocks.append(dict(object_index=index, path=path, object_sha256=digest,
            offset=offset, end=offset + metadata['size'], bytes=metadata['size'],
            sha256=sha(metadata['data']), magic=contract.MAGIC.decode(), version=1,
            records=len(observed['records']), record_bytes=320, contract=contract.CONTRACT,
            exports=list(spec['exports']), imports=list(spec['imports']),
            external_call_sites=len(observed['relocations'])))
        callers.append(_text_binding(raw, parsed, observed, spec, final, offset))
        contributors.append(path)
        offset += metadata['size']
    assert contributors == [row['path'] for row in inputs['callers']]
    expected = b''.join(chunks)
    loaded = final['sections'][contract.SECTION]
    assert (loaded['type'], loaded['flags'], loaded['alignment']) == (1, 0, 8)
    assert len(loaded['data']) == loaded['size'] == len(expected) == offset
    assert loaded['data'] == expected
    assert blocks[0]['offset'] == 0 and blocks[-1]['end'] == loaded['size']
    assert all(left['end'] == right['offset'] for left, right in zip(blocks, blocks[1:]))
    spans = sorted((row['text_base'], row['text_base'] + row['text_bytes']) for row in callers)
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    for path, digest in zip(inputs['object_paths'], inputs['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    assert sha(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode()) == before
    return dict(schema=PROOF_SCHEMA, input_sha256=before, metadata_section=contract.SECTION,
        metadata_magic=contract.MAGIC.decode(), contract=contract.CONTRACT, metadata_bytes=len(expected),
        metadata_sha256=sha(expected), metadata_blocks=blocks, callers=callers,
        object_inventory_count=len(inputs['object_paths']), contributing_objects=len(callers),
        metadata_records=sum(row['records'] for row in blocks),
        external_call_sites=sum(len(row['relocations']) for row in callers),
        exact_input_inventory_order_bound=True, metadata_contributor_link_order_bound=True,
        complete_metadata_section_bound=True,
        all_metadata_ranges_contiguous=True, no_unaccounted_metadata_bytes=True,
        complete_caller_texts_bound=True, only_declared_calls_relocated=True,
        original_metadata_headers_preserved=True, every_original_object_reread=True,
        ordinary_abi_not_substituted=True, mixed_profile_native_prelink_gate_claimed=False,
        runtime_qualified=False, guest_executions=0, privileged_host_executions=0)


def caller_binding(binding, export):
    rows = [row for row in binding['callers'] if export in row['exports']]
    assert len(rows) == 1
    return rows[0]

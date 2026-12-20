#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind contract-ten metadata, full caller text and the original timer provider.

ELF32 is the loader view of the same x86-64 code. Neither view is executed.
This is an exact structural binding, not an ordinary or mixed-profile gate.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-call runtime binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import timercall_contract as contract
from hia_link_scalar_support import elf as object_elf

EXPORT = 'native_disk_init_timer_activate'
TIMER = 'native_disk_init_timer_start'
IMPORTS = {TIMER: ([1, 1, 1], 1, 30, 1)}
EXPORTS = {EXPORT: ([7, 1, 1, 1], 1, 30, 0)}
SCHEMA = 'heptakernel.disk-init-timercall-runtime-metadata.v1'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def source_paths():
    return {Path(__file__).resolve(), Path(contract.__file__).resolve()}


def _text(final, address, amount):
    section = final['sections']['.text']
    offset = address - section['address']
    assert amount > 0 and 0 <= offset and offset + amount <= section['size']
    assert len(section['data']) == section['size']
    return section['data'][offset:offset + amount]


def _symbol(final, original, name):
    symbol = final['symbols'][name]
    assert (symbol['info'], symbol['other'], symbol['size']) == (
        original['info'], original['other'], original['size'])
    assert symbol['info'] == 18 and symbol['other'] == 0
    assert symbol['section'] == final['sections']['.text']['index']
    return symbol['value'] - original['value']


def bind_image(paths, digests, caller, provider, final):
    """Authenticate the sole contributor and all 672 original metadata bytes."""
    assert final['bits'] in (64, 32)
    paths, digests = list(paths), list(digests)
    assert paths and len(paths) == len(digests) == len(set(paths))
    assert all(isinstance(path, str) and str(Path(path).resolve()) == path for path in paths)
    assert all(re.fullmatch(r'[0-9a-f]{64}', digest) for digest in digests)
    assert caller['path'] != provider['path']
    for row in (caller, provider):
        assert paths.count(row['path']) == 1
        assert digests[paths.index(row['path'])] == row['object_sha256']
    contributors = []
    for index, (path, digest) in enumerate(zip(paths, digests, strict=True)):
        raw = Path(path).read_bytes()
        assert sha(raw) == digest
        parsed = object_elf(raw)
        if contract.SECTION in parsed['sections']:
            assert path == caller['path'], 'unaccounted timer-call metadata contributor'
            contributors.append(index)
    assert contributors == [paths.index(caller['path'])]
    raw = Path(caller['path']).read_bytes()
    observed = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    original = object_elf(raw)
    metadata = original['sections'][contract.SECTION]
    loaded = final['sections'][contract.SECTION]
    assert (loaded['type'], loaded['flags'], loaded['alignment']) == (1, 0, 8)
    assert loaded['size'] == len(loaded['data']) == metadata['size'] == len(metadata['data']) == 672
    assert loaded['data'] == metadata['data']
    assert len(observed['records']) == 2 and len(observed['relocations']) == 1
    address = _symbol(final, original['symbols'][EXPORT], EXPORT)
    wanted, calls = bytearray(original['sections']['.text']['data']), []
    for row in observed['relocations']:
        at = row['offset']
        target = final['symbols'][row['target']]
        assert target['info'] == 18 and target['other'] == 0
        assert target['section'] == final['sections']['.text']['index']
        displacement = target['value'] + row['addend'] - address - at
        assert -(1 << 31) <= displacement < 1 << 31
        struct.pack_into('<i', wanted, at, displacement)
        calls.append(dict(offset=at, target=row['target'], address=target['value'], displacement=displacement))
    assert _text(final, address, len(wanted)) == wanted
    caller_text = dict(path=caller['path'], object_sha256=sha(raw), text_base=address,
        text_bytes=len(wanted), original_text_sha256=sha(original['sections']['.text']['data']),
        loaded_text_sha256=sha(wanted), exports={EXPORT: final['symbols'][EXPORT]['value']}, relocations=calls)
    provider_raw = Path(provider['path']).read_bytes()
    assert sha(provider_raw) == provider['object_sha256']
    provider_object = object_elf(provider_raw)
    provider_section = provider_object['sections']['.text']
    public = {name for name, row in provider_object['symbols'].items()
        if row['info'] == 18 and row['section'] == provider_section['index']}
    assert public == {TIMER}
    assert all(not row['size'] for row in provider_object['sections'].values() if row['type'] in (4, 9))
    provider_address = _symbol(final, provider_object['symbols'][TIMER], TIMER)
    provider_bytes = provider_section['data']
    assert len(provider_bytes) == provider_section['size']
    assert _text(final, provider_address, len(provider_bytes)) == provider_bytes
    provider_text = dict(path=provider['path'], object_sha256=provider['object_sha256'],
        text_base=provider_address, text_bytes=len(provider_bytes),
        original_text_sha256=sha(provider_bytes), loaded_text_sha256=sha(provider_bytes),
        exports={TIMER: final['symbols'][TIMER]['value']}, relocations=[])
    assert address + len(wanted) <= provider_address or provider_address + len(provider_bytes) <= address
    for path, digest in zip(paths, digests, strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return dict(schema=SCHEMA, metadata_section=contract.SECTION, metadata_magic=contract.MAGIC.decode(),
        contract=contract.CONTRACT, metadata_bytes=672, metadata_sha256=sha(metadata['data']),
        metadata_records=observed['records'], external_call_sites=1,
        object_inventory_count=len(paths), contributor_object_index=contributors[0], contributing_objects=1,
        provider_object_index=paths.index(provider['path']), caller=caller_text, provider=provider_text,
        complete_metadata_section_bound=True, complete_caller_text_bound=True,
        complete_original_provider_text_bound=True, only_declared_call_relocated=True,
        all_original_objects_reread=True, ordinary_metadata_reinterpreted=False,
        mixed_profile_native_prelink_gate_claimed=False, runtime_qualified=False,
        native_entries=0, guest_executions=0)

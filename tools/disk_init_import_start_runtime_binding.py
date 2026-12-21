#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the separate import-start bootstrap to actual ELF64/ELF32 load images.

This observer never executes either image. Native object qualification and all
four stack proofs remain obligations of the calling runtime builder.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start runtime binding requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_import_start_boot as author
import test_disk_init_import_start_boot as assembly
import hia_link_scalar_support as object_reader
import virtio_blk_legacy_support as image_reader

SCHEMA = 'heptakernel.disk-init-import-start-loaded-bootstrap.v1'
EXPORT = 'native_disk_init_import_start'
PREPARE = 'native_disk_init_import_prepare'
IMPORT = 'ext2_vfs_import'
LINKER = ROOT / 'arch/x86_64/disk_init_boot.ld'
ABI = ROOT / 'compatibility/disk-init-import-start-abi.json'
SECTION_MAP = {'.text.boot': '.text', '.multiboot': '.multiboot',
               '.rodata': '.rodata', '.data': '.data', '.bss': '.bss'}
STACKS = (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def source_paths():
    paths = {Path(__file__).resolve(), Path(assembly.__file__).resolve(),
             Path(object_reader.__file__).resolve(), Path(image_reader.__file__).resolve(),
             ROOT / 'tests/test_disk_init_import_start_runtime_transport.py', LINKER, ABI}
    module = author
    while module is not None:
        paths.add(Path(module.__file__).resolve())
        for name in ('ORIGINAL', 'TARGET'):
            path = getattr(module, name, None)
            if isinstance(path, Path):
                paths.add(path.resolve())
        module = getattr(module, 'previous', None)
    return sorted(paths)


def content_identity(raw):
    return dict(bytes=len(raw), sha256=sha(raw))


def verify_bootstrap(report_path):
    """Recheck retained assembly evidence, including exact assembled sources."""
    report_path = Path(report_path).resolve()
    receipt = identity(report_path)
    report = json.loads(report_path.read_bytes())
    assert report['schema'] == 'heptakernel.disk-init-import-start-bootstrap-assembly.v1'
    assert report['status'] == 'PASS' and report['assembled_objects'] == 2
    assert report['rejected_controls'] == len(report['controls']) == 7
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in report['controls'])
    for field in ('native_executions', 'guest_executions', 'changed_image_executions'):
        assert report[field] == 0
    for field in ('runtime_qualified', 'default_runtime_selected'):
        assert report[field] is False
    assert report['complete_frozen_source_bytes_rechecked'] is True
    assert report['assembled_source_hashes_match_derivation'] is True
    derivation = author.check()
    assert report['derivation'] == derivation
    expected_sources = {Path(assembly.__file__).resolve(), Path(object_reader.__file__).resolve()}
    module = author
    while module is not None:
        expected_sources.add(Path(module.__file__).resolve())
        for name in ('ORIGINAL', 'TARGET'):
            path = getattr(module, name, None)
            if isinstance(path, Path):
                expected_sources.add(path.resolve())
        module = getattr(module, 'previous', None)
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in expected_sources}
    for relative, row in report['source_inputs'].items():
        path = (ROOT / relative).resolve()
        assert path.is_relative_to(ROOT) and relative == str(path.relative_to(ROOT))
        expected = {key: row[key] for key in ('bytes', 'sha256')}
        assert content_identity(path.read_bytes()) == expected
        assert content_identity((report_path.parent / 'inputs' / relative).read_bytes()) == expected
    objects = {}
    for name, source, digest in (('original', author.ORIGINAL, author.ORIGINAL_SHA256),
                                ('candidate', author.TARGET, derivation['derived_sha256'])):
        assembled = report_path.parent / (name + '.S')
        assert assembled.read_bytes() == source.read_bytes() and sha(assembled.read_bytes()) == digest
        row = report['objects'][name]
        path = Path(row['path']).resolve()
        assert path == report_path.parent / (name + '.o') and identity(path) == row
        raw = path.read_bytes()
        assert struct.unpack_from('<HH', raw, 16) == (1, 62)
        objects[name] = object_reader.elf(raw)
    assert len(report['commands']) == 2
    for name, command in zip(('original', 'candidate'), report['commands'], strict=True):
        assert command['returncode'] == 0
        assert command['command'] == [report['tools']['assembler']['path'], '--64', '-o',
            str(report_path.parent / (name + '.o')), str(report_path.parent / (name + '.S'))]
        for field, suffix in (('source', '.S'), ('stdout', '.stdout'), ('stderr', '.stderr')):
            path = report_path.parent / (name + suffix)
            assert command[field] == identity(path)
    measured = assembly.validate(objects['original'], objects['candidate'])
    assert measured == report['assembly']
    assert identity(report_path) == receipt
    return dict(report=receipt, derivation=derivation, assembly=measured,
                objects=report['objects'], source_inputs=report['source_inputs']), objects


def interval_disjoint(first, last, other_first, other_last):
    return last <= other_first or other_last <= first


def load_owner(loads, first, size, flags, *, initialized=True):
    last = first + size
    assert 0 <= first < last <= 1 << 64
    owners = [row for row in loads if row['physical'] <= first < last <= row['physical'] + row['memory_bytes']]
    assert len(owners) == 1 and owners[0]['flags'] == flags, ('PT_LOAD authority', first, size, flags)
    owner = owners[0]
    assert owner['physical'] == owner['address'], 'bootstrap requires identity virtual/physical loads'
    if initialized:
        assert last <= owner['physical'] + owner['file_bytes'], 'authority is not fully file initialized'
    return owner


def physical_views(symbols, loads, resident_roots):
    """Bind the new composite view without overlapping resident-root entries."""
    loads = final_loads(dict(segments=loads))
    roots = {row['name']: row for row in resident_roots}
    assert len(roots) == len(resident_roots)
    control, copied, end = (symbols[name] for name in
                           ('exec_fetch_context', 'import_start_request', 'import_start_control_end'))
    assert control == symbols['runtime_state']
    assert copied == symbols['exec_fetch_context_end'] == control + 512
    assert symbols['import_start_request_end'] == end == control + 619
    runtime = dict(name='exec_fetch_context', start=control, end=control + 512, bytes=512, kind='mutable')
    assert roots['exec_fetch_context'] == runtime
    assert [row for row in resident_roots if row['start'] < end and control < row['end']] == [runtime]
    assert 'import_start_control' not in roots and 'import_start_request' not in roots
    request, request_end = (symbols[name] for name in ('import_request', 'import_request_end'))
    canonical = dict(name='import_request', start=request, end=request_end, bytes=107, kind='readonly')
    assert request_end == request + 107 and roots['import_request'] == canonical
    state, system = symbols['state'], symbols['system_context']
    assert state == symbols['frame_bridge_context'] + 4512 == system + 70112
    assert symbols['system_context_end'] == system + 122880
    assert roots['system_context'] == dict(name='system_context', start=system,
        end=system + 122880, bytes=122880, kind='system-context')
    assert system <= state < state + 9024 <= system + 122880
    assert symbols['DISK'] == 0x800000 and symbols['DISK_BYTES'] == 4194304
    public = [dict(name='disk', address=0x800000, bytes=4194304, readonly=True),
              dict(name='control', address=control, bytes=619, readonly=False),
              dict(name='state', address=state, bytes=9024, readonly=False)]
    intervals = sorted((row['address'], row['address'] + row['bytes']) for row in public)
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    assert all(interval_disjoint(request, request_end, first, last) for first, last in intervals)
    stacks = []
    for name, size in STACKS:
        first, last = symbols[name + '_stack'], symbols[name + '_top']
        assert last - first == size and first % 16 == last % 16 == 0
        assert all(interval_disjoint(first, last, start, stop) for start, stop in intervals)
        assert interval_disjoint(first, last, request, request_end)
        load_owner(loads, first, size, 6, initialized=False)
        stacks.append(dict(name=name, address=first, bytes=size))
    ordered_stacks = sorted((row['address'], row['address'] + row['bytes']) for row in stacks)
    assert all(left[1] <= right[0] for left, right in zip(ordered_stacks, ordered_stacks[1:]))
    control_load = load_owner(loads, control, 619, 6)
    request_load = load_owner(loads, request, 107, 5)
    state_load = load_owner(loads, state, 9024, 6)
    assert not any(not interval_disjoint(0x800000, 0xc00000,
        row['physical'], row['physical'] + row['memory_bytes']) for row in loads)
    assert not any(not interval_disjoint(0x800000, 0xc00000, row['start'], row['end']) for row in resident_roots)
    return dict(root_bytes=[4194304, 619, 9024], views=public, machine_argument_words=6,
        control_regions=dict(runtime=[0, 512], request_copy=[512, 107]),
        runtime_resident_root=runtime, canonical_resident_root=canonical,
        copied_request_address=copied, copied_request_bytes=107,
        control_pt_load=control_load, canonical_pt_load=request_load, state_pt_load=state_load,
        control_pt_load_flags=6, copied_request_pt_load_flags=6, canonical_pt_load_flags=5,
        copied_request_readonly_is_logical_borrow=True, copied_request_hardware_readonly=False,
        public_roots_pairwise_disjoint=True, canonical_request_separate_from_public_roots=True,
        all_four_active_stacks_excluded=True, stacks=stacks,
        initialized_control_bytes=619, explicit_new_request_authority_bytes=107,
        original_runtime_root_bytes=512, original_resident_root_entries_preserved=True,
        added_overlapping_resident_roots=0, disk_is_external_to_all_pt_loads=True,
        disk_reservation=[0x7ff000, 0xc01000], disk_view=[0x800000, 4194304],
        compiler_proves_physical_authority=False)


def final_loads(parsed):
    loads = [row for row in parsed['segments'] if row['type'] == 1]
    assert len(loads) == 2 and sorted(row['flags'] for row in loads) == [5, 6]
    spans = []
    for row in loads:
        assert row['address'] == row['physical'] and row['memory_bytes'] > 0
        assert row['alignment'] == 4096 and row['offset'] % 4096 == row['address'] % 4096
        spans.append((row['physical'], row['physical'] + row['memory_bytes']))
    spans.sort()
    assert spans[0][1] <= spans[1][0]
    return loads


def loaded_bytes(parsed, raw, address, size, flags):
    load = load_owner(final_loads(parsed), address, size, flags)
    offset = load['offset'] + address - load['address']
    value = raw[offset:offset + size]
    assert len(value) == size
    sections = [row for row in parsed['sections'].values() if row['type'] != 8 and row['flags'] & 2
                and row['address'] <= address < address + size <= row['address'] + row['size']]
    assert len(sections) == 1
    section = sections[0]
    assert section['offset'] + address - section['address'] == offset
    at = address - section['address']
    assert section['data'][at:at + size] == value
    return value


def final_bootstrap(candidate, parsed, raw):
    """Relocate every allocated bootstrap byte against the actual final image."""
    assert parsed['kind'] == 2 and parsed['entry'] == parsed['symbols']['_start']['value']
    assert not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9))
    by_index = {row['index']: name for name, row in candidate['sections'].items()}
    bases = {name: parsed['sections'][mapped]['address'] for name, mapped in SECTION_MAP.items()}
    assert bases['.text.boot'] == parsed['symbols']['_start']['value']
    assert bases['.multiboot'] == parsed['symbols']['__kernel_start']['value'] == 0x100000
    assert bases['.data'] == parsed['symbols']['__writable_start']['value'] == 0x400000
    symbol_rows = {}
    for name, expected in candidate['symbols'].items():
        index = expected['section']
        if index == 0:
            assert name in parsed['symbols'] and parsed['symbols'][name]['section'] != 0
            continue
        actual = parsed['symbols'][name]
        if index == 0xfff1:
            value = expected['value'] & ((1 << parsed['bits']) - 1)
            assert actual['section'] == index and actual['value'] == value
        else:
            section = by_index[index]
            if section not in SECTION_MAP:
                continue
            assert actual['section'] == parsed['sections'][SECTION_MAP[section]]['index']
            assert actual['value'] == bases[section] + expected['value'], ('bootstrap symbol moved', name)
            symbol_rows[name] = dict(section=section, offset=expected['value'], address=actual['value'])
        assert all(actual[key] == expected[key] for key in ('info', 'other', 'size'))
    assert not {'import_prepare_call_site', 'import_prepare_call_return', 'import_call_site', 'import_call_return'} & set(parsed['symbols'])
    all_relocations, bindings, calls = [], {}, []
    for name, mapped in SECTION_MAP.items():
        original, final = candidate['sections'][name], parsed['sections'][mapped]
        assert final['type'] == original['type'] and final['flags'] == original['flags']
        assert final['alignment'] >= original['alignment']
        if name == '.bss':
            assert final['size'] >= original['size']
            load = load_owner(final_loads(parsed), bases[name], final['size'], 6, initialized=False)
            assert bases[name] >= load['physical'] + load['file_bytes']
            assert bases[name] + final['size'] == load['physical'] + load['memory_bytes']
            bindings[name] = dict(address=bases[name], source_bytes=original['size'],
                final_bytes=final['size'], pt_load_flags=6, zero_fill=True)
            continue
        if name != '.text.boot':
            assert final['size'] == original['size'], ('resident section extent changed', name)
        wanted = bytearray(original['data'])
        rows = [row for row in candidate['sections'].values() if row['type'] == 4 and row['info'] == original['index']]
        assert len(rows) <= 1
        occupied = []
        for relocation in rows:
            assert relocation['size'] == len(relocation['data']) and relocation['size'] % 24 == 0
            for offset, info, addend in struct.iter_unpack('<QQq', relocation['data']):
                kind, symbol = info & 0xffffffff, candidate['records'][info >> 32]
                assert kind in (1, 2, 4, 10), ('unmodeled relocation', kind)
                width = 8 if kind == 1 else 4
                assert offset + width <= len(wanted)
                assert all(interval_disjoint(offset, offset + width, start, end) for start, end in occupied)
                occupied.append((offset, offset + width))
                if symbol['section'] == 0:
                    value = parsed['symbols'][symbol['name']]['value']
                elif symbol['section'] == 0xfff1:
                    value = symbol['value']
                else:
                    section = by_index[symbol['section']]
                    assert section in bases
                    value = bases[section] + symbol['value']
                at = bases[name] + offset
                encoded = value + addend - (at if kind in (2, 4) else 0)
                if kind in (2, 4):
                    assert -(1 << 31) <= encoded < 1 << 31
                    struct.pack_into('<i', wanted, offset, encoded)
                else:
                    assert 0 <= encoded < 1 << (width * 8)
                    struct.pack_into('<Q' if width == 8 else '<I', wanted, offset, encoded)
                all_relocations.append(dict(section=name, offset=offset, kind=kind,
                    symbol=symbol['name'], addend=addend, target=value, encoded=encoded))
                if kind == 4:
                    assert name == '.text.boot' and addend == -4 and offset >= 1
                    assert original['data'][offset - 1] == 0xe8 and symbol['section'] == 0
                    target = parsed['symbols'][symbol['name']]
                    assert target['info'] == 18 and target['other'] == 0
                    assert target['section'] == parsed['sections']['.text']['index']
                    loaded_bytes(parsed, raw, value, 1, 5)
                    calls.append(dict(call_site=at - 1, return_site=at + 4,
                        target_symbol=symbol['name'], target=value,
                        bytes_hex=bytes(wanted[offset - 1:offset + 4]).hex()))
        flags = 6 if original['flags'] & 1 else 5
        actual = loaded_bytes(parsed, raw, bases[name], len(wanted), flags)
        assert actual == wanted, ('complete bootstrap section differs', name)
        bindings[name] = dict(address=bases[name], bytes=len(wanted),
            original_sha256=sha(original['data']), loaded_sha256=sha(actual), pt_load_flags=flags)
    assert len(calls) == 24 and len({row['target_symbol'] for row in calls}) == 24
    assert [row['target_symbol'] for row in calls].count(EXPORT) == 1
    assert not {PREPARE, IMPORT} & {row['target_symbol'] for row in calls}
    assert len(all_relocations) == 391
    return dict(sections=bindings, symbols=symbol_rows, relocations=all_relocations,
        relocation_count=391, assembly_calls=calls, assembly_call_sites=24,
        complete_bootstrap_loaded_bytes_bound=True, final_pt_load_bytes_checked=True,
        all_resident_symbol_offsets_and_relocation_semantics_bound=True)


def transport(parsed, raw):
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    site, called, returned, guarded = (symbols[name] for name in
        ('import_start_arguments_site', 'import_start_call_site', 'import_start_call_return', 'import_start_guard_return'))
    args = b'\xbf' + struct.pack('<I', 0x800000) + b'\xbe' + struct.pack('<I', 4194304)
    args += b'\x48\x8d\x15' + struct.pack('<i', symbols['exec_fetch_context'] - (site + 17))
    args += b'\xb9' + struct.pack('<I', 619)
    args += b'\x4c\x8d\x05' + struct.pack('<i', symbols['state'] - (site + 29))
    args += b'\x41\xb9' + struct.pack('<I', 9024)
    assert called == site + 35 and returned == called + 5
    call = b'\xe8' + struct.pack('<i', symbols[EXPORT] - returned)
    guard = b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', symbols['fatal_status'] - guarded)
    assert guarded == returned + 9 == symbols['import_guard_return'] == symbols['exec_start_arguments_site']
    snapshot = symbols['snapshot_call_return']
    assert site == snapshot + 9 == symbols['snapshot_guard_return']
    upstream = b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', symbols['fatal_status'] - site)
    for address, expected in ((site, args), (called, call), (returned, guard), (snapshot, upstream)):
        assert loaded_bytes(parsed, raw, address, len(expected), 5) == expected
    canonical = loaded_bytes(parsed, raw, symbols['import_request'], 107, 5)
    copied = loaded_bytes(parsed, raw, symbols['import_start_request'], 107, 6)
    assert canonical == copied
    initial = b'HDKINIT1' + struct.pack('<Q', 1) + bytes(496)
    assert loaded_bytes(parsed, raw, symbols['exec_fetch_context'], 512, 6) == initial
    assert loaded_bytes(parsed, raw, symbols['exec_fetch_context'], 619, 6) == initial + canonical
    return dict(native_export=EXPORT, root_bytes=[4194304, 619, 9024], machine_argument_words=6,
        argument_bytes_hex=args.hex(), call_bytes_hex=call.hex(), status_guard_bytes_hex=guard.hex(),
        snapshot_status_guard_bytes_hex=upstream.hex(), status_bits=64, snapshot_status_bits=64,
        arguments_site=site, call_site=called, call_return=returned, guard_return=guarded,
        snapshot_call_return=snapshot, snapshot_guard_return=site,
        argument_registers=['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'],
        argument_words=[0x800000, 4194304, symbols['exec_fetch_context'], 619, symbols['state'], 9024],
        initial_runtime_sha256=sha(initial), canonical_request_sha256=sha(canonical),
        copied_request_sha256=sha(copied), initial_control_sha256=sha(initial + canonical),
        canonical_request_address=symbols['import_request'], copied_request_address=symbols['import_start_request'],
        exact_canonical_request_copy=True, snapshot_zero_required=True, coordinator_zero_required=True,
        full_u64_nonzero_refusal_guarded=True, original_runtime512_initial_bytes_preserved=True)


def native_coupling(native_binding, parsed_images, raw_images):
    assert native_binding['total_native_object_count'] == 102
    images = native_binding['images']
    assert [row['bits'] for row in images] == [64, 32]
    assert len(images[0]['native']) == len(images[1]['native']) == 102
    assert images[0]['native'] == images[1]['native']
    graph = native_binding['import_start_graph_native_text']
    assert set(graph) == {EXPORT, PREPARE, IMPORT}
    assert graph[EXPORT] == images[0]['native'][101]
    for name, index in ((PREPARE, 96), (IMPORT, 25)):
        previous = images[0]['native'][index]
        assert {key: graph[name][key] for key in previous} == previous
    for parsed, raw, receipt in zip(parsed_images, raw_images, images, strict=True):
        assert receipt['load_segments'] == [row for row in parsed['segments'] if row['type'] == 1]
        for row in receipt['native']:
            assert sha(loaded_bytes(parsed, raw, row['text_base'], row['text_bytes'], 5)) == row['loaded_text_sha256']
            for name, address in row['exports'].items():
                assert parsed['symbols'][name]['value'] == address
        metadata = native_binding['import_start_complete_ordinary_metadata']
        assert metadata['object_inventory_count'] == 102 and metadata['certified_prefix_count'] == 101
        section = parsed['sections']['.hia.abi']
        assert metadata['metadata_bytes'] == section['size'] and metadata['metadata_sha256'] == sha(section['data'])
        assert metadata['appended_bytes'] == 992
        assert metadata['appended_end'] == section['size'] == metadata['appended_offset'] + 992
    return dict(native_object_count=102, provider_indices={PREPARE: 96, IMPORT: 25},
        appended_caller_index=101, loaded_native_text_and_exports_reread=True,
        binding_sha256=sha(json.dumps(native_binding, sort_keys=True, separators=(',', ':')).encode()),
        independent_native_binding_required=True)


def bind(linked, image, *, bootstrap_report, native_binding=None, physical=None):
    """Bind actual images; qualification of the native inventory is separate."""
    frozen = {path: path.read_bytes() for path in source_paths()}
    source_inputs = {str(path.relative_to(ROOT)): dict(path=str(path), **content_identity(raw))
                     for path, raw in frozen.items()}
    bootstrap, objects = verify_bootstrap(bootstrap_report)
    contract = json.loads(ABI.read_bytes())
    assert contract['exact_root_bytes'] == [4194304, 619, 9024]
    assert contract['export'] == EXPORT and contract['status_bits'] == contract['length_bits'] == 64
    paths = [Path(path).resolve() for path in (linked, image)]
    raw_images = [path.read_bytes() for path in paths]
    identities = [dict(path=str(path), **content_identity(raw)) for path, raw in zip(paths, raw_images, strict=True)]
    parsed_images = [image_reader.elf(raw) for raw in raw_images]
    assert [parsed['bits'] for parsed in parsed_images] == [64, 32]
    symbols = [{name: row['value'] for name, row in parsed['symbols'].items()} for parsed in parsed_images]
    assert set(symbols[0]) == set(symbols[1])
    # objcopy narrows this pre-existing absolute constant in the ELF32 symbol
    # table. Loaded 64-bit instructions and all physical addresses stay exact.
    absolute_constants = {name: row['value'] for name, row in objects['candidate']['symbols'].items()
                          if row['section'] == 0xfff1 and row['value'] > 0xffffffff}
    assert absolute_constants == {'HIGH_ALIAS': 0xffff800000000000}
    for name in symbols[0]:
        if name in absolute_constants:
            assert symbols[0][name] == absolute_constants[name]
            assert symbols[1][name] == absolute_constants[name] & 0xffffffff
        else:
            assert symbols[0][name] == symbols[1][name], ('image symbol address differs', name)
    bootstrap_rows, transports, physical_rows = [], [], []
    for parsed, raw in zip(parsed_images, raw_images, strict=True):
        bootstrap_rows.append(final_bootstrap(objects['candidate'], parsed, raw))
        transports.append(transport(parsed, raw))
        if physical is not None:
            assert physical['symbols'] == symbols[0]
            assert physical['allocated_load_segments'] == final_loads(parsed)
            physical_rows.append(physical_views(symbols[0], final_loads(parsed), physical['resident_roots']))
    assert bootstrap_rows[0] == bootstrap_rows[1] and transports[0] == transports[1]
    if physical_rows:
        assert physical_rows[0] == physical_rows[1]
    coupled = None if native_binding is None else native_coupling(native_binding, parsed_images, raw_images)
    assert verify_bootstrap(bootstrap_report)[0] == bootstrap
    for path, raw in frozen.items():
        assert path.read_bytes() == raw
    assert [identity(path) for path in paths] == identities
    return dict(schema=SCHEMA, status='BOUND', images=identities, source_inputs=source_inputs,
        bootstrap_evidence=bootstrap, bootstrap=bootstrap_rows[0], transport=transports[0],
        physical=None if not physical_rows else physical_rows[0], native_coupling=coupled,
        elf32_absolute_constant_truncation=absolute_constants,
        assembly_call_sites=24, complete_final_bootstrap_bytes_bound=True,
        final_pt_load_bytes_checked=True, physical_inventory_supplied=physical is not None,
        native_inventory_receipt_consumed=native_binding is not None,
        independent_native_inventory_qualification_required=True,
        complete_runtime_stack_proofs_required=True, runtime_qualified=False,
        guest_executions=0, native_executions=0, changed_image_executions=0,
        default_runtime_selected=False, full_linux_acceptance='HOLD')


def binding(linked, image, symbols, *, bootstrap_report, native_binding=None):
    result = bind(linked, image, bootstrap_report=bootstrap_report, native_binding=native_binding)
    parsed = image_reader.elf(Path(linked).read_bytes())
    assert {name: row['value'] for name, row in parsed['symbols'].items()} == symbols
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('linked', 'image', 'bootstrap-report', 'native-binding', 'physical', 'output'):
        parser.add_argument('--' + name, type=Path, required=name in ('linked', 'image', 'bootstrap-report', 'output'))
    args = parser.parse_args()
    native = None if args.native_binding is None else json.loads(args.native_binding.read_bytes())
    physical = None if args.physical is None else json.loads(args.physical.read_bytes())
    result = bind(args.linked, args.image, bootstrap_report=args.bootstrap_report,
                  native_binding=native, physical=physical)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=result['status'], assembly_call_sites=24,
        physical_inventory_supplied=result['physical_inventory_supplied'],
        runtime_qualified=False, guest_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()

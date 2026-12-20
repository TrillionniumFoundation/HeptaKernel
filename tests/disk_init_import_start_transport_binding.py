#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the explicit 619-byte import-start authority and its final transport."""
from __future__ import annotations
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start transport binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as legacy
import disk_init_import_start_build_support as native
import disk_init_import_start_layout as layout
import disk_init_boot_progress_runtime_build_support as progress
import test_disk_init_import_prepare_transport as prior

sha, identity, elf = native.sha, native.identity, legacy.elf
EXPORT = native.EXPORT
DISK, DISK_BYTES, CONTROL_BYTES, STATE_BYTES = 0x800000, 4194304, 619, 9024
TRANSPORT_BYTES = 58
STACKS = (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144))
PRIOR_PINS = {
    'tests/test_disk_init_import_prepare_transport.py':
        '1b751994f645de7ee05a8a1fc1a77249993c092cadc900597795421b7e291c63',
    'tests/fixtures/disk_init_import_prepare_transport.c':
        'd7808f69f54f61c0c98b7b52e11d138fba9e4efcb5f44b60d2127aa6891209ba',
}


def source_paths():
    return sorted(set(native.source_paths()) | set(prior.source_paths()) |
        set(legacy.source_paths()) | {Path(__file__).resolve(), Path(layout.__file__).resolve(),
        Path(progress.__file__).resolve()})


def source_binding():
    pins = {}
    for name, digest in PRIOR_PINS.items():
        assert sha((ROOT / name).read_bytes()) == digest
        pins[name] = identity(ROOT / name)
    assert prior.ATTEMPT_COUNT == 576 and len(prior.COUNTERS) == 16
    assert prior.DIRTY_SEEDS == 4 and len(prior.UPSTREAM_STATUSES) == 9
    assert prior.UPSTREAM_STATUSES.count(0) == 2 and len(layout.REQUEST) == 107
    assert native.ROOT_BYTES == (DISK_BYTES, CONTROL_BYTES, STATE_BYTES)
    return dict(schema='heptakernel.disk-init-import-start-transport-binding.v1',
        original_transport_sources=pins, original_cases=576, original_runtime_projection=[0, 512],
        explicit_request_copy=[512, 107], root_bytes=list(native.ROOT_BYTES),
        phase_offset=16, count_offset=56, preserved_runtime_bytes=496,
        snapshot_status_bits=64, coordinator_status_bits=64,
        original_final_images_required_for_runtime_address_preservation=True,
        readonly_absolute_addresses_assumed_unchanged=False,
        ordinary_host_transport_does_not_qualify_physical_boot=True,
        runtime_qualified=False, guest_executions=0)


def bytes_at(parsed, address, size):
    return legacy.native.disk.block.section_bytes_at(parsed, address, size)


def proposed_source(original):
    proposed = layout.derive(original)
    assert layout.restore(proposed) == original
    return proposed


def production_fragment(proposed):
    layout.restore(proposed)
    source = proposed.decode()
    first, last = 'snapshot_call_return:\n', 'exec_start_arguments_site:\n'
    assert source.count(first) == source.count(last) == 1
    fragment = source[source.index(first):source.index(last)]
    expected = first + '    testq %rax,%rax\n    jne fatal_status\nsnapshot_guard_return:\n' + layout.NEW_IMPORT
    expected += ('    /* One ordinary HIA owner sequences fetch and ELF preparation. It keeps\n'
                 '     * the existing providers, observations and full-width fatal diagnostic. */\n')
    assert fragment == expected
    return fragment


def _transport_bytes(symbols):
    start, site = symbols['snapshot_call_return'], symbols['import_start_arguments_site']
    called, returned = symbols['import_start_call_site'], symbols['import_start_call_return']
    successor, fatal = symbols['exec_start_arguments_site'], symbols['fatal_status']
    control, state = symbols['import_start_control'], symbols['state']
    upstream = b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', fatal - start - 9)
    assert site == start + 9 == symbols['snapshot_guard_return']
    arguments = b'\xbf' + struct.pack('<I', DISK) + b'\xbe' + struct.pack('<I', DISK_BYTES)
    arguments += b'\x48\x8d\x15' + struct.pack('<i', control - site - 17)
    arguments += b'\xb9' + struct.pack('<I', CONTROL_BYTES)
    arguments += b'\x4c\x8d\x05' + struct.pack('<i', state - site - 29)
    arguments += b'\x41\xb9' + struct.pack('<I', STATE_BYTES)
    assert len(arguments) == 35 and called == site + 35 and returned == called + 5
    call = b'\xe8' + struct.pack('<i', symbols[EXPORT] - returned)
    guard = b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', fatal - returned - 9)
    assert successor == returned + 9 == symbols['import_start_guard_return']
    raw = upstream + arguments + call + guard
    assert len(raw) == TRANSPORT_BYTES
    return dict(start=start, site=site, call_site=called, call_return=returned,
        successor=successor, fatal=fatal, snapshot_guard=upstream, arguments=arguments,
        call=call, coordinator_guard=guard, raw=raw)


def _root_rows(parsed):
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    rows = [dict(name=name, start=symbols[name], end=symbols[name] + size, bytes=size, kind=kind)
            for name, size, kind in legacy.ROOTS]
    rows.append(dict(name='import_request', start=symbols['import_request'],
        end=symbols['import_request_end'], bytes=107, kind='readonly'))
    return sorted(rows, key=lambda row: row['start'])


def _owner(parsed, start, end, flags):
    rows = [row for row in parsed['segments'] if row['type'] == 1 and
            row['physical'] <= start < end <= row['physical'] + row['memory_bytes']]
    assert len(rows) == 1 and rows[0]['flags'] == flags, (start, end, flags, rows)
    assert rows[0]['virtual'] == rows[0]['physical']
    return rows[0]


def _image_pair(paths):
    assert len(paths) == 2
    result = []
    for path, elf_class in zip(paths, (2, 1), strict=True):
        raw = Path(path).read_bytes()
        assert raw[:6] == b'\x7fELF' + bytes((elf_class, 1))
        result.append((identity(path), elf(raw)))
    return result


def physical_views(symbols, loads, resident_roots, linked_image, *, converted_image=None,
                   original_images=None, original_resident_roots=None):
    """Current-image proof; old final images are mandatory for preservation credit.

    Keep the original ROOTS list exactly. The copy is an added authority in its
    original padding, and the 619-byte view is an aggregate, not a new ELF root.
    """
    original_projection = legacy.import_prepare_physical_views(symbols, loads, resident_roots)
    base, end = symbols['import_start_control'], symbols['import_start_control_end']
    assert base == symbols['runtime_state'] == symbols['exec_fetch_context']
    assert symbols['import_start_request_copy'] == symbols['exec_fetch_context_end'] == base + 512
    assert symbols['import_start_request_copy_end'] == end == base + CONTROL_BYTES
    rows = {row['name']: row for row in resident_roots}
    assert len(rows) == len(resident_roots)
    assert [row for row in resident_roots if row['start'] < end and base < row['end']] == [rows['exec_fetch_context']]
    assert not [row for row in resident_roots if row['start'] < end and base + 512 < row['end']]
    views = [dict(name='disk', address=DISK, bytes=DISK_BYTES, readonly=True),
        dict(name='control', address=base, bytes=CONTROL_BYTES, readonly=False),
        dict(name='state', address=symbols['state'], bytes=STATE_BYTES, readonly=False)]
    intervals = sorted((row['address'], row['address'] + row['bytes']) for row in views)
    assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
    stacks = []
    for stem, size in STACKS:
        lower, upper = symbols[stem + '_stack'], symbols[stem + '_top']
        assert upper - lower == size and upper % 16 == 0
        assert all(last <= lower or upper <= first for first, last in intervals)
        stacks.append(dict(name=stem, start=lower, end=upper, bytes=size))
    current_paths = [linked_image] if converted_image is None else [linked_image, converted_image]
    current = [(identity(path), elf(Path(path).read_bytes())) for path in current_paths]
    if converted_image is not None:
        assert current == _image_pair(current_paths)
    current_rows = []
    important = set(rows) | {stem + suffix for stem, _ in STACKS for suffix in ('_stack', '_top')}
    important |= {'import_start_control', 'import_start_control_end', 'import_start_request_copy',
        'import_start_request_copy_end', 'import_request', 'import_request_end', 'state',
        'runtime_state', 'exec_fetch_context_end', '__writable_start', 'system_context_end'}
    readonly = {}
    for file_id, parsed in current:
        actual = {name: row['value'] for name, row in parsed['symbols'].items()}
        assert all(actual[name] == symbols[name] for name in important)
        assert _root_rows(parsed) == resident_roots
        assert parsed['sections']['.data']['address'] == actual['__writable_start'] == 0x400000
        assert _owner(parsed, base, end, 6)
        assert _owner(parsed, actual['state'], actual['state'] + STATE_BYTES, 6)
        assert bytes_at(parsed, base + 512, 107) == layout.REQUEST
        actual_readonly = {}
        for name, row in rows.items():
            _owner(parsed, row['start'], row['end'], 5 if row['kind'] == 'readonly' else 6)
            if row['kind'] == 'readonly':
                content = bytes_at(parsed, row['start'], row['bytes'])
                actual_readonly[name] = dict(address=row['start'], bytes=row['bytes'], sha256=sha(content),
                    rodata_offset=row['start'] - parsed['sections']['.rodata']['address'], pt_load_flags=5)
        assert bytes_at(parsed, actual['import_request'], 107) == layout.REQUEST
        if readonly:
            assert actual_readonly == readonly
        readonly = actual_readonly
        current_rows.append(dict(image=file_id, readonly_roots=actual_readonly,
            control_owner=_owner(parsed, base, end, 6)))
    # Caller-supplied load geometry is independently checked against the images.
    load_fields = ('type', 'physical', 'virtual', 'memory_bytes', 'flags')
    projection = lambda entries: [{key: row[key] for key in load_fields}
        for row in entries if row['type'] == 1]
    assert projection(loads) == projection(current[0][1]['segments'])
    comparison = dict(present=False, writable_absolute_addresses_verified=False,
        all_four_stack_addresses_verified=False, readonly_relative_layout_verified=False,
        readonly_absolute_addresses_assumed_unchanged=False)
    if original_images is not None:
        assert converted_image is not None
        old = _image_pair(original_images)
        old_symbols = {name: row['value'] for name, row in old[0][1]['symbols'].items()}
        assert EXPORT not in old_symbols and 'import_start_call_site' not in old_symbols
        assert all(original_id['sha256'] != current_id['sha256']
            for (original_id, _), (current_id, _) in zip(old, current, strict=True))
        old_transport = legacy.import_prepare_binding(original_images[0], original_images[1], old_symbols)
        before_rows = _root_rows(old[0][1])
        old_physical = legacy.import_prepare_physical_views(old_symbols,
            [row for row in old[0][1]['segments'] if row['type'] == 1], before_rows)
        if original_resident_roots is not None:
            assert before_rows == original_resident_roots
        assert _root_rows(old[1][1]) == before_rows
        before_by_name = {row['name']: row for row in before_rows}
        assert set(before_by_name) == set(rows)
        writable_names, readonly_changes, storage = [], [], []
        for (old_id, before), (new_id, after) in zip(old, current, strict=True):
            assert bytes_at(before, before['symbols']['import_request']['value'], 107) == layout.REQUEST
            old_sections = {row['index']: name for name, row in before['sections'].items()}
            new_sections = {row['index']: name for name, row in after['sections'].items()}
            preserved = []
            for name, row in before['symbols'].items():
                section = old_sections.get(row['section'])
                if section not in ('.data', '.bss', '.rodata'):
                    continue
                observed = after['symbols'][name]
                assert new_sections[observed['section']] == section
                assert observed['size'] == row['size']
                old_offset = row['value'] - before['sections'][section]['address']
                new_offset = observed['value'] - after['sections'][section]['address']
                assert old_offset == new_offset, (name, old_offset, new_offset)
                if section in ('.data', '.bss'):
                    assert observed['value'] == row['value'], name
                preserved.append(dict(name=name, section=section, offset=old_offset,
                    old_address=row['value'], current_address=observed['value']))
            assert preserved
            storage.append(dict(original_image=old_id, current_image=new_id, symbols=preserved))
        for name, before in before_by_name.items():
            after = rows[name]
            assert (after['bytes'], after['kind']) == (before['bytes'], before['kind'])
            if before['kind'] != 'readonly':
                assert after == before, name
                writable_names.append(name)
            else:
                readonly_changes.append(dict(name=name, old_address=before['start'],
                    current_address=after['start'], changed=before['start'] != after['start']))
        for stem, size in STACKS:
            for _, parsed in old:
                assert all(parsed['symbols'][stem + suffix]['value'] == symbols[stem + suffix]
                    for suffix in ('_stack', '_top'))
        comparison = dict(present=True, writable_absolute_addresses_verified=True,
            all_four_stack_addresses_verified=True, readonly_relative_layout_verified=True,
            writable_roots=writable_names, readonly_address_changes=readonly_changes,
            original_transport_binding=old_transport, original_physical_views=old_physical,
            complete_old_storage_symbol_comparisons=storage,
            readonly_absolute_addresses_assumed_unchanged=False)
    else:
        assert original_resident_roots is None
    return dict(original_runtime_projection=original_projection, views=views,
        root_bytes=list(native.ROOT_BYTES), original_resident_roots=resident_roots,
        explicit_copy_authority=dict(name='import_start_request_copy', address=base + 512,
            bytes=107, sha256=sha(layout.REQUEST), pt_load_flags=6, overlaps_old_resident_root=False),
        aggregate_is_not_a_new_elf_resident_root=True, all_four_active_stacks_excluded=True,
        stacks=stacks, canonical_readonly_request=readonly['import_request'], current_images=current_rows,
        original_final_image_comparison=comparison, full_runtime_address_comparison_available=comparison['present'],
        compiler_proves_physical_authority=False, runtime_qualified=False)


def binding(linked, image, symbols, exports):
    assert exports['import_start'] == EXPORT
    proof = _transport_bytes(symbols)
    site, called, returned = symbols['snapshot_arguments_site'], symbols['snapshot_call_site'], symbols['snapshot_call_return']
    arguments = b'\xbf' + struct.pack('<I', DISK) + b'\xbe' + struct.pack('<I', DISK_BYTES)
    arguments += b'\x31\xd2\xb9' + struct.pack('<I', 8192) + b'\x41\xb8' + struct.pack('<I', 1000000)
    assert len(arguments) == 23 and called == site + 23 and returned == called + 5
    call = b'\xe8' + struct.pack('<i', symbols[exports['snapshot']] - returned)
    assert symbols['runtime_state'] == symbols['exec_fetch_context'] == symbols['import_start_control']
    assert symbols['import_start_control_end'] - symbols['import_start_control'] == CONTROL_BYTES
    assert symbols['import_start_request_copy'] == symbols['import_start_control'] + 512
    assert symbols['import_start_request_copy_end'] == symbols['import_start_control_end']
    removed = {stem + suffix for stem in ('import_prepare', 'import')
        for suffix in ('_arguments_site', '_call_site', '_call_return', '_guard_return')}
    names = {'snapshot_arguments_site', 'snapshot_call_site', 'snapshot_call_return', 'snapshot_guard_return',
        'import_start_arguments_site', 'import_start_call_site', 'import_start_call_return',
        'import_start_guard_return', 'exec_start_arguments_site', 'import_start_control',
        'import_start_control_end', 'import_start_request_copy', 'import_start_request_copy_end',
        'runtime_state', 'exec_fetch_context', 'state', 'fatal_status', EXPORT, exports['snapshot'],
        native.PREPARE, native.IMPORT}
    for path in (linked, image):
        parsed = elf(Path(path).read_bytes())
        assert not removed & set(parsed['symbols'])
        assert all(parsed['symbols'][name]['value'] == symbols[name] for name in names)
        for address, expected in ((site, arguments), (called, call), (returned, proof['raw'])):
            assert bytes_at(parsed, address, len(expected)) == expected
        assert bytes_at(parsed, symbols['import_start_request_copy'], 107) == layout.REQUEST
    return dict(native_export=EXPORT, root_bytes=list(native.ROOT_BYTES), machine_argument_words=6,
        argument_bytes_hex=proof['arguments'].hex(), call_bytes_hex=proof['call'].hex(),
        status_guard_bytes_hex=proof['coordinator_guard'].hex(), transport_bytes_hex=proof['raw'].hex(),
        transport_bytes=TRANSPORT_BYTES, snapshot_export=exports['snapshot'],
        snapshot_argument_bytes_hex=arguments.hex(), snapshot_call_bytes_hex=call.hex(),
        snapshot_status_guard_bytes_hex=proof['snapshot_guard'].hex(),
        snapshot_guard_return=proof['site'], import_start_arguments_site=proof['site'],
        import_start_call_site=proof['call_site'], import_start_call_return=proof['call_return'],
        import_start_guard_return=proof['successor'], runtime_fields=dict(phase=16, import_count=56),
        preserved_runtime_bytes=496, publication_order=['publish_phase4', 'wrapped_import_count'],
        status_bits=64, snapshot_status_bits=64, only_after_snapshot_zero=True,
        successor_only_after_coordinator_zero=True, retained_phase4_owner=native.PREPARE,
        retained_import_provider=native.IMPORT, provider_semantic_order=[native.PREPARE, native.IMPORT],
        original_snapshot_arguments_preserved=True, direct_old_prepare_import_sites_present=False,
        request_copy_is_explicit_new_authority=True, physical_views_and_complete_native_graph_required=True)


def boot_progress_binding(linked, image, symbols):
    calls = {stage: legacy.boot_progress_site_binding(linked, image, symbols, stage)
        for stage in ('memory', 'enter', 'return')}
    assert len({row['call_site'] for row in calls.values()}) == 3
    integration = progress.integration_binding()
    assert integration['contract']['retained_phase4_owner'] == native.PREPARE
    assert integration['contract']['phase4_compatibility']['publication_order'] == ['publish_phase4', 'wrapped_import_count']
    for path in (linked, image):
        assert 'snapshot_progress_call_site' not in elf(Path(path).read_bytes())['symbols']
    exports = {**legacy.native.EXPORTS, 'import_start': EXPORT}
    phase4 = binding(linked, image, symbols, exports)
    return dict(native_export=legacy.native.EXPORTS['boot_progress'], root_bytes=[512],
        machine_argument_words=3, calls=calls, events=[2, 11, 14], call_sites=3,
        status_bits=64, boot_progress_owned_by_hia=True, assembly_phase_or_stage_counter_publications=False,
        original_provider_arguments_reloaded=True, unexpected_entry_return_diagnostic=1,
        boot_stack_proof_required=True, exclusive_bsp_required=True, integration_contract=integration,
        retained_phase4_binding=phase4, retained_phase4_owner=native.PREPARE,
        retained_phase4_calls=1, retained_phase4_call_is_inside_import_start_graph=True,
        new_phase4_progress_calls=0, all_four_original_boot_boundaries_bound=True,
        legacy_four_progress_call_runtime_claimed=False)


def assembly_fixture(fragment):
    """Host prologue and observations surround the exact production fragment."""
    names = ('import_start_transport_invoke', 'snapshot_call_return', 'snapshot_guard_return',
        'import_start_arguments_site', 'import_start_call_site', 'import_start_call_return',
        'import_start_guard_return', 'exec_start_arguments_site', 'fatal_status',
        'transport_control_backing', 'import_start_control', 'import_start_control_end',
        'runtime_state', 'exec_fetch_context', 'exec_fetch_context_end',
        'import_start_request_copy', 'import_start_request_copy_end',
        'transport_state_backing', 'state', 'state_end', 'import_request', 'import_request_end',
        'transport_entry_rsp', 'transport_call_rsp', 'transport_return_rsp', 'transport_exit_rsp',
        'transport_admitted', 'transport_fatal', 'transport_fatal_status')
    prefix = '''/* Ordinary host wrapper: no privileged or device operations. */
.set DISK,0x800000
.set DISK_BYTES,4194304
.section .text,"ax",@progbits
.balign 16
''' + ''.join('.global ' + name + '\n' for name in names) + '''.type import_start_transport_invoke,@function
import_start_transport_invoke:
    movq %rsp,transport_entry_rsp(%rip)
    pushq %rbp
    movq %rsp,transport_call_rsp(%rip)
    movq %rdi,%rax
'''
    suffix = '''exec_start_arguments_site:
    /* Stop at the successor; do not execute an ELF program. */
    incq transport_admitted(%rip)
    movq %rsp,transport_return_rsp(%rip)
    popq %rbp
    movq %rsp,transport_exit_rsp(%rip)
    ret
    .fill 256,1,0x90
fatal_status:
    movq %rax,transport_fatal_status(%rip)
    incq transport_fatal(%rip)
    movq %rsp,transport_return_rsp(%rip)
    popq %rbp
    movq %rsp,transport_exit_rsp(%rip)
    ret
.size import_start_transport_invoke,.-import_start_transport_invoke
.section .data,"aw",@progbits
.balign 16
transport_control_backing:
    .fill 32,1,0x6b
runtime_state:
exec_fetch_context:
import_start_control:
    .fill 512,1,0
exec_fetch_context_end:
import_start_request_copy:
''' + '    .byte ' + ','.join(str(value) for value in layout.REQUEST) + '''
import_start_request_copy_end:
import_start_control_end:
    .fill 32,1,0x6b
.balign 16
transport_state_backing:
    .fill 32,1,0x6b
state:
    .fill 9024,1,0
state_end:
    .fill 32,1,0x6b
.section .rodata,"a",@progbits
import_request:
''' + '    .byte ' + ','.join(str(value) for value in layout.REQUEST) + '''
import_request_end:
.section .bss,"aw",@nobits
.balign 8
'''
    for name in ('transport_entry_rsp', 'transport_call_rsp', 'transport_return_rsp', 'transport_exit_rsp',
                 'transport_admitted', 'transport_fatal', 'transport_fatal_status'):
        suffix += name + ': .skip 8\n'
    suffix += '.section .note.GNU-stack,"",@progbits\n'
    result = prefix + fragment + suffix
    assert result[len(prefix):len(prefix) + len(fragment)] == fragment
    assert result.count(fragment) == 1
    return result


def _host_elf(raw):
    # A cc-linked PIE contains repeated STT_FILE labels such as crtstuff.c.
    # Keep the strict final-kernel reader above unchanged; use the existing
    # native ELF64 section reader plus an explicit host program-header parse.
    parsed = native.elf(raw)
    names = [row['name'] for row in parsed['records'] if row['name'] and row['info'] & 15 != 4]
    assert len(names) == len(set(names))
    offset = struct.unpack_from('<Q', raw, 32)[0]
    size, stride, count = struct.unpack_from('<HHH', raw, 52)
    assert size == 64 and stride == 56 and 0 < count <= 128
    assert offset + stride * count <= len(raw)
    parsed['segments'] = []
    for index in range(count):
        kind, flags, at, virtual, physical, file_bytes, memory_bytes, alignment = struct.unpack_from(
            '<IIQQQQQQ', raw, offset + index * stride)
        assert at + file_bytes <= len(raw)
        if kind == 1:
            assert file_bytes <= memory_bytes
        parsed['segments'].append(dict(type=kind, flags=flags, offset=at, virtual=virtual, physical=physical,
            file_bytes=file_bytes, memory_bytes=memory_bytes, alignment=alignment))
    return parsed


def bind_host_transport(path):
    raw = Path(path).read_bytes()
    assert raw[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H', raw, 16)[0] == 3
    parsed = _host_elf(raw)
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    proof = _transport_bytes(symbols)
    start, successor, fatal = proof['start'], proof['successor'], proof['fatal']
    control, state = symbols['import_start_control'], symbols['state']
    assert control == symbols['runtime_state'] == symbols['exec_fetch_context'] == symbols['transport_control_backing'] + 32
    assert symbols['exec_fetch_context_end'] == symbols['import_start_request_copy'] == control + 512
    assert symbols['import_start_control_end'] == symbols['import_start_request_copy_end'] == control + CONTROL_BYTES
    assert state == symbols['transport_state_backing'] + 32 and symbols['state_end'] == state + STATE_BYTES
    assert control % 16 == state % 16 == 0
    assert control + CONTROL_BYTES + 32 <= state - 32 or state + STATE_BYTES + 32 <= control - 32
    assert bytes_at(parsed, start, TRANSPORT_BYTES) == proof['raw']
    assert bytes_at(parsed, control - 32, 32 + CONTROL_BYTES + 32) == b'\x6b' * 32 + bytes(512) + layout.REQUEST + b'\x6b' * 32
    assert bytes_at(parsed, state - 32, 32 + STATE_BYTES + 32) == b'\x6b' * 32 + bytes(STATE_BYTES) + b'\x6b' * 32
    assert bytes_at(parsed, symbols['import_request'], 107) == layout.REQUEST
    assert symbols['import_request_end'] == symbols['import_request'] + 107
    owners = [row for row in parsed['segments'] if row['type'] == 1 and row['virtual'] <= symbols['import_request']
        and symbols['import_request_end'] <= row['virtual'] + row['memory_bytes']]
    assert len(owners) == 1 and owners[0]['flags'] & 4 and not owners[0]['flags'] & 2
    def store_rsp(at, name):
        return b'\x48\x89\x25' + struct.pack('<i', symbols[name] - at - 7)
    entry = symbols['import_start_transport_invoke']
    prefix = store_rsp(entry, 'transport_entry_rsp') + b'\x55' + store_rsp(entry + 8, 'transport_call_rsp') + b'\x48\x89\xf8'
    assert len(prefix) == 18 and start == entry + 18 and bytes_at(parsed, entry, 18) == prefix
    normal = b'\x48\xff\x05' + struct.pack('<i', symbols['transport_admitted'] - successor - 7)
    normal += store_rsp(successor + 7, 'transport_return_rsp') + b'\x5d'
    normal += store_rsp(successor + 15, 'transport_exit_rsp') + b'\xc3'
    assert len(normal) == 23 and bytes_at(parsed, successor, 23) == normal
    assert fatal == successor + 23 + 256 and bytes_at(parsed, successor + 23, 256) == b'\x90' * 256
    refusal = b'\x48\x89\x05' + struct.pack('<i', symbols['transport_fatal_status'] - fatal - 7)
    refusal += b'\x48\xff\x05' + struct.pack('<i', symbols['transport_fatal'] - fatal - 14)
    refusal += store_rsp(fatal + 14, 'transport_return_rsp') + b'\x5d'
    refusal += store_rsp(fatal + 22, 'transport_exit_rsp') + b'\xc3'
    assert len(refusal) == 30 and bytes_at(parsed, fatal, 30) == refusal
    return dict(executable=identity(path), pie=True, native_export=EXPORT, native_address=symbols[EXPORT],
        entry=entry, start=start, site=proof['site'], call_site=proof['call_site'], call_return=proof['call_return'],
        successor=successor, control_address=control, state_address=state,
        root_bytes=list(native.ROOT_BYTES), machine_argument_words=6,
        snapshot_status_guard_bytes_hex=proof['snapshot_guard'].hex(), argument_bytes_hex=proof['arguments'].hex(),
        call_bytes_hex=proof['call'].hex(), status_guard_bytes_hex=proof['coordinator_guard'].hex(),
        transport_bytes_hex=proof['raw'].hex(), transport_bytes=TRANSPORT_BYTES,
        owner_transport_bytes=49, snapshot_status_bits=64, coordinator_status_bits=64,
        host_prefix_bytes_hex=prefix.hex(), host_success_bytes_hex=normal.hex(), host_refusal_bytes_hex=refusal.hex(),
        host_outer_stack_adjustment_bytes=8, snapshot_status_from_saved_input=True, production_snapshot_invoked=False,
        successor_is_host_marker=True, actual_exec_start_invoked=False, native_graph_or_explicit_control_required=True)

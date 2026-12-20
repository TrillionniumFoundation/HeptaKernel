#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the timer owner's five words, exact root and preserved activation order."""
from __future__ import annotations
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-activate transport binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_timer_activate_layout as layout
import disk_init_timer_activate_runtime_build_support as native
import disk_init_import_start_transport_binding as import_transport

previous = layout.predecessor
legacy = previous.retained
elf, identity, sha = native.image_elf, native.identity, native.sha
EXPORT, TIMER = native.EXPORT, native.TIMER
STACKS = (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144))
REMOVED = {'timer_start_count_site', 'timer_start_arguments_site', 'timer_start_call_site',
    'timer_start_call_return', 'timer_start_guard_return'} | {
    stage + '_observe_' + suffix for stage in ('timer_start_count', 'timer_start_status')
    for suffix in ('arguments_site', 'call_site', 'call_return', 'guard_return')}


def _guard(symbols, address):
    return bytes.fromhex('48 85 c0 0f 85') + struct.pack('<i', symbols['fatal_status'] - address - 9)


def _bytes(parsed, address, size):
    return native.disk.block.section_bytes_at(parsed, address, size)


def timer_binding(linked, converted, symbols):
    start, site = symbols['setup_call_return'], symbols['timer_activate_arguments_site']
    assert start + 9 == site
    arguments = bytearray()
    for opcode, target, suffix in (
        ('48 8d 3d', 'timer_start_state', b'\xbe' + struct.pack('<I', 16)),
        ('48 8d 15', 'irq_state', b''), ('48 8d 0d', 'gs_descriptor', b''),
        ('4c 8d 05', 'irq_top', b'')):
        arguments.extend(bytes.fromhex(opcode) + struct.pack('<i', symbols[target] - site - len(arguments) - 7))
        arguments.extend(suffix)
    called, returned = symbols['timer_activate_call_site'], symbols['timer_activate_call_return']
    assert len(arguments) == 33 and site + 33 == called and called + 5 == returned
    following = symbols['timer_activate_guard_return']
    assert returned + 9 == following == symbols['enter_progress_arguments_site']
    call = b'\xe8' + struct.pack('<i', symbols[EXPORT] - returned)
    raw = _guard(symbols, start) + arguments + call + _guard(symbols, returned)
    names = {'setup_call_return', 'timer_activate_arguments_site', 'timer_activate_call_site',
        'timer_activate_call_return', 'timer_activate_guard_return', 'enter_progress_arguments_site',
        'timer_start_state', 'irq_state', 'gs_descriptor', 'irq_top', 'fatal_status', EXPORT,
        TIMER, native.EXPORTS['irq_entry'], native.EXPORTS['timer_irq']}
    assert not REMOVED & set(symbols)
    for path in (linked, converted):
        parsed = elf(Path(path).read_bytes())
        assert all(parsed['symbols'][name]['value'] == symbols[name] for name in names)
        assert not REMOVED & set(parsed['symbols'])
        assert _bytes(parsed, start, len(raw)) == raw
        text = parsed['sections']['.text']
        for name in (EXPORT, TIMER, native.EXPORTS['irq_entry'], native.EXPORTS['timer_irq']):
            assert text['address'] <= symbols[name] < text['address'] + text['size']
    return dict(native_export=EXPORT, original_provider=TIMER, machine_argument_words=5,
        observation_root='timer_start_state', observation_bytes=16, count_offset=0, status_offset=8,
        argument_site=site, call_site=called, call_return=returned, guard_return=following,
        setup_guard_bytes_hex=_guard(symbols, start).hex(), argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(), status_guard_bytes_hex=_guard(symbols, returned).hex(),
        state_bytes=256, descriptor_bytes=32, irq_stack_bytes=262144,
        raw_frame=symbols['irq_top'] - 160, original_scalars_preserved=True, status_bits=64,
        setup_zero_required_before_entry=True, timer_zero_required_before_enter_progress=True,
        counter_increment_wraps_before_provider=True, previous_status_preserved_until_return=True,
        complete_provider_status_published_by_hia=True, assembly_observation_publications=False,
        single_bsp_interrupts_disabled_required=True, new_resident_roots=0,
        privileged_runtime_preconditions_not_established_by_shape_check=True,
        runtime_qualified=False)


def physical_views(linked, converted, symbols, *, original_images):
    current = [elf(Path(path).read_bytes()) for path in (linked, converted)]
    old = [elf(Path(path).read_bytes()) for path in original_images]
    assert [row['bits'] for row in current] == [row['bits'] for row in old] == [64, 32]
    physical = legacy.physical_binding(linked)
    assert physical['symbols'] == symbols
    inherited = import_transport.physical_views(symbols, physical['allocated_load_segments'],
        physical['resident_roots'], linked, converted_image=converted)
    roots = {row['name']: row for row in physical['resident_roots']}
    addresses = dict(observation=symbols['timer_start_state'], state=symbols['irq_state'],
        descriptor=symbols['gs_descriptor'], irq_base=symbols['irq_stack'], irq_top=symbols['irq_top'])
    assert addresses['observation'] == addresses['state'] + 256
    assert symbols['pmm_init_state'] == addresses['observation'] + 16
    assert addresses['state'] % 16 == 0 and addresses['observation'] % 8 == 0
    assert addresses['descriptor'] == symbols['user_context']
    assert symbols['initial_frame'] == addresses['descriptor'] + 32
    assert addresses['irq_top'] - addresses['irq_base'] == 262144
    views = [('timer_start_state', addresses['observation'], 16),
        ('irq_state', addresses['state'], 256), ('gs_descriptor', addresses['descriptor'], 32)]
    intervals = sorted((start, start + size) for _, start, size in views)
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    for name, start, size in views:
        expected = roots['user_context' if name == 'gs_descriptor' else name]
        overlapping = [row for row in roots.values() if start < row['end'] and row['start'] < start + size]
        assert overlapping == [expected]
        assert expected['start'] <= start < start + size <= expected['end']
        if name != 'gs_descriptor':
            assert (expected['start'], expected['end'], expected['bytes']) == (start, start + size, size)
        for stem, amount in STACKS:
            lo, hi = symbols[stem + '_stack'], symbols[stem + '_top']
            assert hi - lo == amount and lo % 16 == hi % 16 == 0
            assert start + size <= lo or hi <= start
    preserved = []
    for before, after in zip(old, current, strict=True):
        old_sections = {row['index']: name for name, row in before['sections'].items()}
        new_sections = {row['index']: name for name, row in after['sections'].items()}
        rows = []
        for name, row in before['symbols'].items():
            section = old_sections.get(row['section'])
            if section not in ('.data', '.bss', '.rodata'):
                continue
            new = after['symbols'][name]
            assert new_sections[new['section']] == section
            assert all(row[key] == new[key] for key in ('info', 'other', 'size'))
            assert row['value'] - before['sections'][section]['address'] == new['value'] - after['sections'][section]['address']
            if section in ('.data', '.bss'):
                assert row['value'] == new['value'], name
            rows.append(name)
        assert len(rows) > 100
        assert set(rows) == {name for name, row in after['symbols'].items()
            if new_sections.get(row['section']) in ('.data', '.bss', '.rodata')}
        for name, address, size in views:
            assert after['symbols'][name]['value'] == symbols[name] == before['symbols'][name]['value']
            import_transport._owner(after, address, address + size, 6)
            import_transport._owner(before, address, address + size, 6)
        for stem, amount in STACKS:
            for suffix in ('_stack', '_top'):
                assert before['symbols'][stem + suffix]['value'] == after['symbols'][stem + suffix]['value'] == symbols[stem + suffix]
        for name in ('irq_state', 'timer_start_state', 'gs_descriptor'):
            assert new_sections[after['symbols'][name]['section']] == '.bss'
            assert old_sections[before['symbols'][name]['section']] == '.bss'
            assert after['sections']['.bss']['type'] == before['sections']['.bss']['type'] == 8
        preserved.append(dict(bits=after['bits'], storage_symbols=rows))
    original_symbols = {name: row['value'] for name, row in old[0]['symbols'].items()}
    original_timer = legacy.timer_binding(*original_images, original_symbols)
    return dict(inherited_import_start_physical_binding=inherited, addresses=addresses,
        root_bytes=[16, 256, 32], original_timer_binding=original_timer,
        image_pairs=[dict(original=identity(a), proposed=identity(b))
            for a, b in zip(original_images, (linked, converted), strict=True)],
        complete_storage_symbol_comparisons=preserved, new_resident_roots=0,
        observation_exact_resident_root=True, descriptor_exact_prefix_bytes=32,
        views_pairwise_disjoint=True, all_four_active_stacks_excluded=True,
        all_writable_and_four_stack_addresses_unchanged=True,
        readonly_roots_bound_at_actual_linked_addresses=True, runtime_qualified=False)


def enter_progress_binding(linked, converted, symbols):
    timer = timer_binding(linked, converted, symbols)
    site = symbols['enter_progress_arguments_site']
    called, returned = symbols['enter_progress_call_site'], symbols['enter_progress_call_return']
    arguments = bytes.fromhex('48 8d 3d') + struct.pack('<i', symbols['exec_fetch_context'] - site - 7)
    arguments += b'\xbe' + struct.pack('<I', 512) + b'\xba' + struct.pack('<I', 11)
    assert site + 17 == called and called + 5 == returned
    call = b'\xe8' + struct.pack('<i', symbols[native.EXPORTS['boot_progress']] - returned)
    end = symbols['enter_progress_guard_return']
    assert returned + 9 == end == symbols['enter_arguments_site']
    following = bytes.fromhex('48 8d 3d') + struct.pack('<i', symbols['initial_frame'] - end - 7)
    assert end + 7 == symbols['enter_call_site'] and symbols['enter_call_return'] == end + 12
    following += b'\xe8' + struct.pack('<i', symbols[native.EXPORTS['enter']] - end - 12)
    raw = arguments + call + _guard(symbols, returned) + following
    names = ('enter_progress_arguments_site', 'enter_progress_call_site', 'enter_progress_call_return',
        'enter_progress_guard_return', 'enter_arguments_site', 'enter_call_site', 'enter_call_return',
        'initial_frame', 'exec_fetch_context', 'runtime_state', 'fatal_status',
        native.EXPORTS['boot_progress'], native.EXPORTS['enter'])
    assert symbols['exec_fetch_context'] == symbols['runtime_state']
    for path in (linked, converted):
        parsed = elf(Path(path).read_bytes())
        assert all(parsed['symbols'][name]['value'] == symbols[name] for name in names)
        assert _bytes(parsed, site, len(raw)) == raw
    return dict(stage='enter', event=11, root_bytes=[512], machine_argument_words=3,
        argument_site=site, call_site=called, guard_return=end, status_bits=64,
        prior_timer_binding=timer, argument_bytes_hex=arguments.hex(), call_bytes_hex=call.hex(),
        status_guard_bytes_hex=_guard(symbols, returned).hex(), following_arguments_and_call_bytes_hex=following.hex(),
        full_runtime_view_and_event_bound=True, assembly_phase_or_stage_counter_publications=False)


def boot_progress_binding(linked, converted, symbols):
    calls = {stage: legacy.boot_progress_site_binding(linked, converted, symbols, stage)
        for stage in ('memory', 'return')}
    calls['enter'] = enter_progress_binding(linked, converted, symbols)
    assert len({row['call_site'] for row in calls.values()}) == 3
    assert 'snapshot_progress_call_site' not in symbols
    phase4 = previous.import_start_binding(linked, converted, symbols)
    return dict(native_export=native.EXPORTS['boot_progress'], events=[2, 11, 14], call_sites=3,
        calls=calls, retained_phase4_binding=phase4, original_provider_arguments_reloaded=True,
        assembly_phase_or_stage_counter_publications=False, status_bits=64,
        all_four_original_boot_boundaries_bound=True)


def boot_observe_binding(linked, converted, symbols):
    calls = {stage: legacy.boot_observe_site_binding(linked, converted, symbols, stage)
        for stage in ('memory_rsp', 'loader_alias_retire_count', 'loader_alias_retire_status')}
    sites = [row['call_site'] for row in calls.values()]
    assert len(set(sites)) == 3 and sites == sorted(sites)
    descriptor = legacy.descriptor_start_binding(linked, converted, symbols)
    assert descriptor['counter_offset'] == 4200 and descriptor['status_offset'] == 4208
    for field in ('provider_result_zero_extended', 'counter_increment_wraps_before_provider',
                  'previous_status_preserved_until_return', 'original_descriptor_provider_called_by_hia'):
        assert descriptor[field] is True
    assert descriptor['coordinator_status_bits'] == 64 and descriptor['provider_status_bits'] == 32
    assert descriptor['assembly_count_or_status_publications'] is False
    absent = {'descriptor_count_observe_call_site', 'descriptor_status_observe_call_site'} | REMOVED
    for path in (linked, converted):
        assert not absent & set(elf(Path(path).read_bytes())['symbols'])
    return dict(native_export=native.EXPORTS['boot_observe'], calls=calls, call_sites=3,
        retained_descriptor_binding=descriptor, timer_activation_binding=timer_binding(linked, converted, symbols),
        retained_descriptor_publication_boundaries=2, timer_hia_publication_boundaries=2,
        all_seven_original_boot_boundaries_bound=True, assembly_observation_publications=False,
        single_bsp_interrupts_disabled_required=True, runtime_qualified=False)

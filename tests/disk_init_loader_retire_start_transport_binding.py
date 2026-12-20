#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind runtime103's exact four scalar roots and complete retirement sequence."""
from __future__ import annotations
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retire-start transport checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_loader_retire_start_layout as layout
import disk_init_timer_activate_transport_binding as previous
legacy, import_transport = previous.legacy, previous.import_transport
elf, identity, sha = previous.elf, previous.identity, previous.sha
EXPORT, ORIGINAL = layout.EXPORT, 'native_disk_init_loader_alias_retire'
STACKS = previous.STACKS
REMOVED = {'loader_alias_retire_arguments_site', 'loader_alias_retire_call_site',
    'loader_alias_retire_call_return'} | {
    stage + '_observe_' + suffix
    for stage in ('loader_alias_retire_count', 'loader_alias_retire_status')
    for suffix in ('arguments_site', 'call_site', 'call_return', 'guard_return')}
_guard, _bytes = previous._guard, previous._bytes

def binding(linked, converted, symbols):
    layout.integration_binding()
    start, site = symbols['pages_call_return'], symbols['loader_retire_start_arguments_site']
    assert start + 9 == site == symbols['elf_pages_guard_return'] == symbols['loader_alias_retire_count_site']
    arguments = bytearray()
    for opcode, target in (('48 8d 3d', 'paging_request'), ('48 8d 35', 'pml4'),
            ('48 8d 15', 'loader_alias_retire_receipt'), ('48 8d 0d', 'loader_alias_retire_state')):
        arguments.extend(bytes.fromhex(opcode) + struct.pack('<i', symbols[target] - site - len(arguments) - 7))
    called, returned = symbols['loader_retire_start_call_site'], symbols['loader_retire_start_call_return']
    assert len(arguments) == 28 and site + 28 == called and returned == called + 5
    end = symbols['loader_retire_start_guard_return']
    assert returned + 9 == end == symbols['loader_alias_retire_guard_return'] == symbols['anon_init_arguments_site']
    assert symbols['anon_init_guard_return'] == symbols['stack_arguments_site']
    call = b'\xe8' + struct.pack('<i', symbols[EXPORT] - returned)
    raw = _guard(symbols, start) + arguments + call + _guard(symbols, returned)
    names = {'pages_call_return', 'loader_retire_start_arguments_site', 'elf_pages_guard_return',
        'loader_alias_retire_count_site', 'loader_retire_start_call_site', 'loader_retire_start_call_return',
        'loader_retire_start_guard_return', 'loader_alias_retire_guard_return', 'anon_init_arguments_site',
        'anon_init_guard_return', 'stack_arguments_site', 'paging_request', 'pml4',
        'loader_alias_retire_receipt', 'loader_alias_retire_state', 'fatal_status', EXPORT, ORIGINAL}
    assert not REMOVED & set(symbols)
    for path in (linked, converted):
        parsed = elf(Path(path).read_bytes())
        assert all(parsed['symbols'][name]['value'] == symbols[name] for name in names)
        assert not REMOVED & set(parsed['symbols'])
        assert _bytes(parsed, start, len(raw)) == raw
        text = parsed['sections']['.text']
        assert all(text['address'] <= symbols[name] < text['address'] + text['size'] for name in (EXPORT, ORIGINAL))
    return dict(native_export=EXPORT, retained_original_export=ORIGINAL,
        root_bytes=[320, 24576, 64, 16], machine_argument_words=4, status_bits=64,
        loader_alias_base=0x610000, loader_alias_bytes=20480,
        cleared_table_entry_indices=list(range(1552,1557)), local_same_cr3_reload_owned_by_hia=True,
        user_mappings_preserved=True, all_six_allocated_frames_retained=True,
        physical_frames_released=False, smp_or_concurrent_retirement_claimed=False,
        argument_site=site, call_site=called, call_return=returned, guard_return=end,
        elf_fill_guard_bytes_hex=_guard(symbols, start).hex(), argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(), status_guard_bytes_hex=_guard(symbols, returned).hex(),
        original_request_tables_receipt_arguments_preserved=True,
        observation_root='loader_alias_retire_state', observation_bytes=16, count_offset=0, status_offset=8,
        counter_increment_wraps_before_original_helper=True, previous_status_preserved_until_return=True,
        complete_original_status_published_by_hia=True, original_retirement_helper_called_once=True,
        assembly_observation_publications=False, obsolete_three_call_sites_absent=True,
        after_successful_native_elf_fill=True, before_anon_and_stack_initialization=True,
        anon_start_binding=legacy.anon_start_binding(linked, converted, symbols),
        single_bsp_interrupts_disabled_required=True, actual_retirement_still_requires_guest=True,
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
    specs = [('request', 'paging_request', 320, 8), ('tables', 'pml4', 24576, 4096),
             ('receipt', 'loader_alias_retire_receipt', 64, 8), ('observation', 'loader_alias_retire_state', 16, 8)]
    spans = sorted((symbols[name], symbols[name] + size) for _, name, size, _ in specs)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert symbols['loader_alias_retire_receipt'] == symbols['loader_alias_retire_state'] + 16
    assert symbols['anon_init_state'] == symbols['loader_alias_retire_receipt'] + 64
    assert symbols['user_memory_work'] == symbols['paging_request'] + 64
    assert symbols['user_second'] == symbols['user_first'] + 4096
    views = []
    for label, name, size, alignment in specs:
        start, end = symbols[name], symbols[name] + size
        assert start % alignment == 0
        assert symbols['__kernel_start'] <= start < end <= symbols['__kernel_end'] <= 0x5df000
        parent = roots['system_context' if label == 'request' else name]
        assert [row for row in roots.values() if start < row['end'] and row['start'] < end] == [parent]
        assert parent['start'] <= start < end <= parent['end']
        if label != 'request':
            assert (parent['start'], parent['end'], parent['bytes']) == (start, end, size)
        for stem, amount in STACKS:
            lower, upper = symbols[stem + '_stack'], symbols[stem + '_top']
            assert upper - lower == amount and lower % 16 == upper % 16 == 0
            assert end <= lower or upper <= start
        assert end <= symbols['user_first'] or symbols['user_first'] + 8192 <= start
        owners = []
        for image in current:
            assert image['symbols'][name]['value'] == start
            owners.append(import_transport._owner(image, start, end, 6))
            text = image['sections']['.text']
            assert end <= text['address'] or text['address'] + text['size'] <= start
            for readonly in roots.values():
                if readonly['kind'] == 'readonly':
                    assert end <= readonly['start'] or readonly['end'] <= start
            if label in ('receipt', 'observation'):
                section = image['sections']['.bss']
                assert section['type'] == 8 and image['symbols'][name]['section'] == section['index']
                assert section['address'] <= start < end <= section['address'] + section['size']
                assert owners[-1]['physical'] + owners[-1]['file_bytes'] <= start
        views.append(dict(name=label, symbol=name, address=start, bytes=size,
            alignment=alignment, resident_parent=parent, writable_loads=owners))
    comparisons = []
    for before, after in zip(old, current, strict=True):
        old_sections = {row['index']: name for name, row in before['sections'].items()}
        new_sections = {row['index']: name for name, row in after['sections'].items()}
        preserved = []
        for name, row in before['symbols'].items():
            section = old_sections.get(row['section'])
            if section not in ('.data', '.bss', '.rodata'):
                continue
            now = after['symbols'][name]
            assert new_sections[now['section']] == section
            assert all(row[key] == now[key] for key in ('info', 'other', 'size'))
            assert row['value'] - before['sections'][section]['address'] == now['value'] - after['sections'][section]['address']
            if section in ('.data', '.bss'):
                assert row['value'] == now['value'], name
            preserved.append(name)
        assert len(preserved) > 130
        assert set(preserved) == {name for name, row in after['symbols'].items()
            if new_sections.get(row['section']) in ('.data', '.bss', '.rodata')}
        for _, name, size, _ in specs:
            assert before['symbols'][name]['value'] == after['symbols'][name]['value'] == symbols[name]
            import_transport._owner(before, symbols[name], symbols[name] + size, 6)
        for stem, _ in STACKS:
            for suffix in ('_stack', '_top'):
                assert before['symbols'][stem + suffix]['value'] == after['symbols'][stem + suffix]['value'] == symbols[stem + suffix]
        comparisons.append(dict(bits=after['bits'], storage_symbols=preserved))
    original_symbols = {name: row['value'] for name, row in old[0]['symbols'].items()}
    original_retirement = legacy.loader_alias_retire_binding(*original_images, original_symbols)
    previous.timer_binding(*original_images, original_symbols)
    return dict(views=views, inherited_import_start_physical_binding=inherited,
        original_retirement_binding=original_retirement,
        image_pairs=[dict(original=identity(a), proposed=identity(b))
            for a, b in zip(original_images, (linked, converted), strict=True)],
        complete_storage_symbol_comparisons=comparisons, observation_exact_resident_root=True,
        observation_and_receipt_original_zero_fill=True, views_pairwise_disjoint=True,
        all_four_active_stacks_excluded=True, original_8192_byte_copy_window_excluded=True,
        code_and_immutable_inputs_excluded=True, no_new_resident_roots=True,
        all_writable_and_four_stack_addresses_unchanged=True,
        readonly_roots_bound_at_actual_linked_addresses=True, runtime_qualified=False)

def boot_observe_binding(linked, converted, symbols):
    memory = legacy.boot_observe_site_binding(linked, converted, symbols, 'memory_rsp')
    descriptor = legacy.descriptor_start_binding(linked, converted, symbols)
    timer = previous.timer_binding(linked, converted, symbols)
    retirement = binding(linked, converted, symbols)
    assert descriptor['counter_offset'] == 4200 and descriptor['status_offset'] == 4208
    for field in ('provider_result_zero_extended', 'counter_increment_wraps_before_provider',
                  'previous_status_preserved_until_return', 'original_descriptor_provider_called_by_hia'):
        assert descriptor[field] is True
    assert descriptor['coordinator_status_bits'] == 64 and descriptor['provider_status_bits'] == 32
    assert descriptor['assembly_count_or_status_publications'] is False
    absent = REMOVED | previous.REMOVED | {'descriptor_count_observe_call_site', 'descriptor_status_observe_call_site'}
    for path in (linked, converted):
        assert not absent & set(elf(Path(path).read_bytes())['symbols'])
    return dict(native_export=layout.predecessor.native.EXPORTS['boot_observe'],
        calls=dict(memory_rsp=memory), call_sites=1, retained_descriptor_binding=descriptor,
        timer_activation_binding=timer, loader_retirement_start_binding=retirement,
        retained_descriptor_publication_boundaries=2, timer_hia_publication_boundaries=2,
        retirement_hia_publication_boundaries=2, all_seven_original_boot_boundaries_bound=True,
        assembly_observation_publications=False, single_bsp_interrupts_disabled_required=True,
        runtime_qualified=False)

def pages_start_alias_binding(linked,boot,symbols):
    """Require original alias publication/reload/retirement for a normal runtime.

    Controlled refusal variants use the narrower pages caller byte binder and
    their own explicit changed-boundary proof; they cannot obtain this normal
    runtime qualification for changed architectural arguments.
    """
    caller=legacy.pages_start_binding(linked,boot,symbols)
    publication=legacy.paging_binding(linked,boot,symbols)
    retirement=binding(linked,boot,symbols)
    assert (publication['loader_alias'],publication['loader_alias_bytes'])==(0x610000,20480)
    assert publication['all_user_physical_pages_from_original_native_claim_receipt']
    assert publication['claim_receipt_address']==symbols['user_memory_work'] and publication['claim_receipt_bytes']==256
    assert (retirement['loader_alias_base'],retirement['loader_alias_bytes'])==(0x610000,20480)
    assert retirement['all_six_allocated_frames_retained'] and not retirement['physical_frames_released']
    return dict(native_export=caller['native_export'],loader_alias_virtual=0x610000,loader_alias_bytes=20480,
        loader_alias_publication=publication,loader_alias_retirement=retirement,
        strict_publication_reload_and_retirement_bytes_bound=True,
        loader_alias_reload_completed_before_use=True,loader_alias_retired_only_after_successful_pages=True,
        original_claim_receipt_consumed=True,physical_contiguity_required=False,
        final_alias_values_require_guest_observation=True)

def alias_source_binding():
    import inspect
    original = inspect.getsource(legacy.pages_start_alias_binding)
    expected = original.replace('caller=pages_start_binding(', 'caller=legacy.pages_start_binding(')
    expected = expected.replace('publication=paging_binding(', 'publication=legacy.paging_binding(')
    expected = expected.replace('retirement=loader_alias_retire_binding(', 'retirement=binding(')
    adapted = inspect.getsource(pages_start_alias_binding)
    assert adapted == expected
    return dict(original_function_sha256=sha(original.encode()),
        adapted_function_sha256=sha(adapted.encode()), original_checks_unchanged=True,
        changed_calls=['qualified original pages binding', 'qualified original paging binding',
                       'explicit runtime103 retirement binding'])

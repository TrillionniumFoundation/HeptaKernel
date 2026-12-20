#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive runtime102's sole assembly change and preserve every storage symbol."""
from __future__ import annotations
from collections import Counter
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-activate layout checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_import_start_runtime as predecessor
import disk_init_import_start_layout as storage

BASE_SHA256 = '01cd5f33da2e2be48256c14209d9a6e63e17babb39ec76375b967d1bac8c265a'
BOOT = ROOT / 'arch/x86_64/disk_init_timer_activate_boot.S'
LINKER = predecessor.LINKER
EXPORT = 'native_disk_init_timer_activate'
OLD_TIMER = '''timer_start_count_site:
timer_start_count_observe_arguments_site:
    xorl %ecx,%ecx
    leaq timer_start_state(%rip),%rdi
    movl $16,%esi
    movl $0,%edx
timer_start_count_observe_call_site:
    call native_disk_init_boot_observe
timer_start_count_observe_call_return:
    testq %rax,%rax
    jne fatal_status
timer_start_count_observe_guard_return:
timer_start_arguments_site:
    leaq irq_state(%rip),%rdi
    leaq gs_descriptor(%rip),%rsi
    leaq irq_top(%rip),%rdx
timer_start_call_site:
    call native_disk_init_timer_start
timer_start_call_return:
timer_start_status_observe_arguments_site:
    movq %rax,%rcx
    leaq timer_start_state(%rip),%rdi
    movl $16,%esi
    movl $1,%edx
timer_start_status_observe_call_site:
    call native_disk_init_boot_observe
timer_start_status_observe_call_return:
    testq %rax,%rax
    jne fatal_status
timer_start_status_observe_guard_return:
timer_start_guard_return:
'''
NEW_TIMER = '''timer_activate_arguments_site:
    /* The HIA owner publishes count, calls the unchanged terminal, then status. */
    leaq timer_start_state(%rip),%rdi
    movl $16,%esi
    leaq irq_state(%rip),%rdx
    leaq gs_descriptor(%rip),%rcx
    leaq irq_top(%rip),%r8
timer_activate_call_site:
    call native_disk_init_timer_activate
timer_activate_call_return:
    testq %rax,%rax
    jne fatal_status
timer_activate_guard_return:
'''
CALLS = dict(predecessor.CALLS)
assert CALLS.pop('timer_start') == 'native_disk_init_timer_start'
for stage in ('timer_start_count', 'timer_start_status'):
    assert CALLS.pop(stage + '_observe') == 'native_disk_init_boot_observe'
CALLS['timer_activate'] = EXPORT
assert len(CALLS) == 31
assert Counter(CALLS.values())['native_disk_init_boot_observe'] == 3
assert Counter(CALLS.values())['native_disk_init_boot_progress'] == 3


def derive(original):
    assert storage.sha(original) == BASE_SHA256
    text = original.decode()
    assert text.count(OLD_TIMER) == 1 and NEW_TIMER not in text
    result = text.replace(OLD_TIMER, NEW_TIMER, 1)
    calls = Counter(re.findall(r'^\s+call ([A-Za-z_0-9]+)\s*$', result, re.M))
    assert calls == Counter(CALLS.values()) and sum(calls.values()) == 31
    return result.encode()


def restore(proposed):
    text = proposed.decode()
    assert text.count(NEW_TIMER) == 1 and OLD_TIMER not in text
    original = text.replace(NEW_TIMER, OLD_TIMER, 1).encode()
    assert storage.sha(original) == BASE_SHA256 and derive(original) == proposed
    return original


def source_contract():
    old, new = predecessor.BOOT.read_bytes(), BOOT.read_bytes()
    assert derive(old) == new and restore(new) == old
    preserved = predecessor.source_contract()
    return dict(schema='heptakernel.timer-activate-image-source-contract.v1',
        predecessor=preserved, original_assembly=predecessor.identity(predecessor.BOOT),
        proposed_assembly=predecessor.identity(BOOT), linker=predecessor.identity(LINKER),
        original_assembly_calls=33, current_assembly_calls=31,
        replaced_provider_and_observer_calls=3, added_hia_coordinator_calls=1,
        all_other_source_bytes_unchanged=True, storage_source_bytes_unchanged=True,
        runtime_qualified=False)


def _calls(parsed):
    code = parsed['sections']['.text.boot']['data']
    calls = Counter()
    for row in storage.relocation_rows(parsed, '.rela.text.boot'):
        if row['kind'] == 4:
            at = row['offset']
            assert code[at - 1:at + 4] == b'\xe8' + bytes(4)
            assert row['symbol']['section'] == 0 and row['addend'] == -4
            calls[row['symbol']['name']] += 1
    return calls


def bind_storage_objects(original, proposed):
    assert struct.unpack_from('<HH', original, 16) == struct.unpack_from('<HH', proposed, 16) == (1, 62)
    before, after = storage.elf(original), storage.elf(proposed)
    symbols = storage.storage_symbols(before)
    assert symbols == storage.storage_symbols(after)
    sections = []
    for name in ('.data', '.rodata', '.bss', '.multiboot'):
        a, b = before['sections'][name], after['sections'][name]
        assert all(a[key] == b[key] for key in ('type', 'flags', 'size', 'alignment'))
        if name == '.bss':
            assert a['type'] == 8
        else:
            assert len(a['data']) == a['size'] and a['data'] == b['data']
        sections.append(dict(name=name, bytes=a['size'], alignment=a['alignment'],
            source_bytes_identical=True))
    relocations = {name: storage.bind_relocations(before, after, name)
        for name in before['sections'] if name in ('.rela.data', '.rela.rodata')}
    assert _calls(before) == Counter(predecessor.CALLS.values())
    assert _calls(after) == Counter(CALLS.values())
    assert len(symbols) > 130 and symbols['timer_start_state']['section'] == '.bss'
    assert symbols['timer_start_state']['value'] == symbols['irq_state']['value'] + 256
    assert symbols['pmm_init_state']['value'] == symbols['timer_start_state']['value'] + 16
    return dict(schema='heptakernel.timer-activate-storage-layout.v1', storage_symbols=symbols,
        sections=sections, storage_relocations=relocations, new_resident_roots=0,
        original_storage_symbol_count=len(symbols), every_original_storage_symbol_preserved=True,
        original_calls=33, current_calls=31, object_call_inventory=dict(_calls(after)),
        object_bytes_only=True, native_entries=0, guest_executions=0)


def call_binding(linked, converted, symbols):
    rows = []
    for stem, export in CALLS.items():
        site, returned = symbols[stem + '_call_site'], symbols[stem + '_call_return']
        assert returned == site + 5
        wanted = b'\xe8' + struct.pack('<i', symbols[export] - returned)
        for path in (linked, converted):
            parsed = predecessor.elf(Path(path).read_bytes())
            for name in (stem + '_call_site', stem + '_call_return', export):
                assert parsed['symbols'][name]['value'] == symbols[name]
            assert predecessor.native.disk.block.section_bytes_at(parsed, site, 5) == wanted
        rows.append(dict(name=stem, export=export, address=site, target=symbols[export], bytes_hex=wanted.hex()))
    assert len(rows) == len({row['address'] for row in rows}) == 31
    return rows

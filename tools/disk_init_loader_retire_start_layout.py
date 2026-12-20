#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive runtime103's sole assembly change and preserve every storage symbol."""
from __future__ import annotations
from collections import Counter
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retire-start layout checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_timer_activate_runtime as predecessor
import disk_init_import_start_layout as storage

BASE_SHA256 = 'deab57a6c6035a0056a5cea0a90cdaf4e38ca692a628777243916dc43957c1d7'
BOOT = ROOT / 'arch/x86_64/disk_init_loader_retire_start_boot.S'
LINKER = predecessor.LINKER
EXPORT = 'native_disk_init_loader_retire_start'
OLD_RETIRE = '''loader_alias_retire_count_site:
loader_alias_retire_count_observe_arguments_site:
    xorl %ecx,%ecx
    leaq loader_alias_retire_state(%rip),%rdi
    movl $16,%esi
    movl $0,%edx
loader_alias_retire_count_observe_call_site:
    call native_disk_init_boot_observe
loader_alias_retire_count_observe_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_count_observe_guard_return:
loader_alias_retire_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
loader_alias_retire_call_site:
    call native_disk_init_loader_alias_retire
loader_alias_retire_call_return:
loader_alias_retire_status_observe_arguments_site:
    movq %rax,%rcx
    leaq loader_alias_retire_state(%rip),%rdi
    movl $16,%esi
    movl $1,%edx
loader_alias_retire_status_observe_call_site:
    call native_disk_init_boot_observe
loader_alias_retire_status_observe_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_status_observe_guard_return:
loader_alias_retire_guard_return:
'''
NEW_RETIRE = '''loader_alias_retire_count_site:
loader_retire_start_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
    leaq loader_alias_retire_state(%rip),%rcx
loader_retire_start_call_site:
    call native_disk_init_loader_retire_start
loader_retire_start_call_return:
    testq %rax,%rax
    jne fatal_status
loader_retire_start_guard_return:
loader_alias_retire_guard_return:
'''
CALLS = dict(predecessor.CALLS)
assert CALLS.pop('loader_alias_retire') == 'native_disk_init_loader_alias_retire'
for stage in ('loader_alias_retire_count', 'loader_alias_retire_status'):
    assert CALLS.pop(stage + '_observe') == 'native_disk_init_boot_observe'
CALLS['loader_retire_start'] = EXPORT
assert len(CALLS) == 29
assert Counter(CALLS.values())['native_disk_init_boot_observe'] == 1
assert Counter(CALLS.values())['native_disk_init_boot_progress'] == 3


def derive(original):
    assert storage.sha(original) == BASE_SHA256
    text = original.decode()
    assert text.count(OLD_RETIRE) == 1 and NEW_RETIRE not in text
    result = text.replace(OLD_RETIRE, NEW_RETIRE, 1)
    calls = Counter(re.findall(r'^\s+call ([A-Za-z_0-9]+)\s*$', result, re.M))
    assert calls == Counter(CALLS.values()) and sum(calls.values()) == 29
    return result.encode()


def restore(proposed):
    text = proposed.decode()
    assert text.count(NEW_RETIRE) == 1 and OLD_RETIRE not in text
    original = text.replace(NEW_RETIRE, OLD_RETIRE, 1).encode()
    assert storage.sha(original) == BASE_SHA256 and derive(original) == proposed
    return original


def source_contract():
    old, new = predecessor.BOOT.read_bytes(), BOOT.read_bytes()
    assert derive(old) == new and restore(new) == old
    preserved = predecessor.source_contract()
    return dict(schema='heptakernel.loader-retire-start-image-source-contract.v1',
        predecessor=preserved, original_assembly=predecessor.identity(predecessor.BOOT),
        proposed_assembly=predecessor.identity(BOOT), linker=predecessor.identity(LINKER),
        original_assembly_calls=31, current_assembly_calls=29,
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
    assert len(symbols) > 130 and symbols['loader_alias_retire_state']['section'] == '.bss'
    assert symbols['loader_alias_retire_receipt']['value'] == symbols['loader_alias_retire_state']['value'] + 16
    assert symbols['anon_init_state']['value'] == symbols['loader_alias_retire_receipt']['value'] + 64
    return dict(schema='heptakernel.loader-retire-start-storage-layout.v1', storage_symbols=symbols,
        sections=sections, storage_relocations=relocations, new_resident_roots=0,
        original_storage_symbol_count=len(symbols), every_original_storage_symbol_preserved=True,
        original_calls=31, current_calls=29, object_call_inventory=dict(_calls(after)),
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
    assert len(rows) == len({row['address'] for row in rows}) == 29
    return rows

CONTRACT = {'schema': 'heptakernel.disk-init-loader-retire-start-runtime-abi.v1',
 'component_abi': 'compatibility/disk-init-loader-retire-start-abi.json',
 'component_source_sha256': '46e61ed9eb21594736d34e361ca49a912602e4c6a940256d322956e603a7c968',
 'profile': 'hepta.hia.program.kernel-tlb.v1',
 'original_runtime': 'explicit-runtime102',
 'original_assembly_sha256': 'deab57a6c6035a0056a5cea0a90cdaf4e38ca692a628777243916dc43957c1d7',
 'original_terminal': 'native_disk_init_loader_alias_retire',
 'wrapper_export': 'native_disk_init_loader_retire_start',
 'preserved_native_objects': 102,
 'added_native_objects': 1,
 'total_native_objects': 103,
 'original_terminal_object_retained': True,
 'original_internal_native_functions_preserved': 17,
 'additional_compiler_profiles': 0,
 'ordinary_graphs_added': 0,
 'ordinary_metadata_added': False,
 'bootcall_metadata_unchanged': True,
 'timercall_metadata_unchanged': True,
 'production_assembly_calls_before': 31,
 'production_assembly_calls_after': 29,
 'replaced_assembly_calls': 3,
 'added_assembly_calls': 1,
 'remaining_boot_observe_calls': 1,
 'boot_progress_calls': 3,
 'argument_order': ['paging_request',
                    'pml4',
                    'loader_alias_retire_receipt',
                    'loader_alias_retire_state'],
 'root_bytes': [320, 24576, 64, 16],
 'root_alignments': [8, 4096, 8, 8],
 'observation': {'symbol': 'loader_alias_retire_state',
                 'bytes': 16,
                 'count_offset': 0,
                 'status_offset': 8},
 'machine_argument_words': 4,
 'full_width_status_bits': 64,
 'no_new_resident_roots': True,
 'original_elf_fill_and_anon_anchor_labels_retained': True,
 'all_writable_and_four_stack_addresses_unchanged': True,
 'readonly_roots_bound_at_actual_linked_addresses': True,
 'observation_copy_window_exclusion_required': True,
 'original_four_stack_provers_unchanged': True,
 'all_four_runtime_stack_proofs_required': True,
 'standalone_stack_bytes': 65536,
 'minimum_capacity_multiple': 3,
 'additional_reserve_bytes': 4096,
 'original_source_context_verification_required': True,
 'reused_input_bytes_must_equal_current_requirements': True,
 'source_provenance_relabelled': False,
 'original_guest_oracles_required': True,
 'default_runtime_unchanged': True,
 'explicit_runtime102_unchanged': True,
 'physical_workspace_activation_qualified': False,
 'runtime_qualified': False,
 'full_linux_acceptance': 'HOLD'}
def integration_binding():
    import json
    import disk_init_loader_retire_start_build_support as component
    abi = ROOT / 'compatibility/disk-init-loader-retire-start-runtime-abi.json'
    assert json.loads(abi.read_bytes()) == CONTRACT
    source = component.source_binding()
    assert source['source']['sha256'] == CONTRACT['component_source_sha256']
    return dict(contract=CONTRACT, contract_file=predecessor.identity(abi),
        component_source=source['source'], component_abi=source['abi'], runtime_qualified=False)

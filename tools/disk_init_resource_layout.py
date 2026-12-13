#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the bounded disk-init arena and its explicitly selected terminals.

The legacy entry and device sources retain their original address contracts.
Disk-init selects derived terminals before native compilation and sealing.
Every owner adaptation is reversed to a fixed predecessor source digest.
"""
from __future__ import annotations
import hashlib
import json
import re
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Resource-layout verification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
ABI = ROOT / 'compatibility/disk-init-resource-layout-abi.json'
LEGACY_PROFILE = 'legacy-fixed-v1'
ARENA_PROFILE = 'disk-init-arena-v1'
KERNEL_START, KERNEL_LIMIT, WRITABLE_FLOOR = 0x100000, 0x5df000, 0x400000
IDENTITY_LIMIT, DMA, CTX = 0x600000, 0x5e0000, 0x5f0000
DMA_BYTES, CTX_BYTES = 0x9000, 256
CANONICAL_OWNERS = (
    'disk_boot_memory', 'disk_init_descriptor_tables',
    'disk_init_user_paging', 'disk_init_user_context', 'disk_init_loader_alias_retire',
    'disk_init_timer_start', 'disk_init_timer_irq', 'disk_init_anon_coordinator',
    'disk_init_vm_frame',
    'disk_init_usercopy_plan', 'disk_init_usercopy_transfer',
)
TERMINALS = {
    'gs': ('src/x86_vfs_syscall_gs.hepta', 'src/disk_init_syscall_gs.hepta'),
    'setup': ('src/x86_syscall_setup.hepta', 'src/disk_init_syscall_setup.hepta'),
    'snapshot': ('src/x86_virtio_blk_snapshot.hepta', 'src/disk_init_virtio_blk_snapshot.hepta'),
    'snapshot_driver': ('src/x86_virtio_blk_legacy_access.hepta', 'src/disk_init_virtio_blk_access.hepta'),
}
QUALIFICATION_OWNERS = {
    'src/disk_init_arena_' + name + '.hepta': 'src/disk_init_' + name + '.hepta'
    for name in ('pmm', 'anon_publish', 'anon_zero')
}
LEGACY_PRIVILEGED_ABI = ROOT / 'compatibility/disk-init-anon-privileged-abi.json'
ARENA_PRIVILEGED_ABI = ROOT / 'compatibility/disk-init-arena-anon-privileged-abi.json'
LEGACY_PRIVILEGED_ABI_SHA256 = 'b9309001e5f0c65230a40f0b9f3ae2ffd76a778d645c41282afb7630a67f15f1'
BASELINE_SHA256 = {
    "src/disk_init_syscall_setup.hepta": "0934e3db93cc38fc4bd5de9d5d8c4e090d4c47ba55d129cfc791fb6607d9daab",
    "src/disk_boot_memory.hepta": "3dc587b058685f2ec89b02ea788b62f8acef9f5047df74c716abf3423edfe613",
    "src/disk_init_anon_coordinator.hepta": "08acd1e2d07f82b5c0512dee834b3d6fa1fee5bdd45f427a6d739de8d14419b2",
    "src/disk_init_arena_anon_publish.hepta": "8ad9282321c3fc6ca0b58e9e7c81d12c043f0d6dfe0898cdf9ef158872602804",
    "src/disk_init_arena_anon_zero.hepta": "df2f819159a321a6d1034fece3b6dd99c2c53982adf4561fe5b2f7c086f91029",
    "src/disk_init_descriptor_tables.hepta": "ecd56cb834f6e90f286bfced01fe4cee38f51584380db504ba478cc82fadded1",
    "src/disk_init_loader_alias_retire.hepta": "0f378d9841ce1f0e1e72783f0a07878c32a4cd577d56f55e2ff3a344fe4569e3",
    "src/disk_init_arena_pmm.hepta": "301bedd412957834f5a597590aa28c1f17a2121123548b85e019cd11a5e1651b",
    "src/disk_init_syscall_gs.hepta": "ae6468d9935f09c10db86dad452ca3ae55c30ded9d44ae267a313f44c3c44b8e",
    "src/disk_init_timer_irq.hepta": "ad1d92b8cd86cbe2552797eaefcc33ac3d4a477b3f1537cd758fa001d4faa4c3",
    "src/disk_init_timer_start.hepta": "bd75661a7e286e34dea084131c023f1f2406d93f59081482cef88450db57239b",
    "src/disk_init_user_context.hepta": "8cdbef5a79e27b7741609eaea9f8ce3da1a789c4a91f67ee29fe4d87ac444285",
    "src/disk_init_user_paging.hepta": "401a73847fe6d7781deb2f976c79a51b48b7e1160a73e39126a1d6fde37df808",
    "src/disk_init_usercopy_plan.hepta": "0e3441288fd82123321c389905b16f0093a2189591307ee195387c75d7c0d9c6",
    "src/disk_init_usercopy_transfer.hepta": "abb9db9e0757c2569b113ec0990d79f2fbf5f5980ed2feed290b7ad5985dce77",
    "src/disk_init_virtio_blk_access.hepta": "92a8c30bad56e90cee31be2e1a59ba7ed27a14cfa0487e2a1a37bce0361bee29",
    "src/disk_init_virtio_blk_snapshot.hepta": "1cc8805079bee08887ac4f8104e931ae27f67affdefdfc192bbcf72b234255cf",
    "src/disk_init_vm_frame.hepta": "0fb2e3b3cd6befffd6d04eaef5da8c88ccc56b339ac6d616e2e44848a8330c3a"
}
GEOMETRY = {
    'kernel_start': KERNEL_START, 'kernel_end_maximum': KERNEL_LIMIT,
    'writable_load_floor': WRITABLE_FLOOR, 'unaffected_identity_exclusive_maximum': IDENTITY_LIMIT,
    'dma': {'address': DMA, 'bytes': DMA_BYTES, 'reservation': [DMA - 4096, DMA + DMA_BYTES + 4096],
            'queue_pfn': DMA >> 12, 'queue_size': 1024, 'header_offset': 0x8000,
            'payload_offset': 0x8200, 'status_offset': 0x8400},
    'device_context': {'address': CTX, 'bytes': CTX_BYTES, 'reservation': [CTX - 4096, CTX + 4096]},
    'legacy_user_virtual_window': [0x600000, 0x602000],
    'loader_alias_window': [0x610000, 0x616000],
    'modified_identity_window': [0x600000, 0x800000],
    'snapshot': {'address': 0x800000, 'bytes': 0x400000, 'reservation': [0x7ff000, 0xc01000]},
    'pmm_window': [0xc01000, 0x4000000], 'permanent_excluded_prefix': [0, 0xc01000],
    'unchanged_identity_pde_indices': [0, 1, 2],
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def load_abi():
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-resource-layout-abi.v1'
    assert abi['profile'] == ARENA_PROFILE and abi['geometry'] == GEOMETRY
    expected = {'src/' + name + '.hepta' for name in CANONICAL_OWNERS}
    expected.update(row[1] for row in TERMINALS.values())
    expected.update(QUALIFICATION_OWNERS)
    assert set(abi['source_adaptations']) == set(BASELINE_SHA256) == expected
    assert abi['full_linux_acceptance'] == 'HOLD'
    assert abi['legacy_terminal_sources_unchanged'] and not abi['arbitrary_kernel_placement_qualified']
    reservations = [GEOMETRY['dma']['reservation'], GEOMETRY['device_context']['reservation'],
                    GEOMETRY['snapshot']['reservation']]
    assert KERNEL_LIMIT == reservations[0][0]
    assert all(a[1] <= b[0] for a, b in zip(reservations, reservations[1:]))
    assert DMA + DMA_BYTES + 4096 <= CTX - 4096 and CTX + 4096 < IDENTITY_LIMIT
    assert DMA % 4096 == CTX % 4096 == KERNEL_LIMIT % 4096 == 0
    assert GEOMETRY['snapshot']['reservation'][1] == GEOMETRY['pmm_window'][0]
    return abi


def literal_edit_value(line):
    """Accept one complete integer constant line with exactly one JSON key."""
    assert isinstance(line, str) and '\n' not in line and '\r' not in line
    match = re.fullmatch(r'([ \t]+[A-Za-z_][A-Za-z0-9_]*:(?:u8|u16|u32|u64|usize) = const\(\) )(\{.*\})', line)
    assert match is not None, ('not a complete constant line', line)
    pairs = json.loads(match[2], object_pairs_hook=lambda entries: entries)
    assert type(pairs) is list and len(pairs) == 1 and pairs[0][0] == 'value', ('not one value key', line)
    value = pairs[0][1]
    assert type(value) is int, ('not an integer literal', line)
    return match[1], value


def restore_source(relative, raw=None):
    """Reverse only the declared complete constant lines, then verify all bytes."""
    row = load_abi()['source_adaptations'][relative]
    raw = (ROOT / relative).read_bytes() if raw is None else raw
    assert sha(raw) == row['after_sha256'], ('adapted source differs', relative)
    restored = raw
    assert row['before_sha256'] == BASELINE_SHA256[relative]
    assert row['literal_edits'] and row['all_other_source_bytes_unchanged']
    for edit in row['literal_edits']:
        before_prefix, old = literal_edit_value(edit['before'])
        after_prefix, new = literal_edit_value(edit['after'])
        assert before_prefix == after_prefix
        changes = {0x3ff000: KERNEL_LIMIT}
        if relative in ('src/disk_boot_memory.hepta', 'src/disk_init_arena_pmm.hepta'):
            changes.update({0x40a000: DMA + DMA_BYTES + 4096,
                            0x4ff000: CTX - 4096, 0x501000: CTX + 4096})
        elif relative == TERMINALS['gs'][1]:
            changes = {0x400000: KERNEL_LIMIT, 0x3ffff0: KERNEL_LIMIT - 16}
        elif relative == TERMINALS['setup'][1]:
            changes = {0x400000 - 72: KERNEL_LIMIT - 72,
                       0xffff800000400000: 0xffff800000000000 + KERNEL_LIMIT}
        elif relative in ('src/disk_init_timer_start.hepta', 'src/disk_init_timer_irq.hepta'):
            changes.update({0x3ff000 - 256: KERNEL_LIMIT - 256,
                            0x3ff000 - 32: KERNEL_LIMIT - 32})
        elif relative in (TERMINALS['snapshot'][1], TERMINALS['snapshot_driver'][1]):
            changes = {0x400000: DMA, 0x500000: CTX, 0x408200: DMA + 0x8200}
            if relative == TERMINALS['snapshot_driver'][1]:
                changes.update({0x408000: DMA + 0x8000, 0x408400: DMA + 0x8400})
                if before_prefix.strip().split(':', 1)[0] in ('b17_c201', 'b17_c207', 'b0_c20', 'b1_c60'):
                    changes[1024] = DMA >> 12
        assert old in changes and new == changes[old], ('literal not derived from resource geometry', relative, edit)
        before = (edit['before'] + '\n').encode()
        after = (edit['after'] + '\n').encode()
        assert before != after and b' = const() {"value":' in before and b' = const() {"value":' in after
        assert edit['occurrences'] > 0 and restored.count(after) == edit['occurrences'], (relative, edit)
        restored = restored.replace(after, before)
    assert sha(restored) == BASELINE_SHA256[relative], ('predecessor source differs', relative)
    assert hashlib.sha1(b'blob ' + str(len(restored)).encode() + b'\0' + restored).hexdigest() == row['before_git_blob_sha1']
    if row['before_source'] != relative:
        assert (ROOT / row['before_source']).read_bytes() == restored, ('legacy source changed', relative)
    return restored


def adaptation_binding(relative):
    row = load_abi()['source_adaptations'][relative]
    restored = restore_source(relative)
    return dict(source=identity(ROOT / relative), predecessor_source=row['before_source'],
                predecessor_sha256=sha(restored), predecessor_git_blob_sha1=row['before_git_blob_sha1'],
                declared_literal_sites=sum(edit['occurrences'] for edit in row['literal_edits']),
                complete_source_reverse_binding=True, all_other_source_bytes_unchanged=True)


def source_paths():
    abi = load_abi()
    return {Path(__file__).resolve(), ABI, LEGACY_PRIVILEGED_ABI, ARENA_PRIVILEGED_ABI,
            *(ROOT / path for path in abi['source_adaptations']),
            *(ROOT / row[0] for row in TERMINALS.values()),
            *(ROOT / path for path in QUALIFICATION_OWNERS.values())}


def privileged_abi_binding():
    """Keep the released compiler fixture intact and bind the selected arena ABI."""
    original = LEGACY_PRIVILEGED_ABI.read_bytes()
    assert sha(original) == LEGACY_PRIVILEGED_ABI_SHA256
    expected = json.loads(original)
    expected['literal_kernel_range'] = [KERNEL_START, KERNEL_LIMIT]
    expected['resource_layout_profile'] = ARENA_PROFILE
    for name, row in expected['entries'].items():
        selected = 'src/disk_init_arena_anon_' + name + '.hepta'
        assert QUALIFICATION_OWNERS[selected] == row['source']
        restore_source(selected)
        row['source'] = selected
        row['source_sha256'] = sha((ROOT / selected).read_bytes())
    for row in expected['retained_helpers']:
        if row['source'] in BASELINE_SHA256:
            restore_source(row['source'])
            row['source_sha256'] = sha((ROOT / row['source']).read_bytes())
    assert json.loads(ARENA_PRIVILEGED_ABI.read_bytes()) == expected
    return dict(profile=ARENA_PROFILE, selected=identity(ARENA_PRIVILEGED_ABI),
                released_fixture=identity(LEGACY_PRIVILEGED_ABI),
                compiler_qualification_fixture_unchanged=True,
                changed_fields=['literal_kernel_range', 'resource_layout_profile',
                                'entries.source', 'entries.source_sha256',
                                'retained_helpers.source_sha256'])


def binding():
    abi = load_abi()
    return dict(profile=ARENA_PROFILE, abi=identity(ABI), geometry=GEOMETRY,
                source_adaptations={path: adaptation_binding(path) for path in sorted(abi['source_adaptations'])},
                privileged_abi=privileged_abi_binding(),
                complete_fixed_reservations_disjoint=True, all_active_roots_below_modified_identity_window=True,
                pmm_allocatable_window_unchanged=True, full_linux_acceptance='HOLD')


def terminal_source_paths(profile=LEGACY_PROFILE):
    assert profile in (LEGACY_PROFILE, ARENA_PROFILE)
    result = {Path(__file__).resolve(), ABI, *(ROOT / row[0] for row in TERMINALS.values())}
    if profile == ARENA_PROFILE:
        result.update(ROOT / row[1] for row in TERMINALS.values())
    return result


def terminal_source(kind, profile=LEGACY_PROFILE):
    assert kind in TERMINALS and profile in (LEGACY_PROFILE, ARENA_PROFILE)
    old, new = TERMINALS[kind]
    if profile == ARENA_PROFILE:
        restore_source(new)
        return (ROOT / new).read_bytes()
    assert sha((ROOT / old).read_bytes()) == BASELINE_SHA256[new], ('legacy terminal changed', old)
    return (ROOT / old).read_bytes()


def terminal_binding(profile=LEGACY_PROFILE):
    assert profile in (LEGACY_PROFILE, ARENA_PROFILE)
    source = {}
    for kind, (old, new) in TERMINALS.items():
        raw = terminal_source(kind, profile)
        source[kind] = dict(source=identity(ROOT / (new if profile == ARENA_PROFILE else old)),
                            compile_input_sha256=sha(raw))
        if profile == ARENA_PROFILE:
            source[kind]['derivation'] = adaptation_binding(new)
    return dict(profile=profile, layout_abi=identity(ABI), terminals=source,
                kernel_exclusive_maximum=KERNEL_LIMIT if profile == ARENA_PROFILE else 0x400000,
                device_context=CTX if profile == ARENA_PROFILE else 0x500000,
                dma=DMA if profile == ARENA_PROFILE else 0x400000,
                queue_pfn=(DMA if profile == ARENA_PROFILE else 0x400000) >> 12,
                selected_before_compile_and_seal=True, public_elf_symbols_unchanged=True,
                legacy_sources_unchanged=True, full_linux_acceptance='HOLD')


def verify_terminals(receipt, standalone):
    profile = receipt['profile']
    assert receipt == terminal_binding(profile)
    assert Path(standalone['gs']['source']['path']).read_bytes() == terminal_source('gs', profile)
    assert Path(standalone['setup']['source']['path']).read_bytes() == terminal_source('setup', profile)
    snapshot = terminal_source('snapshot', profile)
    driver = terminal_source('snapshot_driver', profile)
    header = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
    assert snapshot.startswith(header) and driver.startswith(header)
    composed = snapshot.rstrip() + b'\n' + driver[len(header):].replace(b'fn f0(', b'fn snapshot_block_driver(', 1)
    assert Path(standalone['snapshot']['source']['path']).read_bytes() == composed


if __name__ == '__main__':
    print(json.dumps(binding(), indent=2, sort_keys=True))

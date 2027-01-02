#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate three already-read byte snapshots of the retired copy geometry.

All addresses here are unsigned integer values in caller-supplied bytes. No
address is dereferenced, no page table is changed, and no subject is executed.
This checks two tables and scalar header geometry, not header authenticity,
current CR3, processor mode, retirement completion, or full publisher admission.
The caller must separately bind the protected header to its trusted context.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'src/disk_init_loader_alias_retire.hepta'
SOURCE_SHA256 = '5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec'
FUNCTION_SHA256 = {
    'retire_expected': 'c50adbd74f54fd5ecc3dcf1290457708f977504ea03b1831430320ce8430c870',
    'retire_clear': '79b78cdc427c8383cafc6d75dcbba1953f701f8cdf315f338962fed890201faf',
    'retire_bootstrap': '6dabed70afedf2ae1b665b9a78ec84b4b7c9e34422225e97cdb393ac6066d782',
    'retire_leaf': '21a4af6cce18aa21fa2b82abf97513b9bcf16c19e72a0bfa138cd4f1a4160d88',
    'retire_tables': '85c6c0b6c214be0641ac190d41756dd5a6e885fda347b9ba0aa53a755e20093d',
    'retire_parents': '186ea9cb2edea0ae63492c17faaf2592b9730f7c5b1f9a91c48db77e84568ffb',
    'retire_request': 'e590cf9e20d130fdbcc0b360d94ce3ba8e367b2a254acdf9ad7b4076b3dee72e',
    'retire_geometry': '35c569b1a36173e2cb39615d1b9dc05eb0b0aca0f489a6c4d88308e5ee4942bf',
    'retire_numeric_extent': '3f56548212836f79cb198104912bad7328c40fd65a7b7a05f4f948565fe979bf',
}
PAGE = 4096
ENTRIES = 512
NX = 1 << 63
ACCESSED, DIRTY = 0x20, 0x40
AD = ACCESSED | DIRTY
PROTECTED_FIRST, PROTECTED_LIMIT = 0x100000, 0x5df000
ROOT_BYTES = 6 * PAGE
COPY_BYTES = 2 * PAGE
SIZES = (64, PAGE, PAGE)
SUPERVISOR_FRAME = 0x7ff000
SUPERVISOR_ENTRY = SUPERVISOR_FRAME | NX | 3


def source_binding(source_path=None):
    """Bind the manually reviewed producer; do not interpret its instructions."""
    path = ROOT / SOURCE if source_path is None else Path(source_path)
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SOURCE_SHA256:
        raise ValueError('loader-retirement source changed; geometry needs a new review')
    functions = {}
    expected_body = None
    for name, expected in FUNCTION_SHA256.items():
        begin = raw.index(('fn ' + name + '(').encode())
        end = raw.index(b'\nend\n', begin) + len(b'\nend\n')
        body = raw[begin:end]
        observed = hashlib.sha256(body).hexdigest()
        if observed != expected:
            raise ValueError(('reviewed function changed', name))
        functions[name] = dict(bytes=len(body), sha256=observed)
        if name == 'retire_expected': expected_body = body
    # Parse only the fixed producer's guard const literal. This is not HIA
    # evaluation, and it never supplies the model's expected table entries.
    guard = re.search(rb'^block guard\([^\n]*\)\n([\s\S]*?)(?=^block )', expected_body, re.M)
    if guard is None: raise ValueError('reviewed producer guard block missing')
    literal = re.search(rb'const\(\) (\{"value":\d+\})', guard[1])
    if literal is None: raise ValueError('reviewed producer guard constant missing')
    producer_entry = json.loads(literal[1])['value']
    if producer_entry != SUPERVISOR_ENTRY:
        raise ValueError('model supervisor entry differs from the fixed producer literal')
    return dict(path=str(path.resolve()), bytes=len(raw), sha256=digest, functions=functions,
        source_evaluations=0, producer_supervisor_entry_literal=producer_entry, facts={
            'kernel_pd_entries': ENTRIES,
            'copy_parent_slot': 3,
            'copy_parent_root_offset': 12288,
            'copy_parent_flags': 7,
            'copy_parent_ignored_bits': ACCESSED,
            'other_kernel_pd_step': 2097152,
            'other_kernel_pd_flags': 0x83,
            'present_leaf_ignored_bits': AD,
            'copy_first_header_offset': 56,
            'copy_slots': [0, 1],
            'copy_slot_step': PAGE,
            'copy_flags': NX | 7,
            'supervisor_slot': 511,
            'supervisor_frame': SUPERVISOR_FRAME,
            'supervisor_flags': NX | 3,
            'retired_loader_slots': [16, 17, 18, 19, 20],
            'all_other_copy_entries_exact_zero': True,
        })


def _rejected(reason, inspected=0, mismatch=None):
    return dict(accepted=False, reason=reason, inspected_entries=inspected, mismatch=mismatch)


def reference(paging_header: bytes, kernel_pd: bytes, copy_pt: bytes):
    """Check immutable snapshots of 64, 4096, and 4096 bytes respectively.

    Header words are (phase, protected_start, protected_end, root, 0, 0, 0,
    copy_first). Its protection/ownership and context binding are prerequisites,
    not facts established by this value model. The table bytes describe the
    state *after* retiring loader aliases 16..20.
    """
    values = (paging_header, kernel_pd, copy_pt)
    if any(type(raw) is not bytes for raw in values):
        raise TypeError('only caller-supplied immutable byte snapshots are accepted')
    for name, raw, size in zip(('paging_header', 'kernel_pd', 'copy_pt'), values, SIZES, strict=True):
        if len(raw) != size:
            return _rejected('root-length', mismatch=dict(root=name, observed=len(raw), expected=size))
    phase, first, last, root, reserved0, reserved1, reserved2, copy_first = struct.unpack('<8Q', paging_header)
    if phase != 3:
        return _rejected('header-phase')
    if first != PROTECTED_FIRST or not first < last <= PROTECTED_LIMIT or last % PAGE:
        return _rejected('header-protected-range')
    if reserved0 or reserved1 or reserved2:
        return _rejected('header-reserved')
    if root % PAGE or not first <= root <= last - ROOT_BYTES:
        return _rejected('root-extent')
    if copy_first % PAGE or not first <= copy_first <= last - COPY_BYTES:
        return _rejected('copy-extent')
    if not (root + ROOT_BYTES <= copy_first or copy_first + COPY_BYTES <= root):
        return _rejected('root-copy-overlap')

    directory = struct.unpack('<512Q', kernel_pd)
    for slot, observed in enumerate(directory):
        if slot == 3:
            expected, ignored = (root + 3 * PAGE) | 7, ACCESSED
            reason = 'copy-parent'
        else:
            expected, ignored = (slot * 0x200000) | 0x83, AD
            reason = 'identity-huge-leaf'
        if observed & ~ignored != expected:
            return _rejected(reason, slot + 1,
                dict(table='kernel_pd', slot=slot, observed=observed, expected=expected, ignored_bits=ignored))

    copy = struct.unpack('<512Q', copy_pt)
    for slot, observed in enumerate(copy):
        if slot < 2:
            expected, ignored = (copy_first + slot * PAGE) | NX | 7, AD
            reason = 'copy-leaf'
        elif slot == 511:
            expected, ignored = SUPERVISOR_ENTRY, AD
            reason = 'supervisor-leaf'
        else:
            # No A/D forgiveness for an expected zero. The retire_clear loop
            # zeroes precisely five former loader entries at 12416 + 8*i.
            expected = ignored = 0
            reason = 'retired-loader-alias' if 16 <= slot <= 20 else 'empty-copy-entry'
        if observed & ~ignored != expected:
            return _rejected(reason, ENTRIES + slot + 1,
                dict(table='copy_pt', slot=slot, observed=observed, expected=expected, ignored_bits=ignored))
    return dict(accepted=True, reason='retired-copy-geometry', inspected_entries=2 * ENTRIES, mismatch=None)

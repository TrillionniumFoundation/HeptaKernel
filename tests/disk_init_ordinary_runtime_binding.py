#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the entire ordinary ABI section to the ordered native object inventory."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Ordinary runtime metadata binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from hia_link_scalar_support import elf as object_elf

SECTION = '.hia.abi'
SCHEMA = 'heptakernel.disk-init-ordinary-runtime-metadata.v1'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def source_paths():
    return {Path(__file__).resolve()}


def bind_image(object_paths, object_sha256, final):
    """Include every original payload and only the required alignment padding.

    Privilege metadata remains in its original distinct sections. This routine
    authenticates bytes and order, without reinterpreting other profile ABIs.
    """
    paths, hashes = list(object_paths), list(object_sha256)
    assert paths and len(paths) == len(hashes) == len(set(paths))
    assert all(isinstance(path, str) and path == str(Path(path).resolve()) for path in paths)
    assert all(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) for value in hashes)
    inventory = dict(object_paths=paths, object_sha256=hashes)
    inventory_hash = sha(json.dumps(inventory, sort_keys=True, separators=(',', ':')).encode())
    expected, blocks, absent = bytearray(), [], []
    alignment = 1
    for index, (path, digest) in enumerate(zip(paths, hashes, strict=True)):
        raw = Path(path).read_bytes()
        assert sha(raw) == digest
        parsed = object_elf(raw)
        metadata = parsed['sections'].get(SECTION)
        if metadata is None:
            absent.append(index)
            continue
        assert (metadata['type'], metadata['flags']) == (1, 0)
        align = metadata['alignment']
        assert type(align) is int and 1 <= align <= 8 and align & (align - 1) == 0
        assert len(metadata['data']) == metadata['size'] > 0
        start = (len(expected) + align - 1) & -align
        padding = start - len(expected)
        expected.extend(bytes(padding))
        expected.extend(metadata['data'])
        alignment = max(alignment, align)
        blocks.append(dict(object_index=index, path=path, object_sha256=digest,
            offset=start, end=len(expected), bytes=metadata['size'], alignment=align,
            leading_alignment_bytes=padding, sha256=sha(metadata['data'])))
    assert blocks and expected
    loaded = final['sections'][SECTION]
    assert (loaded['type'], loaded['flags'], loaded['alignment']) == (1, 0, alignment)
    assert len(loaded['data']) == loaded['size'] == len(expected)
    assert loaded['data'] == expected
    assert blocks[0]['offset'] == 0 and blocks[-1]['end'] == loaded['size']
    assert all(right['offset'] - left['end'] == right['leading_alignment_bytes']
               for left, right in zip(blocks, blocks[1:]))
    for path, digest in zip(paths, hashes, strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return dict(schema=SCHEMA, object_inventory_sha256=inventory_hash,
        object_inventory_count=len(paths), contributing_objects=len(blocks),
        metadata_section=SECTION, metadata_bytes=len(expected), metadata_alignment=alignment,
        metadata_sha256=sha(expected), metadata_blocks=blocks,
        objects_without_ordinary_metadata=absent,
        complete_metadata_section_bound=True, exact_input_inventory_order_bound=True,
        only_required_alignment_padding=True, no_unaccounted_metadata_bytes=True,
        every_original_object_reread=True, metadata_headers_preserved=True,
        other_profile_metadata_reinterpreted=False, mixed_profile_native_prelink_gate_claimed=False,
        subject_entries=0, guest_executions=0)

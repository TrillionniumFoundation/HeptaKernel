#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict wire signatures for the complete FIONBIO106 inventory.

Only the eight authored bootcall signature tuples have a JSON representation
different from their in-memory ABI. The original NONBLOCK105 codec and every
other inventory value stay unchanged. Object, source, compiler and complete
linked-image authentication remain obligations of the exact runtime binders.
"""
from __future__ import annotations
import json
import disk_init_nonblock_inventory_codec as predecessor

if not __debug__:
    raise RuntimeError('FIONBIO inventory decoding requires assertions')

FIONBIO_KIND='disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-fionbio-v1'
KIND=FIONBIO_KIND
KEYS=predecessor.KEYS|{'fionbio'}
SIGNATURE_NAMES=predecessor.SIGNATURE_NAMES


def _convert(inventory,*,from_json):
    assert type(inventory) is dict and set(inventory)==KEYS
    assert type(inventory['kind']) is str and inventory['kind']==FIONBIO_KIND
    paths,digests,callers=inventory['object_paths'],inventory['object_sha256'],inventory['callers']
    assert type(paths) is type(digests) is list and len(paths)==len(digests)==106
    assert all(type(path) is str for path in paths) and len(set(paths))==106
    assert all(type(digest) is str and len(digest)==64 and
        all(char in '0123456789abcdef' for char in digest) for digest in digests)
    assert len(set(digests))==106
    assert type(callers) is list and len(callers)==len(SIGNATURE_NAMES)==3
    part=inventory['fionbio']
    assert type(part) is dict and part['schema']=='heptakernel.disk-init-fionbio-native-build.v1'
    assert part['status']=='COMPILED' and type(part['native']) is dict
    assert part['native']['path']==paths[105] and part['native']['object_sha256']==digests[105]
    converted=[];signatures=0
    for index,entry in enumerate(callers):
        assert type(entry) is dict and set(entry)=={'row','imports','exports'}
        row=entry['row'];assert type(row) is dict
        assert row['path']==paths[93+index] and row['object_sha256']==digests[93+index]
        imports,exports=SIGNATURE_NAMES[index]
        mapped_imports=predecessor._signatures(entry['imports'],imports,from_json=from_json)
        mapped_exports=predecessor._signatures(entry['exports'],exports,from_json=from_json)
        signatures+=len(mapped_imports)+len(mapped_exports)
        converted.append(dict(entry,imports=mapped_imports,exports=mapped_exports))
    assert signatures==8
    return dict(inventory,callers=converted)


def to_json_inventory(inventory):
    """Convert exactly eight tuples; preserve the complete106 source object."""
    return _convert(inventory,from_json=False)


def from_json_inventory(inventory):
    """Restore exactly eight lists; never route a106 inventory through105."""
    return _convert(inventory,from_json=True)


def loads_inventory(raw):
    """Decode saved JSON; raw file identity is independently checked by callers."""
    assert type(raw) in (bytes,str)
    return from_json_inventory(json.loads(raw,object_pairs_hook=predecessor._object))

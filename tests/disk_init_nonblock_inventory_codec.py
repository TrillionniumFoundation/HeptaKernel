#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Encode only the eight authored bootcall signatures in a NONBLOCK105 inventory.

The original in-memory ABI uses (parameter-list, result, effects, kind) tuples.
JSON carries those eight values as four-element lists. All names, scalar values,
parameter order and remaining inventory data are preserved. This codec does not
authenticate files, native objects, metadata bytes or the authored ABI values;
the original exact binders and the caller's raw-identity checks still do so.
"""
from __future__ import annotations
import json

if not __debug__:
    raise RuntimeError('NONBLOCK inventory decoding requires assertions')

KIND='disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-v1'
KEYS=frozenset(('kind','object_paths','object_sha256','callers',
    'tls_frame','tls_get_copyout','nonblock'))
SIGNATURE_NAMES=(
    (('native_disk_init_stop_report',),('native_disk_init_stop_start',)),
    (('native_disk_init_idt_activate','native_disk_init_tss_activate'),
        ('native_disk_init_activation_start',)),
    (('native_disk_init_cr3_reload','native_disk_init_pic_mask_all'),
        ('native_disk_init_paging_activate',)),
)


def _signatures(value,names,*,from_json):
    assert type(value) is dict and all(type(name) is str for name in value)
    assert set(value)==set(names)
    result={}
    for name,signature in value.items():
        assert type(signature) is (list if from_json else tuple)
        assert len(signature)==4
        parameters,returns,effects,kind=signature
        assert type(parameters) is list and all(type(item) is int for item in parameters)
        assert type(returns) is type(effects) is type(kind) is int
        fields=(list(parameters),returns,effects,kind)
        result[name]=fields if from_json else list(fields)
    return result


def _convert(inventory,*,from_json):
    assert type(inventory) is dict and set(inventory)==KEYS
    assert inventory['kind']==KIND
    paths,digests,callers=inventory['object_paths'],inventory['object_sha256'],inventory['callers']
    assert type(paths) is type(digests) is list and len(paths)==len(digests)==105
    assert type(callers) is list and len(callers)==len(SIGNATURE_NAMES)==3
    converted=[];signatures=0
    for index,entry in enumerate(callers):
        assert type(entry) is dict and set(entry)=={'row','imports','exports'}
        row=entry['row'];assert type(row) is dict
        assert row['path']==paths[93+index] and row['object_sha256']==digests[93+index]
        imports,exports=SIGNATURE_NAMES[index]
        mapped_imports=_signatures(entry['imports'],imports,from_json=from_json)
        mapped_exports=_signatures(entry['exports'],exports,from_json=from_json)
        signatures+=len(mapped_imports)+len(mapped_exports)
        converted.append(dict(entry,imports=mapped_imports,exports=mapped_exports))
    assert signatures==8
    return dict(inventory,callers=converted)


def to_json_inventory(inventory):
    """Convert exactly eight typed signature tuples without changing the source."""
    return _convert(inventory,from_json=False)


def from_json_inventory(inventory):
    """Restore exactly eight wire signature lists; leave every other value intact."""
    return _convert(inventory,from_json=True)


def _object(pairs):
    value={}
    for name,item in pairs:
        assert type(name) is str and name not in value, 'duplicate JSON object key'
        value[name]=item
    return value


def loads_inventory(raw):
    """Decode saved JSON; its file identity remains a separate caller obligation."""
    assert type(raw) in (bytes,str)
    return from_json_inventory(json.loads(raw,object_pairs_hook=_object))

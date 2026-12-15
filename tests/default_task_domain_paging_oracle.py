#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary page-table model for the versioned initial domain.

Physical addresses are serialized integers only. No table is activated, no
recorded address is dereferenced, and no HIA source is interpreted.
"""
from __future__ import annotations

import struct
import default_task_domain_owner_oracle as owner_model

MASK = (1 << 64) - 1
PAGE = 4096
NX = 1 << 63
CONFIG_BYTES, CONTEXT_BYTES, IMAGE_BYTES = 64, 65600, 24704
TABLE_BYTES, TABLE_WORDS, RECEIPT_BYTES = 24576, 3072, 128
DOMAIN_AT, OWNER_AT = 40960, 4096
RESIDENT_START, RESIDENT_LIMIT = 0x100000, 0x5DF000
MAGIC = int.from_bytes(b"HKDPAGE1", "little")
SIZES = {"init": (CONFIG_BYTES, CONTEXT_BYTES, IMAGE_BYTES),
         "check": (CONFIG_BYTES, CONTEXT_BYTES, IMAGE_BYTES)}
EXPORTS = {"init": "native_default_task_domain_paging_init",
           "check": "native_default_task_domain_paging_check"}
RESOURCE_NAMES = ("paging_image", "private_copy", "private_guard", "complete_context")
RESOURCE_BYTES = (IMAGE_BYTES, 8192, 4096, 122880)
ERR_INVALID, ERR_BUSY, ERR_IO, ERR_SCOPE = -22, -16, -5, -95
SOURCE_SHA256 = "4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f"
ABI_SHA256 = "1da30dc4ff90908262368bed2d2eea9a380f253dcde62f0376c52474112c7854"
OWNER_SOURCE_SHA256 = owner_model.SOURCE_SHA256


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def words(*values):
    assert all(isinstance(value, int) and 0 <= value <= MASK for value in values)
    return struct.pack("<" + "Q" * len(values), *values)


def put64(data, offset, value):
    assert isinstance(value, int) and 0 <= value <= MASK
    struct.pack_into("<Q", data, offset, value)


def changed(data, offset, value):
    result = bytearray(data)
    put64(result, offset, value)
    return bytes(result)


def toggled(data, offset, mask=1):
    result = bytearray(data)
    result[offset] ^= mask
    return bytes(result)


def _configuration(config):
    version, first, last, image, copy, guard, context, slot = struct.unpack("<8Q", config)
    if not (version == 1 and first == RESIDENT_START
            and first < last <= RESIDENT_LIMIT and last % PAGE == 0 and slot in (0, 1)):
        return None
    spans = []
    for name, base, extent in zip(RESOURCE_NAMES, (image, copy, guard, context), RESOURCE_BYTES, strict=True):
        end = base + extent
        if base % PAGE or base < first or not base < end <= MASK or end > last:
            return None
        spans.append(dict(name=name, first=base, last=end, bytes=extent))
    for index, left in enumerate(spans):
        for right in spans[index + 1:]:
            if left["first"] < right["last"] and right["first"] < left["last"]:
                return None
    return spans


def canonical_image(config, context):
    """Construct six tables by hierarchy and virtual-address mappings.

    This independent table writer does not use the HIA flat-index decision
    chain. It first builds ordinary four-level links, then installs leaves.
    The inherited broad supervisor identity mapping remains explicit.
    """
    _, _, _, physical, copy, guard, _, _ = struct.unpack("<8Q", config)
    names = ("pml4", "pdpt", "low_pd", "low_pt", "user_pd", "user_pt")
    tables = {name: [0] * 512 for name in names}
    address = {name: physical + index * PAGE for index, name in enumerate(names)}
    tables["pml4"][0] = address["pdpt"] | 7
    tables["pml4"][256] = address["pdpt"] | 3
    tables["pdpt"][0] = address["low_pd"] | 7
    for index in range(512):
        tables["low_pd"][index] = index * 0x200000 | 0x83
    # A low 2 MiB interval is split into individual copy/loader/guard pages.
    tables["low_pd"][(0x600000 >> 21) & 511] = address["low_pt"] | 7
    tables["pdpt"][(0x40000000 >> 30) & 511] = address["user_pd"] | 7
    tables["user_pd"][(0x40000000 >> 21) & 511] = address["user_pt"] | 7
    frames = tuple(u64(context, DOMAIN_AT + 128 + 8 * index) for index in range(6))
    user_mappings = ((0x40000000, frames[0], 5),
                     (0x40002000, frames[1], NX | 7),
                     *((0x40004000 + index * PAGE, frames[index + 2], NX | 7) for index in range(4)))
    for virtual, frame, flags in user_mappings:
        tables["user_pt"][(virtual >> 12) & 511] = frame | flags
    loader_mappings = tuple((0x610000 + index * PAGE, frames[role], NX | 3)
                            for index, role in enumerate((0, 2, 3, 4, 5)))
    low_mappings = ((0x600000, copy, NX | 7),
                    (0x601000, copy + PAGE, NX | 7),
                    (0x7FF000, guard, NX | 3), *loader_mappings)
    for virtual, frame, flags in low_mappings:
        tables["low_pt"][(virtual >> 12) & 511] = frame | flags
    flattened = tuple(value for name in names for value in tables[name])
    assert len(flattened) == TABLE_WORDS
    receipt = words(MAGIC, 1, IMAGE_BYTES, u64(context, DOMAIN_AT + 16),
                    u64(context, OWNER_AT + 4112), 6, 17, 0) + bytes(config)
    assert len(receipt) == RECEIPT_BYTES
    image = words(*flattened) + receipt
    assert len(image) == IMAGE_BYTES
    return image


def predict(entry, bodies, lengths=None):
    """Return full-u64 status, complete allocated roots and model-only info."""
    if entry not in SIZES:
        raise ValueError("unknown domain-paging entry")
    before = tuple(bytes(body) for body in bodies)
    sizes = SIZES[entry]
    declared = sizes if lengths is None else tuple(lengths)
    if (len(before) != 3 or len(declared) != 3
            or any(not isinstance(length, int) or not 0 <= length <= MASK
                   or len(body) < max(size, length)
                   for body, size, length in zip(before, sizes, declared, strict=True))):
        raise ValueError("all modeled views require complete ordinary allocations")
    info = dict(model_only=True, stage="shape", model_import_path=[],
                modeled_owner_check_calls=0, observed_import_calls=False,
                owner_admitted=False, paging_initialized=False, paging_check_passed=False,
                physical_addresses_are_data=True, actual_activation=False)
    def refused(code, stage):
        info["stage"] = stage
        return code & MASK, before, info
    if declared != sizes:
        return refused(ERR_INVALID, "shape")
    config, context, image = (body[:size] for body, size in zip(before, sizes, strict=True))
    resources = _configuration(config)
    if resources is None:
        return refused(ERR_INVALID, "config")
    info["model_config_resources"] = resources
    domain = context[DOMAIN_AT:DOMAIN_AT + owner_model.DOMAIN_BYTES]
    owner = context[OWNER_AT:OWNER_AT + owner_model.OWNER_BYTES]
    info["model_import_path"] = ["native_default_task_domain_owner_check"]
    info["modeled_owner_check_calls"] = 1
    code, owner_after, owner_info = owner_model.predict("domain_check", (domain, owner))
    assert owner_after == (domain, owner)
    info["modeled_owner_return"] = code
    info["modeled_owner_info"] = owner_info
    if code:
        return refused(code, "owner-refusal")
    info["owner_admitted"] = True
    if u64(config, 56) != u64(domain, 16):
        return refused(ERR_SCOPE, "initial-slot")
    if u64(owner, 4112) != 1 or any(owner[4128:4640]):
        return refused(ERR_SCOPE, "initial-book")
    if owner[:4096] != domain[9088:13184]:
        return refused(ERR_SCOPE, "initial-metadata")
    if entry == "init" and any(image):
        return refused(ERR_BUSY, "image-busy")
    expected = canonical_image(config, context)
    if entry == "check":
        if image[TABLE_BYTES:] != expected[TABLE_BYTES:]:
            return refused(ERR_IO, "receipt")
        if image[:TABLE_BYTES] != expected[:TABLE_BYTES]:
            return refused(ERR_IO, "tables")
        info.update(stage="checked", paging_check_passed=True)
        return 0, before, info
    after = (before[0], before[1], expected + before[2][IMAGE_BYTES:])
    info.update(stage="initialized", paging_initialized=True)
    return 0, after, info

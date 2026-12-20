#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Designed ordinary allocated-buffer cases for the dual workspace mapping.

Only synthetic bytes and scalar addresses are constructed. Every table change
is inactive data, never executed code or an installed page table. A future host
must preserve real retained allocations and read every live root at retirement.
"""
from __future__ import annotations

from collections import Counter
from itertools import permutations
import struct

import default_task_workspace_mapping_oracle as model
import default_task_workspace_memory_cases as ram_cases
import default_task_domain_owner_cases as owner_cases
import default_task_pool_pair_oracle as pool_model
import default_task_pool_pair_cases as pool_cases

MODEL_SHA256 = "dd626ca35aea94afbd8ce52a681cfe53ba3f4f43ebbbcac02b36fb60bf70ef98"
MODEL_GIT_BLOB = "9bbabcb19549c16c04adfc25269e4f7b25c5cc8b"
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
ROW_PROTOCOL = "retained-lifetime-v1"
DEFAULT_SEED = bytes.fromhex("c64e639ab842d4bfaeaa5d3ea57615fef0f2c72dd81da5fb0c997b603e831622")
MASK, PAGE = model.MASK, model.PAGE
INPUT_BYTES, RECORD_BYTES, WORK_BYTES = model.INPUT_BYTES, model.RECORD_BYTES, model.RAMWORK_BYTES
SIZES = model.SIZES
word, put64, words, changed, toggled, pattern = (
    model.u64, model.put64, model.words, model.changed, model.toggled, model.pattern)
EXPECTED_CALLS = 7940
EXPECTED_ENTRIES = {"prepare": 690, "check": 7250}
EXPECTED_REUSES = 528
EXPECTED_ALLOCATIONS = 23292
EXPECTED_LIFETIMES = 7748
EXPECTED_ARGUMENT_BYTES = 4108346662
EXPECTED_DORMANT_LIFETIMES = 48
EXPECTED_DORMANT_ROOTS = 48
EXPECTED_CATEGORIES = {
    "retained-success": 64,
    "retained-early-refusal": 64,
    "retained-late-record-refusal": 64,
    "retained-ram-partial-refusal": 64,
    "normal-domain-geometries": 16,
    "all-resource-orders-boundaries": 192,
    "full-record-replacement": 8,
    "seeded-complete-ordinary-roots": 32,
    "full-u64-config-refusal": 224,
    "original-owner-initial-scope": 40,
    "original-image-word-edges": 132,
    "original-receipt-all-words": 192,
    "ordered-slots-and-resident-end": 8,
    "all-cross-resource-pairs": 128,
    "cross-resource-adjacent": 64,
    "ram-preflight-and-late-effects": 24,
    "all-record-header-words": 96,
    "snapshot-region-boundaries": 80,
    "snapshot-page-coverage": 56,
    "every-proposed-table-word": 6144,
    "payload-permission-address-bits": 64,
    "guard-parent-loader-bits": 72,
    "valid-current-freshness": 24,
    "first-refusal-hierarchy": 24,
    "fully-allocated-shapes": 32,
    "opaque-provenance-scope": 32
}
ORIGINAL_TABLE_WORDS = (
    0, 1, 255, 256, 511, 512, 513, 1023, 1024, 1027, 1535, 1536, 1537,
    1551, 1552, 1553, 1554, 1555, 1556, 1567, 1568, 1823, 1824,
    2047, 2048, 2559, 2560, 2562, 2564, 2565, 2566, 2567, 3071,
)
PRESERVED_SPECIAL_WORDS = (
    1567, 1824, 0, 256, 512, 513, 1027, 2048,
    1552, 1553, 1554, 1555, 1556, 2560, 2562, 1536, 1537, 2047,
)
CONTEXT_OPAQUE_OFFSETS = (0, 1023, 4095, 8736, 32768, 40959, 57344, 65599)
BOOT_OPAQUE_OFFSETS = (160, 1599, 3799, 6872, 9000, 9999, 11176, 16383)


def _replace(data, offset, replacement):
    result = bytearray(data)
    replacement = bytes(replacement)
    assert 0 <= offset <= len(result) - len(replacement)
    result[offset:offset + len(replacement)] = replacement
    assert len(result) == len(data)
    return bytes(result)


def _xor_word(data, offset, mask):
    return changed(data, offset, word(data, offset) ^ mask)


def _config(slot):
    shift = slot * 0x100000
    return words(1, 0x100000, 0x5DF000, 0x110000 + shift,
                 0x130000 + shift, 0x140000 + shift, 0x150000 + shift, slot)


def _context(domain, owner, background=None):
    result = bytearray(model.CONTEXT_PREFIX_BYTES if background is None else background)
    assert len(result) == model.CONTEXT_PREFIX_BYTES
    result[model.paging_model.DOMAIN_AT:model.paging_model.DOMAIN_AT + len(domain)] = domain
    result[model.paging_model.OWNER_AT:model.paging_model.OWNER_AT + len(owner)] = owner
    return bytes(result)


def _fixtures(seed):
    """Use unchanged pure domain constructors, rebuilding from one synthetic boot.

    Adding the RAM interval is only fixture data. Recompute both domain records
    from that exact boot so normal examples do not silently substitute unrelated
    snapshots. Explicit provenance-scope cases below remain separately named.
    """
    result = []
    for old in owner_cases._fixtures(seed):
        decoded = pool_model.admitted_boot(old["boot"])
        assert decoded is not None
        rows = (*decoded["rows"],
                (model.GUARD_BASE, model.GUARD_END - model.GUARD_BASE, 1, 1))
        boot = pool_model.boot_fixture(rows, decoded["reservations"], initial=bytes(16384))
        pair, _ = pool_cases.modeled_ready(boot)
        domains = tuple(pair[at:at + 16384] for at in (16640, 33024))
        owners = tuple(owner_cases._owner(domain) for domain in domains)
        contexts = tuple(_context(domain, owner) for domain, owner in zip(domains, owners, strict=True))
        result.append(dict(number=old["number"], boot=boot, domains=domains,
                           owners=owners, contexts=contexts))
    assert len(result) == 8
    return tuple(result)


def _ram_record(boot):
    status, after, _ = model.ram_model.predict("admit", (boot, bytes(WORK_BYTES)))
    assert status == 0, ("fixture RAM admission", status)
    return after[1]


def _packet(fixture, *, configs=None, contexts=None, boot=None, ram_record=None):
    boot = fixture["boot"] if boot is None else bytes(boot)
    contexts = fixture["contexts"] if contexts is None else tuple(contexts)
    configs = tuple(_config(task) for task in range(2)) if configs is None else tuple(configs)
    ram_record = _ram_record(boot) if ram_record is None else bytes(ram_record)
    result = bytearray(INPUT_BYTES)
    result[:16384] = boot
    result[16384:40960] = ram_record
    for task, (config, context) in enumerate(zip(configs, contexts, strict=True)):
        image = model.paging_model.canonical_image(config, context)
        for at, value in ((model.CONFIG_OFFSETS[task], config),
                          (model.CONTEXT_OFFSETS[task], context),
                          (model.IMAGE_OFFSETS[task], image)):
            result[at:at + len(value)] = value
    assert len(result) == INPUT_BYTES
    return bytes(result)


def _task_config(packet, task, config, *, rebuild_image=False):
    result = _replace(packet, model.CONFIG_OFFSETS[task], config)
    if rebuild_image:
        context = result[model.CONTEXT_OFFSETS[task]:
                         model.CONTEXT_OFFSETS[task] + model.CONTEXT_PREFIX_BYTES]
        result = _replace(result, model.IMAGE_OFFSETS[task],
                          model.paging_model.canonical_image(config, context))
    return result


def _with_boot(packet, boot, *, trusted_record):
    record = (_ram_record(boot) if trusted_record else
              ram_cases.fresh_header_fixture(boot, DEFAULT_SEED, "mapping/untrusted-RAM"))
    return _replace(_replace(packet, 0, boot), 16384, record)


def _swap_tasks(packet):
    left = packet[40960:131328]
    right = packet[131328:221696]
    assert len(left) == len(right) == 90368
    return packet[:40960] + right + left


def _spec(name, entry, category, bodies, *, result=None, stage=None,
          calls=None, nested_stage=None, lengths=None, root_ids=None,
          lifetime=None, close=True):
    return dict(name=name, entry=entry, category=category, bodies=tuple(bodies),
                result=result, stage=stage, calls=calls, nested_stage=nested_stage,
                lengths=lengths, root_ids=root_ids,
                lifetime=name if lifetime is None else lifetime, close=close)


def _both(name, category, packet, *, result=0, stage=None, calls=None, nested_stage=None):
    # Even for a refused input this is only supplied ordinary record data. It
    # is not described as a previously admitted native provider result.
    record = model.canonical_record(packet)
    for entry in SIZES:
        output = bytes(RECORD_BYTES) if entry == "prepare" else record
        yield _spec(name + "/" + entry, entry, category,
                    (packet, output, bytes(WORK_BYTES)),
                    result=result, stage=stage, calls=calls, nested_stage=nested_stage)


def _histories(seed, fixtures):
    for number in range(16):
        packet = _packet(fixtures[number % 8])
        ready = model.canonical_record(packet)
        for kind in ("success", "early-refusal", "late-record-refusal", "ram-partial-refusal"):
            name = "history/" + kind + "/" + str(number)
            category = "retained-" + kind
            ids = (name + "/input", name + "/record", name + "/ramwork")
            dirty = bytes([number + 1]) * RECORD_BYTES
            yield _spec(name + "/prepare", "prepare", category,
                        (packet, dirty, bytes([0xA5]) * WORK_BYTES), root_ids=ids,
                        lifetime=name, close=False, result=0, stage="prepared", calls=3)
            if kind == "success":
                for index, entry in enumerate(("check", "prepare", "check")):
                    yield _spec(name + "/" + str(index), entry, category, (None, None, None),
                                root_ids=ids, lifetime=name, close=index == 2,
                                result=0, stage="prepared" if entry == "prepare" else "checked", calls=3)
            elif kind == "early-refusal":
                bad = changed(packet, model.CONFIG_OFFSETS[0], 0)
                bad_ids = (name + "/other-input", ids[1], ids[2])
                yield _spec(name + "/check-refused", "check", category, (bad, None, None),
                            root_ids=bad_ids, lifetime=name, close=False,
                            result=-22, stage="paging0-refusal", calls=1)
                yield _spec(name + "/prepare-refused", "prepare", category, (None, None, None),
                            root_ids=bad_ids, lifetime=name, close=False,
                            result=-22, stage="paging0-refusal", calls=1)
                yield _spec(name + "/old-input-check", "check", category, (None, None, None),
                            root_ids=ids, lifetime=name, result=0, stage="checked", calls=3)
            elif kind == "late-record-refusal":
                bad = toggled(ready, model.SNAPSHOT_AT + 3799)
                bad_ids = (ids[0], name + "/other-record", ids[2])
                yield _spec(name + "/stale", "check", category, (None, bad, None),
                            root_ids=bad_ids, lifetime=name, close=False,
                            result=-11, stage="snapshot", calls=3)
                yield _spec(name + "/old-record", "check", category, (None, None, None),
                            root_ids=ids, lifetime=name, close=False,
                            result=0, stage="checked", calls=3)
                yield _spec(name + "/stale-again", "check", category, (None, None, None),
                            root_ids=bad_ids, lifetime=name, result=-11, stage="snapshot", calls=3)
            else:
                boot = pool_model.boot_fixture(
                    ((model.GUARD_BASE, model.GUARD_END - model.GUARD_BASE, 1, 1),),
                    ((model.PAYLOAD_BASE + number * PAGE, 1),), initial=bytes(16384))
                bad = _with_boot(packet, boot, trusted_record=False)
                bad_ids = (name + "/other-input", ids[1], ids[2])
                yield _spec(name + "/partial-prepare", "prepare", category, (bad, None, None),
                            root_ids=bad_ids, lifetime=name, close=False,
                            result=-16, stage="ram-refusal", calls=3, nested_stage="reservation-refusal")
                yield _spec(name + "/partial-check", "check", category, (None, None, None),
                            root_ids=bad_ids, lifetime=name, close=False,
                            result=-16, stage="ram-refusal", calls=3, nested_stage="reservation-refusal")
                yield _spec(name + "/old-input-check", "check", category, (None, None, None),
                            root_ids=ids, lifetime=name, result=0, stage="checked", calls=3)


def _packed_configs(order, *, high=False):
    """Eight real numeric extents, preserving page-aligned starts and full sizes."""
    assert set(order) == {(task, role) for task in range(2) for role in range(4)}
    footprint = sum((model.RESOURCE_BYTES[role] + PAGE - 1) // PAGE * PAGE for _, role in order)
    cursor = 0x5DF000 - footprint if high else 0x100000
    bases = [[0] * 4 for _ in range(2)]
    for task, role in order:
        bases[task][role] = cursor
        cursor += (model.RESOURCE_BYTES[role] + PAGE - 1) // PAGE * PAGE
    return tuple(words(1, 0x100000, cursor, *bases[task], task) for task in range(2))


def _normal(seed, fixtures):
    for fixture in fixtures:
        yield from _both("normal/" + str(fixture["number"]),
                         "normal-domain-geometries", _packet(fixture), calls=3)
    for ordinal, order in enumerate(permutations(range(4))):
        for interleaved in (False, True):
            pairs = (tuple(item for role, opposite in zip(order, reversed(order), strict=True)
                           for item in ((0, role), (1, opposite))) if interleaved
                     else tuple((0, role) for role in order) + tuple((1, role) for role in reversed(order)))
            for high in (False, True):
                configs = _packed_configs(pairs, high=high)
                packet = _packet(fixtures[3], configs=configs)
                yield from _both(f"layout/{ordinal}/{int(interleaved)}/{int(high)}",
                                 "all-resource-orders-boundaries", packet, calls=3)
    packet = _packet(fixtures[3])
    for number in range(8):
        dirty = (bytes(RECORD_BYTES) if number == 0 else b"\xff" * RECORD_BYTES if number == 1
                 else pattern(seed, "replacement/" + str(number), RECORD_BYTES))
        yield _spec("replace/" + str(number), "prepare", "full-record-replacement",
                    (packet, dirty, pattern(seed, "work/" + str(number), WORK_BYTES)),
                    result=0, stage="prepared", calls=3)
    for number in range(16):
        fixture = fixtures[number % 8]
        contexts = tuple(_context(domain, owner, pattern(seed, f"context/{number}/{task}", 65600))
                         for task, (domain, owner) in enumerate(zip(fixture["domains"], fixture["owners"], strict=True)))
        packet = _packet(fixture, contexts=contexts)
        yield from _both("seeded/" + str(number), "seeded-complete-ordinary-roots", packet, calls=3)


def _configuration_refusals(fixtures):
    packet = _packet(fixtures[3])
    fields = {
        0: (0, 2, 1 << 32, 1 << 63, MASK),
        8: (0, 0x100000 - 1, 0x100000 + PAGE, (1 << 32) | 0x100000, MASK),
        16: (0, 0x100000, 0x5DF000 - 1, 0x5DF000 + PAGE, 1 << 63, MASK),
        56: (2, 1 << 32, 1 << 63, MASK),
    }
    for task in range(2):
        config = _config(task)
        variants = [(offset, value) for offset, values in fields.items() for value in values]
        for offset in (24, 32, 40, 48):
            base = word(config, offset)
            values = (0, 0x100000 - PAGE, base + 1, base + PAGE - 1, 0x5DF000,
                      MASK & ~(PAGE - 1), base | (1 << 32), base | (1 << 63), MASK)
            variants.extend((offset, value) for value in values)
        assert len(variants) == 56
        for number, (offset, value) in enumerate(variants):
            altered = _task_config(packet, task, changed(config, offset, value))
            yield from _both(f"config/{task}/{number}", "full-u64-config-refusal", altered,
                             result=-22, stage=f"paging{task}-refusal", calls=task + 1,
                             nested_stage="config")


def _owner_scope(fixtures):
    fixture = fixtures[3]
    packet = _packet(fixture)
    for task in range(2):
        ctx = model.CONTEXT_OFFSETS[task]
        domain = fixture["domains"][task]
        anonymous = owner_cases._owner(domain, (owner_cases._available(domain)[0],), (63,))
        variants = [
            ("domain-magic", toggled(packet, ctx + 40960), -22, "owner-refusal"),
            ("metadata-magic", toggled(packet, ctx + 4096), -5, "owner-refusal"),
            ("book-magic", toggled(packet, ctx + 8192), -22, "owner-refusal"),
            ("generation-zero", changed(packet, ctx + 8208, 0), -22, "owner-refusal"),
            *((f"generation-{generation}", changed(packet, ctx + 8208, generation), -95, "initial-book")
              for generation in (2, 1 << 32, 1 << 63, MASK)),
            ("anonymous", _replace(packet, ctx + 4096, anonymous), -95, "initial-book"),
            ("slot", changed(packet, model.CONFIG_OFFSETS[task] + 56, 1 - task), -95, "initial-slot"),
        ]
        assert len(variants) == 10
        for label, altered, code, nested in variants:
            yield from _both(f"owner/{task}/{label}", "original-owner-initial-scope", altered,
                             result=code, stage=f"paging{task}-refusal", calls=task + 1,
                             nested_stage=nested)


def _original_images(fixtures):
    packet = _packet(fixtures[3])
    assert len(ORIGINAL_TABLE_WORDS) == 33
    for task in range(2):
        image_at = model.IMAGE_OFFSETS[task]
        for index in ORIGINAL_TABLE_WORDS:
            altered = toggled(packet, image_at + index * 8)
            yield from _both(f"original-table/{task}/{index}", "original-image-word-edges",
                             altered, result=-5, stage=f"paging{task}-refusal",
                             calls=task + 1, nested_stage="tables")
        for index in range(16):
            for mask in (1, 1 << 32, 1 << 63):
                altered = _xor_word(packet, image_at + model.TABLE_BYTES + index * 8, mask)
                yield from _both(f"original-receipt/{task}/{index}/{mask}",
                                 "original-receipt-all-words", altered, result=-5,
                                 stage=f"paging{task}-refusal", calls=task + 1,
                                 nested_stage="receipt")


def _pair_cases(fixtures):
    packet = _packet(fixtures[3])
    left, right = packet[40960:131328], packet[131328:221696]
    cfg1 = changed(_config(1), 16, 0x5DF000 - PAGE)
    variants = (
        ("swapped", _swap_tasks(packet)),
        ("both-zero", packet[:40960] + left + left),
        ("both-one", packet[:40960] + right + right),
        ("unequal-end", _task_config(packet, 1, cfg1, rebuild_image=True)),
    )
    for label, altered in variants:
        yield from _both("pair/" + label, "ordered-slots-and-resident-end", altered,
                         result=-22, stage="pair-refusal", calls=2)
    for left_role in range(4):
        for right_role in range(4):
            for moving_task in range(2):
                fixed_task = 1 - moving_task
                moving_role = left_role if moving_task == 0 else right_role
                fixed_role = right_role if moving_task == 0 else left_role
                fixed_base = word(_config(fixed_task), 24 + 8 * fixed_role)
                last_page = fixed_base + (model.RESOURCE_BYTES[fixed_role] - 1) // PAGE * PAGE
                for style, address in (("same", fixed_base), ("last-page", last_page)):
                    config = changed(_config(moving_task), 24 + 8 * moving_role, address)
                    altered = _task_config(packet, moving_task, config, rebuild_image=True)
                    yield from _both(f"cross/{left_role}/{right_role}/{moving_task}/{style}",
                                     "all-cross-resource-pairs", altered,
                                     result=-22, stage="pair-refusal", calls=2)
            for reverse in (False, True):
                adjacent = [(0, left_role), (1, right_role)]
                if reverse:
                    adjacent.reverse()
                rest = [(task, role) for task in range(2) for role in range(4)
                        if (task, role) not in adjacent]
                configs = _packed_configs(tuple(adjacent + rest))
                yield from _both(f"adjacent/{left_role}/{right_role}/{int(reverse)}",
                                 "cross-resource-adjacent", _packet(fixtures[3], configs=configs),
                                 result=0, calls=3)


def _ram_refusals(fixtures):
    packet = _packet(fixtures[3])
    variants = [
        ("boot-header", toggled(packet, 0), -22, "boot-header"),
        ("ram-header", toggled(packet, 16384), -5, "record-header"),
        ("ram-stale", toggled(packet, 16384 + 256 + 3799), -11, "freshness"),
        ("ram-body", toggled(packet, 16384 + 16), -5, "record-mismatch"),
    ]
    low, high = model.GUARD_BASE, model.GUARD_END
    for label, first in (("low-guard", low), ("first-payload", model.PAYLOAD_BASE),
                         ("last-payload", model.PAYLOAD_END - PAGE), ("high-guard", model.PAYLOAD_END)):
        rows = tuple((start, length, 1, 1) for start, length in
                     ((low, first - low), (first + PAGE, high - first - PAGE)) if length)
        boot = pool_model.boot_fixture(rows, initial=bytes(16384))
        variants.append(("hole-" + label, _with_boot(packet, boot, trusted_record=False),
                         -12, "e820-refusal"))
    for label, first in (("low-guard", low), ("high-guard", model.PAYLOAD_END)):
        boot = pool_model.boot_fixture(((low, high - low, 1, 1),),
                                       ((first, 1),), initial=bytes(16384))
        variants.append(("module-" + label, _with_boot(packet, boot, trusted_record=False),
                         -16, "reservation-refusal"))
    boot = pool_model.boot_fixture(((low, high - low, 1, 1), (MASK, 1, 2, 0)),
                                   initial=bytes(16384))
    variants.append(("map-malformed", _with_boot(packet, boot, trusted_record=False),
                     -22, "e820-refusal"))
    boot = pool_model.boot_fixture(((low, high - low, 1, 1),),
                                   ((high, 0),), initial=bytes(16384))
    variants.append(("module-malformed", _with_boot(packet, boot, trusted_record=False),
                     -22, "reservation-refusal"))
    assert len(variants) == 12
    for label, altered, code, nested in variants:
        yield from _both("ram/" + label, "ram-preflight-and-late-effects", altered,
                         result=code, stage="ram-refusal", calls=3, nested_stage=nested)


def _record_checks(fixtures):
    packet = _packet(fixtures[3])
    ready = model.canonical_record(packet)
    for index in range(32):
        for mask in (1, 1 << 32, 1 << 63):
            record = _xor_word(ready, index * 8, mask)
            yield _spec(f"header/{index}/{mask}", "check", "all-record-header-words",
                        (packet, record, bytes(WORK_BYTES)),
                        result=-5, stage="record-header", calls=3)
    for name, first, size in model.INPUT_REGIONS:
        positions = (0, 7, size // 2, size - 8, size - 1)
        assert len(set(positions)) == 5
        for position in positions:
            for mask in (1, 0x80):
                record = toggled(ready, model.SNAPSHOT_AT + first + position, mask)
                yield _spec(f"snapshot-region/{name}/{position}/{mask}", "check",
                            "snapshot-region-boundaries", (packet, record, bytes(WORK_BYTES)),
                            result=-11, stage="snapshot", calls=3)
    positions = (*range(0, INPUT_BYTES, PAGE), INPUT_BYTES - 1)
    assert len(positions) == 56
    for position in positions:
        record = toggled(ready, model.SNAPSHOT_AT + position, 0x80)
        yield _spec(f"snapshot-page/{position}", "check", "snapshot-page-coverage",
                    (packet, record, bytes(WORK_BYTES)), result=-11, stage="snapshot", calls=3)
    for task in range(2):
        first = model.TABLE_OFFSETS[task]
        for index in range(model.TABLE_WORDS):
            record = toggled(ready, first + 8 * index)
            yield _spec(f"output-word/{task}/{index}", "check", "every-proposed-table-word",
                        (packet, record, bytes(WORK_BYTES)),
                        result=-5, stage="table" + str(task), calls=3)
        for ordinal in (0, 1, 127, 255):
            index = 3 * 512 + 32 + ordinal
            for mask in (2, 4, 32, 64, 256, 1 << 63, PAGE, 1 << 52):
                record = _xor_word(ready, first + index * 8, mask)
                yield _spec(f"payload-bits/{task}/{ordinal}/{mask}", "check",
                            "payload-permission-address-bits", (packet, record, bytes(WORK_BYTES)),
                            result=-5, stage="table" + str(task), calls=3)
        assert len(PRESERVED_SPECIAL_WORDS) == 18
        for index in PRESERVED_SPECIAL_WORDS:
            for mask in (1 << 32, 1 << 63):
                record = _xor_word(ready, first + index * 8, mask)
                yield _spec(f"preserved-bits/{task}/{index}/{mask}", "check",
                            "guard-parent-loader-bits", (packet, record, bytes(WORK_BYTES)),
                            result=-5, stage="table" + str(task), calls=3)


def _current_freshness(fixtures):
    packet = _packet(fixtures[3])
    record = model.canonical_record(packet)
    for task in range(2):
        for offset in CONTEXT_OPAQUE_OFFSETS:
            altered = toggled(packet, model.CONTEXT_OFFSETS[task] + offset)
            yield _spec(f"current-context/{task}/{offset}", "check",
                        "valid-current-freshness", (altered, record, bytes(WORK_BYTES)),
                        result=-11, stage="snapshot", calls=3)
    for offset in BOOT_OPAQUE_OFFSETS:
        boot = toggled(packet[:16384], offset)
        altered = _with_boot(packet, boot, trusted_record=True)
        yield _spec(f"current-boot/{offset}", "check", "valid-current-freshness",
                    (altered, record, bytes(WORK_BYTES)),
                    result=-11, stage="snapshot", calls=3)


def _first_refusal(fixtures):
    packet = _packet(fixtures[3])
    cfg0, cfg1 = model.CONFIG_OFFSETS
    ctx0, ctx1 = model.CONTEXT_OFFSETS
    img0, img1 = model.IMAGE_OFFSETS
    bad_config0 = changed(packet, cfg0, 0)
    bad_config1 = changed(packet, cfg1, 0)
    bad_ram = toggled(packet, 0)
    variants = [
        ("shape0-before-everything",
         changed(changed(toggled(toggled(bad_config0, ctx0 + 40960), 0), cfg1, 0),
                 16384, 0), -22, "paging0-refusal", 1, "config"),
        ("owner0-before-images-and-task1",
         changed(toggled(toggled(packet, ctx0 + 40960), img0), cfg1, 0),
         -22, "paging0-refusal", 1, "owner-refusal"),
        ("initial0-before-task1",
         changed(changed(packet, ctx0 + 8208, 2), cfg1, 0),
         -95, "paging0-refusal", 1, "initial-book"),
        ("receipt0-before-table-and-task1",
         changed(toggled(toggled(packet, img0 + model.TABLE_BYTES), img0), cfg1, 0),
         -5, "paging0-refusal", 1, "receipt"),
        ("table0-before-task1", toggled(bad_config1, img0),
         -5, "paging0-refusal", 1, "tables"),
        ("config1-before-ram", toggled(bad_config1, 0),
         -22, "paging1-refusal", 2, "config"),
        ("initial1-before-ram", changed(bad_ram, ctx1 + 8208, 2),
         -95, "paging1-refusal", 2, "initial-book"),
        ("receipt1-before-ram", toggled(bad_ram, img1 + model.TABLE_BYTES),
         -5, "paging1-refusal", 2, "receipt"),
        ("pair-before-ram", _swap_tasks(bad_ram),
         -22, "pair-refusal", 2, "checked"),
        ("ram-boot-before-ram-header", toggled(bad_ram, 16384),
         -22, "ram-refusal", 3, "boot-header"),
        ("ram-header-before-mapping-header", toggled(packet, 16384),
         -5, "ram-refusal", 3, "record-header"),
        ("ram-freshness-before-ram-body",
         toggled(toggled(packet, 16384 + 256 + 3799), 16384 + 16),
         -11, "ram-refusal", 3, "freshness"),
    ]
    assert len(variants) == 12
    for label, altered, code, stage, calls, nested in variants:
        bad_record = toggled(model.canonical_record(altered), 0)
        for entry in SIZES:
            yield _spec("precedence/" + label + "/" + entry, entry,
                        "first-refusal-hierarchy",
                        (altered, bad_record, bytes([0x5A]) * WORK_BYTES),
                        result=code, stage=stage, calls=calls, nested_stage=nested)


def _shapes(fixtures):
    packet = _packet(fixtures[3])
    record = model.canonical_record(packet)
    for entry, sizes in SIZES.items():
        for index, size in enumerate(sizes):
            for value in (0, 1, size - 1, size + 1, size + 8):
                declared = list(sizes)
                declared[index] = value
                yield _spec(f"shape/{entry}/{index}/{value}", entry, "fully-allocated-shapes",
                            (packet, record, bytes(WORK_BYTES)), lengths=tuple(declared),
                            result=-22, stage="shape", calls=0)
        yield _spec("shape/all-extra/" + entry, entry, "fully-allocated-shapes",
                    (changed(packet, model.CONFIG_OFFSETS[0], 0), record, bytes(WORK_BYTES)),
                    lengths=tuple(size + 8 for size in sizes),
                    result=-22, stage="shape", calls=0)


def _opaque_provenance(fixtures):
    # Deliberately demonstrate the boundary: these individually canonical
    # ordinary domains are not a certificate of common admitted boot or actual
    # resource ownership. The supplied source contract returns 0; runtime
    # admission still requires independently authenticated shared provenance.
    for number in range(16):
        left_index = number // 2
        right_index = (left_index + 1 + number % 2) % 8
        contexts = (fixtures[left_index]["contexts"][0], fixtures[right_index]["contexts"][1])
        packet = _packet(fixtures[0], contexts=contexts)
        yield from _both("provenance/" + str(number), "opaque-provenance-scope", packet, calls=3)


def _specifications(seed):
    fixtures = _fixtures(seed)
    yield from _histories(seed, fixtures)
    yield from _normal(seed, fixtures)
    yield from _configuration_refusals(fixtures)
    yield from _owner_scope(fixtures)
    yield from _original_images(fixtures)
    yield from _pair_cases(fixtures)
    yield from _ram_refusals(fixtures)
    yield from _record_checks(fixtures)
    yield from _current_freshness(fixtures)
    yield from _first_refusal(fixtures)
    yield from _shapes(fixtures)
    yield from _opaque_provenance(fixtures)


class CaseStream:
    """Lazy retained lifetimes, with explicit readback of every retired root."""

    def __init__(self, seed):
        self.seed = bytes(seed)
        assert len(self.seed) == 32

    def __len__(self):
        return EXPECTED_CALLS

    def __iter__(self):
        names, retired = set(), set()
        live = {}
        active_lifetime = None
        counts, entries = Counter(), Counter()
        calls = reuses = allocations = lifetimes = argument_bytes = 0
        maximum_live = maximum_payload = 0
        dormant_lifetimes = dormant_roots = 0
        for specification in _specifications(self.seed):
            name, entry = specification["name"], specification["entry"]
            assert name not in names
            names.add(name)
            lifetime = specification["lifetime"]
            if active_lifetime is None:
                assert not live
                active_lifetime = lifetime
                lifetimes += 1
            assert active_lifetime == lifetime
            sizes = SIZES[entry]
            lengths = tuple(sizes if specification["lengths"] is None
                            else specification["lengths"])
            ids = tuple(specification["root_ids"] or
                        (name + "/root-" + str(index) for index in range(3)))
            assert len(ids) == len(set(ids)) == len(lengths) == len(specification["bodies"]) == 3
            roots, reused = [], []
            for root_id, body, size, length in zip(
                    ids, specification["bodies"], sizes, lengths, strict=True):
                assert type(length) is int and 0 <= length <= size + 8
                assert root_id not in retired, (name, root_id, "retired ID")
                if root_id in live:
                    assert body is None, (name, root_id, "retained payload cannot be reset")
                    allocation = live[root_id]
                    assert len(allocation) >= max(size, length)
                    reused.append(root_id)
                else:
                    assert body is not None
                    body = bytes(body)
                    assert len(body) == size
                    extent = max(size, length) + 16
                    allocation = body + pattern(
                        self.seed, root_id + "/allocation-tail", extent - len(body))
                    live[root_id] = allocation
                    allocations += 1
                roots.append(allocation)
            result, after, info = model.predict(entry, tuple(roots), lengths)
            if specification["result"] is not None:
                assert result == specification["result"] & MASK, (name, "literal result", result)
            if specification["stage"] is not None:
                assert info["stage"] == specification["stage"], (name, info["stage"])
            if specification["calls"] is not None:
                assert info["modeled_direct_provider_calls"] == specification["calls"], name
            if specification["nested_stage"] is not None:
                assert info["provider_results"][-1]["model_stage"] == specification["nested_stage"], name
            assert info["observed_import_calls"] is False
            assert info["all_allocation_tails_unchanged"] and info["readonly_roots_unchanged"]
            for root_id, allocation in zip(ids, after, strict=True):
                live[root_id] = allocation
            counts[specification["category"]] += 1
            entries[entry] += 1
            calls += 1
            reuses += len(reused)
            argument_bytes += sum(map(len, roots))
            maximum_live = max(maximum_live, len(live))
            maximum_payload = max(maximum_payload, sum(map(len, live.values())))
            release_after = tuple(live) if specification["close"] else ()
            if release_after:
                dormant = set(release_after) - set(ids)
                dormant_lifetimes += bool(dormant)
                dormant_roots += len(dormant)
                assert set(release_after) == set(live)
            # All returned payloads are predictions. A future host must use
            # its existing real allocations, compare actual previous bytes,
            # record actual calls before assertions, and read every live root
            # including dormant roots before honoring this retirement list.
            yield dict(name=name, entry=entry, category=specification["category"],
                       before=tuple(roots), lengths=lengths, root_ids=ids,
                       reused=tuple(reused), lifetime=lifetime,
                       release_after=release_after, row_protocol=ROW_PROTOCOL)
            if release_after:
                retired.update(release_after)
                live.clear()
                active_lifetime = None
        assert not live and active_lifetime is None
        assert calls == EXPECTED_CALLS and dict(entries) == EXPECTED_ENTRIES
        assert dict(counts) == EXPECTED_CATEGORIES
        assert (allocations, reuses, lifetimes) == (
            EXPECTED_ALLOCATIONS, EXPECTED_REUSES, EXPECTED_LIFETIMES)
        assert maximum_live == 4 and maximum_payload == 788544
        assert argument_bytes == EXPECTED_ARGUMENT_BYTES
        assert (dormant_lifetimes, dormant_roots) == (
            EXPECTED_DORMANT_LIFETIMES, EXPECTED_DORMANT_ROOTS)


def campaign(seed=DEFAULT_SEED):
    """Return the designed stream; no model campaign or subject runs here."""
    stream = CaseStream(seed)
    return stream, {
        "schema": "heptakernel.default-task-workspace-mapping-case-design.v1",
        "status": EXPECTED_STATUS, "row_protocol": ROW_PROTOCOL,
        "designed_calls": EXPECTED_CALLS, "designed_entries": dict(EXPECTED_ENTRIES),
        "designed_categories": dict(EXPECTED_CATEGORIES),
        "designed_root_reuses": EXPECTED_REUSES,
        "designed_allocations": EXPECTED_ALLOCATIONS,
        "designed_lifetimes": EXPECTED_LIFETIMES,
        "designed_argument_payload_bytes": EXPECTED_ARGUMENT_BYTES,
        "max_live_roots": 4, "max_live_payload_bytes": 788544,
        "guards_per_root": 128, "allocation_tail_minimum": 16,
        "retirement_requires_complete_live_readback": True,
        "retired_ids_never_reused": True, "live_payloads_never_reset": True,
        "dormant_retirement_lifetimes": EXPECTED_DORMANT_LIFETIMES,
        "dormant_root_retirements": EXPECTED_DORMANT_ROOTS,
        "whole_input_snapshot_bytes": INPUT_BYTES,
        "whole_record_bytes": RECORD_BYTES,
        "whole_ramwork_bytes": WORK_BYTES,
        "individual_output_word_witnesses": 6144,
        "all_221696_snapshot_single_bytes_individually_mutated": False,
        "all_root_bytes_compared_by_future_host": True,
        "ordinary_refusal_then_reinvoke_is_supplied_data_only": True,
        "runtime_retry_safety_qualified": False,
        "provider_paths_are_model_attribution_only": True,
        "arbitrary_high_provider_statuses_injected": False,
        "native_objects": 6, "native_object_pins": dict(model.NATIVE_OBJECT_PINS),
        "actual_model_campaign_executions": 0,
        "actual_native_entries": 0, "actual_provider_entries": 0,
        "actual_privileged_entries": 0, "actual_guest_executions": 0,
        "actual_boot_authenticated": False, "actual_task_authenticated": False,
        "actual_physical_ownership": False, "actual_mapping_activated": False,
        "actual_workspace_lease": False, "actual_zero_completed": False,
        "actual_retirement": False, "actual_commit": False,
        "actual_syscall_completed": False,
        "new_fault_or_protected_memory_probes": 0,
        "modified_machine_code_executions": 0,
    }

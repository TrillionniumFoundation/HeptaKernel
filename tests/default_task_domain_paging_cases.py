#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Designed ordinary byte cases for initial domain page-table construction.

Only allocated Python data is constructed here. Page-address integers are
never pointers. Image changes are inactive table data, not changed native code.
"""
from __future__ import annotations

from collections import Counter
from itertools import combinations, permutations
import hashlib
import default_task_domain_paging_oracle as model
import default_task_domain_owner_oracle as owner_model
import default_task_domain_owner_cases as owner_cases

MASK, PAGE, NX = model.MASK, model.PAGE, model.NX
SIZES = model.SIZES
CONFIG_BYTES, CONTEXT_BYTES, IMAGE_BYTES = model.CONFIG_BYTES, model.CONTEXT_BYTES, model.IMAGE_BYTES
DOMAIN_AT, OWNER_AT = model.DOMAIN_AT, model.OWNER_AT
word, words, changed, toggled = model.u64, model.words, model.changed, model.toggled
pattern = owner_model.pattern
DEFAULT_SEED = bytes.fromhex("380ca24af279b62e83142674c5b8a2b8931d59e9f7a64163a42cf4609a8a15bb")
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
EXPECTED_CALLS = 4724
EXPECTED_ENTRIES = {"init": 653, "check": 4071}
EXPECTED_REUSES = 6730
EXPECTED_ALLOCATIONS = 7442
EXPECTED_CATEGORIES = {
    "retained-initial-lifecycle": 64,
    "all-resource-orders-and-resident-ends": 192,
    "full-u64-config-admission": 228,
    "complete-resource-extents": 16,
    "all-pairwise-scalar-overlaps": 96,
    "initial-only-owner-stage": 320,
    "original-owner-refusal": 56,
    "entire-empty-image": 44,
    "every-canonical-table-word": 3072,
    "all-seventeen-patch-fields": 272,
    "complete-receipt-words": 96,
    "valid-config-snapshot-freshness": 10,
    "explicit-domain-role-order": 36,
    "opaque-context-and-provenance-scope": 80,
    "first-refusal-hierarchy": 40,
    "fully-allocated-shape": 38,
    "seeded-complete-images": 64,
}
# Derived from table ordinal and virtual-address index, not a HIA branch list.
PATCH_WORDS = (
    5 * 512 + ((0x40000000 >> 12) & 511),
    5 * 512 + ((0x40002000 >> 12) & 511),
    *(5 * 512 + ((0x40004000 + i * PAGE) >> 12 & 511) for i in range(4)),
    *(3 * 512 + ((0x610000 + i * PAGE) >> 12 & 511) for i in range(5)),
    3 * 512 + ((0x600000 >> 12) & 511),
    3 * 512 + ((0x601000 >> 12) & 511),
    3 * 512 + ((0x7FF000 >> 12) & 511),
    4 * 512 + ((0x40000000 >> 21) & 511),
    1 * 512 + ((0x40000000 >> 30) & 511),
    2 * 512 + ((0x600000 >> 21) & 511),
)
assert len(PATCH_WORDS) == len(set(PATCH_WORDS)) == 17


def _config(slot):
    return words(1, model.RESIDENT_START, model.RESIDENT_LIMIT,
                 0x110000, 0x130000, 0x140000, 0x150000, slot)


def _layout(slot, order, first, gap_pages=0):
    bases = [None] * 4
    cursor = first
    for index, resource in enumerate(order):
        bases[resource] = cursor
        cursor += (model.RESOURCE_BYTES[resource] + PAGE - 1) // PAGE * PAGE
        if index != 3:
            cursor += gap_pages * PAGE
    assert all(base is not None for base in bases)
    return words(1, model.RESIDENT_START, cursor, *bases, slot)


def _context(seed, label, domain, owner):
    result = bytearray(pattern(seed, label, CONTEXT_BYTES))
    result[DOMAIN_AT:DOMAIN_AT + owner_model.DOMAIN_BYTES] = domain
    result[OWNER_AT:OWNER_AT + owner_model.OWNER_BYTES] = owner
    return bytes(result)


def _replace(data, offset, replacement):
    result = bytearray(data)
    result[offset:offset + len(replacement)] = replacement
    assert len(result) == len(data)
    return bytes(result)


def _xor_word(data, offset, mask):
    return changed(data, offset, word(data, offset) ^ mask)


def _fixtures(seed):
    result = []
    for pair_fixture in owner_cases._fixtures(seed):
        for slot, (domain, owner) in enumerate(zip(pair_fixture["domains"], pair_fixture["owners"], strict=True)):
            label = f"fixture/{pair_fixture['number']}/{slot}"
            config = _config(slot)
            context = _context(seed, label, domain, owner)
            result.append(dict(number=pair_fixture["number"], slot=slot,
                               domain=domain, owner=owner, config=config, context=context,
                               image=model.canonical_image(config, context)))
    return tuple(result)


class Suite:
    def __init__(self, seed):
        self.seed = bytes(seed)
        self.rows, self.names, self.states = [], set(), {}
        self.reuses = 0

    def add(self, name, entry, bodies, *, category, lengths=None, root_ids=None, result=None, stage=None):
        assert name not in self.names
        self.names.add(name)
        sizes = SIZES[entry]
        declared = tuple(sizes if lengths is None else lengths)
        ids = tuple(root_ids or (name + "/root" + str(index) for index in range(3)))
        assert len(ids) == len(set(ids)) == len(declared) == len(bodies) == 3
        roots, reused = [], []
        for root_id, body, size, length in zip(ids, bodies, sizes, declared, strict=True):
            body = bytes(body)
            assert len(body) >= size and 0 <= length <= size + 8
            if root_id in self.states:
                prior = self.states[root_id]
                assert body == prior or (len(body) == size and body == prior[:size]), (name, root_id)
                assert len(prior) >= max(size, length)
                roots.append(prior)
                reused.append(root_id)
                self.reuses += 1
            else:
                extent = max(size, length) + 16
                assert len(body) <= extent
                roots.append(body + pattern(self.seed, root_id + "/tail", extent - len(body)))
        code, after, info = model.predict(entry, tuple(roots), declared)
        if result is not None:
            assert code == result & MASK, (name, code, result, info["stage"])
        if stage is not None:
            assert info["stage"] == stage, (name, info["stage"], stage)
        assert info["model_import_path"] in ([], ["native_default_task_domain_owner_check"])
        assert info["modeled_owner_check_calls"] == len(info["model_import_path"])
        self.rows.append(dict(name=name, entry=entry, category=category, before=tuple(roots),
                              lengths=declared, root_ids=ids, reused=tuple(reused)))
        for root_id, body in zip(ids, after, strict=True):
            self.states[root_id] = body
        return after, info


def _image_for(entry, fixture):
    return bytes(IMAGE_BYTES) if entry == "init" else fixture["image"]


def _histories(suite, fixtures):
    for fixture in fixtures:
        name = f"history/{fixture['number']}/{fixture['slot']}"
        ids = tuple(name + "/" + part for part in ("config", "context", "image"))
        after, _ = suite.add(name + "/init", "init",
                              (fixture["config"], fixture["context"], bytes(IMAGE_BYTES)),
                              root_ids=ids, category="retained-initial-lifecycle", result=0)
        after, _ = suite.add(name + "/check", "check", after, root_ids=ids,
                              category="retained-initial-lifecycle", result=0)
        after, _ = suite.add(name + "/busy", "init", after, root_ids=ids,
                              category="retained-initial-lifecycle", result=-16)
        suite.add(name + "/check-again", "check", after, root_ids=ids,
                  category="retained-initial-lifecycle", result=0)


def _layouts(suite, fixtures):
    footprint = sum((extent + PAGE - 1) // PAGE * PAGE for extent in model.RESOURCE_BYTES)
    assert footprint == 40 * PAGE
    for slot in range(2):
        context = fixtures[6 + slot]["context"]
        for ordinal, order in enumerate(permutations(range(4))):
            for boundary, first in (("low", model.RESIDENT_START),
                                    ("high", model.RESIDENT_LIMIT - footprint)):
                config = _layout(slot, order, first)
                name = f"layout/{slot}/{ordinal}/{boundary}"
                ids = tuple(name + "/" + part for part in ("config", "context", "image"))
                after, _ = suite.add(name + "/init", "init", (config, context, bytes(IMAGE_BYTES)),
                                      root_ids=ids, category="all-resource-orders-and-resident-ends", result=0)
                suite.add(name + "/check", "check", after, root_ids=ids,
                          category="all-resource-orders-and-resident-ends", result=0)


def _configuration_cases(suite, fixtures):
    category = "full-u64-config-admission"
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config, context = fixture["config"], fixture["context"]
        fields = {
            0: (0, 2, 1 << 32, 1 << 63, MASK),
            8: (0, model.RESIDENT_START - 1, model.RESIDENT_START + PAGE,
                model.RESIDENT_START | (1 << 32), MASK),
            16: (0, model.RESIDENT_START, model.RESIDENT_START + 1,
                 model.RESIDENT_LIMIT - 1, model.RESIDENT_LIMIT + PAGE,
                 model.RESIDENT_LIMIT | (1 << 32), MASK),
            56: (2, 1 << 32, 1 << 63, MASK),
        }
        for entry in SIZES:
            image = _image_for(entry, fixture)
            for offset, values in fields.items():
                for value in values:
                    suite.add(f"config/{slot}/{entry}/{offset}/{value}", entry,
                              (changed(config, offset, value), context, image),
                              category=category, result=-22, stage="config")
            for offset in (24, 32, 40, 48):
                base = word(config, offset)
                values = (0, model.RESIDENT_START - PAGE, base + 1, base + PAGE - 1,
                          model.RESIDENT_LIMIT, MASK & ~(PAGE - 1),
                          base | (1 << 32), base | (1 << 63), MASK)
                for value in values:
                    suite.add(f"base/{slot}/{entry}/{offset}/{value}", entry,
                              (changed(config, offset, value), context, image),
                              category=category, result=-22, stage="config")
            for resource, extent in enumerate(model.RESOURCE_BYTES):
                # For the image the six tables fit but its 128-byte receipt
                # does not; for the context the full 30 pages are excluded.
                base = model.RESIDENT_LIMIT - ((extent - 1) // PAGE) * PAGE
                altered = changed(config, 24 + 8 * resource, base)
                suite.add(f"extent/{slot}/{entry}/{resource}", entry, (altered, context, image),
                          category="complete-resource-extents", result=-22, stage="config")
            for left, right in combinations(range(4), 2):
                for moving, fixed in ((left, right), (right, left)):
                    fixed_base = word(config, 24 + 8 * fixed)
                    last_page = fixed_base + ((model.RESOURCE_BYTES[fixed] - 1) // PAGE) * PAGE
                    if model.RESOURCE_BYTES[fixed] == PAGE:
                        assert model.RESOURCE_BYTES[moving] > PAGE
                        last_page = fixed_base - PAGE
                    for style, base in (("same-base", fixed_base), ("last-page", last_page)):
                        altered = changed(config, 24 + 8 * moving, base)
                        suite.add(f"overlap/{slot}/{entry}/{moving}/{fixed}/{style}", entry,
                                  (altered, context, image), category="all-pairwise-scalar-overlaps",
                                  result=-22, stage="config")


def _initial_only(suite, fixtures):
    category = "initial-only-owner-stage"
    for slot in range(2):
        fixture = fixtures[6 + slot]
        domain, owner = fixture["domain"], fixture["owner"]
        config, context = fixture["config"], fixture["context"]
        available = owner_cases._available(domain)
        for entry in SIZES:
            image = _image_for(entry, fixture)
            for generation in (2, 7, (1 << 32) - 1, 1 << 32, 1 << 63, MASK - 1, MASK):
                altered = changed(context, OWNER_AT + 4112, generation)
                suite.add(f"generation-scope/{slot}/{entry}/{generation}", entry,
                          (config, altered, image), category=category, result=-95, stage="initial-book")
            for position in range(64):
                current = owner_cases._owner(domain, (available[0],), (position,))
                altered = _replace(context, OWNER_AT, current)
                suite.add(f"anonymous-slot-scope/{slot}/{entry}/{position}", entry,
                          (config, altered, image), category=category, result=-95, stage="initial-book")
            for count in (1, 2, 7, 8, 31, 32, 63, 64):
                current = owner_cases._owner(domain, available[:count],
                                             tuple((17 * index) % 64 for index in range(count)))
                suite.add(f"anonymous-count-scope/{slot}/{entry}/{count}", entry,
                          (config, _replace(context, OWNER_AT, current), image),
                          category=category, result=-95, stage="initial-book")
            suite.add(f"slot-scope/{slot}/{entry}", entry,
                      (changed(config, 56, 1 - slot), context, image),
                      category=category, result=-95, stage="initial-slot")


def _owner_refusals(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        domain, owner = fixture["domain"], fixture["owner"]
        config, context = fixture["config"], fixture["context"]
        first = owner_cases._initial(domain)[0]
        extra = owner_cases._available(domain)[0]
        one = owner_cases._owner(domain, (extra,))
        variants = (
            ("domain-magic", DOMAIN_AT, changed(domain, 0, 0), -22),
            ("domain-dimensions", DOMAIN_AT, changed(domain, 40, 0), -22),
            ("domain-operation", DOMAIN_AT, changed(domain, 264, 0), -22),
            ("domain-measure-high", DOMAIN_AT, changed(domain, 4464, 1 << 32), -5),
            ("domain-init-high", DOMAIN_AT, changed(domain, 4504, 1 << 63), -5),
            ("domain-claimed-extra", DOMAIN_AT, owner_cases._bit(domain, 9088, extra, True), -5),
            ("book-magic", OWNER_AT, changed(owner, 4096, 0), -22),
            ("generation-zero", OWNER_AT, changed(owner, 4112, 0), -22),
            ("current-metadata", OWNER_AT, changed(owner, 0, 0), -5),
            ("missing-initial", OWNER_AT, owner_cases._bit(owner, 0, first, False), -5),
            ("unowned-extra", OWNER_AT, owner_cases._bit(owner, 0, extra, True), -5),
            ("duplicate-book", OWNER_AT, changed(one, 4128 + 8 * 63, extra), -22),
            ("other-domain-book", OWNER_AT, changed(owner, 4128, owner_model.WINDOWS[1 - slot][0]), -5),
            ("book-full-u64", OWNER_AT, changed(owner, 4128, extra | (1 << 32)), -22),
        )
        assert len(variants) == 14
        for entry in SIZES:
            for label, offset, data, code in variants:
                suite.add(f"owner-refusal/{slot}/{entry}/{label}", entry,
                          (config, _replace(context, offset, data), _image_for(entry, fixture)),
                          category="original-owner-refusal", result=code, stage="owner-refusal")


def _empty_image(suite, fixtures):
    offsets = (0, 7, 8, 4095, 4096, 8191, 8192, 12287, 12288, 16383,
               16384, 20479, 20480, 24575, 24576, 24583, 24639, 24640, 24703)
    for slot in range(2):
        fixture = fixtures[6 + slot]
        for offset in offsets:
            dirty = bytearray(IMAGE_BYTES)
            dirty[offset] = 0x80
            suite.add(f"nonempty-image/{slot}/{offset}", "init",
                      (fixture["config"], fixture["context"], dirty),
                      category="entire-empty-image", result=-16, stage="image-busy")
        patterns = (("ff", bytes([255]) * IMAGE_BYTES),
                    ("ramp", bytes(index % 256 for index in range(IMAGE_BYTES))),
                    ("seeded", pattern(suite.seed, f"busy-image/{slot}", IMAGE_BYTES)))
        for label, image in patterns:
            suite.add(f"nonempty-image/{slot}/{label}", "init",
                      (fixture["config"], fixture["context"], image),
                      category="entire-empty-image", result=-16, stage="image-busy")


def _all_table_words(suite, fixtures):
    fixture = fixtures[6]
    for index in range(model.TABLE_WORDS):
        name = f"table-word/{index}"
        image = _xor_word(fixture["image"], index * 8, 1 << ((17 * index) % 64))
        ids = ("table-word/config", "table-word/context", name + "/image")
        suite.add(name, "check", (fixture["config"], fixture["context"], image),
                  root_ids=ids, category="every-canonical-table-word", result=-5, stage="tables")


def _patches_and_receipt(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        for index in PATCH_WORDS:
            for mask in (1, 2, 4, 1 << 5, 1 << 6, 1 << 12, 1 << 32, NX):
                altered = _xor_word(fixture["image"], index * 8, mask)
                suite.add(f"patch-data/{slot}/{index}/{mask}", "check",
                          (fixture["config"], fixture["context"], altered),
                          category="all-seventeen-patch-fields", result=-5, stage="tables")
        for index in range(16):
            for mask in (1, 1 << 32, 1 << 63):
                altered = _xor_word(fixture["image"], model.TABLE_BYTES + 8 * index, mask)
                suite.add(f"receipt-data/{slot}/{index}/{mask}", "check",
                          (fixture["config"], fixture["context"], altered),
                          category="complete-receipt-words", result=-5, stage="receipt")
        for offset in (16, 24, 32, 40, 48):
            value = word(fixture["config"], offset) + (-PAGE if offset == 16 else PAGE)
            config = changed(fixture["config"], offset, value)
            suite.add(f"fresh-config-old-image/{slot}/{offset}", "check",
                      (config, fixture["context"], fixture["image"]),
                      category="valid-config-snapshot-freshness", result=-5, stage="receipt")


def _rotated_domain(domain, shift):
    """A structural role-order fixture, not a new physical allocation."""
    result = bytearray(domain)
    for role in range(6):
        old = (role + shift) % 6
        result[128 + 8 * role:136 + 8 * role] = domain[128 + 8 * old:136 + 8 * old]
        result[176 + 8 * role:184 + 8 * role] = domain[176 + 8 * old:184 + 8 * old]
        result[4608 + 64 * role:4672 + 64 * role] = domain[4608 + 64 * old:4672 + 64 * old]
    return bytes(result)


def _role_order(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        for shift in range(6):
            domain = _rotated_domain(fixture["domain"], shift)
            context = _replace(fixture["context"], DOMAIN_AT, domain)
            name = f"role-order/{slot}/{shift}"
            ids = tuple(name + "/" + part for part in ("config", "context", "image"))
            after, _ = suite.add(name + "/init", "init", (fixture["config"], context, bytes(IMAGE_BYTES)),
                                  root_ids=ids, category="explicit-domain-role-order", result=0)
            after, _ = suite.add(name + "/check", "check", after, root_ids=ids,
                                  category="explicit-domain-role-order", result=0)
            suite.add(name + "/prior-role-image", "check",
                      (after[0], after[1], fixture["image"]),
                      root_ids=(ids[0], ids[1], name + "/prior-image"),
                      category="explicit-domain-role-order", result=0 if shift == 0 else -5,
                      stage="checked" if shift == 0 else "tables")


def _opaque_scope(suite, fixtures):
    category = "opaque-context-and-provenance-scope"
    outside = (0, 63, 4095, 8736, 12287, 32767, 40959, 57344, 65535, 65599)
    for slot in range(2):
        fixture = fixtures[6 + slot]
        for entry in SIZES:
            for offset in outside:
                suite.add(f"opaque-context/{slot}/{entry}/{offset}", entry,
                          (fixture["config"], toggled(fixture["context"], offset, 0x80),
                           _image_for(entry, fixture)), category=category, result=0)
            for offset in (320, 327, 328, 335, 336, 343):
                context = toggled(fixture["context"], DOMAIN_AT + offset, 0x80)
                suite.add(f"opaque-map/{slot}/{entry}/{offset}", entry,
                          (fixture["config"], context, _image_for(entry, fixture)),
                          category=category, result=0)
        fixture = fixtures[14 + slot]
        reservation = 320 + 24 * word(fixture["domain"], 72)
        assert word(fixture["domain"], 80) == 3
        for entry in SIZES:
            for relative in (16, 31, 32, 47):
                context = toggled(fixture["context"], DOMAIN_AT + reservation + relative, 0x80)
                suite.add(f"opaque-module/{slot}/{entry}/{relative}", entry,
                          (fixture["config"], context, _image_for(entry, fixture)),
                          category=category, result=0)


def _first_refusal(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config, context = fixture["config"], fixture["context"]
        domain, owner = fixture["domain"], fixture["owner"]
        bad_config = changed(config, 0, 0)
        other_slot = changed(config, 56, 1 - slot)
        bad_meta = changed(context, OWNER_AT, 0)
        bad_book = changed(context, OWNER_AT + 4096, 0)
        generation_two = changed(context, OWNER_AT + 4112, 2)
        generation_zero = changed(context, OWNER_AT + 4112, 0)
        extra = owner_cases._available(domain)[0]
        extra_owner = changed(owner_cases._bit(owner, 0, extra, True), 4112, MASK)
        extra_context = _replace(context, OWNER_AT, extra_owner)
        for entry in SIZES:
            image = _image_for(entry, fixture)
            dirty_word = toggled(image, 0, 0x80)
            dirty_receipt = toggled(image, model.TABLE_BYTES, 0x80)
            both_dirty = toggled(dirty_receipt, 0, 0x80)
            variants = (
                ("config-before-owner", bad_config, bad_meta, image, -22, "config"),
                ("config-before-scope-and-image", bad_config, generation_two, both_dirty, -22, "config"),
                ("owner-before-slot", other_slot, bad_meta, image, -5, "owner-refusal"),
                ("book-before-image", config, bad_book, dirty_word, -22, "owner-refusal"),
                ("scope-before-table", config, generation_two, dirty_word, -95, "initial-book"),
                ("scope-before-receipt", config, generation_two, dirty_receipt, -95, "initial-book"),
                ("zero-generation-before-slot", other_slot, generation_zero, image, -22, "owner-refusal"),
                ("invalid-union-before-generation-scope", config, extra_context, image, -5, "owner-refusal"),
                ("table-byte", config, context, dirty_word,
                 -16 if entry == "init" else -5, "image-busy" if entry == "init" else "tables"),
                ("receipt-before-tables", config, context, both_dirty,
                 -16 if entry == "init" else -5, "image-busy" if entry == "init" else "receipt"),
            )
            assert len(variants) == 10
            for label, selected_config, selected_context, selected_image, code, stage in variants:
                suite.add(f"precedence/{slot}/{entry}/{label}", entry,
                          (selected_config, selected_context, selected_image),
                          category="first-refusal-hierarchy", result=code, stage=stage)


def _shapes(suite):
    for entry, sizes in SIZES.items():
        bodies = tuple(pattern(suite.seed, f"shape/{entry}/{index}", size)
                       for index, size in enumerate(sizes))
        for index, size in enumerate(sizes):
            for length in (0, 1, size - 1, size + 1, size + 7, size + 8):
                declared = list(sizes)
                declared[index] = length
                suite.add(f"shape/{entry}/{index}/{length}", entry, bodies, lengths=declared,
                          category="fully-allocated-shape", result=-22, stage="shape")
        suite.add(f"shape/{entry}/all", entry, bodies, lengths=tuple(size - 1 for size in sizes),
                  category="fully-allocated-shape", result=-22, stage="shape")


def _seeded(suite, fixtures):
    for ordinal in range(32):
        name = f"seeded/{ordinal}"
        raw = pattern(suite.seed, name, 32)
        slot = raw[0] & 1
        fixture = fixtures[2 * (raw[1] % 8) + slot]
        order = tuple(sorted(range(4), key=lambda index: hashlib.sha256(raw + words(index)).digest()))
        first = model.RESIDENT_START + (16 + raw[2] % 192) * PAGE
        config = _layout(slot, order, first, raw[3] % 4)
        context = _context(suite.seed, name + "/context", fixture["domain"], fixture["owner"])
        ids = tuple(name + "/" + part for part in ("config", "context", "image"))
        after, _ = suite.add(name + "/init", "init", (config, context, bytes(IMAGE_BYTES)),
                              root_ids=ids, category="seeded-complete-images", result=0)
        suite.add(name + "/check", "check", after, root_ids=ids,
                  category="seeded-complete-images", result=0)


def campaign(seed=DEFAULT_SEED):
    suite = Suite(seed)
    fixtures = _fixtures(suite.seed)
    _histories(suite, fixtures)
    _layouts(suite, fixtures)
    _configuration_cases(suite, fixtures)
    _initial_only(suite, fixtures)
    _owner_refusals(suite, fixtures)
    _empty_image(suite, fixtures)
    _all_table_words(suite, fixtures)
    _patches_and_receipt(suite, fixtures)
    _role_order(suite, fixtures)
    _opaque_scope(suite, fixtures)
    _first_refusal(suite, fixtures)
    _shapes(suite)
    _seeded(suite, fixtures)
    assert len(suite.rows) == EXPECTED_CALLS and suite.reuses == EXPECTED_REUSES
    assert Counter(row["entry"] for row in suite.rows) == EXPECTED_ENTRIES
    assert Counter(row["category"] for row in suite.rows) == EXPECTED_CATEGORIES
    assert len(suite.states) == EXPECTED_ALLOCATIONS
    return suite.rows, dict(
        status=EXPECTED_STATUS, planned_calls=len(suite.rows),
        planned_root_arguments=3 * len(suite.rows),
        planned_root_reuses=suite.reuses, planned_distinct_allocations=len(suite.states),
        by_entry=dict(sorted(Counter(row["entry"] for row in suite.rows).items())),
        by_category=dict(sorted(Counter(row["category"] for row in suite.rows).items())),
        actual_subject_calls=0, actual_guest_executions=0, actual_physical_accesses=0,
        prior_model_fixture_creation_is_not_native_execution=True,
        model_owner_import_paths_are_not_instrumented_import_counts=True,
        all_declared_lengths_fully_allocated=True, addresses_are_record_data=True,
        all_3072_words_generated_independently_by_table_hierarchy=True,
        all_3072_table_words_have_individual_inactive_data_cases=True,
        all_17_mapping_replacements_have_both_domain_flag_and_address_cases=True,
        entire128_receipt_and_all64_config_bytes_compared=True,
        canonical_tables_have_no_accessed_or_dirty_mask=True,
        retained_root_transfer_requires_actual_allocations=True,
        complete_root_and_guard_comparison_required=True,
        opaque_provenance_and_reordered_roles_do_not_authenticate_original_allocation=True,
        readonly_first_error_stage_is_model_attribution_not_hardware_observation=True,
        arbitrary_nonstandard_provider_status_transport_qualified=False,
        actual_paging_activation_qualified=False, physical_backing_qualified=False,
        task_identity_qualified=False, cross_task_exclusion_qualified=False,
        old_vm_consumers_compatible=False, runtime_qualified=False,
        full_linux_acceptance="HOLD",
        fixture_inventory=[dict(number=f["number"], slot=f["slot"],
                                config_sha256=hashlib.sha256(f["config"]).hexdigest(),
                                context_sha256=hashlib.sha256(f["context"]).hexdigest(),
                                expected_image_sha256=hashlib.sha256(f["image"]).hexdigest(),
                                model_only=True, prior_native_execution=False)
                           for f in fixtures])

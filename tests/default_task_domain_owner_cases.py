#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Designed fully allocated ordinary cases for versioned domain ownership.

Fixture construction may use the independent paired-pool Python model.
Ownership expectations use only default_task_domain_owner_oracle. No HIA
interpreter, native provider, physical access or guest is used here.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import default_task_domain_owner_oracle as model
import default_task_pool_pair_oracle as pool_model
import default_task_pool_pair_cases as pool_cases

MASK, PAGE = model.MASK, model.PAGE
SIZES, WINDOWS = model.SIZES, model.WINDOWS
DOMAIN_BYTES, OWNER_BYTES, PAIR_BYTES = model.DOMAIN_BYTES, model.OWNER_BYTES, model.PAIR_BYTES
word, words, changed, toggled, pattern = model.u64, model.words, model.changed, model.toggled, model.pattern
DEFAULT_SEED = bytes.fromhex("4b2d722895d2bf06ca139e0567f1ed2036e086954a4ae3779e41282abd6835a9")
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
EXPECTED_CALLS = 2381
EXPECTED_ENTRIES = {"domain_init": 93, "domain_check": 2137, "pair_check": 151}
EXPECTED_REUSES = 232
EXPECTED_ALLOCATIONS = 4681
EXPECTED_CATEGORIES = {
    "retained-root-history": 64,
    "anonymous-cardinality-and-position": 390,
    "retained-full-u64-generation": 128,
    "two-domain-anonymous-union": 27,
    "whole-empty-owner-admission": 36,
    "domain-header-and-zero-tails": 166,
    "domain-request-and-unused-capacity": 92,
    "complete-reply-full-u64": 108,
    "all-initial-allocation-records": 240,
    "complete-metadata-and-bitmap": 300,
    "owner-book-header": 20,
    "all-book-slot-domain-and-width": 400,
    "duplicate-anonymous-owners": 126,
    "initial-anonymous-overlap": 24,
    "missing-extra-and-substituted-owners": 48,
    "current-geometry": 6,
    "opaque-provenance-scope": 29,
    "pair-prefix-bindings": 70,
    "ordered-pair-refusals": 12,
    "ordered-refusal-precedence": 18,
    "fully-allocated-shape": 45,
    "seeded-ordinary-owner-sets": 32,
}


def _rows(metadata, base=0):
    count = word(metadata, base + 16)
    return [(word(metadata, base + 24 + 8 * index),
             word(metadata, base + 24 + 8 * (index + 1)))
            for index in range(count)]


def _initial(domain):
    return tuple(word(domain, 128 + 8 * index) for index in range(6))


def _available(domain):
    initial = set(_initial(domain))
    result = []
    for first, _ in _rows(domain, 9088):
        base, pages = word(domain, 9088 + first + 16), word(domain, 9088 + first + 8)
        result.extend(frame for frame in range(base, base + pages * PAGE, PAGE) if frame not in initial)
    return tuple(result)


def _owner(domain, anonymous=(), positions=None, generation=1):
    """Construct record data with set membership, not an allocator operation."""
    anonymous = tuple(anonymous)
    positions = tuple(range(len(anonymous))) if positions is None else tuple(positions)
    assert len(anonymous) == len(positions) <= 64
    assert len(set(positions)) == len(positions) and all(0 <= p < 64 for p in positions)
    assert len(set(anonymous)) == len(anonymous) and set(anonymous).isdisjoint(_initial(domain))
    assert set(anonymous) <= set(_available(domain))
    result = bytearray(OWNER_BYTES)
    result[:4096] = domain[9088:13184]
    desired = set(_initial(domain)) | set(anonymous)
    for first, last in _rows(result):
        base, pages = word(result, first + 16), word(result, first + 8)
        indices = {index for index in range(pages) if base + PAGE * index in desired}
        bits = sum(1 << index for index in indices)
        result[first + 64:last] = bits.to_bytes(last - first - 64, "little")
        model.put64(result, first + 32, pages - len(indices))
    result[4096:4128] = words(model.BOOK_MAGIC, 1, generation, 64)
    for position, frame in zip(positions, anonymous, strict=True):
        model.put64(result, 4128 + 8 * position, frame)
    return bytes(result)


def _bit(data, metadata_base, frame, occupied, *, repair_free=True):
    """Change allocated metadata bytes only; the frame integer is never read."""
    result = bytearray(data)
    for first, last in _rows(result, metadata_base):
        start = metadata_base + first
        base, pages = word(result, start + 16), word(result, start + 8)
        if base <= frame < base + pages * PAGE:
            index = (frame - base) // PAGE
            at = start + 64 + index // 8
            if occupied:
                result[at] |= 1 << (index % 8)
            else:
                result[at] &= 255 ^ (1 << (index % 8))
            if repair_free:
                bits = int.from_bytes(result[start + 64:metadata_base + last], "little")
                model.put64(result, start + 32, pages - bits.bit_count())
            return bytes(result)
    raise AssertionError("fixture frame outside metadata")


def _xor_word(data, offset, mask):
    return changed(data, offset, word(data, offset) ^ mask)


def _fixtures(seed):
    boots = [
        pool_model.boot_fixture(initial=pattern(seed, "full/boot", 16384)),
        pool_cases.small_boot(seed, "six", (6, 6)),
        pool_model.boot_fixture(tuple((high - 6 * PAGE, 6 * PAGE, 1, 1) for _, high in WINDOWS)),
        pool_cases.small_boot(seed, "eighty", (80, 80)),
        pool_cases.fragmented_boot((8, 8), pages_per_arena=10, seed=seed, label="eight-arenas"),
        pool_cases.fragmented_boot((32, 32), pages_per_arena=3, seed=seed, label="thirty-two-arenas"),
        pool_cases.fragmented_boot((2, 2), pages_per_arena=40, seed=seed, label="two-arenas"),
        pool_model.boot_fixture(reservations=((WINDOWS[0][0] + 32 * PAGE, 1),
                                             (WINDOWS[1][0] + 64 * PAGE + 1, 1)),
                                initial=pattern(seed, "modules/boot", 16384)),
    ]
    result = []
    for number, boot in enumerate(boots):
        pair, _ = pool_cases.modeled_ready(boot)
        domains = tuple(pair[at:at + DOMAIN_BYTES] for at in model.DOMAIN_OFFSETS)
        result.append(dict(number=number, boot=boot, pair=pair, domains=domains,
                           owners=tuple(_owner(domain) for domain in domains)))
    return tuple(result)


class Suite:
    def __init__(self, seed):
        self.seed = bytes(seed)
        self.rows, self.names, self.states = [], set(), {}
        self.reuses = 0

    def add(self, name, entry, bodies, *, category, lengths=None, root_ids=None, result=None):
        assert name not in self.names
        self.names.add(name)
        sizes = SIZES[entry]
        declared = tuple(sizes if lengths is None else lengths)
        ids = tuple(root_ids or (name + "/root" + str(index) for index in range(len(sizes))))
        assert len(ids) == len(set(ids)) == len(sizes) == len(declared) == len(bodies)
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
            assert code == result & MASK, (name, "literal result", code, result, info["stage"])
        assert info["model_import_path"] == [] and info["modeled_external_imports"] == 0
        self.rows.append(dict(name=name, entry=entry, category=category, before=tuple(roots),
                              lengths=declared, root_ids=ids, reused=tuple(reused)))
        for root_id, body in zip(ids, after, strict=True):
            self.states[root_id] = body
        return after, info


def _check(suite, name, domain, owner, category, result=None):
    return suite.add(name, "domain_check", (domain, owner), category=category, result=result)


def _histories(suite, fixtures):
    for fixture in fixtures:
        prefix = f"history/{fixture['number']}"
        domains, pair = fixture["domains"], fixture["pair"]
        outputs, owner_ids = [], []
        for slot in range(2):
            ids = (prefix + f"/domain{slot}", prefix + f"/owner{slot}")
            after, _ = suite.add(prefix + f"/init-{slot}", "domain_init",
                                  (domains[slot], bytes(OWNER_BYTES)), root_ids=ids,
                                  category="retained-root-history", result=0)
            after, _ = suite.add(prefix + f"/check-{slot}", "domain_check", after, root_ids=ids,
                                  category="retained-root-history", result=0)
            after, _ = suite.add(prefix + f"/busy-{slot}", "domain_init", after, root_ids=ids,
                                  category="retained-root-history", result=-16)
            outputs.append(after[1])
            owner_ids.append(ids[1])
        pair_ids = (prefix + "/pair", *owner_ids)
        after, _ = suite.add(prefix + "/pair", "pair_check", (pair, *outputs), root_ids=pair_ids,
                              category="retained-root-history", result=0)
        suite.add(prefix + "/pair-repeat", "pair_check", after, root_ids=pair_ids,
                  category="retained-root-history", result=0)


def _anonymous(suite, fixtures):
    for slot, domain in enumerate(fixtures[3]["domains"]):
        available = _available(domain)
        for count in range(65):
            for style in range(3):
                positions = tuple((index if style == 0 else 63 - index if style == 1
                                   else (17 * index) % 64) for index in range(count))
                frames = available[:count] if style != 1 else tuple(reversed(available[:count]))
                owner = _owner(domain, frames, positions, generation=MASK if style == 2 else 1)
                _check(suite, f"anonymous/{slot}/{count}/{style}", domain, owner,
                       "anonymous-cardinality-and-position", 0)
        for generation in (1, 2, 7, (1 << 32) - 1, 1 << 32, 1 << 63, MASK - 1, MASK):
            for count in (0, 1, 31, 64):
                name = f"generation/{slot}/{generation}/{count}"
                ids = (name + "/domain", name + "/owner")
                owner = _owner(domain, available[:count], generation=generation)
                after, _ = suite.add(name, "domain_check", (domain, owner), root_ids=ids,
                                      category="retained-full-u64-generation", result=0)
                suite.add(name + "/repeat", "domain_check", after, root_ids=ids,
                          category="retained-full-u64-generation", result=0)
    for fixture_index in (0, 3, 5):
        fixture = fixtures[fixture_index]
        for left, right in ((0, 0), (0, 1), (1, 0), (1, 1), (31, 32), (32, 31),
                            (63, 64), (64, 63), (64, 64)):
            owners = tuple(_owner(domain, _available(domain)[:count],
                                  tuple((17 * index) % 64 for index in range(count)),
                                  generation=MASK if slot else 1 << 32)
                           for slot, (domain, count) in enumerate(zip(fixture["domains"], (left, right), strict=True)))
            suite.add(f"pair-anonymous/{fixture_index}/{left}/{right}", "pair_check",
                      (fixture["pair"], *owners), category="two-domain-anonymous-union", result=0)


def _empty_admission(suite, fixtures):
    offsets = (0, 7, 8, 31, 64, 255, 1023, 2047, 4095, 4096, 4103, 4111, 4119, 4127, 4128, 4639)
    for slot, domain in enumerate(fixtures[3]["domains"]):
        for offset in offsets:
            owner = bytearray(OWNER_BYTES)
            owner[offset] = 0x80
            suite.add(f"busy/{slot}/{offset}", "domain_init", (domain, owner),
                      category="whole-empty-owner-admission", result=-16)
        for style, owner in (("ff", bytes([255]) * OWNER_BYTES),
                             ("seeded", pattern(suite.seed, f"busy/{slot}", OWNER_BYTES))):
            suite.add(f"busy/{slot}/{style}", "domain_init", (domain, owner),
                      category="whole-empty-owner-admission", result=-16)


def _domain_header_request(suite, fixtures):
    masks = (1, 1 << 32, 1 << 63)
    for slot, (domain, owner) in enumerate(zip(fixtures[3]["domains"], fixtures[3]["owners"], strict=True)):
        for offset in range(0, 128, 8):
            for mask in masks:
                _check(suite, f"domain-header/{slot}/{offset}/{mask}", _xor_word(domain, offset, mask), owner,
                       "domain-header-and-zero-tails")
        for offset in (*range(224, 256), 13184, 14335, 16383):
            _check(suite, f"domain-tail/{slot}/{offset}", toggled(domain, offset), owner,
                   "domain-header-and-zero-tails", -22)
        reservation = 320 + 24 * word(domain, 72)
        request_offsets = (256, 264, 272, 280, 288, 296, 304, 312,
                           4512, 4520, 4528, 4536, reservation, reservation + 8)
        for offset in request_offsets:
            for mask in masks:
                _check(suite, f"request/{slot}/{offset}/{mask}", _xor_word(domain, offset, mask), owner,
                       "domain-request-and-unused-capacity", -22)
        unused = reservation + 16 * word(domain, 80)
        for offset in (unused, unused + 7, (unused + 4431) // 2, 4431):
            _check(suite, f"request-tail/{slot}/{offset}", toggled(domain, offset), owner,
                   "domain-request-and-unused-capacity", -22)


def _receipts(suite, fixtures):
    receipt_offsets = (4432, 4440, 4448, 4456, 4464, 4472, 4480, 4488, 4496,
                       4504, 4544, 4552, 4560, 4568, 4576, 4584, 4592, 4600)
    for slot, (domain, owner) in enumerate(zip(fixtures[3]["domains"], fixtures[3]["owners"], strict=True)):
        for offset in receipt_offsets:
            for mask in (1, 1 << 32, 1 << 63):
                _check(suite, f"receipt/{slot}/{offset}/{mask}", _xor_word(domain, offset, mask), owner,
                       "complete-reply-full-u64", -5)
        for record in range(6):
            for relative in range(0, 64, 8):
                offset = 4608 + 64 * record + relative
                for mask in (1, 1 << 32):
                    _check(suite, f"allocation-packet/{slot}/{record}/{relative}/{mask}",
                           _xor_word(domain, offset, mask), owner, "all-initial-allocation-records", -5)
            for base in (128, 176):
                for mask in (1, 1 << 32):
                    _check(suite, f"initial-header/{slot}/{record}/{base}/{mask}",
                           _xor_word(domain, base + 8 * record, mask), owner,
                           "all-initial-allocation-records", -5)


def _metadata_cases(suite, fixtures):
    category = "complete-metadata-and-bitmap"
    for slot, (domain, owner) in enumerate(zip(fixtures[3]["domains"], fixtures[3]["owners"], strict=True)):
        first = word(owner, 24)
        offsets = (0, 8, 16, 24, 32, *(first + offset for offset in range(0, 64, 8)))
        for label, metadata_base in (("pristine", 4992), ("claimed", 9088), ("owner", 0)):
            for offset in offsets:
                for mask in (1, 1 << 32, 1 << 63):
                    changed_domain = domain if label == "owner" else _xor_word(domain, metadata_base + offset, mask)
                    changed_owner = _xor_word(owner, offset, mask) if label == "owner" else owner
                    _check(suite, f"metadata/{slot}/{label}/{offset}/{mask}",
                           changed_domain, changed_owner, category, -5)
            used = word(domain, 40)
            for offset in (used, (used + 4095) // 2, 4095):
                changed_domain = domain if label == "owner" else toggled(domain, metadata_base + offset)
                changed_owner = toggled(owner, offset) if label == "owner" else owner
                _check(suite, f"metadata-tail/{slot}/{label}/{offset}",
                       changed_domain, changed_owner, category, -5)
        for label, base in (("claimed", 9088), ("owner", 0)):
            original = owner if label == "owner" else domain
            for index, frame in enumerate(_initial(domain)):
                altered = _bit(original, base, frame, False)
                _check(suite, f"missing-initial/{slot}/{label}/{index}",
                       domain if label == "owner" else altered, altered if label == "owner" else owner,
                       category, -5)
            extra = _available(domain)[0]
            for repair in (False, True):
                altered = _bit(original, base, extra, True, repair_free=repair)
                _check(suite, f"extra-initial-bit/{slot}/{label}/{int(repair)}",
                       domain if label == "owner" else altered, altered if label == "owner" else owner,
                       category, -5)
            altered = _bit(_bit(original, base, _initial(domain)[0], False), base, extra, True)
            _check(suite, f"substituted-initial/{slot}/{label}",
                   domain if label == "owner" else altered, altered if label == "owner" else owner,
                   category, -5)
    for slot, (domain, owner) in enumerate(zip(fixtures[1]["domains"], fixtures[1]["owners"], strict=True)):
        first = word(owner, 24)
        for label, base in (("pristine", 4992), ("claimed", 9088), ("owner", 0)):
            for bit in (6, 7):
                altered = toggled(owner if label == "owner" else domain, base + first + 64, 1 << bit)
                _check(suite, f"bitmap-padding/{slot}/{label}/{bit}",
                       domain if label == "owner" else altered, altered if label == "owner" else owner,
                       category, -5)


def _book_cases(suite, fixtures):
    for slot, (domain, owner) in enumerate(zip(fixtures[3]["domains"], fixtures[3]["owners"], strict=True)):
        for offset in (4096, 4104, 4120):
            for mask in (1, 1 << 32, 1 << 63):
                _check(suite, f"book-header/{slot}/{offset}/{mask}", domain, _xor_word(owner, offset, mask),
                       "owner-book-header", -22)
        _check(suite, f"book-generation-zero/{slot}", domain, changed(owner, 4112, 0),
               "owner-book-header", -22)
        for position in range(64):
            candidates = ((WINDOWS[slot][0] + 1, -22),
                          (WINDOWS[1 - slot][0], -5),
                          ((1 << 32) | WINDOWS[slot][0], -22))
            for variant, (frame, code) in enumerate(candidates):
                _check(suite, f"book-slot/{slot}/{position}/{variant}", domain,
                       changed(owner, 4128 + 8 * position, frame), "all-book-slot-domain-and-width", code)
        for value in (0xC00000, 0xC01000 - 1, 0x4000000 - 1, 0x4000000, 0, 1, 1 << 63, MASK):
            _check(suite, f"book-boundary/{slot}/{value}", domain, changed(owner, 4128, value),
                   "all-book-slot-domain-and-width", 0 if value == 0 else -22)
        extra = _available(domain)[0]
        one = _owner(domain, (extra,))
        for position in range(1, 64):
            _check(suite, f"book-duplicate/{slot}/{position}", domain,
                   changed(one, 4128 + 8 * position, extra), "duplicate-anonymous-owners", -22)
        for index, frame in enumerate(_initial(domain)):
            for position in (0, 63):
                _check(suite, f"initial-overlap/{slot}/{index}/{position}", domain,
                       changed(owner, 4128 + 8 * position, frame), "initial-anonymous-overlap", -5)
        available = _available(domain)
        for count in (1, 2, 7, 8, 31, 32, 63, 64):
            populated = _owner(domain, available[:count])
            missing = _bit(populated, 0, available[count - 1], False)
            extra_bit = _bit(populated, 0, available[count], True)
            missing_record = changed(populated, 4128 + 8 * (count - 1), 0)
            for kind, altered in (("missing-bit", missing), ("extra-bit", extra_bit), ("missing-book", missing_record)):
                _check(suite, f"anonymous-union/{slot}/{count}/{kind}", domain, altered,
                       "missing-extra-and-substituted-owners", -5)


def _geometry(suite, fixtures):
    for slot, (domain, owner) in enumerate(zip(fixtures[6]["domains"], fixtures[6]["owners"], strict=True)):
        rows = _rows(owner)
        for index, displacement in ((0, PAGE), (1, -PAGE)):
            first = rows[index][0]
            altered = changed(owner, first + 16, word(owner, first + 16) + displacement)
            _check(suite, f"geometry-shift/{slot}/{index}", domain, altered, "current-geometry", -5)
        (first, middle), (_, end) = rows
        assert middle - first == end - middle
        altered = owner[:first] + owner[middle:end] + owner[first:middle] + owner[end:]
        _check(suite, f"geometry-swapped-arenas/{slot}", domain, altered, "current-geometry", -5)


def _provenance_scope(suite, fixtures):
    """Accepted byte probes delimit this consumer; they do not admit firmware."""
    category = "opaque-provenance-scope"
    for slot, (domain, owner) in enumerate(zip(fixtures[0]["domains"], fixtures[0]["owners"], strict=True)):
        for offset in (320, 327, 328, 335, 336, 343):
            _check(suite, f"opaque-map/{slot}/{offset}", toggled(domain, offset, 0x80), owner, category, 0)
    for slot, (domain, owner) in enumerate(zip(fixtures[7]["domains"], fixtures[7]["owners"], strict=True)):
        reservation = 320 + 24 * word(domain, 72)
        assert word(domain, 80) == 3
        for relative in (16, 31, 32, 47):
            _check(suite, f"opaque-module/{slot}/{relative}", toggled(domain, reservation + relative), owner,
                   category, 0)
    fixture = fixtures[0]
    for offset in (0, 8, 16, 64, 4095, 8192, 16383):
        suite.add(f"opaque-boot/{offset}", "pair_check",
                  (toggled(fixture["pair"], 256 + offset, 0x80), *fixture["owners"]),
                  category=category, result=0)
    for slot, domain in enumerate(fixtures[6]["domains"]):
        altered = bytearray(domain)
        rows = _rows(domain, 4992)
        (first, middle), (_, end) = rows
        assert middle - first == end - middle
        for base in (4992, 9088):
            altered[base + first:base + end] = domain[base + middle:base + end] + domain[base + first:base + middle]
        for index in range(6):
            old_index = word(domain, 176 + 8 * index)
            model.put64(altered, 176 + 8 * index, 1 - old_index)
            model.put64(altered, 4656 + 64 * index, 1 - old_index)
        altered = bytes(altered)
        _check(suite, f"opaque-first-fit-order/{slot}", altered, _owner(altered), category, 0)


def _pair_prefix_cases(suite, fixtures):
    fixture = fixtures[3]
    pair, owners = fixture["pair"], fixture["owners"]
    for offset in range(0, 112, 8):
        for mask in (1, 1 << 32, 1 << 63):
            suite.add(f"pair-header/{offset}/{mask}", "pair_check", (_xor_word(pair, offset, mask), *owners),
                      category="pair-prefix-bindings", result=-22)
    for offset in (112, 119, 127, 255):
        suite.add(f"pair-tail/{offset}", "pair_check", (toggled(pair, offset), *owners),
                  category="pair-prefix-bindings", result=-22)
    for offset in (304, 312, 16656, 16712, 16720, 33040, 33096, 33104):
        for mask in (1, 1 << 32, 1 << 63):
            suite.add(f"pair-count-slot/{offset}/{mask}", "pair_check", (_xor_word(pair, offset, mask), *owners),
                      category="pair-prefix-bindings", result=-22)


def _ordered_refusals(suite, fixtures):
    fixture = fixtures[3]
    pair, domains, owners = fixture["pair"], fixture["domains"], fixture["owners"]
    left, right = owners
    left_book = changed(left, 4096, 0)
    right_book = changed(right, 4096, 0)
    left_meta = changed(left, 0, 0)
    right_meta = changed(right, 0, 0)
    prefix_bad = changed(pair, 0, 0)
    variants = (
        ("owners-swapped", pair, right, left, -5),
        ("same-owner-twice", pair, left, left, -5),
        ("left-book-before-right-domain", changed(pair, model.DOMAIN_OFFSETS[1], 0), left_book, right, -22),
        ("left-metadata-before-right-book", pair, left_meta, right_book, -5),
        ("left-reply-before-right-book", changed(pair, model.DOMAIN_OFFSETS[0] + 4464, 1 << 32), left, right_book, -5),
        ("left-domain-before-right-metadata", changed(pair, model.DOMAIN_OFFSETS[0], 0), left, right_meta, -22),
        ("right-book", pair, left, right_book, -22),
        ("right-metadata", pair, left, right_meta, -5),
        ("prefix-before-left-metadata", prefix_bad, left_meta, right, -22),
        ("prefix-before-both-books", prefix_bad, left_book, right_book, -22),
        ("right-full-u64-reply", changed(pair, model.DOMAIN_OFFSETS[1] + 4504, 1 << 32), left, right, -5),
        ("both-generation-max", pair, changed(left, 4112, MASK), changed(right, 4112, MASK), 0),
    )
    for name, p, a, b, code in variants:
        suite.add("pair-order/" + name, "pair_check", (p, a, b),
                  category="ordered-pair-refusals", result=code)
    for slot, (domain, owner) in enumerate(zip(domains, owners, strict=True)):
        extra = _available(domain)[0]
        bad_domains = (
            ("identity", changed(domain, 0, 0), -22),
            ("dimensions", changed(domain, 40, 0), -22),
            ("request", changed(domain, 264, 0), -22),
            ("reply", changed(domain, 4464, 1 << 32), -5),
            ("pristine", toggled(domain, 4992), -5),
            ("claimed-extra", _bit(domain, 9088, extra, True), -5),
        )
        for name, altered, code in bad_domains:
            suite.add(f"domain-before-busy/{slot}/{name}", "domain_init", (altered, owner),
                      category="ordered-refusal-precedence", result=code)
        one = _owner(domain, (extra,))
        bad_books = (changed(owner, 4096, 0), changed(owner, 4112, 0),
                     changed(one, 4128 + 8 * 63, extra))
        for number, altered in enumerate(bad_books):
            _check(suite, f"book-before-bitmap/{slot}/{number}", domain, changed(altered, 0, 0),
                   "ordered-refusal-precedence", -22)


def _shapes(suite):
    for entry, sizes in SIZES.items():
        bodies = tuple(pattern(suite.seed, f"shape/{entry}/{index}", size)
                       for index, size in enumerate(sizes))
        for index, size in enumerate(sizes):
            for length in (0, 1, size - 1, size + 1, size + 7, size + 8):
                lengths = list(sizes)
                lengths[index] = length
                suite.add(f"shape/{entry}/{index}/{length}", entry, bodies, lengths=lengths,
                          category="fully-allocated-shape", result=-22)
        suite.add(f"shape/{entry}/all", entry, bodies, lengths=tuple(size - 1 for size in sizes),
                  category="fully-allocated-shape", result=-22)


def _seeded(suite, fixtures):
    for number in range(32):
        slot = number % 2
        domain = fixtures[0]["domains"][slot]
        name = f"seeded-owner/{number}"
        raw = pattern(suite.seed, name, 40)
        count = raw[0] % 65
        frames = sorted(_available(domain)[:96],
                        key=lambda frame: hashlib.sha256(raw + words(frame)).digest())[:count]
        positions = sorted(range(64),
                           key=lambda index: hashlib.sha256(raw + words(index) + b"position").digest())[:count]
        generation = int.from_bytes(raw[8:16], "little") or 1
        _check(suite, name, domain, _owner(domain, frames, positions, generation),
               "seeded-ordinary-owner-sets", 0)


def campaign(seed=DEFAULT_SEED):
    suite = Suite(seed)
    fixtures = _fixtures(suite.seed)
    _histories(suite, fixtures)
    _anonymous(suite, fixtures)
    _empty_admission(suite, fixtures)
    _domain_header_request(suite, fixtures)
    _receipts(suite, fixtures)
    _metadata_cases(suite, fixtures)
    _book_cases(suite, fixtures)
    _geometry(suite, fixtures)
    _provenance_scope(suite, fixtures)
    _pair_prefix_cases(suite, fixtures)
    _ordered_refusals(suite, fixtures)
    _shapes(suite)
    _seeded(suite, fixtures)
    assert len(suite.rows) == EXPECTED_CALLS and suite.reuses == EXPECTED_REUSES
    assert Counter(row["entry"] for row in suite.rows) == EXPECTED_ENTRIES
    assert Counter(row["category"] for row in suite.rows) == EXPECTED_CATEGORIES
    assert len(suite.states) == EXPECTED_ALLOCATIONS
    return suite.rows, dict(
        status=EXPECTED_STATUS, planned_calls=len(suite.rows), planned_root_reuses=suite.reuses,
        planned_distinct_allocations=len(suite.states),
        by_entry=dict(sorted(Counter(row["entry"] for row in suite.rows).items())),
        by_category=dict(sorted(Counter(row["category"] for row in suite.rows).items())),
        actual_subject_calls=0, actual_guest_executions=0, actual_physical_allocations=0,
        new_consumer_external_imports=0, native_import_count_observed=False,
        all_declared_lengths_fully_allocated=True, addresses_are_record_data=True,
        fixture_model_setup_calls_are_not_subject_or_import_calls=True,
        retained_root_transfer_requires_actual_allocations=True,
        complete_root_and_guard_comparison_required=True,
        opaque_provenance_probes_do_not_authenticate_boot_or_firmware=True,
        task_identity_qualified=False, paging_or_vm_consumer_qualified=False,
        live_allocator_authority_qualified=False, concurrent_publication_qualified=False,
        fixture_inventory=[dict(number=f["number"],
                                boot_sha256=hashlib.sha256(f["boot"]).hexdigest(),
                                pair_sha256=hashlib.sha256(f["pair"]).hexdigest(),
                                model_only=True, prior_native_execution=False)
                           for f in fixtures])

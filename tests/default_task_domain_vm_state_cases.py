#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Authored ordinary-buffer cases for VM-state consistency, not activation.

All address fields are data. Fixture helpers make independent Python records;
they do not call original HIA objects, allocate physical pages or commit a VM.
Stage acceptance is deliberately narrower than a requested transition.
"""
from __future__ import annotations

from collections import Counter
from itertools import combinations, product
import hashlib
import default_task_domain_vm_state_oracle as model
import default_task_domain_owner_oracle as owner_model
import default_task_domain_owner_cases as owner_cases
import default_task_domain_paging_cases as paging_cases

MASK, PAGE, NX = model.MASK, model.PAGE, model.NX
SIZES = model.SIZES
CONFIG_BYTES, IMAGE_BYTES, CONTEXT_BYTES = 64, 24704, 122880
DOMAIN_AT, LIVE_AT, STAGED_AT = model.DOMAIN_AT, model.LIVE_AT, model.STAGED_AT
OWNER_BYTES, DOMAIN_BYTES, BANKS = model.OWNER_BYTES, model.DOMAIN_BYTES, model.BANKS
word, words, changed, toggled, pattern = model.u64, model.words, model.changed, model.toggled, model.pattern
DEFAULT_SEED = bytes.fromhex("3182cd40b576f90d6148cf45273f0840a4dce7c05a12b3a2b507ce937569fd06")
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
EXPECTED_CALLS = 4461
EXPECTED_ENTRIES = {"init": 269, "check": 2403, "stage_check": 1789}
EXPECTED_REUSES = 2636
EXPECTED_ALLOCATIONS = 6555
EXPECTED_CATEGORIES = {
    "retained-initial-lifecycle": 80,
    "complete-zero-target-exclusion": 64,
    "original-initial-paging-refusals": 32,
    "full-u64-config-admission": 216,
    "complete-resource-extents-and-overlaps": 60,
    "valid-config-snapshot-freshness": 30,
    "all32-header-words": 384,
    "all16-state-words": 192,
    "retained-full-u64-generation-count-bank": 132,
    "valid-operation-history-data": 256,
    "invalid-operation-history-data": 112,
    "all-owned-pte-permission-encodings": 144,
    "forbidden-owned-pte-fields": 156,
    "every-selected-table-word": 1024,
    "every-candidate-table-word": 1024,
    "retained-stage-is-not-commit": 144,
    "candidate-next-generation": 24,
    "exhaustion-before-candidate": 8,
    "original-candidate-owner-refusals": 56,
    "ignored-scratch-and-vfs-preservation": 96,
    "current-check-does-not-admit-candidate": 24,
    "opaque-domain-provenance-scope": 36,
    "first-refusal-precedence": 26,
    "fully-allocated-shape": 45,
    "seeded-readonly-stage-histories": 96
}


def _replace(raw, offset, replacement):
    replacement = bytes(replacement)
    assert 0 <= offset <= len(raw) and len(replacement) <= len(raw) - offset
    result = bytearray(raw)
    result[offset:offset + len(replacement)] = replacement
    return bytes(result)


def _xor(raw, offset, mask):
    return changed(raw, offset, word(raw, offset) ^ mask)


def _fixtures(seed):
    result = []
    for number, original in enumerate(paging_cases._fixtures(seed)):
        context = bytearray(pattern(seed, f"vm-fixture/{number}/complete-context", CONTEXT_BYTES))
        context[:65600] = original["context"]
        context[:4096] = bytes(4096)
        context[8736:40960] = bytes(40960 - 8736)
        initial = bytes(context)
        roots = (original["config"], original["image"], initial)
        code, after, info = model.predict("init", roots)
        assert code == 0 and info["vm_initialized"] and after[:2] == roots[:2]
        result.append(dict(number=number, slot=original["slot"], config=roots[0],
                           paging=roots[1], initial=initial, ready=after[2],
                           domain=original["domain"], owner=original["owner"]))
    assert len(result) == 16
    return tuple(result)


def _current(fixture, generation=2, count=0, *, positions=None, kind=11,
             first=0, length=1, result=None, permission=3, accessed_dirty=0):
    """Create a structural current state; no previous commit is alleged."""
    domain = fixture["domain"]
    frames = owner_cases._available(domain)[:count]
    assert len(frames) == count
    owner = owner_cases._owner(domain, frames, positions, generation=generation)
    if generation == 1:
        assert count == 0
        history = None
    else:
        if result is None:
            result = model.ANONYMOUS_BASE + first * PAGE if kind == 9 else 0
        history = (result, kind, first, length)
    context = bytearray(fixture["ready"])
    context[LIVE_AT:LIVE_AT + OWNER_BYTES] = owner
    context[256:384] = model.state_record(domain, generation, count, history)
    bank = (generation - 1) % 2
    context[BANKS[bank]:BANKS[bank] + PAGE] = model.table_record(owner, permission, accessed_dirty)
    return bytes(context)


def _stage(fixture, context, count=0, *, generation=None, positions=None,
           permission=3, accessed_dirty=0):
    """Create candidate bytes only; copying them here is never a commit."""
    domain = fixture["domain"]
    current_generation = word(context, 272)
    if generation is None:
        generation = current_generation + 1 if current_generation < MASK else 1
    frames = owner_cases._available(domain)[:count]
    assert len(frames) == count
    owner = owner_cases._owner(domain, frames, positions, generation=generation)
    result = bytearray(context)
    result[STAGED_AT:STAGED_AT + OWNER_BYTES] = owner
    opposite = BANKS[1 - word(context, 280)]
    result[opposite:opposite + PAGE] = model.table_record(owner, permission, accessed_dirty)
    return bytes(result)


def _roots(entry, fixture, *, config=None, context=None, paging=None):
    config = fixture["config"] if config is None else config
    if entry == "init":
        return (config, fixture["paging"] if paging is None else paging,
                fixture["initial"] if context is None else context)
    return (config, _stage(fixture, fixture["ready"]) if context is None else context)


class Suite:
    def __init__(self, seed):
        self.seed = bytes(seed)
        self.rows, self.names, self.states = [], set(), {}
        self.reuses = 0

    def add(self, name, entry, bodies, *, category, lengths=None, root_ids=None,
            result=None, stage=None):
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
        if stage is not None:
            assert info["stage"] == stage, (name, info["stage"], stage)
        assert info["stage_commit_authorized"] is False and info["observed_import_calls"] is False
        assert all(isinstance(info[key], bool) for key in
                   ("vm_initialized", "vm_check_passed", "vm_stage_check_passed"))
        if entry != "init" or code:
            assert after == tuple(roots)
        self.rows.append(dict(name=name, entry=entry, category=category, before=tuple(roots),
                              lengths=declared, root_ids=ids, reused=tuple(reused)))
        for root_id, raw in zip(ids, after, strict=True):
            self.states[root_id] = raw
        return after, info


def _histories(suite, fixtures):
    for fixture in fixtures:
        prefix = f"history/{fixture['number']}"
        ids = tuple(prefix + "/" + role for role in ("config", "paging", "context"))
        after, _ = suite.add(prefix + "/init", "init", _roots("init", fixture), root_ids=ids,
                             category="retained-initial-lifecycle", result=0)
        current_ids = (ids[0], ids[2])
        current, _ = suite.add(prefix + "/check", "check", (after[0], after[2]),
                               root_ids=current_ids, category="retained-initial-lifecycle", result=0)
        suite.add(prefix + "/initial-candidate-not-next", "stage_check", current,
                  root_ids=current_ids, category="retained-initial-lifecycle",
                  result=-5, stage="candidate-generation")
        after, _ = suite.add(prefix + "/repeat-init", "init", (current[0], after[1], current[1]),
                             root_ids=ids, category="retained-initial-lifecycle",
                             result=-16, stage="initial-targets-busy")
        suite.add(prefix + "/check-after-refusals", "check", (after[0], after[2]),
                  root_ids=current_ids, category="retained-initial-lifecycle", result=0)


def _busy_targets(suite, fixtures):
    offsets = (0, 7, 8, 255, 256, 263, 264, 383, 384, 4095, 8736, 12287, 12288,
               16927, 16928, 20479, 20480, 24575, 24576, 29791, 29792,
               32767, 32768, 36863, 36864, 40959)
    assert len(offsets) == 26
    for slot in range(2):
        fixture = fixtures[6 + slot]
        for offset in offsets:
            suite.add(f"init-busy/{slot}/{offset}", "init",
                      _roots("init", fixture, context=toggled(fixture["initial"], offset, 0x80)),
                      category="complete-zero-target-exclusion", result=-16)
        for region, (first, last) in enumerate(((0, 4096), (8736, 40960))):
            for style in ("ff", "ramp", "seeded"):
                raw = (bytes([255]) * (last - first) if style == "ff"
                       else bytes(index % 256 for index in range(last - first)) if style == "ramp"
                       else pattern(suite.seed, f"busy/{slot}/{region}", last - first))
                context = _replace(fixture["initial"], first, raw)
                suite.add(f"init-busy-range/{slot}/{region}/{style}", "init",
                          _roots("init", fixture, context=context),
                          category="complete-zero-target-exclusion", result=-16)


def _initial_refusals(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config, image, context = fixture["config"], fixture["paging"], fixture["initial"]
        domain = fixture["domain"]
        available = owner_cases._available(domain)
        anonymous = owner_cases._owner(domain, available[:1], generation=1)
        extra_metadata = owner_cases._bit(fixture["owner"], 0, available[0], True)
        variants = (
            ("config-version", changed(config, 0, 0), image, context, -22),
            ("image-base-unaligned", changed(config, 24, word(config, 24) + 1), image, context, -22),
            ("other-slot", changed(config, 56, 1 - slot), image, context, -95),
            ("owner-book-magic", config, image, changed(context, LIVE_AT + 4096, 0), -22),
            ("owner-generation-two", config, image, changed(context, LIVE_AT + 4112, 2), -95),
            ("owner-anonymous", config, image, _replace(context, LIVE_AT, anonymous), -95),
            ("owner-unbooked-extra", config, image, _replace(context, LIVE_AT, extra_metadata), -5),
            ("domain-magic", config, image, changed(context, DOMAIN_AT, 0), -22),
            ("domain-operation", config, image, changed(context, DOMAIN_AT + 264, 0), -22),
            ("domain-measure-high", config, image, changed(context, DOMAIN_AT + 4464, 1 << 32), -5),
            ("domain-claimed-magic", config, image, changed(context, DOMAIN_AT + 9088, 0), -5),
            ("paging-table-word", config, toggled(image, 0, 0x80), context, -5),
            ("paging-receipt-magic", config, changed(image, 24576, 0), context, -5),
            ("paging-receipt-last", config, toggled(image, IMAGE_BYTES - 1, 0x80), context, -5),
            ("resident-end", changed(config, 16, model.paging_model.RESIDENT_LIMIT + PAGE), image, context, -22),
            ("domain-slot-high", config, image, changed(context, DOMAIN_AT + 16, slot | (1 << 32)), -22),
        )
        assert len(variants) == 16
        for label, cfg, pg, ctx, code in variants:
            suite.add(f"initial-provider/{slot}/{label}", "init", (cfg, pg, ctx),
                      category="original-initial-paging-refusals", result=code, stage="paging-refusal")


def _configuration(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config = fixture["config"]
        fields = {
            0: (0, 2, (1 << 32) + 1, MASK),
            8: (0, 0x100000 - PAGE, 0x100000 + PAGE, 0x100000 | (1 << 32)),
            16: (0x100000, 0x100000 - PAGE, 0x5DF000 + PAGE, 0x5DF000 + 1, MASK),
            56: (2, 1 << 32, MASK),
        }
        for offset in (24, 32, 40, 48):
            fields[offset] = (0, word(config, offset) + 1, 0x5DF000, MASK,
                              word(config, offset) | (1 << 32))
        assert sum(len(values) for values in fields.values()) == 36
        for entry in SIZES:
            for offset, values in fields.items():
                for value in values:
                    suite.add(f"config/{slot}/{entry}/{offset}/{value}", entry,
                              _roots(entry, fixture, config=changed(config, offset, value)),
                              category="full-u64-config-admission", result=-22)
            for resource, extent in enumerate(model.paging_model.RESOURCE_BYTES):
                invalid_base = 0x5DF000 - ((extent - 1) // PAGE) * PAGE
                suite.add(f"extent/{slot}/{entry}/{resource}", entry,
                          _roots(entry, fixture, config=changed(config, 24 + 8 * resource, invalid_base)),
                          category="complete-resource-extents-and-overlaps", result=-22)
            for left, right in combinations(range(4), 2):
                overlap = changed(config, 24 + 8 * right, word(config, 24 + 8 * left))
                suite.add(f"overlap/{slot}/{entry}/{left}/{right}", entry,
                          _roots(entry, fixture, config=overlap),
                          category="complete-resource-extents-and-overlaps", result=-22)
            for offset in (16, 24, 32, 40, 48):
                value = word(config, offset) + (-PAGE if offset == 16 else PAGE)
                suite.add(f"fresh-config/{slot}/{entry}/{offset}", entry,
                          _roots(entry, fixture, config=changed(config, offset, value)),
                          category="valid-config-snapshot-freshness",
                          result=-5 if entry == "init" else -22)


def _header_and_state(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        context = _stage(fixture, fixture["ready"])
        for entry in ("check", "stage_check"):
            for index in range(32):
                for mask in (1, 1 << 32, 1 << 63):
                    suite.add(f"header/{slot}/{entry}/{index}/{mask}", entry,
                              _roots(entry, fixture, context=_xor(context, 8 * index, mask)),
                              category="all32-header-words", result=-22, stage="header")
            for index in range(16):
                for mask in (1, 1 << 32, 1 << 63):
                    suite.add(f"state/{slot}/{entry}/{index}/{mask}", entry,
                              _roots(entry, fixture, context=_xor(context, 256 + 8 * index, mask)),
                              category="all16-state-words", result=-5, stage="state")


def _generations(suite, fixtures):
    generations = (1, 2, 3, 4, 1 << 32, (1 << 32) + 1, 1 << 63, MASK - 1, MASK)
    for slot in range(2):
        fixture = fixtures[6 + slot]
        for generation in generations:
            for count in ((0,) if generation == 1 else (0, 1, 31, 64)):
                name = f"generation/{slot}/{generation}/{count}"
                context = _current(fixture, generation, count)
                ids = (name + "/config", name + "/context")
                after, _ = suite.add(name, "check", _roots("check", fixture, context=context),
                                     root_ids=ids, category="retained-full-u64-generation-count-bank",
                                     result=0)
                suite.add(name + "/repeat", "check", after, root_ids=ids,
                          category="retained-full-u64-generation-count-bank", result=0)


def _valid_history(suite, fixtures):
    forms = ((9, False), (10, False), (10, True), (11, False))
    ranges = ((0, 1), (63, 1), (0, 64), (31, 33))
    for slot, form, span, generation, anonymous in product(range(2), forms, ranges, (2, 3), (0, 1, 31, 64)):
        fixture = fixtures[6 + slot]
        kind, partial = form
        first, count = span
        result = (-12) & MASK if partial else None
        context = _current(fixture, generation, anonymous, kind=kind, first=first,
                           length=count, result=result)
        suite.add(f"history-data/{slot}/{kind}/{int(partial)}/{first}/{count}/{generation}/{anonymous}",
                  "check", _roots("check", fixture, context=context),
                  category="valid-operation-history-data", result=0)


def _invalid_history(suite, fixtures):
    variants = []
    for kind in (0, 1, 8, 12, (1 << 32) + 9, MASK):
        variants.append((f"kind-{kind}", {328: kind}))
    for first in (64, 65, 1 << 32, MASK):
        variants.append((f"first-{first}", {336: first}))
    for count in (0, 65, 1 << 32, MASK):
        variants.append((f"count-{count}", {344: count}))
    variants.extend((("range-tail-63", {336: 63, 344: 2}),
                     ("range-tail-1", {336: 1, 344: 64})))
    for result in (1, model.ANONYMOUS_BASE, (-12) & MASK, 1 << 32):
        variants.append((f"munmap-result-{result}", {320: result}))
    for result in (0, model.ANONYMOUS_BASE + PAGE, model.ANONYMOUS_BASE | (1 << 32), MASK):
        variants.append((f"mmap-result-{result}", {328: 9, 320: result}))
    for result in (1, (-22) & MASK, (1 << 32) | ((-12) & 0xFFFFFFFF), MASK):
        variants.append((f"mprotect-result-{result}", {328: 10, 320: result}))
    assert len(variants) == 28
    for slot in range(2):
        fixture = fixtures[6 + slot]
        original = _stage(fixture, _current(fixture, 2, 1), 1)
        for entry in ("check", "stage_check"):
            for label, replacements in variants:
                context = original
                for offset, value in replacements.items():
                    context = changed(context, offset, value)
                suite.add(f"invalid-history/{slot}/{entry}/{label}", entry,
                          _roots(entry, fixture, context=context),
                          category="invalid-operation-history-data", result=-5, stage="state")


def _pte_permissions(suite, fixtures):
    for slot, generation, position, permission, ad in product(
            range(2), (2, 3), (0, 31, 63), (0, 1, 3), (0, 32, 64, 96)):
        fixture = fixtures[6 + slot]
        context = _current(fixture, generation, 64)
        frame = word(context, LIVE_AT + 4128 + 8 * position)
        table_offset = BANKS[word(context, 280)] + 8 * position
        context = changed(context, table_offset, frame | NX | 4 | permission | ad)
        suite.add(f"pte-allowed/{slot}/{generation}/{position}/{permission}/{ad}", "check",
                  _roots("check", fixture, context=context),
                  category="all-owned-pte-permission-encodings", result=0)


def _pte_forbidden(suite, fixtures):
    masks = (NX, 4, 128, 256, 512, 1024, 2048, 4096, 1 << 32, 1 << 62)
    for slot, generation, position in product(range(2), (2, 3), (0, 31, 63)):
        fixture = fixtures[6 + slot]
        original = _current(fixture, generation, 64)
        frame = word(original, LIVE_AT + 4128 + 8 * position)
        other = word(original, LIVE_AT + 4128 + 8 * ((position + 1) % 64))
        offset = BANKS[word(original, 280)] + 8 * position
        value = word(original, offset)
        variants = [(f"mask-{mask}", value ^ mask) for mask in masks]
        variants.extend((("write-without-present", frame | NX | 4 | 2),
                         ("missing-owned-entry", 0), ("different-owner-frame", other | NX | 7)))
        assert len(variants) == 13
        for label, replacement in variants:
            suite.add(f"pte-forbidden/{slot}/{generation}/{position}/{label}", "check",
                      _roots("check", fixture, context=changed(original, offset, replacement)),
                      category="forbidden-owned-pte-fields", result=-5, stage="current-table")


def _all_table_words(suite, fixtures):
    for target in ("current", "candidate"):
        entry = "check" if target == "current" else "stage_check"
        category = "every-selected-table-word" if target == "current" else "every-candidate-table-word"
        for generation in (2, 3):
            originals = {}
            for slot in range(2):
                fixture = fixtures[6 + slot]
                current_count = 64 if target == "current" else 1
                context = _current(fixture, generation, current_count)
                originals[slot] = context if target == "current" else _stage(fixture, context, 64)
            for index in range(512):
                slot = index % 2
                fixture = fixtures[6 + slot]
                original = originals[slot]
                bank = word(original, 280)
                table = BANKS[bank if target == "current" else 1 - bank]
                name = f"all-words/{target}/{generation}/{index}"
                context = _xor(original, table + 8 * index, 1 << 12)
                ids = (f"all-words/{target}/{generation}/slot{slot}/config", name + "/context")
                suite.add(name, entry, _roots(entry, fixture, context=context), root_ids=ids,
                          category=category, result=-5, stage=target + "-table")


def _retained_stages(suite, fixtures):
    for slot, generation, candidate_count in product(
            range(2), (1, 2, 3, 1 << 32, (1 << 32) + 1, MASK - 1), (0, 1, 31, 64)):
        fixture = fixtures[6 + slot]
        current_count = 0 if generation == 1 else (0, 1, 64)[generation % 3]
        current = _current(fixture, generation, current_count)
        context = _stage(fixture, current, candidate_count)
        name = f"stage-consistent/{slot}/{generation}/{current_count}/{candidate_count}"
        ids = (name + "/config", name + "/context")
        after, info = suite.add(name, "stage_check", _roots("stage_check", fixture, context=context),
                               root_ids=ids, category="retained-stage-is-not-commit", result=0)
        assert info["stage_consistent"] and not info["stage_commit_authorized"]
        after, info = suite.add(name + "/current-unchanged", "check", after, root_ids=ids,
                               category="retained-stage-is-not-commit", result=0)
        assert info["model_generation"] == generation
        suite.add(name + "/repeat-stage", "stage_check", after, root_ids=ids,
                  category="retained-stage-is-not-commit", result=0)


def _candidate_generations(suite, fixtures):
    for slot, generation in product(range(2), (7, 8)):
        fixture = fixtures[6 + slot]
        original = _stage(fixture, _current(fixture, generation, 1), 1)
        values = (0, 1, generation, generation + 2, (generation + 1) | (1 << 32), MASK)
        assert len(set(values)) == 6
        for value in values:
            context = changed(original, STAGED_AT + 4112, value)
            suite.add(f"stage-generation/{slot}/{generation}/{value}", "stage_check",
                      _roots("stage_check", fixture, context=context),
                      category="candidate-next-generation", result=-22 if value == 0 else -5,
                      stage="candidate-owner-refusal" if value == 0 else "candidate-generation")


def _overflow(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        current = _current(fixture, MASK, 1)
        valid = _stage(fixture, current, 1, generation=1)
        opposite = BANKS[1 - word(valid, 280)]
        variants = (
            ("zero-owner", _replace(valid, STAGED_AT, bytes(OWNER_BYTES))),
            ("valid-owner", valid),
            ("bad-metadata", changed(valid, STAGED_AT, 0)),
            ("bad-opposite-table", toggled(valid, opposite, 0x80)),
        )
        for label, context in variants:
            _, info = suite.add(f"exhaustion/{slot}/{label}", "stage_check",
                                _roots("stage_check", fixture, context=context),
                                category="exhaustion-before-candidate", result=-75,
                                stage="generation-exhausted")
            assert info["model_import_path"] == [model.OWNER_CHECK]


def _candidate_owner_refusals(suite, fixtures):
    for slot, generation in product(range(2), (2, 3)):
        fixture = fixtures[6 + slot]
        domain = fixture["domain"]
        original = _stage(fixture, _current(fixture, generation, 1), 1)
        owner = original[STAGED_AT:STAGED_AT + OWNER_BYTES]
        available = owner_cases._available(domain)
        first = owner_cases._initial(domain)[0]
        used = word(domain, 40)
        first_row = word(owner, 24)
        variants = (
            ("book-magic", changed(owner, 4096, 0), -22),
            ("book-version-high", changed(owner, 4104, (1 << 32) + 1), -22),
            ("book-capacity", changed(owner, 4120, 63), -22),
            ("generation-zero", changed(owner, 4112, 0), -22),
            ("unaligned-book-frame", changed(owner, 4128, available[0] + 1), -22),
            ("high-book-frame", changed(owner, 4128, available[0] | (1 << 32)), -22),
            ("duplicate-book", changed(owner, 4128 + 8 * 63, available[0]), -22),
            ("initial-anonymous-overlap", changed(owner, 4128, first), -5),
            ("other-domain-frame", changed(owner, 4128, owner_model.WINDOWS[1 - slot][0]), -5),
            ("missing-initial", owner_cases._bit(owner, 0, first, False), -5),
            ("unbooked-extra", owner_cases._bit(owner, 0, available[1], True), -5),
            ("metadata-magic", changed(owner, 0, 0), -5),
            ("free-count", _xor(owner, first_row + 32, 1), -5),
            ("metadata-capacity-tail", toggled(owner, used, 0x80), -5),
        )
        assert len(variants) == 14
        for label, candidate, code in variants:
            suite.add(f"candidate-owner/{slot}/{generation}/{label}", "stage_check",
                      _roots("stage_check", fixture, context=_replace(original, STAGED_AT, candidate)),
                      category="original-candidate-owner-refusals", result=code,
                      stage="candidate-owner-refusal")


def _ignored_regions(suite, fixtures):
    offsets = (384, 391, 512, 4095, 8736, 8743, 12287, 16928, 16935, 20479,
               20480, 20487, 24575, 24576, 24583, 29791, 29792, 29799, 32767,
               57344, 57351, 65599, 65600, 122879)
    assert len(offsets) == 24
    for slot in range(2):
        fixture = fixtures[6 + slot]
        original = _stage(fixture, _current(fixture, 2, 1), 1)
        for entry in ("check", "stage_check"):
            for offset in offsets:
                suite.add(f"ignored/{slot}/{entry}/{offset}", entry,
                          _roots(entry, fixture, context=toggled(original, offset, 0x80)),
                          category="ignored-scratch-and-vfs-preservation", result=0)


def _current_does_not_check_candidate(suite, fixtures):
    for slot, generation in product(range(2), (2, 3)):
        fixture = fixtures[6 + slot]
        original = _stage(fixture, _current(fixture, generation, 1), 1)
        opposite = BANKS[1 - word(original, 280)]
        all_dirty = _replace(original, STAGED_AT,
                             pattern(suite.seed, f"ignored-stage/{slot}/{generation}", OWNER_BYTES))
        all_dirty = _replace(all_dirty, opposite,
                             pattern(suite.seed, f"ignored-bank/{slot}/{generation}", PAGE))
        variants = (
            ("candidate-first", toggled(original, STAGED_AT, 0x80)),
            ("candidate-last", toggled(original, STAGED_AT + OWNER_BYTES - 1, 0x80)),
            ("candidate-book-magic", changed(original, STAGED_AT + 4096, 0)),
            ("opposite-first", toggled(original, opposite, 0x80)),
            ("opposite-last", toggled(original, opposite + PAGE - 1, 0x80)),
            ("entire-unused-records", all_dirty),
        )
        for label, context in variants:
            suite.add(f"current-only/{slot}/{generation}/{label}", "check",
                      _roots("check", fixture, context=context),
                      category="current-check-does-not-admit-candidate", result=0)


def _opaque_domain(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        for entry in SIZES:
            original = fixture["initial"] if entry == "init" else _stage(fixture, fixture["ready"])
            for offset in (320, 327, 328, 335, 336, 343):
                context = toggled(original, DOMAIN_AT + offset, 0x80)
                suite.add(f"opaque-domain/{slot}/{entry}/{offset}", entry,
                          _roots(entry, fixture, context=context),
                          category="opaque-domain-provenance-scope", result=0)


def _precedence(suite, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config, image, initial = fixture["config"], fixture["paging"], fixture["initial"]
        busy = toggled(initial, 0, 0x80)
        ready = _stage(fixture, fixture["ready"])
        invalid_config = changed(config, 0, 0)
        bad_owner = changed(ready, LIVE_AT, 0)
        bad_header = changed(ready, 0, 0)
        bad_state = changed(ready, 256, 0)
        max_current = _current(fixture, MASK, 1)
        max_candidate = _stage(fixture, max_current, 1, generation=1)
        max_bad_candidate = changed(max_candidate, STAGED_AT, 0)
        max_bad_table = _xor(max_bad_candidate, BANKS[word(max_bad_candidate, 280)], 1 << 12)
        wrong_candidate = changed(ready, STAGED_AT + 4112, 1)
        wrong_candidate_table = _xor(wrong_candidate, BANKS[1 - word(ready, 280)], 1 << 12)
        variants = (
            ("init-config-before-busy", "init", (invalid_config, image, busy), -22, "paging-refusal"),
            ("init-owner-before-busy", "init", (config, image, changed(busy, LIVE_AT, 0)), -5, "paging-refusal"),
            ("init-scope-before-busy", "init", (config, image, changed(busy, LIVE_AT + 4112, 2)), -95, "paging-refusal"),
            ("init-receipt-before-busy", "init", (config, changed(image, 24576, 0), busy), -5, "paging-refusal"),
            ("config-before-owner", "check", (invalid_config, bad_owner), -22, "config"),
            ("stage-config-before-owner", "stage_check", (invalid_config, bad_owner), -22, "config"),
            ("owner-before-header", "check", (config, changed(bad_owner, 0, 0)), -5, "current-owner-refusal"),
            ("header-before-state", "stage_check", (config, changed(bad_header, 256, 0)), -22, "header"),
            ("state-before-table", "stage_check", (config, toggled(bad_state, BANKS[0], 0x80)), -5, "state"),
            ("current-table-before-overflow", "stage_check", (config, max_bad_table), -5, "current-table"),
            ("overflow-before-candidate", "stage_check", (config, max_bad_candidate), -75, "generation-exhausted"),
            ("candidate-owner-before-generation", "stage_check", (config, changed(wrong_candidate, STAGED_AT, 0)),
             -5, "candidate-owner-refusal"),
            ("candidate-generation-before-table", "stage_check", (config, wrong_candidate_table),
             -5, "candidate-generation"),
        )
        assert len(variants) == 13
        for label, entry, bodies, code, stage in variants:
            suite.add(f"precedence/{slot}/{label}", entry, bodies,
                      category="first-refusal-precedence", result=code, stage=stage)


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
    forms = ((9, None), (10, None), (10, (-12) & MASK), (11, None))
    for ordinal in range(32):
        name = f"seeded/{ordinal}"
        raw = pattern(suite.seed, name, 40)
        fixture = fixtures[raw[0] % len(fixtures)]
        available = min(64, len(owner_cases._available(fixture["domain"])))
        generation = 2 + int.from_bytes(raw[1:9], "little") % (MASK - 2)
        kind, result = forms[raw[9] % len(forms)]
        first = raw[10] % 64
        length = 1 + raw[11] % (64 - first)
        current_count, candidate_count = raw[12] % (available + 1), raw[13] % (available + 1)
        positions = tuple((17 * index + raw[14]) % 64 for index in range(current_count))
        candidate_positions = tuple((31 * index + raw[15]) % 64 for index in range(candidate_count))
        current = _current(fixture, generation, current_count, positions=positions,
                           kind=kind, first=first, length=length, result=result,
                           permission=(0, 1, 3)[raw[16] % 3],
                           accessed_dirty=(0, 32, 64, 96)[raw[17] % 4])
        context = _stage(fixture, current, candidate_count, positions=candidate_positions,
                         permission=(0, 1, 3)[raw[18] % 3],
                         accessed_dirty=(0, 32, 64, 96)[raw[19] % 4])
        context = _replace(context, 65600, pattern(suite.seed, name + "/vfs-tail", CONTEXT_BYTES - 65600))
        ids = (name + "/config", name + "/context")
        after, _ = suite.add(name + "/current", "check", _roots("check", fixture, context=context),
                             root_ids=ids, category="seeded-readonly-stage-histories", result=0)
        after, info = suite.add(name + "/stage", "stage_check", after, root_ids=ids,
                               category="seeded-readonly-stage-histories", result=0)
        assert info["stage_commit_authorized"] is False
        suite.add(name + "/current-still-unchanged", "check", after, root_ids=ids,
                  category="seeded-readonly-stage-histories", result=0)


def campaign(seed=DEFAULT_SEED):
    suite = Suite(seed)
    fixtures = _fixtures(suite.seed)
    _histories(suite, fixtures)
    _busy_targets(suite, fixtures)
    _initial_refusals(suite, fixtures)
    _configuration(suite, fixtures)
    _header_and_state(suite, fixtures)
    _generations(suite, fixtures)
    _valid_history(suite, fixtures)
    _invalid_history(suite, fixtures)
    _pte_permissions(suite, fixtures)
    _pte_forbidden(suite, fixtures)
    _all_table_words(suite, fixtures)
    _retained_stages(suite, fixtures)
    _candidate_generations(suite, fixtures)
    _overflow(suite, fixtures)
    _candidate_owner_refusals(suite, fixtures)
    _ignored_regions(suite, fixtures)
    _current_does_not_check_candidate(suite, fixtures)
    _opaque_domain(suite, fixtures)
    _precedence(suite, fixtures)
    _shapes(suite)
    _seeded(suite, fixtures)
    by_entry = dict(sorted(Counter(row["entry"] for row in suite.rows).items()))
    by_category = dict(sorted(Counter(row["category"] for row in suite.rows).items()))
    assert len(suite.rows) == EXPECTED_CALLS and by_entry == EXPECTED_ENTRIES
    assert by_category == EXPECTED_CATEGORIES
    assert suite.reuses == EXPECTED_REUSES and len(suite.states) == EXPECTED_ALLOCATIONS
    root_arguments = sum(len(row["root_ids"]) for row in suite.rows)
    assert root_arguments == EXPECTED_REUSES + EXPECTED_ALLOCATIONS == 9191
    return suite.rows, dict(
        status=EXPECTED_STATUS, planned_calls=len(suite.rows), planned_root_arguments=root_arguments,
        planned_root_reuses=suite.reuses, planned_distinct_allocations=len(suite.states),
        by_entry=by_entry, by_category=by_category,
        actual_subject_calls=0, actual_guest_executions=0, actual_physical_accesses=0,
        fixture_model_setup_is_not_native_execution=True,
        model_import_paths_are_not_observed_provider_counts=True,
        all_declared_lengths_fully_allocated=True, addresses_are_record_data=True,
        all32_header_words_and16_state_words_have_full_u64_cases=True,
        each512_word_of_each_current_and_candidate_bank_has_an_inactive_data_case=True,
        all64_anonymous_book_slots_have_table_bindings=True,
        selected_bank_and_history_are_records_not_hardware_observations=True,
        mprotect_partial_enomem_is_consistency_only=True,
        same_allocations_must_retain_actual_native_results=True,
        original_initial_paging_and_owner_models_are_independent_of_HIA=True,
        stage_consistency_does_not_authorize_commit=True,
        initialized_candidate_is_not_next_generation=True,
        generation_exhaustion_before_candidate_is_preserved=True,
        opaque_provenance_probes_do_not_authenticate_boot_or_firmware=True,
        runtime_qualified=False, default_mmap_munmap_mprotect_qualified=False,
        usercopy_qualified=False, task_identity_qualified=False, atomic_publication_qualified=False,
        full_linux_acceptance="HOLD",
        fixture_inventory=[dict(number=f["number"], slot=f["slot"],
                                config_sha256=hashlib.sha256(f["config"]).hexdigest(),
                                paging_sha256=hashlib.sha256(f["paging"]).hexdigest(),
                                initial_sha256=hashlib.sha256(f["initial"]).hexdigest(),
                                ready_model_sha256=hashlib.sha256(f["ready"]).hexdigest(),
                                model_only=True, prior_native_execution=False)
                           for f in fixtures])

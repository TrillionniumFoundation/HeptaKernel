#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded designed cases for ordinary retirement-aware workspace data.

Current and candidate page-table words are allocated bytes, never active
translations or executable code. A future host must retain actual allocations,
not reset reused roots, and reread every live root before lifetime retirement.
"""
from __future__ import annotations

from collections import Counter
from itertools import product
import struct

import default_task_workspace_retirement_owner_v2_oracle as model
import default_task_workspace_mapping_cases as mapping_cases
import default_task_pool_pair_oracle as pool_model

MODEL_SHA256 = "879a3f8be0c0a7639ead656fddc52649ba71e48186fcaa74bd746ca4ac9eec13"
MODEL_GIT_BLOB = "a4468a19a0e1d4783051940432e8cab0b2c401fc"
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
ROW_PROTOCOL = "retained-lifetime-v1"
DEFAULT_SEED = bytes.fromhex("8bd5fec02445bf243730425084ad7ea2d6c42380e37f9ace1ba0c1b4d20efc77")
MASK, PAGE = model.MASK, model.PAGE
INPUT_BYTES, RECORD_BYTES, WORK_BYTES = model.INPUT_BYTES, model.RECORD_BYTES, model.RAMWORK_BYTES
SIZES = model.SIZES
word, put64, words, changed, toggled, pattern = (
    model.u64, model.put64, model.words, model.changed, model.toggled, model.pattern)
EXPECTED_CALLS = 18849
EXPECTED_ENTRIES = {"check":10135,"prepare":1048,"validate":7666}
EXPECTED_REUSES = 800
EXPECTED_ALLOCATIONS = 45612
EXPECTED_LIFETIMES = 18529
EXPECTED_ARGUMENT_BYTES = 9723497224
EXPECTED_ARGUMENT_ROOTS = 46412
EXPECTED_DORMANT_LIFETIMES = 48
EXPECTED_DORMANT_ROOTS = 64
MAX_LIVE_ROOTS, MAX_LIVE_PAYLOAD_BYTES = 4, 1084416
EXPECTED_CATEGORIES = {
    "retained-success": 96,
    "retained-early-refusal": 96,
    "retained-late-proposal-refusal": 96,
    "retained-ram-partial-refusal": 96,
    "all-phase-pairs-and-dense-ad": 864,
    "complete-record-replacement": 8,
    "seeded-complete-current-data": 48,
    "every-current-table-word": 6144,
    "every-candidate-table-word": 6144,
    "current-ad-topology-boundaries": 324,
    "every-mapped-workspace-ad-word": 2048,
    "current-forbidden-bit-boundaries": 432,
    "loader-and-guard-phase-relations": 168,
    "full-u64-phase-header": 78,
    "nested-original-provider-refusals": 1254,
    "embedded-mapping-header-and-table": 294,
    "all-proposal-header-words": 96,
    "complete-snapshot-region-boundaries": 160,
    "complete-snapshot-page-coverage": 80,
    "valid-current-ad-freshness": 16,
    "embedded-snapshot-is-not-current-authority": 72,
    "opaque-upstream-provenance": 48,
    "proposal-exact-ad-and-alias-words": 114,
    "first-refusal-order": 30,
    "fully-allocated-shapes": 43
}
PARENT_WORDS = (0, 256, 512, 513, 1027, 2048)
LEAF_WORDS = (1024, 1535, 1536, 1537, 2047, 2560, 2562)
ABSENT_WORDS = (1, 1567, 1824, 2049, 3071)
AD_FRESH_WORDS = (0, 256, 512, 1027, 1024, 1536, 2047, 2560)
SNAPSHOT_REGIONS = (
    *model.INPUT_REGIONS,
    *((("mapping/" + name), model.MAPPING_AT + first, size)
      for name, first, size in model.mapping_model.RECORD_REGIONS),
    *((("original/" + name), model.ORIGINAL_AT + first, size)
      for name, first, size in model.mapping_model.INPUT_REGIONS),
)


def _replace(data, offset, replacement):
    result = bytearray(data)
    replacement = bytes(replacement)
    assert 0 <= offset <= len(result) - len(replacement)
    result[offset:offset + len(replacement)] = replacement
    assert len(result) == len(data)
    return bytes(result)


def _xor_word(data, offset, mask):
    return changed(data, offset, word(data, offset) ^ mask)


def _packet(fixture, *, phases=(1, 1), ad_mode=0, original=None):
    if original is None:
        original = mapping_cases._packet(fixture)
    mapping = model.mapping_model.canonical_record(original)
    return model.phase_input(mapping, phases, ad_mode)


def _spec(name, entry, category, bodies, *, result=None, stage=None, calls=None,
          mapping_stage=None, mapping_calls=None, ram_stage=None, lengths=None,
          root_ids=None, lifetime=None, close=True):
    return dict(name=name, entry=entry, category=category, bodies=tuple(bodies),
                result=result, stage=stage, calls=calls, mapping_stage=mapping_stage,
                mapping_calls=mapping_calls, ram_stage=ram_stage, lengths=lengths,
                root_ids=root_ids, lifetime=name if lifetime is None else lifetime,
                close=close)


def _three(name, category, packet, *, result=None, stage=None, calls=1,
           mapping_stage=None, mapping_calls=None, ram_stage=None, record=None):
    # Supplied candidate bytes are only data, including in refusal fixtures.
    # Calling the constructor never grants admission or physical authority.
    candidate = model.canonical_record(packet) if record is None else bytes(record)
    for entry in SIZES:
        allowed = (word(packet, 24), word(packet, 32)) == (1, 1)
        code = (0 if entry == "check" or allowed else -95) if result is None else result
        label = (("checked" if entry == "check" else
                  "prepared" if entry == "prepare" else "validated")
                 if code == 0 else "scope") if stage is None else stage
        bodies = ((packet, bytes(WORK_BYTES)) if entry == "check" else
                  (packet, bytes(RECORD_BYTES) if entry == "prepare" else candidate,
                   bytes(WORK_BYTES)))
        yield _spec(name + "/" + entry, entry, category, bodies,
                    result=code, stage=label, calls=calls, mapping_stage=mapping_stage,
                    mapping_calls=mapping_calls, ram_stage=ram_stage)


def _histories(seed, fixtures):
    for number in range(16):
        packet = _packet(fixtures[number % 8], ad_mode=number % 4)
        ready = model.canonical_record(packet)
        for kind in ("success", "early-refusal", "late-proposal-refusal", "ram-partial-refusal"):
            name = "history/" + kind + "/" + str(number)
            category = "retained-" + kind
            ids = (name + "/input", name + "/record", name + "/ramwork")
            dirty = bytes([number + 1]) * RECORD_BYTES
            if kind == "success":
                yield _spec(name + "/check-before", "check", category,
                            (packet, bytes([0xA5]) * WORK_BYTES), root_ids=(ids[0], ids[2]),
                            lifetime=name, close=False, result=0, stage="checked", calls=1)
                yield _spec(name + "/prepare", "prepare", category, (None, dirty, None),
                            root_ids=ids, lifetime=name, close=False,
                            result=0, stage="prepared", calls=1)
                for ordinal, entry in enumerate(("validate", "check", "prepare", "validate")):
                    selected = (ids[0], ids[2]) if entry == "check" else ids
                    yield _spec(name + "/" + str(ordinal), entry, category,
                                (None,) * len(selected), root_ids=selected,
                                lifetime=name, close=ordinal == 3, result=0,
                                stage={"check": "checked", "prepare": "prepared",
                                       "validate": "validated"}[entry], calls=1)
                continue
            yield _spec(name + "/prepare", "prepare", category,
                        (packet, dirty, bytes([0x5A]) * WORK_BYTES), root_ids=ids,
                        lifetime=name, close=False, result=0, stage="prepared", calls=1)
            if kind == "early-refusal":
                bad = toggled(packet, 0)
                other = (name + "/other-input", ids[1], ids[2])
                yield _spec(name + "/check-refused", "check", category, (bad, None),
                            root_ids=(other[0], other[2]), lifetime=name, close=False,
                            result=-22, stage="phase-header", calls=0)
                yield _spec(name + "/prepare-refused", "prepare", category, (None, None, None),
                            root_ids=other, lifetime=name, close=False,
                            result=-22, stage="phase-header", calls=0)
                yield _spec(name + "/old-validate", "validate", category, (None, None, None),
                            root_ids=ids, lifetime=name, close=False,
                            result=0, stage="validated", calls=1)
                yield _spec(name + "/check-refused-again", "check", category, (None, None),
                            root_ids=(other[0], other[2]), lifetime=name, close=False,
                            result=-22, stage="phase-header", calls=0)
                yield _spec(name + "/old-validate-final", "validate", category, (None, None, None),
                            root_ids=ids, lifetime=name, result=0, stage="validated", calls=1)
            elif kind == "late-proposal-refusal":
                bad = toggled(ready, model.SNAPSHOT_AT + model.ORIGINAL_AT + 3799)
                other = (ids[0], name + "/other-record", ids[2])
                yield _spec(name + "/stale", "validate", category, (None, bad, None),
                            root_ids=other, lifetime=name, close=False,
                            result=-11, stage="snapshot", calls=1)
                yield _spec(name + "/check", "check", category, (None, None),
                            root_ids=(ids[0], ids[2]), lifetime=name, close=False,
                            result=0, stage="checked", calls=1)
                yield _spec(name + "/reprepare-original", "prepare", category, (None, None, None),
                            root_ids=ids, lifetime=name, close=False,
                            result=0, stage="prepared", calls=1)
                yield _spec(name + "/original-valid", "validate", category, (None, None, None),
                            root_ids=ids, lifetime=name, close=False,
                            result=0, stage="validated", calls=1)
                yield _spec(name + "/stale-final", "validate", category, (None, None, None),
                            root_ids=other, lifetime=name,
                            result=-11, stage="snapshot", calls=1)
            else:
                mp = model.mapping_model
                boot = pool_model.boot_fixture(
                    ((mp.GUARD_BASE, mp.GUARD_END - mp.GUARD_BASE, 1, 1),),
                    ((mp.PAYLOAD_BASE + number * PAGE, 1),), initial=bytes(16384))
                old_input = packet[model.ORIGINAL_AT:model.ORIGINAL_AT + model.ORIGINAL_BYTES]
                altered = mapping_cases._with_boot(old_input, boot, trusted_record=False)
                bad = _packet(fixtures[number % 8], original=altered, ad_mode=number % 4)
                other = (name + "/other-input", ids[1], ids[2])
                yield _spec(name + "/partial-check", "check", category, (bad, None),
                            root_ids=(other[0], other[2]), lifetime=name, close=False,
                            result=-16, stage="mapping-refusal", calls=1,
                            mapping_stage="ram-refusal", ram_stage="reservation-refusal")
                for entry in ("prepare", "validate"):
                    yield _spec(name + "/partial-" + entry, entry, category, (None, None, None),
                                root_ids=other, lifetime=name, close=False,
                                result=-16, stage="mapping-refusal", calls=1,
                                mapping_stage="ram-refusal", ram_stage="reservation-refusal")
                yield _spec(name + "/original-valid", "validate", category, (None, None, None),
                            root_ids=ids, lifetime=name, close=False,
                            result=0, stage="validated", calls=1)
                # The original record and refused input are both dormant at
                # this final two-root call. Their complete storage is retired.
                yield _spec(name + "/original-check-final", "check", category, (None, None),
                            root_ids=(ids[0], ids[2]), lifetime=name,
                            result=0, stage="checked", calls=1)


def _normal(seed, fixtures):
    for fixture in fixtures:
        for left, right, ad_mode in product(range(3), range(3), range(4)):
            packet = _packet(fixture, phases=(left, right), ad_mode=ad_mode)
            yield from _three(f"phase/{fixture['number']}/{left}/{right}/{ad_mode}",
                              "all-phase-pairs-and-dense-ad", packet, mapping_calls=3)
    packet = _packet(fixtures[3], ad_mode=3)
    for number in range(8):
        dirty = (bytes(RECORD_BYTES) if number == 0 else b"\xff" * RECORD_BYTES
                 if number == 1 else pattern(seed, "old-record/" + str(number), RECORD_BYTES))
        yield _spec("replace/" + str(number), "prepare", "complete-record-replacement",
                    (packet, dirty, pattern(seed, "old-work/" + str(number), WORK_BYTES)),
                    result=0, stage="prepared", calls=1)
    for number in range(16):
        fixture = fixtures[number % 8]
        contexts = tuple(mapping_cases._context(
            domain, owner, pattern(seed, f"context/{number}/{task}", 65600))
            for task, (domain, owner) in enumerate(zip(
                fixture["domains"], fixture["owners"], strict=True)))
        original = mapping_cases._packet(fixture, contexts=contexts)
        packet = _packet(fixture, original=original, ad_mode=number % 4)
        yield from _three("seeded/" + str(number), "seeded-complete-current-data", packet)


def _all_words(fixtures):
    plain = _packet(fixtures[3])
    packet = _packet(fixtures[3], ad_mode=3)
    ready = model.canonical_record(packet)
    for task in range(2):
        for index in range(model.TABLE_WORDS):
            altered = toggled(plain, model.CURRENT_OFFSETS[task] + 8 * index)
            yield _spec(f"current-word/{task}/{index}", "check", "every-current-table-word",
                        (altered, bytes(WORK_BYTES)), result=-5,
                        stage="current" + str(task), calls=1)
        for index in range(model.TABLE_WORDS):
            altered = toggled(ready, model.CANDIDATE_OFFSETS[task] + 8 * index)
            yield _spec(f"candidate-word/{task}/{index}", "validate",
                        "every-candidate-table-word", (packet, altered, bytes(WORK_BYTES)),
                        result=-5, stage="candidate" + str(task), calls=1)


def _ad_and_permissions(fixtures):
    assert (len(PARENT_WORDS), len(LEAF_WORDS), len(ABSENT_WORDS)) == (6, 7, 5)
    for phase in range(3):
        packet = _packet(fixtures[3], phases=(phase, phase))
        for task in range(2):
            base = model.CURRENT_OFFSETS[task]
            for group, indices in (("parent", PARENT_WORDS), ("leaf", LEAF_WORDS),
                                   ("absent", ABSENT_WORDS)):
                for index in indices:
                    for mask in (32, 64, 96):
                        altered = _xor_word(packet, base + 8 * index, mask)
                        accepted = group == "leaf" or group == "parent" and mask == 32
                        yield _spec(f"ad/{phase}/{task}/{group}/{index}/{mask}", "check",
                                    "current-ad-topology-boundaries",
                                    (altered, bytes(WORK_BYTES)), result=0 if accepted else -5,
                                    stage="checked" if accepted else "current" + str(task), calls=1)
                    for mask in (1, 4, 1 << 52, 1 << 63):
                        altered = _xor_word(packet, base + 8 * index, mask)
                        yield _spec(f"strict-bits/{phase}/{task}/{group}/{index}/{mask}",
                                    "check", "current-forbidden-bit-boundaries",
                                    (altered, bytes(WORK_BYTES)),
                                    result=-5, stage="current" + str(task), calls=1)
            for index in (*model.LOADER_WORDS, *model.GUARD_WORDS):
                for mask in (32, 64, 96, 1):
                    altered = _xor_word(packet, base + 8 * index, mask)
                    accepted = phase == 0 and index in model.LOADER_WORDS and mask != 1
                    yield _spec(f"alias-guard/{phase}/{task}/{index}/{mask}", "check",
                                "loader-and-guard-phase-relations",
                                (altered, bytes(WORK_BYTES)), result=0 if accepted else -5,
                                stage="checked" if accepted else "current" + str(task), calls=1)
    packet = _packet(fixtures[3], phases=(2, 2))
    for task in range(2):
        for index in range(model.WORKSPACE_FIRST, model.WORKSPACE_AFTER):
            for mask in (32, 64, 96, 4):
                altered = _xor_word(packet, model.CURRENT_OFFSETS[task] + 8 * index, mask)
                yield _spec(f"workspace-ad/{task}/{index}/{mask}", "check",
                            "every-mapped-workspace-ad-word",
                            (altered, bytes(WORK_BYTES)), result=-5 if mask == 4 else 0,
                            stage="current" + str(task) if mask == 4 else "checked", calls=1)


def _phase_headers(fixtures):
    packet = _packet(fixtures[3])
    for index in (0, 1, 2, 5, 6, 7):
        for mask in (1, 1 << 32, 1 << 63):
            altered = _xor_word(packet, index * 8, mask)
            yield from _three(f"input-header/{index}/{mask}", "full-u64-phase-header",
                              altered, result=-22, stage="phase-header", calls=0)
    for index in (3, 4):
        for value in (3, 1 << 32, 1 << 63, MASK):
            altered = changed(packet, index * 8, value)
            yield from _three(f"input-phase/{index}/{value}", "full-u64-phase-header",
                              altered, result=-22, stage="phase-header", calls=0)


def _nested_refusals(fixtures):
    # Reuse the unchanged predecessor's literal inputs and expected order.
    # Only its check rows are used; none of its returned bytes are called
    # native observations. The embedded original view is exactly its snapshot.
    factories = (
        mapping_cases._configuration_refusals, mapping_cases._owner_scope,
        mapping_cases._original_images, mapping_cases._pair_cases,
        mapping_cases._ram_refusals, mapping_cases._first_refusal,
    )
    count = 0
    for factory in factories:
        for previous in factory(fixtures):
            if previous["entry"] != "check":
                continue
            original, mapping_record, _ = previous["bodies"]
            assert mapping_record[256:256 + model.ORIGINAL_BYTES] == original
            packet = model.phase_input(mapping_record)
            result = previous["result"]
            assert result is not None
            yield from _three("nested/" + previous["name"],
                              "nested-original-provider-refusals", packet,
                              result=result, stage="mapping-refusal" if result else None,
                              mapping_stage=previous["stage"],
                              mapping_calls=previous["calls"])
            count += 1
    assert count == 418


def _embedded_mapping(fixtures):
    packet = _packet(fixtures[3])
    for index in range(32):
        altered = _xor_word(packet, model.MAPPING_AT + index * 8, 1)
        yield from _three("mapping-header/" + str(index), "embedded-mapping-header-and-table",
                          altered, result=-5, stage="mapping-refusal",
                          mapping_stage="record-header")
    assert len(mapping_cases.ORIGINAL_TABLE_WORDS) == 33
    for task in range(2):
        for index in mapping_cases.ORIGINAL_TABLE_WORDS:
            altered = _xor_word(packet, model.MAPPED_OFFSETS[task] + index * 8, 1)
            yield from _three(f"mapping-table/{task}/{index}",
                              "embedded-mapping-header-and-table", altered,
                              result=-5, stage="mapping-refusal",
                              mapping_stage="table" + str(task))


def _record_checks(fixtures):
    packet = _packet(fixtures[3], ad_mode=3)
    record = model.canonical_record(packet)
    for index in range(32):
        for mask in (1, 1 << 32, 1 << 63):
            altered = _xor_word(record, index * 8, mask)
            yield _spec(f"proposal-header/{index}/{mask}", "validate",
                        "all-proposal-header-words", (packet, altered, bytes(WORK_BYTES)),
                        result=-5, stage="record-header", calls=1)
    assert len(SNAPSHOT_REGIONS) == 16
    for name, first, size in SNAPSHOT_REGIONS:
        positions = (0, 7, size // 2, size - 8, size - 1)
        assert len(set(positions)) == 5
        for position in positions:
            for mask in (1, 128):
                altered = toggled(record, model.SNAPSHOT_AT + first + position, mask)
                yield _spec(f"snapshot-boundary/{name}/{position}/{mask}", "validate",
                            "complete-snapshot-region-boundaries",
                            (packet, altered, bytes(WORK_BYTES)), result=-11,
                            stage="snapshot", calls=1)
    positions = (*range(0, INPUT_BYTES, PAGE), INPUT_BYTES - 1)
    assert len(positions) == 80
    for position in positions:
        altered = toggled(record, model.SNAPSHOT_AT + position, 128)
        yield _spec("snapshot-page/" + str(position), "validate",
                    "complete-snapshot-page-coverage", (packet, altered, bytes(WORK_BYTES)),
                    result=-11, stage="snapshot", calls=1)
    for task in range(2):
        at = model.CANDIDATE_OFFSETS[task]
        indices = (
            *(model.WORKSPACE_FIRST + index for index in (0, 1, 127, 255)),
            *AD_FRESH_WORDS, *model.LOADER_WORDS, *model.GUARD_WORDS,
        )
        assert len(indices) == 19 and len(set(indices)) == 19
        for index in indices:
            for mask in (32, 64, 96):
                altered = _xor_word(record, at + index * 8, mask)
                yield _spec(f"candidate-exact/{task}/{index}/{mask}", "validate",
                            "proposal-exact-ad-and-alias-words",
                            (packet, altered, bytes(WORK_BYTES)), result=-5,
                            stage="candidate" + str(task), calls=1)


def _freshness_and_provenance(fixtures):
    packet = _packet(fixtures[3])
    record = model.canonical_record(packet)
    for task in range(2):
        for index in AD_FRESH_WORDS:
            altered = _xor_word(packet, model.CURRENT_OFFSETS[task] + index * 8, 32)
            yield _spec(f"current-ad-freshness/{task}/{index}", "validate",
                        "valid-current-ad-freshness", (altered, record, bytes(WORK_BYTES)),
                        result=-11, stage="snapshot", calls=1)
    # Rebuild a fully self-contained original mapping after a legitimate
    # opaque ordinary-input change. Admission accepts that data; only this
    # new component's independently supplied old snapshot becomes stale.
    count = 0
    for previous in mapping_cases._current_freshness(fixtures):
        original = previous["bodies"][0]
        altered = _packet(fixtures[3], original=original)
        for entry in SIZES:
            bodies = ((altered, bytes(WORK_BYTES)) if entry == "check" else
                      (altered, record if entry == "validate" else bytes(RECORD_BYTES),
                       bytes(WORK_BYTES)))
            yield _spec("self-contained/" + previous["name"] + "/" + entry, entry,
                        "embedded-snapshot-is-not-current-authority", bodies,
                        result=-11 if entry == "validate" else 0,
                        stage="snapshot" if entry == "validate" else
                              "checked" if entry == "check" else "prepared", calls=1)
        count += 1
    assert count == 24
    count = 0
    for previous in mapping_cases._opaque_provenance(fixtures):
        if previous["entry"] == "check":
            packet = model.phase_input(previous["bodies"][1])
            yield from _three("opaque/" + previous["name"],
                              "opaque-upstream-provenance", packet)
            count += 1
    assert count == 16


def _first_refusal(fixtures):
    packet = _packet(fixtures[3])
    record = model.canonical_record(packet)
    bad_mapping = changed(packet, model.ORIGINAL_AT + model.mapping_model.CONFIG_OFFSETS[0], 0)
    bad_header = toggled(bad_mapping, 0)
    bad_record = toggled(toggled(toggled(record, 0), model.SNAPSHOT_AT),
                         model.CANDIDATE_OFFSETS[0])
    mp = model.mapping_model
    boot = pool_model.boot_fixture(((mp.GUARD_BASE, mp.GUARD_END - mp.GUARD_BASE, 1, 1),),
                                   ((mp.PAYLOAD_BASE, 1),), initial=bytes(16384))
    old = packet[model.ORIGINAL_AT:model.ORIGINAL_AT + model.ORIGINAL_BYTES]
    partial = _packet(fixtures[3], original=mapping_cases._with_boot(old, boot, trusted_record=False))
    initial = _packet(fixtures[3], phases=(0, 0))
    mapped = _packet(fixtures[3], phases=(2, 2))
    mixed = _packet(fixtures[3], phases=(0, 2))
    variants = (
        ("phase-before-mapping-current-record", toggled(bad_header, model.CURRENT_OFFSETS[0]),
         bad_record, -22, "phase-header", 0),
        ("mapping-before-current-record", toggled(bad_mapping, model.CURRENT_OFFSETS[0]),
         bad_record, -22, "mapping-refusal", 1),
        ("partial-RAM-before-current", toggled(partial, model.CURRENT_OFFSETS[0]),
         bad_record, -16, "mapping-refusal", 1),
        ("current0-before-current1-scope", toggled(toggled(initial, model.CURRENT_OFFSETS[0]),
                                                  model.CURRENT_OFFSETS[1]),
         bad_record, -5, "current0", 1),
        ("current1-before-scope-record", toggled(mapped, model.CURRENT_OFFSETS[1]),
         bad_record, -5, "current1", 1),
        ("scope-before-record", mixed, bad_record, None, None, 1),
        ("header-before-snapshot-candidates", packet, bad_record, -5, "record-header", 1),
        ("snapshot-before-candidates", packet,
         toggled(toggled(record, model.SNAPSHOT_AT), model.CANDIDATE_OFFSETS[0]),
         -11, "snapshot", 1),
        ("candidate0-before-candidate1", packet,
         toggled(toggled(record, model.CANDIDATE_OFFSETS[0]), model.CANDIDATE_OFFSETS[1]),
         -5, "candidate0", 1),
        ("candidate1-last", packet, toggled(record, model.CANDIDATE_OFFSETS[1]),
         -5, "candidate1", 1),
    )
    assert len(variants) == 10
    for ordinal, (name, current, candidate, result, stage, calls) in enumerate(variants):
        for entry in SIZES:
            code, label = result, stage
            if ordinal == 5:
                code = 0 if entry == "check" else -95
                label = "checked" if entry == "check" else "scope"
            elif ordinal >= 6 and entry != "validate":
                code, label = (0, "checked" if entry == "check" else "prepared")
            roots = ((current, bytes([0xA5]) * WORK_BYTES) if entry == "check" else
                     (current, candidate, bytes([0xA5]) * WORK_BYTES))
            yield _spec("precedence/" + name + "/" + entry, entry, "first-refusal-order",
                        roots, result=code, stage=label, calls=calls)


def _shapes(fixtures):
    packet = _packet(fixtures[3])
    record = model.canonical_record(packet)
    for entry, sizes in SIZES.items():
        roots = ((packet, bytes(WORK_BYTES)) if entry == "check" else
                 (packet, record, bytes(WORK_BYTES)))
        for index, size in enumerate(sizes):
            for value in (0, 1, size - 1, size + 1, size + 8):
                declared = list(sizes)
                declared[index] = value
                yield _spec(f"shape/{entry}/{index}/{value}", entry, "fully-allocated-shapes",
                            roots, lengths=tuple(declared), result=-22, stage="shape", calls=0)
        altered = (toggled(roots[0], 0), *roots[1:])
        yield _spec("shape/all-extra/" + entry, entry, "fully-allocated-shapes",
                    altered, lengths=tuple(size + 8 for size in sizes),
                    result=-22, stage="shape", calls=0)


def _specifications(seed):
    fixtures = mapping_cases._fixtures(seed)
    yield from _histories(seed, fixtures)
    yield from _normal(seed, fixtures)
    yield from _all_words(fixtures)
    yield from _ad_and_permissions(fixtures)
    yield from _phase_headers(fixtures)
    yield from _nested_refusals(fixtures)
    yield from _embedded_mapping(fixtures)
    yield from _record_checks(fixtures)
    yield from _freshness_and_provenance(fixtures)
    yield from _first_refusal(fixtures)
    yield from _shapes(fixtures)


class CaseStream:
    """Lazy bounded retained lifetimes; no reset of previously supplied roots."""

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
        calls = reuses = allocations = lifetimes = argument_bytes = argument_roots = 0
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
            lengths = tuple(sizes if specification["lengths"] is None else specification["lengths"])
            ids = tuple(specification["root_ids"] or
                        (name + "/root-" + str(index) for index in range(len(sizes))))
            assert len(ids) == len(set(ids)) == len(lengths) == len(specification["bodies"]) == len(sizes)
            roots, reused = [], []
            for root_id, body, size, length in zip(
                    ids, specification["bodies"], sizes, lengths, strict=True):
                assert type(length) is int and 0 <= length <= size + 8
                assert root_id not in retired, (name, root_id, "retired ID")
                if root_id in live:
                    assert body is None, (name, root_id, "retained allocation cannot be reset")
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
            if any(specification[key] is not None for key in
                   ("mapping_stage", "mapping_calls", "ram_stage")):
                nested = info["provider_results"][-1]
                if specification["mapping_stage"] is not None:
                    assert nested["model_stage"] == specification["mapping_stage"], name
                if specification["mapping_calls"] is not None:
                    assert nested["nested_model"]["modeled_direct_provider_calls"] == specification["mapping_calls"], name
                if specification["ram_stage"] is not None:
                    assert nested["nested_model"]["provider_results"][-1]["model_stage"] == specification["ram_stage"], name
            assert info["observed_import_calls"] is False
            assert info["all_allocation_tails_unchanged"] and info["readonly_roots_unchanged"]
            for root_id, allocation in zip(ids, after, strict=True):
                live[root_id] = allocation
            counts[specification["category"]] += 1
            entries[entry] += 1
            calls += 1
            reuses += len(reused)
            argument_bytes += sum(map(len, roots))
            argument_roots += len(roots)
            maximum_live = max(maximum_live, len(live))
            maximum_payload = max(maximum_payload, sum(map(len, live.values())))
            release_after = tuple(live) if specification["close"] else ()
            if release_after:
                dormant = set(release_after) - set(ids)
                dormant_lifetimes += bool(dormant)
                dormant_roots += len(dormant)
                assert set(release_after) == set(live)
            # These bytes are predictions. A future host must use actual prior
            # objects and addresses, save attempts/returns before assertions,
            # and reread every live root including omitted dormant arguments.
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
        assert maximum_live == MAX_LIVE_ROOTS and maximum_payload == MAX_LIVE_PAYLOAD_BYTES
        assert argument_bytes == EXPECTED_ARGUMENT_BYTES and argument_roots == EXPECTED_ARGUMENT_ROOTS
        assert (dormant_lifetimes, dormant_roots) == (
            EXPECTED_DORMANT_LIFETIMES, EXPECTED_DORMANT_ROOTS)


def campaign(seed=DEFAULT_SEED):
    """Return a lazy designed stream; authoring does not execute the campaign."""
    return CaseStream(seed), {
        "schema": "heptakernel.default-task-workspace-retirement-case-design.v1",
        "status": EXPECTED_STATUS, "row_protocol": ROW_PROTOCOL,
        "designed_calls": EXPECTED_CALLS, "designed_entries": dict(EXPECTED_ENTRIES),
        "designed_categories": dict(EXPECTED_CATEGORIES),
        "designed_root_reuses": EXPECTED_REUSES, "designed_allocations": EXPECTED_ALLOCATIONS,
        "designed_lifetimes": EXPECTED_LIFETIMES,
        "designed_argument_roots": EXPECTED_ARGUMENT_ROOTS,
        "designed_argument_payload_bytes": EXPECTED_ARGUMENT_BYTES,
        "max_live_roots": MAX_LIVE_ROOTS, "max_live_payload_bytes": MAX_LIVE_PAYLOAD_BYTES,
        "guards_per_root": 128, "allocation_tail_minimum": 16,
        "retirement_requires_complete_live_readback": True,
        "retired_ids_never_reused": True, "live_payloads_never_reset": True,
        "dormant_retirement_lifetimes": EXPECTED_DORMANT_LIFETIMES,
        "dormant_root_retirements": EXPECTED_DORMANT_ROOTS,
        "current_word_witnesses": 6144, "current_word_witness_phase": 1,
        "candidate_word_witnesses": 6144, "all_nine_phase_pairs": True,
        "all_current_words_checked_for_each_successful_phase_pair": True,
        "individual_every_word_mutation_repeated_for_all_three_phases": False,
        "fully_allocated_shape_rows": 43,
        "whole_input_snapshot_bytes": INPUT_BYTES,
        "whole_record_bytes": RECORD_BYTES, "whole_ramwork_bytes": WORK_BYTES,
        "all_320320_snapshot_single_bytes_individually_mutated": False,
        "all_root_bytes_compared_by_future_host": True,
        "ordinary_refusal_then_reinvoke_is_supplied_data_only": True,
        "runtime_retry_or_phase_monotonicity_qualified": False,
        "provider_paths_are_model_attribution_only": True,
        "arbitrary_high_provider_statuses_injected": False,
        "native_objects": 7, "native_object_pins": dict(model.NATIVE_OBJECT_PINS),
        "actual_model_campaign_executions": 0, "actual_native_entries": 0,
        "actual_provider_entries": 0, "actual_privileged_entries": 0,
        "actual_guest_executions": 0, "actual_cr3_observed": False,
        "actual_boot_authenticated": False, "actual_task_authenticated": False,
        "actual_physical_ownership": False, "actual_mapping_activated": False,
        "actual_workspace_lease": False, "actual_zero_completed": False,
        "actual_retirement": False, "actual_commit": False,
        "actual_syscall_completed": False, "legacy_privileged_compatibility": False,
        "new_fault_or_protected_memory_probes": 0, "modified_machine_code_executions": 0,
    }

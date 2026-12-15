#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Designed ordinary allocated-buffer cases for the versioned PMM pair.

Generating these rows runs only the independent Python model. A future native
harness must preserve root_ids across rows, use the actual previous allocations,
and record every subject result before comparing it with the model.
"""
from __future__ import annotations

from collections import Counter
import default_task_pool_pair_oracle as model

MASK, PAGE = model.MASK, model.PAGE
BOOT_BYTES, PAIR_BYTES, WORK_BYTES = model.BOOT_BYTES, model.PAIR_BYTES, model.WORK_BYTES
WINDOWS, SIZES = model.WINDOWS, model.SIZES
word, words, changed, toggled, pattern = model.u64, model.words, model.changed, model.toggled, model.pattern
DEFAULT_SEED = bytes.fromhex("24c3b3d4e50198560aeb1669f284732c05ed7a6691cc40583dba770c928614fe")
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
EXPECTED_CALLS = 1636
EXPECTED_ENTRIES = {"init":754,"validate":882}
EXPECTED_REUSES = 420
EXPECTED_CATEGORIES = {
    "retained-root-history": 160,
    "zero-through-seven-pages": 16,
    "independent-arena-capacity": 18,
    "exact-window-six-pages": 4,
    "full-u32-map-kind-and-attributes": 98,
    "enabled-overlap-exclusion": 98,
    "byte-union-and-reservation-rounding": 22,
    "window-half-open-clipping": 9,
    "all-map-record-geometry": 36,
    "all-module-record-geometry": 9,
    "valid-full64-far-record": 8,
    "current-boot-fixed-full64": 30,
    "current-boot-duplicate-full64": 32,
    "current-kernel-end-boundary": 9,
    "boot-info-boundary": 8,
    "boot-map-storage-boundary": 12,
    "boot-full64-flags": 9,
    "canonical-count-boundary": 8,
    "module-count-boundary": 7,
    "boot-derived-count-full64": 4,
    "whole-public-empty-admission": 171,
    "complete-pair-recompute-and-freshness": 713,
    "fully-allocated-shape": 38,
    "refusal-precedence": 14,
    "late-private-failure-before-publication": 12,
    "full-current-boot-freshness": 6,
    "complete-private-work-replacement": 8,
    "full64-public-record-is-data": 24,
    "retained-private-failure-history": 18,
    "seeded-complete-ordinary-records": 32,
    "many-arenas-large-metadata": 3
}


def small_boot(seed=DEFAULT_SEED, label="small", counts=(6, 6)):
    rows = tuple((low, count * PAGE, 1, 1)
                 for (low, _), count in zip(WINDOWS, counts, strict=True) if count)
    return model.boot_fixture(rows, initial=pattern(seed, label, BOOT_BYTES))


def fragmented_boot(counts, *, pages_per_arena=None, seed=DEFAULT_SEED, label="fragmented"):
    rows = []
    for slot, ((low, _), count) in enumerate(zip(WINDOWS, counts, strict=True)):
        width = max(1, (6 + count - 1) // count) if pages_per_arena is None else pages_per_arena
        rows.extend((low + index * (width + 1) * PAGE, width * PAGE, 1, 1)
                    for index in range(count))
    return model.boot_fixture(rows, initial=pattern(seed, label, BOOT_BYTES))


def base_roots(boot, seed, name, *, pair=None, work=None, entry="init"):
    private = pattern(seed, name + "/work", WORK_BYTES) if work is None else bytes(work)
    public = bytes(PAIR_BYTES) if pair is None else bytes(pair)
    return (bytes(boot), private, public) if entry == "init" else (bytes(boot), public, private)


def modeled_ready(boot):
    """Make fixture data with the independent model; this is not a subject call."""
    code, after, _ = model.predict("init", (boot, bytes(WORK_BYTES), bytes(PAIR_BYTES)))
    assert code == 0, ("fixture requires two admitted domains", code)
    return after[2], after[1]


class Suite:
    def __init__(self, seed):
        self.seed = bytes(seed)
        self.rows, self.names, self.states = [], set(), {}
        self.reuses = 0

    def add(self, name, entry, bodies, *, category, lengths=None, root_ids=None,
            result=None, stage=None, provider_calls=None, phases=None):
        assert name not in self.names
        self.names.add(name)
        sizes = SIZES[entry]
        declared = tuple(sizes if lengths is None else lengths)
        ids = tuple(root_ids or (name + "/root" + str(index) for index in range(3)))
        assert len(ids) == len(set(ids)) == len(sizes) == len(declared) == len(bodies) == 3
        roots, reused = [], []
        for root_id, body, size, length in zip(ids, bodies, sizes, declared, strict=True):
            body = bytes(body)
            assert len(body) >= size and 0 <= length <= size + 8
            if root_id in self.states:
                previous = self.states[root_id]
                assert body == previous or (len(body) == size and body == previous[:size]), (name, root_id)
                assert len(previous) >= max(size, length)
                roots.append(previous)
                reused.append(root_id)
                self.reuses += 1
            else:
                extent = max(size, length) + 16
                assert len(body) <= extent
                roots.append(body + pattern(self.seed, root_id + "/tail", extent - len(body)))
        returned, after, info = model.predict(entry, tuple(roots), declared)
        if result is not None:
            assert returned == result & MASK, (name, "literal result", returned, result)
        if stage is not None:
            assert info["stage"] == stage, (name, "literal stage", info["stage"], stage)
        if provider_calls is not None:
            assert info["modeled_provider_calls"] == provider_calls, (name, "model-only calls")
        if phases is not None:
            assert info["private_domain_stages"] == phases, (name, "private domain phases")
        self.rows.append(dict(name=name, entry=entry, before=tuple(roots), lengths=declared,
                              root_ids=ids, reused=tuple(reused), category=category))
        for root_id, body in zip(ids, after, strict=True):
            self.states[root_id] = body
        return after, info


def _add_init(suite, name, boot, *, category, result=0, provider_calls=None, phases=None, pair=None):
    return suite.add(name, "init", base_roots(boot, suite.seed, name, pair=pair),
                     category=category, result=result, provider_calls=provider_calls, phases=phases)


def _retained_histories(suite):
    for number in range(32):
        name = "retained/" + str(number)
        if number % 4 == 0:
            boot = model.boot_fixture(initial=pattern(suite.seed, name, BOOT_BYTES))
        elif number % 4 == 1:
            boot = small_boot(suite.seed, name, counts=(6 + number % 3, 6 + number % 5))
        elif number % 4 == 2:
            boot = fragmented_boot((6 + number % 7, 6 + number % 11), seed=suite.seed, label=name)
        else:
            reservations = ((WINDOWS[0][0] + (16 + number) * PAGE, 1),
                            (WINDOWS[1][0] + (32 + number) * PAGE + PAGE - 1, 1))
            boot = model.boot_fixture(reservations=reservations,
                                      initial=pattern(suite.seed, name, BOOT_BYTES))
        ids = (name + "/boot", name + "/work", name + "/pair")
        after, _ = suite.add(name + "/init", "init", base_roots(boot, suite.seed, name),
                             category="retained-root-history", root_ids=ids, result=0,
                             provider_calls=20, phases=(6, 6))
        for repeat in range(2):
            reordered = (after[0], after[2], after[1])
            checked, _ = suite.add(name + "/validate-" + str(repeat), "validate", reordered,
                                  category="retained-root-history", root_ids=(ids[0], ids[2], ids[1]),
                                  result=0, stage="validated", provider_calls=20, phases=(6, 6))
            after = (checked[0], checked[2], checked[1])
        after, _ = suite.add(name + "/init-busy", "init", after,
                             category="retained-root-history", root_ids=ids,
                             result=-16, stage="public-busy", provider_calls=0)
        suite.add(name + "/validate-after-busy", "validate", (after[0], after[2], after[1]),
                  category="retained-root-history", root_ids=(ids[0], ids[2], ids[1]),
                  result=0, stage="validated", provider_calls=20, phases=(6, 6))


def _capacity_and_geometry(suite):
    for slot in range(2):
        for pages in range(8):
            counts = [8, 8]
            counts[slot] = pages
            name = f"capacity/{slot}/{pages}"
            boot = small_boot(suite.seed, name, tuple(counts))
            _add_init(suite, name, boot, category="zero-through-seven-pages",
                      result=0 if pages >= 6 else -12,
                      provider_calls=20 if pages >= 6 else (1 if slot == 0 else 11),
                      phases=(6, 6) if pages >= 6 else ((1, 0) if slot == 0 else (6, 1)))
    for target in (0, 1, 2):
        for count in (1, 2, 6, 31, 32, 33):
            counts = [1, 1]
            if target == 2:
                counts = [count, count]
            else:
                counts[target] = count
            name = f"arenas/{target}/{count}"
            boot = fragmented_boot(tuple(counts), seed=suite.seed, label=name)
            _add_init(suite, name, boot, category="independent-arena-capacity",
                      result=-7 if count == 33 else 0,
                      provider_calls=(11 if target == 1 else 1) if count == 33 else 20,
                      phases=((6, 1) if target == 1 else (1, 0)) if count == 33 else (6, 6))
    for slot in range(2):
        for at_end in (False, True):
            rows = []
            for index, (low, high) in enumerate(WINDOWS):
                start = high - 6 * PAGE if index == slot and at_end else low
                rows.append((start, 6 * PAGE, 1, 1))
            name = f"exact-window-six/{slot}/{int(at_end)}"
            _add_init(suite, name, model.boot_fixture(rows), category="exact-window-six-pages",
                      provider_calls=20, phases=(6, 6))


def _map_attributes(suite):
    kinds = (0, 1, 2, 3, 4, 5, 0xFFFFFFFF)
    attributes = (0, 1, 2, 3, 5, 0x80000001, 0xFFFFFFFF)
    for slot in range(2):
        low = WINDOWS[slot][0]
        other = WINDOWS[1 - slot][0]
        for kind in kinds:
            for attr in attributes:
                usable = kind == 1 and attr & 1 and not attr & 2
                name = f"single-kind-attr/{slot}/{kind}/{attr}"
                boot = model.boot_fixture(((low, 8 * PAGE, kind, attr),
                                           (other, 8 * PAGE, 1, 1)))
                _add_init(suite, name, boot, category="full-u32-map-kind-and-attributes",
                          result=0 if usable else -12)
                blocks = attr & 1 and not usable
                name = f"overlap-kind-attr/{slot}/{kind}/{attr}"
                boot = model.boot_fixture(((low, 8 * PAGE, 1, 1),
                                           (low, 3 * PAGE, kind, attr),
                                           (other, 8 * PAGE, 1, 1)))
                _add_init(suite, name, boot, category="enabled-overlap-exclusion",
                          result=-12 if blocks else 0)


def _byte_intervals(suite):
    for slot in range(2):
        low, high = WINDOWS[slot]
        other = WINDOWS[1 - slot][0]
        bonus = low + 16 * PAGE
        base = ((low, 5 * PAGE, 1, 1), (other, 6 * PAGE, 1, 1))
        variants = (
            ("adjacent-halves", ((bonus, PAGE // 2), (bonus + PAGE // 2, PAGE // 2)), (), 0),
            ("overlap-byte", ((bonus, PAGE // 2 + 1), (bonus + PAGE // 2, PAGE // 2)), (), 0),
            ("one-byte-gap", ((bonus, PAGE // 2), (bonus + PAGE // 2 + 1, PAGE // 2 - 1)), (), -12),
            ("missing-first-byte", ((bonus + 1, PAGE - 1),), (), -12),
            ("missing-last-byte", ((bonus, PAGE - 1),), (), -12),
            ("overhang-both-ends", ((bonus - 1, PAGE + 2),), (), 0),
            ("reservation-first-byte", ((bonus, PAGE),), ((bonus, 1),), -12),
            ("reservation-last-byte", ((bonus, PAGE),), ((bonus + PAGE - 1, 1),), -12),
            ("reservation-before", ((bonus, PAGE),), ((bonus - 1, 1),), 0),
            ("reservation-after", ((bonus, PAGE),), ((bonus + PAGE, 1),), 0),
            ("reservation-crosses-two-pages", ((bonus, 2 * PAGE),), ((bonus + PAGE - 1, 2),), -12),
        )
        for label, bonus_rows, reservations, result in variants:
            rows = base + tuple((address, length, 1, 1) for address, length in bonus_rows)
            name = f"byte-interval/{slot}/{label}"
            _add_init(suite, name, model.boot_fixture(rows, reservations),
                      category="byte-union-and-reservation-rounding", result=result)
        clipped = (
            ("left-overhang", low - 1, 6 * PAGE + 1, 0),
            ("missing-low-byte", low + 1, 6 * PAGE - 1, -12),
            ("right-overhang", high - 6 * PAGE, 6 * PAGE + 1, 0),
            ("missing-high-byte", high - 6 * PAGE, 6 * PAGE - 1, -12),
        )
        for label, address, length, result in clipped:
            name = f"window-clip/{slot}/{label}"
            rows = ((address, length, 1, 1), (other, 6 * PAGE, 1, 1))
            _add_init(suite, name, model.boot_fixture(rows),
                      category="window-half-open-clipping", result=result)
    _add_init(suite, "window-clip/shared-extent",
              model.boot_fixture(((WINDOWS[0][0], WINDOWS[1][1] - WINDOWS[0][0], 1, 1),)),
              category="window-half-open-clipping", result=0, provider_calls=20)


def _record_geometry(suite):
    base = [(low, 8 * PAGE, 1, 1) for low, _ in WINDOWS]
    invalid = ((0, 0), (MASK, 1), (MASK - 5, 6))
    for number, (address, length) in enumerate(invalid):
        for attr in (0, 1, 3, 0x80000000):
            for position in range(3):
                rows = list(base)
                rows.insert(position, (address, length, 1, attr))
                name = f"bad-map-geometry/{number}/{attr}/{position}"
                _add_init(suite, name, model.boot_fixture(rows), category="all-map-record-geometry",
                          result=-22, provider_calls=1, phases=(1, 0))
        for position in range(3):
            reserved = [(WINDOWS[0][0] + 6 * PAGE, PAGE),
                        (WINDOWS[1][0] + 6 * PAGE, PAGE)]
            reserved.insert(position, (address, length))
            name = f"bad-module-geometry/{number}/{position}"
            _add_init(suite, name, model.boot_fixture(base, reserved),
                      category="all-module-record-geometry", result=-22,
                      provider_calls=1, phases=(1, 0))
    for attr in (0, 1, 3):
        for position in (0, 2):
            rows = list(base)
            rows.insert(position, (MASK - 1, 1, 1, attr))
            name = f"valid-far-map/{attr}/{position}"
            _add_init(suite, name, model.boot_fixture(rows), category="valid-full64-far-record",
                      result=0, provider_calls=20)
    for address, length in ((MASK - 1, 1), (1 << 63, 1 << 62)):
        name = f"valid-far-reservation/{address}"
        _add_init(suite, name, model.boot_fixture(base, ((address, length),)),
                  category="valid-full64-far-record", result=0, provider_calls=20)


def _same_field(boot, offsets, value):
    result = bytes(boot)
    for offset in offsets:
        result = changed(result, offset, value)
    return result


def _boot_admission(suite):
    boot = small_boot(suite.seed, "boot-fields")
    for offset in sorted(model.BOOT_FIXED_WORDS):
        for mask in (1, 1 << 32):
            name = f"boot-fixed/{offset}/{mask}"
            bad = changed(boot, offset, word(boot, offset) ^ mask)
            _add_init(suite, name, bad, category="current-boot-fixed-full64",
                      result=-22, provider_calls=0)
    equal_offsets = sorted({at for pair in model.BOOT_EQUAL_WORDS for at in pair})
    for offset in equal_offsets:
        for mask in (1, 1 << 32):
            name = f"boot-duplicate/{offset}/{mask}"
            _add_init(suite, name, changed(boot, offset, word(boot, offset) ^ mask),
                      category="current-boot-duplicate-full64", result=-22, provider_calls=0)
    ends = ((0, False), (0x100000, False), (0x100001, False), (0x101000, True),
            (0x5DF000, True), (0x5DF001, False), (0x5E0000, False),
            ((1 << 32) + 0x334000, False), (MASK, False))
    for value, valid in ends:
        name = f"boot-end/{value}"
        data = _same_field(boot, (24, 104, 11112), value)
        _add_init(suite, name, data, category="current-kernel-end-boundary",
                  result=0 if valid else -22, provider_calls=20 if valid else 0)
    infos = ((0, False), (0xFFF, False), (0x1000, True), (0x1001, False),
             (0xA0000 - 116, True), (0xA0000 - 112, False),
             ((1 << 32) + 0x1000, False), (MASK, False))
    for value, valid in infos:
        name = f"boot-info/{value}"
        data = _same_field(boot, (8, 64, 11096), value)
        _add_init(suite, name, data, category="boot-info-boundary",
                  result=0 if valid else -22, provider_calls=20 if valid else 0)
    map_ranges = ((0, 48, False), (0xFFF, 48, False), (0x1000, 48, True),
                  (0x2000, 0, False), (0x2000, 1, True), (0x2000, 3584, True),
                  (0x2000, 3585, False), (0xA0000 - 1, 1, True),
                  (0xA0000, 1, False), (0xA0000 - 3584, 3584, True),
                  (MASK, 1, False), (0x2000, (1 << 32) + 48, False))
    for address, length, valid in map_ranges:
        name = f"boot-map-storage/{address}/{length}"
        data = _same_field(_same_field(boot, (72, 11128), address), (80, 11136), length)
        _add_init(suite, name, data, category="boot-map-storage-boundary",
                  result=0 if valid else -22, provider_calls=20 if valid else 0)
    flags = ((0, False), (1, False), (64, True), (65, True), (0x24F, True),
             (0x240, True), (0x50, False), ((1 << 32) | 64, False), (MASK, False))
    for value, valid in flags:
        name = f"boot-flags/{value}"
        data = _same_field(boot, (88, 11120), value)
        _add_init(suite, name, data, category="boot-full64-flags",
                  result=0 if valid else -22, provider_calls=20 if valid else 0)

    for count in (0, 1, 2, 127, 128, 129, (1 << 32) + 2, MASK):
        valid = 1 <= count <= 128
        if count == 1:
            rows = ((WINDOWS[0][0], WINDOWS[1][1] - WINDOWS[0][0], 1, 1),)
        elif valid:
            rows = tuple((low, 6 * PAGE, 1, 1) for low, _ in WINDOWS) + ((0x1000, 1, 1, 0),) * (count - 2)
        else:
            rows = ((WINDOWS[0][0], 6 * PAGE, 1, 1), (WINDOWS[1][0], 6 * PAGE, 1, 1))
        data = model.boot_fixture(rows)
        data = _same_field(data, (48, 11160), count)
        data = changed(data, 11168, count * 24)
        _add_init(suite, f"boot-map-count/{count}", data, category="canonical-count-boundary",
                  result=0 if valid else -22, provider_calls=20 if valid else 0)
    for count in (0, 1, 63, 64, 65, (1 << 32) + 1, MASK):
        valid = count <= 64
        reservations = tuple((0x1000 + index * 16, 1) for index in range(count if valid else 0))
        data = model.boot_fixture(((WINDOWS[0][0], 6 * PAGE, 1, 1),
                                   (WINDOWS[1][0], 6 * PAGE, 1, 1)), reservations)
        data = _same_field(data, (56, 11144), count)
        data = changed(data, 10008, count + 1)
        _add_init(suite, f"boot-module-count/{count}", data, category="module-count-boundary",
                  result=0 if valid else -22, provider_calls=20 if valid else 0)
    for offset in (10008, 11168):
        for mask in (1, 1 << 32):
            data = changed(boot, offset, word(boot, offset) ^ mask)
            _add_init(suite, f"boot-derived-count/{offset}/{mask}", data,
                      category="boot-derived-count-full64", result=-22, provider_calls=0)


# Static author inventory: all offsets are inside genuinely allocated roots.
# Full roots are still compared, including bytes not individually selected here.
DIRTY_OFFSETS = (
    0, 1, 7, 8, 15, 16, 23, 24, 31, 32, 63, 64, 95, 96, 103, 104,
    111, 112, 127, 128, 223, 224, 255, 256, 16639, 16640, 16895, 16896, 21071, 21072, 21103, 21104,
    21111, 21112, 21143, 21144, 21151, 21152, 21183, 21184, 21207, 21208, 21215, 21216, 21239, 21240, 21247, 21248,
    21631, 21632, 25727, 25728, 29823, 29824, 33023, 33024, 33279, 33280, 37455, 37456, 37487, 37488, 37495, 37496,
    37527, 37528, 37535, 37536, 37567, 37568, 37591, 37592, 37599, 37600, 37623, 37624, 37631, 37632, 38015, 38016,
    42111, 42112, 46207, 46208, 49407,
)
PAIR_PROBES = (
    0, 7, 8, 15, 16, 23, 24, 31, 32, 39, 40, 47, 48, 55, 56, 63,
    64, 71, 72, 79, 80, 87, 88, 95, 96, 103, 104, 111, 112, 119, 120, 127,
    128, 135, 136, 143, 144, 151, 152, 159, 160, 167, 168, 175, 176, 183, 184, 191,
    192, 199, 200, 207, 208, 215, 216, 223, 224, 231, 232, 239, 240, 247, 248, 255,
    256, 257, 263, 264, 271, 287, 288, 295, 296, 303, 304, 311, 312, 319, 320, 327,
    328, 335, 336, 343, 344, 351, 352, 359, 360, 367, 368, 375, 376, 383, 384, 391,
    392, 399, 400, 407, 408, 415, 416, 511, 512, 4055, 4056, 4079, 4080, 4103, 4104, 7127,
    7128, 10263, 10264, 10271, 10272, 10279, 10280, 10287, 10288, 10303, 11311, 11312, 11343, 11344, 11375, 11376,
    11423, 11424, 11431, 11432, 16639, 16640, 16647, 16648, 16655, 16656, 16663, 16664, 16671, 16672, 16679, 16680,
    16687, 16688, 16695, 16696, 16703, 16704, 16711, 16712, 16719, 16720, 16727, 16728, 16735, 16736, 16743, 16744,
    16751, 16752, 16759, 16760, 16767, 16768, 16775, 16776, 16783, 16784, 16791, 16792, 16799, 16800, 16807, 16808,
    16815, 16816, 16823, 16824, 16831, 16832, 16839, 16840, 16847, 16848, 16855, 16856, 16863, 16895, 16896, 16903,
    16904, 16911, 16912, 16919, 16920, 16927, 16928, 16935, 16936, 16943, 16944, 16951, 16952, 16959, 16960, 16967,
    16968, 16975, 16976, 16983, 16984, 16991, 16992, 16999, 17000, 17007, 17008, 17015, 17016, 17023, 21071, 21072,
    21079, 21080, 21087, 21088, 21095, 21096, 21103, 21104, 21111, 21112, 21119, 21120, 21127, 21128, 21135, 21136,
    21143, 21144, 21151, 21152, 21159, 21160, 21167, 21168, 21175, 21176, 21183, 21184, 21191, 21192, 21199, 21200,
    21207, 21208, 21215, 21216, 21223, 21224, 21231, 21232, 21239, 21240, 21247, 21248, 21255, 21256, 21263, 21264,
    21271, 21272, 21279, 21280, 21287, 21288, 21295, 21296, 21303, 21304, 21311, 21312, 21319, 21320, 21327, 21328,
    21335, 21336, 21343, 21344, 21351, 21352, 21359, 21360, 21367, 21368, 21375, 21376, 21383, 21384, 21391, 21392,
    21399, 21400, 21407, 21408, 21415, 21416, 21423, 21424, 21431, 21432, 21439, 21440, 21447, 21448, 21455, 21456,
    21463, 21464, 21471, 21472, 21479, 21480, 21487, 21488, 21495, 21496, 21503, 21504, 21511, 21512, 21519, 21520,
    21527, 21528, 21535, 21536, 21543, 21544, 21551, 21552, 21559, 21560, 21567, 21568, 21575, 21576, 21583, 21584,
    21591, 21592, 21599, 21600, 21607, 21608, 21615, 21616, 21623, 21624, 21631, 21632, 21639, 21640, 21647, 21648,
    21655, 21656, 21663, 21664, 21671, 21672, 21679, 21680, 21687, 21688, 21695, 21696, 21703, 21704, 21711, 21712,
    21719, 21720, 21727, 21728, 21735, 21736, 21737, 25727, 25728, 25735, 25736, 25743, 25744, 25751, 25752, 25759,
    25760, 25767, 25768, 25775, 25776, 25783, 25784, 25791, 25792, 25799, 25800, 25807, 25808, 25815, 25816, 25823,
    25824, 25831, 25832, 25833, 29823, 29824, 33023, 33024, 33031, 33032, 33039, 33040, 33047, 33048, 33055, 33056,
    33063, 33064, 33071, 33072, 33079, 33080, 33087, 33088, 33095, 33096, 33103, 33104, 33111, 33112, 33119, 33120,
    33127, 33128, 33135, 33136, 33143, 33144, 33151, 33152, 33159, 33160, 33167, 33168, 33175, 33176, 33183, 33184,
    33191, 33192, 33199, 33200, 33207, 33208, 33215, 33216, 33223, 33224, 33231, 33232, 33239, 33240, 33247, 33279,
    33280, 33287, 33288, 33295, 33296, 33303, 33304, 33311, 33312, 33319, 33320, 33327, 33328, 33335, 33336, 33343,
    33344, 33351, 33352, 33359, 33360, 33367, 33368, 33375, 33376, 33383, 33384, 33391, 33392, 33399, 33400, 33407,
    37455, 37456, 37463, 37464, 37471, 37472, 37479, 37480, 37487, 37488, 37495, 37496, 37503, 37504, 37511, 37512,
    37519, 37520, 37527, 37528, 37535, 37536, 37543, 37544, 37551, 37552, 37559, 37560, 37567, 37568, 37575, 37576,
    37583, 37584, 37591, 37592, 37599, 37600, 37607, 37608, 37615, 37616, 37623, 37624, 37631, 37632, 37639, 37640,
    37647, 37648, 37655, 37656, 37663, 37664, 37671, 37672, 37679, 37680, 37687, 37688, 37695, 37696, 37703, 37704,
    37711, 37712, 37719, 37720, 37727, 37728, 37735, 37736, 37743, 37744, 37751, 37752, 37759, 37760, 37767, 37768,
    37775, 37776, 37783, 37784, 37791, 37792, 37799, 37800, 37807, 37808, 37815, 37816, 37823, 37824, 37831, 37832,
    37839, 37840, 37847, 37848, 37855, 37856, 37863, 37864, 37871, 37872, 37879, 37880, 37887, 37888, 37895, 37896,
    37903, 37904, 37911, 37912, 37919, 37920, 37927, 37928, 37935, 37936, 37943, 37944, 37951, 37952, 37959, 37960,
    37967, 37968, 37975, 37976, 37983, 37984, 37991, 37992, 37999, 38000, 38007, 38008, 38015, 38016, 38023, 38024,
    38031, 38032, 38039, 38040, 38047, 38048, 38055, 38056, 38063, 38064, 38071, 38072, 38079, 38080, 38087, 38088,
    38095, 38096, 38103, 38104, 38111, 38112, 38119, 38120, 38121, 42111, 42112, 42119, 42120, 42127, 42128, 42135,
    42136, 42143, 42144, 42151, 42152, 42159, 42160, 42167, 42168, 42175, 42176, 42183, 42184, 42191, 42192, 42199,
    42200, 42207, 42208, 42215, 42216, 42217, 46207, 46208, 49407,
)


def _public_integrity(suite):
    boot = small_boot(suite.seed, "public-integrity")
    for offset in DIRTY_OFFSETS:
        for value in (1, 128):
            public = bytearray(PAIR_BYTES)
            public[offset] = value
            name = f"dirty-public/{offset}/{value}"
            _add_init(suite, name, boot, category="whole-public-empty-admission",
                      result=-16, provider_calls=0, pair=public)
    _add_init(suite, "dirty-public/all-ff", boot, category="whole-public-empty-admission",
              result=-16, provider_calls=0, pair=bytes([255]) * PAIR_BYTES)
    ready, _ = modeled_ready(boot)
    assert len(PAIR_PROBES) == len(set(PAIR_PROBES)) == 713
    for offset in PAIR_PROBES:
        name = "pair-byte/" + str(offset)
        altered = toggled(ready, offset)
        header = offset < 32
        stale = 256 <= offset < 256 + BOOT_BYTES
        stage = "pair-header" if header else ("boot-freshness" if stale else "complete-pair-mismatch")
        _, info = suite.add(name, "validate", base_roots(boot, suite.seed, name, pair=altered, entry="validate"),
                            category="complete-pair-recompute-and-freshness",
                            result=-11 if stale else -5, stage=stage,
                            provider_calls=0 if header or stale else 20)
        assert info["private_work_recomputed"] == (not (header or stale))
        assert not info["public_pair_published"]
        if not (header or stale):
            assert info["private_pair_ready"] is True


def _allocated_shapes(suite):
    boot = small_boot(suite.seed, "shapes")
    ready, _ = modeled_ready(boot)
    for entry in SIZES:
        bodies = base_roots(boot, suite.seed, "shape/" + entry,
                            pair=None if entry == "init" else ready, entry=entry)
        sizes = SIZES[entry]
        for index, size in enumerate(sizes):
            for length in (0, 1, size - 1, size + 1, size + 8):
                lengths = list(sizes)
                lengths[index] = length
                name = f"shape/{entry}/{index}/{length}"
                suite.add(name, entry, bodies, category="fully-allocated-shape",
                          lengths=tuple(lengths), result=-22, stage="shape", provider_calls=0)
        combinations = ((0, 0, 0), tuple(size + 1 for size in sizes),
                        (sizes[0] - 1, sizes[1] + 8, sizes[2]),
                        (sizes[0], sizes[1] - 1, sizes[2] + 8))
        for number, lengths in enumerate(combinations):
            suite.add(f"shape/{entry}/combined/{number}", entry, bodies,
                      category="fully-allocated-shape", lengths=lengths,
                      result=-22, stage="shape", provider_calls=0)


def _late_fixtures(seed):
    for slot in range(2):
        for count in (0, 5):
            counts = [8, 8]
            counts[slot] = count
            yield f"small-{slot}-{count}", small_boot(seed, f"late/{slot}/{count}", tuple(counts)), -12
        counts = [1, 1]
        counts[slot] = 33
        yield f"arenas-{slot}-33", fragmented_boot(tuple(counts), seed=seed, label=f"late/{slot}/33"), -7


def _precedence_and_private_effects(suite):
    boot = small_boot(suite.seed, "precedence")
    ready, _ = modeled_ready(boot)
    bad_boot = toggled(boot, 32)
    dirty = bytes([255]) * PAIR_BYTES
    bad_map = changed(boot, 3808, 0)
    init_cases = (
        ("shape-over-boot-and-busy", bad_boot, dirty, (BOOT_BYTES - 1, WORK_BYTES, PAIR_BYTES), -22, "shape"),
        ("boot-over-busy", bad_boot, dirty, None, -22, "boot"),
        ("busy-over-map-geometry", bad_map, dirty, None, -16, "public-busy"),
        ("busy-over-private-work", boot, dirty, None, -16, "public-busy"),
        ("boot-over-empty-result", bad_boot, bytes(PAIR_BYTES), None, -22, "boot"),
        ("shape-over-busy", boot, dirty, (BOOT_BYTES, WORK_BYTES + 8, PAIR_BYTES), -22, "shape"),
    )
    for label, current, pair, lengths, code, stage in init_cases:
        name = "precedence/init/" + label
        suite.add(name, "init", base_roots(current, suite.seed, name, pair=pair),
                  category="refusal-precedence", lengths=lengths, result=code, stage=stage,
                  provider_calls=0)
    stale = toggled(boot, 160)
    bad_header = toggled(ready, 0)
    matched_bad_map = bytearray(ready)
    matched_bad_map[256:256 + BOOT_BYTES] = bad_map
    validations = (
        ("shape-over-boot-header", bad_boot, bad_header, (BOOT_BYTES, PAIR_BYTES - 1, WORK_BYTES), -22, "shape", 0),
        ("boot-over-header", bad_boot, bad_header, None, -22, "boot", 0),
        ("header-over-map-geometry", bad_map, bad_header, None, -5, "pair-header", 0),
        ("stale-over-domain-byte", stale, toggled(ready, 16640 + 120), None, -11, "boot-freshness", 0),
        ("stale-over-map-geometry", bad_map, ready, None, -11, "boot-freshness", 0),
        ("provider-before-late-compare", bad_map, bytes(matched_bad_map), None, -22, "private-build-refusal", 1),
        ("header-over-stale", stale, bad_header, None, -5, "pair-header", 0),
        ("stored-boot-byte-over-body", boot, toggled(ready, 256 + 160), None, -11, "boot-freshness", 0),
    )
    for label, current, pair, lengths, code, stage, calls in validations:
        name = "precedence/validate/" + label
        suite.add(name, "validate", base_roots(current, suite.seed, name, pair=pair, entry="validate"),
                  category="refusal-precedence", lengths=lengths, result=code, stage=stage,
                  provider_calls=calls)
    for label, current, code in _late_fixtures(suite.seed):
        fake = bytearray(ready)
        fake[256:256 + BOOT_BYTES] = current
        for entry in SIZES:
            name = "late-private/" + entry + "/" + label
            suite.add(name, entry, base_roots(current, suite.seed, name,
                                             pair=None if entry == "init" else fake, entry=entry),
                      category="late-private-failure-before-publication", result=code,
                      stage="private-build-refusal")
    for offset in (160, 3799, 3800, 3808, 3848, BOOT_BYTES - 1):
        name = "current-boot-freshness/" + str(offset)
        suite.add(name, "validate", base_roots(toggled(boot, offset), suite.seed, name, pair=ready, entry="validate"),
                  category="full-current-boot-freshness", result=-11, stage="boot-freshness", provider_calls=0)
    for entry in SIZES:
        for fill in ("zero", "ff", "5a", "seeded"):
            name = "private-initial-fill/" + entry + "/" + fill
            private = {"zero": bytes(WORK_BYTES), "ff": bytes([255]) * WORK_BYTES,
                       "5a": bytes([0x5A]) * WORK_BYTES,
                       "seeded": pattern(suite.seed, name, WORK_BYTES)}[fill]
            suite.add(name, entry, base_roots(boot, suite.seed, name, pair=None if entry == "init" else ready,
                                             work=private, entry=entry),
                      category="complete-private-work-replacement", result=0, provider_calls=20, phases=(6, 6))
    for slot, base in enumerate(model.DOMAIN_OFFSETS):
        for relative in (40, 56, 128, 176):
            for value in (1 << 32, 1 << 63, MASK):
                name = f"public-full64/{slot}/{relative}/{value}"
                pair = changed(ready, base + relative, value)
                suite.add(name, "validate", base_roots(boot, suite.seed, name, pair=pair, entry="validate"),
                          category="full64-public-record-is-data", result=-5,
                          stage="complete-pair-mismatch", provider_calls=20)


def _retained_failures(suite):
    for label, boot, code in _late_fixtures(suite.seed):
        name = "retained-failure/" + label
        ids = (name + "/boot", name + "/work", name + "/pair")
        after, _ = suite.add(name + "/first", "init", base_roots(boot, suite.seed, name),
                             category="retained-private-failure-history", root_ids=ids,
                             result=code, stage="private-build-refusal")
        after, _ = suite.add(name + "/same-input", "init", after,
                             category="retained-private-failure-history", root_ids=ids,
                             result=code, stage="private-build-refusal")
        suite.add(name + "/unpublished-validation", "validate", (after[0], after[2], after[1]),
                  category="retained-private-failure-history", root_ids=(ids[0], ids[2], ids[1]),
                  result=-5, stage="pair-header", provider_calls=0)


def _seeded_maps(suite):
    for number in range(32):
        name = "seeded-map/" + str(number)
        raw = pattern(suite.seed, name + "/records", 128)
        rows = [(low, 6 * PAGE, 1, 1) for low, _ in WINDOWS]
        for index in range(8):
            piece = raw[index * 16:(index + 1) * 16]
            low = WINDOWS[index % 2][0]
            address = low + (8 + int.from_bytes(piece[:2], "little") % 128) * PAGE + (piece[2] & 15)
            length = 1 + int.from_bytes(piece[4:6], "little") % (2 * PAGE)
            kind = (0, 1, 2, 0xFFFFFFFF)[piece[12] & 3]
            attributes = int.from_bytes(piece[8:12], "little")
            rows.append((address, length, kind, attributes))
        if number & 1:
            rows.reverse()
        reservations = tuple((WINDOWS[index % 2][0] + (16 + raw[index] % 64) * PAGE
                              + raw[8 + index], 1 + raw[16 + index]) for index in range(number % 4))
        boot = model.boot_fixture(rows, reservations,
                                  initial=pattern(suite.seed, name + "/full-boot", BOOT_BYTES))
        _add_init(suite, name, boot, category="seeded-complete-ordinary-records",
                  result=0, provider_calls=20, phases=(6, 6))



def _large_metadata(suite):
    for target in (0, 1, 2):
        rows = tuple((low, high - low, 1, 1) for low, high in WINDOWS)
        reservations = []
        for slot, (low, high) in enumerate(WINDOWS):
            if target in (slot, 2):
                stride = ((high - low) // PAGE) // 32
                reservations.extend((low + index * stride * PAGE, PAGE) for index in range(1, 32))
        name = "large-metadata/" + str(target)
        after, _ = _add_init(suite, name, model.boot_fixture(rows, reservations),
                             category="many-arenas-large-metadata", result=0,
                             provider_calls=20, phases=(6, 6))
        for slot, base in enumerate(model.DOMAIN_OFFSETS):
            assert word(after[2], base + 48) == (32 if target in (slot, 2) else 1)
            assert word(after[2], base + 40) <= (3003, 3388)[slot]

def campaign(seed=DEFAULT_SEED):
    suite = Suite(seed)
    _retained_histories(suite)
    _capacity_and_geometry(suite)
    _large_metadata(suite)
    _map_attributes(suite)
    _byte_intervals(suite)
    _record_geometry(suite)
    _boot_admission(suite)
    _public_integrity(suite)
    _allocated_shapes(suite)
    _precedence_and_private_effects(suite)
    _retained_failures(suite)
    _seeded_maps(suite)
    assert set(row["entry"] for row in suite.rows) == set(SIZES)
    assert len(suite.rows) == EXPECTED_CALLS and suite.reuses == EXPECTED_REUSES
    assert Counter(row["entry"] for row in suite.rows) == EXPECTED_ENTRIES
    assert Counter(row["category"] for row in suite.rows) == EXPECTED_CATEGORIES
    return suite.rows, dict(
        status=EXPECTED_STATUS, planned_calls=len(suite.rows), planned_root_reuses=suite.reuses,
        by_entry=dict(sorted(Counter(row["entry"] for row in suite.rows).items())),
        by_category=dict(sorted(Counter(row["category"] for row in suite.rows).items())),
        actual_subject_calls=0, actual_guest_executions=0,
        actual_physical_allocations=0, all_declared_lengths_fully_allocated=True,
        input_boot_and_addresses_are_model_data=True, model_setup_calls_are_not_subject_calls=True,
        native_import_count_observed=False, retained_root_transfer_requires_actual_allocations=True,
        live_allocator_authority_qualified=False, concurrent_publication_qualified=False,
        complete_root_byte_comparison_required=True)

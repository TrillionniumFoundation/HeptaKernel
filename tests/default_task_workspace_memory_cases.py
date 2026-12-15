#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Designed ordinary RAM-admission inputs, with no native execution.

All address-looking integers are packet data. Every future subject argument is
a separately allocated complete root, including any declared extra bytes.
"""
from __future__ import annotations

from collections import Counter
import default_task_workspace_memory_oracle as model

MODEL_SHA256 = "880ade1b980ccc2b422f54e769c07a3bfd7993065bebe54b15a44e00694c335b"
MODEL_GIT_BLOB = "91f580fa9b423ffc2349ebb2d9d41ad09d103831"
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
ROW_PROTOCOL = "retained-lifetime-v1"
DEFAULT_SEED = bytes.fromhex("e2152f462690cd84e409a3b65568be9844354cf479ab8f132b571c0958781005")
MASK, PAGE = model.MASK, model.PAGE
BOOT_BYTES, RECORD_BYTES = model.BOOT_BYTES, model.RECORD_BYTES
LOW, HIGH, PAGES = model.RESERVATION_BASE, model.RESERVATION_END, model.RESERVATION_PAGES
EXTENT = HIGH - LOW
SPLITS = (1, 7, 4095, 4096, 4097, 524287, 524288, EXTENT - 9)
KINDS = (0, 1, 2, 3, 4, 5, 256, 0x80000000, 0xFFFFFFFF)
ATTRIBUTES = (0, 1, 2, 3, 4, 5, 0x80000000, 0x80000001, 0x80000003,
              0xFFFFFFFC, 0xFFFFFFFD, 0xFFFFFFFF)
GEOMETRIES = (
    (0, 0), (MASK, 0), (MASK, 1), (MASK - 1, 1), (MASK - 1, 2),
    (1 << 63, 1), (1 << 63, MASK - (1 << 63)), (1 << 63, 1 << 63),
    (1 << 52, PAGE), (MASK - PAGE, PAGE), (MASK - PAGE + 1, PAGE),
    (0, MASK), (LOW + 1, 1), (HIGH, 1),
)
BOUNDARY_MODULES = (
    (LOW - PAGE, PAGE), (HIGH, PAGE), (LOW - 1, 1), (HIGH - 1, 1),
    (LOW, 1), (LOW - 1, 2), (HIGH - 1, 2), (0, LOW),
    (HIGH, MASK - HIGH), (LOW, EXTENT),
    (model.PAYLOAD_BASE, 1), (model.PAYLOAD_BASE + model.PAYLOAD_BYTES - 1, 1),
)
FIXED_OFFSETS = (0, 16, 32, 40, 96, 112, 120, 128, 136, 144, 152,
                 10016, 10024, 11088, 11104)
EQUAL_OFFSETS = ((8, 64), (8, 11096), (24, 104), (24, 11112),
                 (48, 11160), (56, 11144), (72, 11128),
                 (80, 11136), (88, 11120))
OPAQUE_BOOT_OFFSETS = (160, 1599, 3799, 6872, 9000, 9999, 11080, 11176, 13000, 16383)
word, words, changed, toggled, pattern = (
    model.u64, model.words, model.changed, model.toggled, model.pattern
)

EXPECTED_CALLS = 5209
EXPECTED_ENTRIES = {"admit":1068,"check":4141}
EXPECTED_REUSES = 192
EXPECTED_ALLOCATIONS = 14367
EXPECTED_LIFETIMES = 5129
EXPECTED_ARGUMENT_BYTES = 315362885
EXPECTED_PROTOCOL_EXAMPLES = 63
EXPECTED_CATEGORIES = {
    "retained-success": 96,
    "record-clearing": 12,
    "ram-page-holes": 516,
    "module-each-page": 516,
    "union-ordering": 48,
    "union-byte-holes": 32,
    "kind-attributes": 216,
    "map-geometry-full64": 56,
    "module-geometry-full64": 28,
    "boundary-module-overlap": 24,
    "order-first-error": 24,
    "boot-fixed-words": 60,
    "boot-equal-words": 72,
    "boot-geometry-boundaries": 126,
    "record-five-header": 20,
    "record-all-word-positions": 3072,
    "record-region-byte-edges": 144,
    "boot-current-opaque": 20,
    "fully-allocated-shapes": 27,
    "early-priority": 12,
    "stale-ready-preserved": 8,
    "retained-private-failure": 32,
    "maximum-capacity": 16,
    "seeded-full-roots": 32
}


def boot(rows=None, modules=(), *, seed=DEFAULT_SEED, label="boot"):
    if rows is None:
        rows = ((LOW, EXTENT, 1, 1),)
    return model.boot_fixture(rows, modules, initial=pattern(seed, label, BOOT_BYTES))


def ready_fixture(snapshot):
    """Only synthetic expected bytes; not a subject/provider call."""
    status, after, info = model.predict("admit", (snapshot, bytes(RECORD_BYTES)))
    assert status == 0 and info["model_record_ready"]
    return after[1]


def fresh_header_fixture(snapshot, seed, label):
    """A deliberately untrusted ordinary record that reaches recomputation."""
    record = bytearray(pattern(seed, label, RECORD_BYTES))
    for offset, value in model.READY_WORDS.items():
        model.put64(record, offset, value)
    record[256:16640] = snapshot
    return bytes(record)


def _spec(name, entry, category, bodies, *, result=None, stage=None,
          codes=None, lengths=None, root_ids=None, lifetime=None, close=True):
    return dict(name=name, entry=entry, category=category, bodies=tuple(bodies),
                result=result, stage=stage, codes=codes, lengths=lengths,
                root_ids=root_ids, lifetime=name if lifetime is None else lifetime,
                close=close)


def _both(name, category, snapshot, result, seed, *, codes=None):
    # A failure record below is ordinary supplied data, not a claimed successful
    # earlier admission. Full current boot bytes still have to pass preflight.
    record = (ready_fixture(snapshot) if result == 0
              else fresh_header_fixture(snapshot, seed, name + "/untrusted"))
    yield _spec(name + "/admit", "admit", category,
                (snapshot, pattern(seed, name + "/dirty", RECORD_BYTES)),
                result=result, codes=codes)
    yield _spec(name + "/check", "check", category,
                (snapshot, record, pattern(seed, name + "/work", RECORD_BYTES)),
                result=result, codes=codes)


def _retained_success(seed):
    for number in range(32):
        name = "history/" + str(number)
        if number % 4 == 0:
            snapshot = boot(seed=seed, label=name)
        elif number % 4 == 1:
            cut = 1 + number * 17
            snapshot = boot(((LOW + cut, EXTENT - cut, 1, 1),
                             (LOW, cut, 1, 1)), seed=seed, label=name)
        elif number % 4 == 2:
            snapshot = boot(((LOW, EXTENT, 1, 1),)
                            + tuple((1 << 40 | index * PAGE, PAGE, 2, 0)
                                    for index in range(127)), seed=seed, label=name)
        else:
            snapshot = boot(modules=tuple((HIGH + PAGE + index * PAGE, 1)
                                          for index in range(64)), seed=seed, label=name)
        ids = (name + "/boot", name + "/record", name + "/work")
        yield _spec(name + "/admit", "admit", "retained-success",
                    (snapshot, pattern(seed, name + "/dirty", RECORD_BYTES)),
                    result=0, stage="complete", codes=(0, 0),
                    root_ids=ids[:2], lifetime=name, close=False)
        yield _spec(name + "/check", "check", "retained-success",
                    (None, None, pattern(seed, name + "/work", RECORD_BYTES)),
                    result=0, stage="complete", codes=(0, 0),
                    root_ids=ids, lifetime=name, close=False)
        yield _spec(name + "/repeat", "check", "retained-success",
                    (None, None, None), result=0, stage="complete", codes=(0, 0),
                    root_ids=ids, lifetime=name)


def _coverage(seed):
    good = boot(seed=seed, label="coverage/base")
    for number in range(12):
        dirty = (bytes(RECORD_BYTES) if number == 0 else b"\xff" * RECORD_BYTES
                 if number == 1 else pattern(seed, "clear/" + str(number), RECORD_BYTES))
        yield _spec("clear/" + str(number), "admit", "record-clearing",
                    (good, dirty), result=0, codes=(0, 0))
    for page in range(PAGES):
        hole = LOW + page * PAGE
        rows = tuple(row for row in ((LOW, hole - LOW, 1, 1),
                                     (hole + PAGE, HIGH - hole - PAGE, 1, 1))
                     if row[1])
        snapshot = boot(rows, seed=seed, label="page-hole/" + str(page))
        yield from _both("page-hole/" + str(page), "ram-page-holes",
                         snapshot, -12, seed, codes=(5,))
        snapshot = boot(modules=((hole + 13, 1),), seed=seed,
                        label="page-module/" + str(page))
        yield from _both("page-module/" + str(page), "module-each-page",
                         snapshot, -16, seed, codes=(0, 5))
    for index, cut in enumerate(SPLITS):
        parts = ((LOW, cut, 1, 1), (LOW + cut, EXTENT - cut, 1, 1))
        for order, rows in enumerate((parts, tuple(reversed(parts)), parts + parts)):
            name = "union/" + str(index) + "/" + str(order)
            yield from _both(name, "union-ordering", boot(rows, seed=seed, label=name),
                             0, seed, codes=(0, 0))
        for width in (1, 7):
            rows = ((LOW, cut, 1, 1), (LOW + cut + width, EXTENT - cut - width, 1, 1))
            name = "byte-hole/" + str(index) + "/" + str(width)
            yield from _both(name, "union-byte-holes", boot(rows, seed=seed, label=name),
                             -12, seed, codes=(5,))


def _types_and_geometry(seed):
    for kind in KINDS:
        for attributes in ATTRIBUTES:
            green = kind == 1 and attributes & 1 and not attributes & 2
            blocked = bool(attributes & 1 and (kind != 1 or attributes & 2))
            for whole in (False, True):
                name = "attrs/" + str(kind) + "/" + str(attributes) + "/" + str(int(whole))
                rows = ((LOW, EXTENT, kind, attributes),) if whole else (
                    (LOW, EXTENT, 1, 1), (LOW + 33, 1, kind, attributes))
                expected = 0 if (green if whole else not blocked) else -12
                yield _spec(name, "admit", "kind-attributes",
                            (boot(rows, seed=seed, label=name),
                             pattern(seed, name + "/record", RECORD_BYTES)),
                            result=expected, codes=(0, 0) if expected == 0 else (5,))
    for index, (base, length) in enumerate(GEOMETRIES):
        valid = length > 0 and length <= MASK - base
        for enabled in (0, 1):
            name = "map-geometry/" + str(index) + "/" + str(enabled)
            collision = valid and enabled and base < HIGH and base + length > LOW
            expected = -22 if not valid else -12 if collision else 0
            codes = (6,) if not valid else (5,) if collision else (0, 0)
            snapshot = boot(((LOW, EXTENT, 1, 1), (base, length, 2, enabled)),
                            seed=seed, label=name)
            yield from _both(name, "map-geometry-full64", snapshot, expected, seed, codes=codes)
        name = "module-geometry/" + str(index)
        collision = valid and base < HIGH and base + length > LOW
        expected = -22 if not valid else -16 if collision else 0
        codes = (0, 6) if not valid else (0, 5) if collision else (0, 0)
        yield from _both(name, "module-geometry-full64",
                         boot(modules=((base, length),), seed=seed, label=name),
                         expected, seed, codes=codes)
    for index, (base, length) in enumerate(BOUNDARY_MODULES):
        name = "module-boundary/" + str(index)
        collision = base < HIGH and base + length > LOW
        yield from _both(name, "boundary-module-overlap",
                         boot(modules=((base, length),), seed=seed, label=name),
                         -16 if collision else 0, seed, codes=(0, 5) if collision else (0, 0))


def _first_error(seed):
    cover = (LOW, EXTENT, 1, 1)
    blocked = (LOW + 32, 1, 2, 1)
    invalid = (MASK, 1, 2, 0)
    outside = (HIGH + PAGE, PAGE, 1, 1)
    bad_module, hit_module = (MASK, 1), (LOW + 1, 1)
    rows = (
        ((cover, blocked, invalid), (), -22, (6,)),
        ((invalid, blocked, cover), (), -22, (6,)),
        ((cover, invalid), (), -22, (6,)),
        ((outside,), (bad_module,), -12, (5,)),
        ((outside,), (hit_module,), -12, (5,)),
        ((invalid,), (hit_module,), -22, (6,)),
        ((cover,), (hit_module, bad_module), -22, (0, 6)),
        ((cover,), (bad_module, hit_module), -22, (0, 6)),
        ((cover, blocked), (bad_module,), -12, (5,)),
        ((cover,), ((0, 0), hit_module), -22, (0, 6)),
        ((cover, (HIGH, 0, 1, 0)), (), -22, (6,)),
        ((cover,), ((HIGH, 0),), -22, (0, 6)),
    )
    for index, (entries, modules, result, codes) in enumerate(rows):
        name = "first-error/" + str(index)
        yield from _both(name, "order-first-error",
                         boot(entries, modules, seed=seed, label=name), result, seed, codes=codes)


def _set_words(data, assignments):
    result = bytearray(data)
    for offset, value in assignments.items():
        model.put64(result, offset, value & MASK)
    return bytes(result)


def _boot_header(seed):
    good = boot(seed=seed, label="boot-header/base")
    for offset in FIXED_OFFSETS:
        for mask in (1, 1 << 32):
            name = "fixed/" + str(offset) + "/" + str(mask)
            value = changed(good, offset, word(good, offset) ^ mask)
            yield from _both(name, "boot-fixed-words", value, -22, seed, codes=())
    for pair, offsets in enumerate(EQUAL_OFFSETS):
        for side, offset in enumerate(offsets):
            for mask in (1, 1 << 32):
                name = "equal/" + str(pair) + "/" + str(side) + "/" + str(mask)
                value = changed(good, offset, word(good, offset) ^ mask)
                yield from _both(name, "boot-equal-words", value, -22, seed, codes=())
    configurations = (
        ("image-end", (24, 104, 11112),
         ((0, False), (0x100000, False), (0x100001, False), (0x101000, True),
          (0x5DF000, True), (0x5DF001, False), (0x5E0000, False), (1 << 32, False), (MASK, False))),
        ("info", (8, 64, 11096),
         ((0, False), (0xFFF, False), (0x1000, True), (0x1001, False),
          (0x9FF8C, True), (0x9FF90, False), (0xA0000, False), (MASK, False))),
        ("map-address", (72, 11128),
         ((0, False), (0xFFF, False), (0x1000, True), (0x9FFF0, False),
          (0xA0000, False), (MASK, False))),
        ("map-bytes", (80, 11136),
         ((0, False), (1, True), (24, True), (3072, True), (3584, True),
          (3585, False), (1 << 32, False), (MASK, False))),
        ("flags", (88, 11120),
         ((0, False), (1, False), (8, False), (64, True), (72, True),
          (0x24F, True), (0x250, False), (1 << 32, False),
          ((1 << 32) | 64, False), (MASK, False))),
    )
    for label, offsets, values in configurations:
        for index, (value, accepted) in enumerate(values):
            name = "boot-value/" + label + "/" + str(index)
            snapshot = _set_words(good, {offset: value for offset in offsets})
            yield from _both(name, "boot-geometry-boundaries", snapshot,
                             0 if accepted else -22, seed, codes=(0, 0) if accepted else ())
    many_maps = boot(((LOW, EXTENT, 1, 1),) + tuple(
        ((1 << 40) + index * PAGE, PAGE, 2, 0) for index in range(127)),
        seed=seed, label="boot-count/maps")
    for index, count in enumerate((0, 1, 128, 129, 1 << 32, MASK)):
        snapshot = _set_words(many_maps, {48: count, 11160: count, 11168: count * 24})
        yield from _both("map-count/" + str(index), "boot-geometry-boundaries",
                         snapshot, 0 if count in (1, 128) else -22, seed,
                         codes=(0, 0) if count in (1, 128) else ())
    many_modules = boot(modules=tuple((HIGH + PAGE + index * PAGE, 1) for index in range(64)),
                        seed=seed, label="boot-count/modules")
    for index, count in enumerate((0, 1, 64, 65, 1 << 32, MASK)):
        snapshot = _set_words(many_modules, {56: count, 11144: count, 10008: count + 1})
        yield from _both("module-count/" + str(index), "boot-geometry-boundaries",
                         snapshot, 0 if count in (0, 1, 64) else -22, seed,
                         codes=(0, 0) if count in (0, 1, 64) else ())
    for label, offset, expected, values in (
        ("canonical-bytes", 11168, 24, (0, 24, 48, 1 << 32, MASK)),
        ("reservation-count", 10008, 1, (0, 1, 2, 1 << 32, MASK)),
    ):
        for index, value in enumerate(values):
            yield from _both("derived/" + label + "/" + str(index),
                             "boot-geometry-boundaries", changed(good, offset, value),
                             0 if value == expected else -22, seed,
                             codes=(0, 0) if value == expected else ())


def _record_error(offset):
    if offset // 8 * 8 in model.READY_WORDS:
        return -5, "record-header", ()
    if 256 <= offset < 16640:
        return -11, "freshness", ()
    return -5, "record-mismatch", (0, 0)


def _record_checks(seed):
    snapshot = boot(seed=seed, label="record/base")
    ready = ready_fixture(snapshot)
    for offset in model.READY_WORDS:
        for mask in (1, 1 << 32, 1 << 63, MASK):
            name = "ready-word/" + str(offset) + "/" + str(mask)
            corrupted = changed(ready, offset, word(ready, offset) ^ mask)
            yield _spec(name, "check", "record-five-header",
                        (snapshot, corrupted, pattern(seed, name, RECORD_BYTES)),
                        result=-5, stage="record-header", codes=())
    for cell in range(RECORD_BYTES // 8):
        offset = cell * 8 + cell % 8
        result, stage, codes = _record_error(offset)
        name = "record-word/" + str(cell)
        yield _spec(name, "check", "record-all-word-positions",
                    (snapshot, toggled(ready, offset),
                     pattern(seed, name, RECORD_BYTES)),
                    result=result, stage=stage, codes=codes)
    for label, first, size in model.REGIONS:
        for side, offsets in (("first", range(first, first + 8)),
                              ("last", range(first + size - 8, first + size))):
            for offset in offsets:
                result, stage, codes = _record_error(offset)
                name = "region-edge/" + label + "/" + side + "/" + str(offset)
                yield _spec(name, "check", "record-region-byte-edges",
                            (snapshot, toggled(ready, offset, 0x80),
                             pattern(seed, name, RECORD_BYTES)),
                            result=result, stage=stage, codes=codes)
    for offset in OPAQUE_BOOT_OFFSETS:
        updated = toggled(snapshot, offset, 0x80)
        name = "opaque-boot/" + str(offset)
        yield _spec(name + "/stale", "check", "boot-current-opaque",
                    (updated, ready, pattern(seed, name, RECORD_BYTES)),
                    result=-11, stage="freshness", codes=())
        yield _spec(name + "/fresh", "check", "boot-current-opaque",
                    (updated, ready_fixture(updated), pattern(seed, name, RECORD_BYTES)),
                    result=0, stage="complete", codes=(0, 0))


def _shapes(seed):
    snapshot = boot(seed=seed, label="shapes/base")
    ready = ready_fixture(snapshot)
    for entry, sizes in model.SIZES.items():
        bodies = ((snapshot, ready) if entry == "admit" else
                  (snapshot, ready, ready))
        for index, size in enumerate(sizes):
            for length in (0, 1, size - 1, size + 1, size + 8):
                lengths = list(sizes)
                lengths[index] = length
                yield _spec("shape/" + entry + "/" + str(index) + "/" + str(length),
                            entry, "fully-allocated-shapes", bodies, result=-22,
                            stage="shape", codes=(), lengths=tuple(lengths))
        yield _spec("shape/" + entry + "/all-plus-eight", entry,
                    "fully-allocated-shapes", bodies, result=-22, stage="shape",
                    codes=(), lengths=tuple(size + 8 for size in sizes))


def _early_priority(seed):
    good = boot(seed=seed, label="priority/base")
    ready = ready_fixture(good)
    bad_boot = changed(good, 40, 3)
    bad_header = changed(ready, 0, 0)
    stale_header = toggled(bad_header, 256 + 160)
    stale = toggled(ready, 256 + 160)
    bad_ram = boot(((HIGH, PAGE, 1, 1),), seed=seed, label="priority/no-ram")
    bad_module = boot(modules=((MASK, 1),), seed=seed, label="priority/bad-module")
    wrong_output = toggled(ready, 20856)
    work = pattern(seed, "priority/work", RECORD_BYTES)
    yield _spec("priority/admit-shape", "admit", "early-priority",
                (bad_boot, ready), lengths=(BOOT_BYTES, RECORD_BYTES - 1),
                result=-22, stage="shape", codes=())
    yield _spec("priority/admit-boot", "admit", "early-priority",
                (bad_boot, ready), result=-22, stage="boot-header", codes=())
    check_rows = (
        ("shape", bad_boot, stale_header, (BOOT_BYTES - 1, RECORD_BYTES, RECORD_BYTES),
         -22, "shape", ()),
        ("boot", bad_boot, stale_header, None, -22, "boot-header", ()),
        ("header-before-stale", good, stale_header, None, -5, "record-header", ()),
        ("stale-before-ram", bad_ram, ready, None, -11, "freshness", ()),
        ("stale-before-module", bad_module, ready, None, -11, "freshness", ()),
        ("stale-before-nonfixed", good, toggled(stale, 248), None, -11, "freshness", ()),
        ("header-before-ram", bad_ram,
         changed(fresh_header_fixture(bad_ram, seed, "header/ram"), 120, 0),
         None, -5, "record-header", ()),
        ("header-before-module", bad_module,
         changed(fresh_header_fixture(bad_module, seed, "header/module"), 112, MASK),
         None, -5, "record-header", ()),
        ("stale-before-padding", good, toggled(stale, RECORD_BYTES - 1),
         None, -11, "freshness", ()),
        ("unused-is-compared", good, wrong_output, None, -5, "record-mismatch", (0, 0)),
    )
    for name, snapshot, record, lengths, result, stage, codes in check_rows:
        yield _spec("priority/check/" + name, "check", "early-priority",
                    (snapshot, record, work), lengths=lengths,
                    result=result, stage=stage, codes=codes)
    for index, mask in enumerate((1, 1 << 32, 1 << 63, MASK)):
        current = changed(good, 40, word(good, 40) ^ mask)
        yield _spec("stale-ready/admit/" + str(index), "admit", "stale-ready-preserved",
                    (current, ready), result=-22, stage="boot-header", codes=())
        yield _spec("stale-ready/check/" + str(index), "check", "stale-ready-preserved",
                    (current, ready, ready), result=-22, stage="boot-header", codes=())


def _retained_failure(seed):
    descriptions = (
        (((HIGH, PAGE, 1, 1),), (), -12, (5,)),
        (((LOW, EXTENT, 1, 1), (MASK, 1, 2, 0)), (), -22, (6,)),
        (((LOW, EXTENT, 1, 1),), ((LOW, 1),), -16, (0, 5)),
        (((LOW, EXTENT, 1, 1),), ((MASK, 1),), -22, (0, 6)),
    )
    for index in range(16):
        rows, modules, result, codes = descriptions[index % len(descriptions)]
        name = "late-history/" + str(index)
        ids = (name + "/boot", name + "/record", name + "/work")
        snapshot = boot(rows, modules, seed=seed, label=name)
        yield _spec(name + "/admit", "admit", "retained-private-failure",
                    (snapshot, pattern(seed, name, RECORD_BYTES)),
                    result=result, codes=codes, root_ids=ids[:2],
                    lifetime=name, close=False)
        yield _spec(name + "/check-failed-record", "check", "retained-private-failure",
                    (None, None, pattern(seed, name + "/work", RECORD_BYTES)),
                    result=-5, stage="record-header", codes=(),
                    root_ids=ids, lifetime=name)


def _maximum_and_seeded(seed):
    segment = EXTENT // 128
    rows = tuple((LOW + index * segment,
                  segment if index < 127 else HIGH - LOW - 127 * segment, 1, 1)
                 for index in range(128))
    modules = tuple((HIGH + PAGE + index * 3, 1) for index in range(64))
    for index in range(8):
        ordered = rows if index % 2 == 0 else tuple(reversed(rows))
        ordered_modules = modules if index % 4 < 2 else tuple(reversed(modules))
        name = "maximum/" + str(index)
        yield from _both(name, "maximum-capacity",
                         boot(ordered, ordered_modules, seed=seed, label=name),
                         0, seed, codes=(0, 0))
    for index in range(16):
        name = "seeded/" + str(index)
        modules = tuple((HIGH + PAGE + row * PAGE, 1 + row)
                        for row in range(index % 5))
        rows = ((LOW - index, EXTENT + 2 * index, 1, 1 | (index << 2)),)
        yield from _both(name, "seeded-full-roots", boot(rows, modules, seed=seed, label=name),
                         0, seed, codes=(0, 0))


def _specifications(seed):
    yield from _retained_success(seed)
    yield from _coverage(seed)
    yield from _types_and_geometry(seed)
    yield from _first_error(seed)
    yield from _boot_header(seed)
    yield from _record_checks(seed)
    yield from _shapes(seed)
    yield from _early_priority(seed)
    yield from _retained_failure(seed)
    yield from _maximum_and_seeded(seed)


class CaseStream:
    """Bounded live roots; retained IDs must use the actual previous allocation."""

    def __init__(self, seed):
        self.seed = bytes(seed)

    def __len__(self):
        return EXPECTED_CALLS

    def __iter__(self):
        live, retired, names = {}, set(), set()
        counts, entries = Counter(), Counter()
        calls = allocations = reuses = lifetimes = argument_bytes = 0
        maximum_live = maximum_payload = 0
        active_lifetime = None
        for specification in _specifications(self.seed):
            name, entry = specification["name"], specification["entry"]
            lifetime = specification["lifetime"]
            assert name not in names
            names.add(name)
            if active_lifetime is None:
                assert not live
                active_lifetime = lifetime
                lifetimes += 1
            assert active_lifetime == lifetime
            sizes = model.SIZES[entry]
            lengths = tuple(sizes if specification["lengths"] is None
                            else specification["lengths"])
            ids = tuple(specification["root_ids"] or
                        (name + "/root-" + str(index) for index in range(len(sizes))))
            assert len(ids) == len(set(ids)) == len(sizes) == len(lengths)
            assert len(specification["bodies"]) == len(ids)
            roots, reused = [], []
            for root_id, body, size, length in zip(
                    ids, specification["bodies"], sizes, lengths, strict=True):
                assert type(length) is int and 0 <= length <= size + 8
                assert root_id not in retired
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
            if specification["codes"] is not None:
                assert tuple(row["raw_u32"] for row in info["provider_results"]) == specification["codes"], name
            for root_id, allocation in zip(ids, after, strict=True):
                live[root_id] = allocation
            counts[specification["category"]] += 1
            entries[entry] += 1
            calls += 1
            reuses += len(reused)
            argument_bytes += sum(map(len, roots))
            maximum_live = max(maximum_live, len(live))
            maximum_payload = max(maximum_payload, sum(map(len, live.values())))
            close = specification["close"]
            release_after = tuple(live) if close else ()
            # A future host records all roots before release. This campaign has
            # no dormant final roots, but still uses the explicit complete set.
            if close:
                assert set(release_after) == set(ids)
            yield dict(name=name, entry=entry, category=specification["category"],
                       before=tuple(roots), lengths=lengths, root_ids=ids,
                       reused=tuple(reused), lifetime=lifetime,
                       release_after=release_after, row_protocol=ROW_PROTOCOL)
            if close:
                retired.update(release_after)
                live.clear()
                active_lifetime = None
        assert not live and active_lifetime is None
        assert calls == EXPECTED_CALLS and dict(entries) == EXPECTED_ENTRIES
        assert dict(counts) == EXPECTED_CATEGORIES
        assert (allocations, reuses, lifetimes) == (
            EXPECTED_ALLOCATIONS, EXPECTED_REUSES, EXPECTED_LIFETIMES)
        assert maximum_live == 3 and maximum_payload == 65608
        assert argument_bytes == EXPECTED_ARGUMENT_BYTES


def campaign(seed=DEFAULT_SEED):
    """Return a lazy pure model design; creating it executes no subject."""
    stream = CaseStream(seed)
    return stream, {
        "schema": "heptakernel.default-task-workspace-memory-case-design.v1",
        "status": EXPECTED_STATUS, "row_protocol": ROW_PROTOCOL,
        "designed_calls": EXPECTED_CALLS, "designed_entries": dict(EXPECTED_ENTRIES),
        "designed_categories": dict(EXPECTED_CATEGORIES),
        "designed_root_reuses": EXPECTED_REUSES,
        "designed_allocations": EXPECTED_ALLOCATIONS,
        "designed_lifetimes": EXPECTED_LIFETIMES,
        "designed_argument_payload_bytes": EXPECTED_ARGUMENT_BYTES,
        "max_live_roots": 3, "max_live_payload_bytes": 65608,
        "guards_per_root": 128, "allocation_tail_minimum": 16,
        "retirement_requires_complete_live_readback": True,
        "retired_ids_never_reused": True,
        "live_payloads_never_reset": True,
        "dormant_root_retirements": 0,
        "whole_record_bytes_compared_per_recompute": RECORD_BYTES,
        "single_byte_record_word_witnesses": RECORD_BYTES // 8,
        "all_24576_single_bytes_individually_mutated": False,
        "provider_protocol_examples": EXPECTED_PROTOCOL_EXAMPLES,
        "provider_examples_are_pure_model_only": True,
        "actual_model_campaign_executions": 0,
        "actual_native_entries": 0, "actual_provider_entries": 0,
        "actual_privileged_entries": 0, "actual_guest_executions": 0,
        "actual_physical_ownership": False, "actual_mapping_activated": False,
        "actual_workspace_lease": False, "actual_zero_completed": False,
        "actual_retirement": False, "actual_commit": False,
        "actual_syscall_completed": False,
        "high_u32_provider_execution_coverage": False,
    }


def e820_packet(base=LOW, pages=PAGES, rows=None):
    if rows is None:
        rows = ((LOW, EXTENT, 1, 1),)
    rows = tuple(rows)
    return words(base, pages, len(rows)) + b"".join(
        words(start, length, kind | (attributes << 32))
        for start, length, kind, attributes in rows)


def reservation_packet(base=LOW, pages=PAGES, reserved=0, rows=()):
    rows = tuple(rows)
    return words(base, pages, reserved, len(rows)) + b"".join(
        words(start, length) for start, length in rows)


def provider_protocol_examples(seed=DEFAULT_SEED):
    """Original-protocol pure examples, outside the subject-entry inventory."""
    specifications = []
    for kind in ("e820", "reservation"):
        packet = e820_packet() if kind == "e820" else reservation_packet()
        header = 24 if kind == "e820" else 32
        def add(label, request, status, value=0, *, reply_size=16, stage=None):
            specifications.append((kind + "/" + label, kind, bytes(request),
                                   reply_size, status, value, stage))
        for size in (0, 1, 15):
            add("reply-short/" + str(size), b"", 1, reply_size=size, stage="reply-shape")
        for size in (16, 17, 32):
            add("reply-tail/" + str(size), packet, 0, PAGES, reply_size=size,
                stage="covered" if kind == "e820" else "clear")
        for length in (0, 1, header - 1):
            add("request-short/" + str(length), packet[:length], 2, stage="request")
        for count in (129, MASK):
            request = (words(LOW + 1, 0, count) if kind == "e820"
                       else words(LOW + 1, 0, MASK, count))
            add("count-priority/" + str(count), request, 2, stage="request")
        add("request-minus-one", packet[:-1], 2, stage="request")
        add("request-plus-one", packet + b"\x00", 2, stage="request")
        for index, (base, pages, accepted) in enumerate((
                (LOW + 1, PAGES, False), (1 << 52, 1, False),
                ((1 << 52) - PAGE, 2, False), (LOW, 0, False),
                (LOW, 65537, False), (MASK, MASK, False),
                ((1 << 52) - PAGE, 1, True))):
            request = (e820_packet(base, pages, ((0, 1 << 52, 1, 1),))
                       if kind == "e820" else reservation_packet(base, pages))
            add("geometry/" + str(index), request, 0 if accepted else 6,
                pages if accepted else 0,
                stage=("covered" if kind == "e820" else "clear") if accepted else "geometry")
        for index, row in enumerate(((MASK, 1), (0, 0), (HIGH, 0), (MASK - 1, 2))):
            request = (e820_packet(rows=((LOW, EXTENT, 1, 1), (*row, 2, 0)))
                       if kind == "e820" else reservation_packet(rows=(row,)))
            add("invalid-entry/" + str(index), request, 6, stage="entry")
        add("empty-list", e820_packet(rows=()) if kind == "e820"
            else reservation_packet(), 5 if kind == "e820" else 0,
            0 if kind == "e820" else PAGES,
            stage="uncovered" if kind == "e820" else "clear")
        for reverse in (False, True):
            rows = ((LOW + 1, 1), (MASK, 1))
            rows = tuple(reversed(rows)) if reverse else rows
            request = (e820_packet(rows=((LOW, EXTENT, 1, 1),)
                                  + tuple((low, length, 2, 1) for low, length in rows))
                       if kind == "e820" else reservation_packet(rows=rows))
            add("malformed-over-conflict/" + str(int(reverse)), request, 6, stage="entry")
    for label, reserved, rows, status, value in (
        ("prefix-too-large", PAGES + 1, (), 6, 0),
        ("all-reserved-no-span", PAGES, (), 0, 0),
        ("all-reserved-straddled", PAGES, ((HIGH - 1, 2),), 5, 0),
        ("all-reserved-left-touch", PAGES, ((HIGH - 1, 1),), 0, 0),
        ("all-reserved-right-touch", PAGES, ((HIGH, 1),), 0, 0),
        ("prefix-only-overlap", 1, ((LOW, PAGE),), 0, PAGES - 1),
    ):
        specifications.append(("reservation/" + label, "reservation",
                               reservation_packet(reserved=reserved, rows=rows),
                               16, status, value,
                               "geometry" if status == 6 else "blocked" if status == 5 else "clear"))
    for index, cut in enumerate((1, PAGE - 1, EXTENT - 1)):
        packet = e820_packet(rows=((LOW + cut, EXTENT - cut, 1, 1),
                                  (LOW, cut, 1, 1)))
        specifications.append(("e820/byte-union/" + str(index), "e820",
                               packet, 16, 0, PAGES, "covered"))
    assert len(specifications) == EXPECTED_PROTOCOL_EXAMPLES
    for name, kind, request, reply_size, status, value, stage in specifications:
        roots = (request + pattern(seed, name + "/request-tail", 16),
                 pattern(seed, name + "/reply", max(reply_size, 16) + 16),
                 pattern(seed, name + "/unused", 33))
        lengths = (len(request), reply_size, 17)
        predicted, after, info = model.provider_predict(kind, roots, lengths)
        assert predicted == status and info["stage"] == stage, (name, predicted, info)
        assert after[0] == roots[0] and after[2] == roots[2]
        if reply_size < 16:
            assert after[1] == roots[1]
        else:
            assert after[1][:16] == words(status, value) and after[1][16:] == roots[1][16:]
        yield dict(name=name, provider=kind, before=roots, lengths=lengths,
                   expected_status=status, expected_after=after, model_stage=stage,
                   actual_native_entries=0, actual_subject_entries=0,
                   provider_fixture_injection=False)

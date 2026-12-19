#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Repeatable ordinary workspace cases; this file grants no execution credit."""
from __future__ import annotations

from collections import Counter
import hashlib
import default_task_workspace_memory_oracle as model

DEFAULT_SEED = bytes.fromhex("c793724ba5db6a1f0752c05d967769ce96baa1589722dfc0b858dcf5c5126831")
PROTOCOL = "heptakernel.workspace-ordinary-retained-lifetimes.v1"
TAIL_BYTES = 16
EXPECTED_CALLS = 43772
EXPECTED_ENTRIES = {"admit": 1348, "check": 42424}
EXPECTED_ARGUMENTS = 129968
EXPECTED_REUSES = 124
EXPECTED_ALLOCATIONS = 129844
EXPECTED_LIFETIMES = 43720
EXPECTED_MAX_LIVE_ROOTS = 4
EXPECTED_MAX_LIVE_PAYLOAD_BYTES = 81984
EXPECTED_RETIRED_NONARGUMENT_ROOTS = 8
EXPECTED_CATEGORIES = {
    "admitted-map-layouts": 14,
    "all-canonical-counts": 256,
    "all-module-counts": 130,
    "every-reserved-page-RAM-gap": 516,
    "every-reserved-page-module-overlap": 516,
    "E820-enabled-type-and-full-u32": 160,
    "every-E820-row-malformation": 512,
    "every-module-row-malformation": 256,
    "reservation-boundaries-and-full-u64": 28,
    "original-provider-first-refusal": 10,
    "every-record-byte-revalidation": 24576,
    "every-boot-byte-freshness": 16384,
    "full-u64-record-header": 96,
    "fully-backed-shape-refusal": 40,
    "boot-header-full-u64": 186,
    "complete-output-patterns-and-tails": 32,
    "retained-early-preservation": 32,
    "retained-late-private-effects": 28,
}
assert sum(EXPECTED_CATEGORIES.values()) == sum(EXPECTED_ENTRIES.values()) == EXPECTED_CALLS
assert EXPECTED_ARGUMENTS == EXPECTED_ALLOCATIONS + EXPECTED_REUSES


def fill(seed, label, size, style="pattern"):
    if style == "zero":
        return bytes(size)
    if style == "ff":
        return b"\xff" * size
    tile = bytes(range(256)) if style == "ramp" else hashlib.sha256(seed + label.encode()).digest()
    return (tile * ((size + len(tile) - 1) // len(tile)))[:size]


def boot(seed, label, rows=None, modules=(), style="pattern"):
    return model.boot_model.boot_fixture(rows, modules,
        initial=fill(seed, label + "/boot", model.BOOT_BYTES, style))


def replace_word(raw, offset, value):
    result = bytearray(raw)
    model.put(result, offset, value)
    return bytes(result)


def toggle(raw, offset, mask=1):
    result = bytearray(raw)
    result[offset] ^= mask
    return bytes(result)


def record_for(boot_bytes):
    """Author a candidate record, including forged headers for late refusals.

    A model-produced or forged record is never described as an earlier native
    result. The separate retained histories below require actual continuity.
    """
    source = boot_bytes if model.boot_model.admitted_boot(boot_bytes) else model.boot_model.boot_fixture()
    status, outputs, _ = model.predict("admit", (source, bytes(model.RECORD_BYTES)))
    record = bytearray(outputs[1])
    if status:
        for offset, value in model.SELECTED_HEADER.items():
            model.put(record, offset, value)
    return bytes(record)


def single(seed, category, name, entry, boot_bytes, *, record=None, lengths=None,
           style="pattern", tail=TAIL_BYTES):
    sizes = model.SIZES[entry]
    declared = sizes if lengths is None else tuple(lengths)
    bodies = [boot_bytes]
    if entry == "admit":
        bodies.append(fill(seed, name + "/record", model.RECORD_BYTES, style)
                      if record is None else record)
    else:
        bodies.extend((record_for(boot_bytes) if record is None else record,
                       fill(seed, name + "/work", model.RECORD_BYTES, style)))
    padded = tuple(raw + fill(seed, name + "/tail/" + str(index),
                            max(size, declared[index]) + tail - len(raw), style)
                   for index, (raw, size) in enumerate(zip(bodies, sizes, strict=True)))
    identifiers = tuple(name + "/root/" + str(index) for index in range(len(sizes)))
    return dict(row_protocol=PROTOCOL, name=name, lifetime=name, entry=entry,
                category=category, before=padded, lengths=declared,
                root_ids=identifiers, reused=(), release_after=identifiers,
                candidate_record_origin="model_or_caller_bytes",
                physical_addresses_are_data=True)


def fixture_groups(seed):
    """All fixed reservation pages, exact row counts and original error order."""
    base, end, pages = model.RESERVATION_BASE, model.RESERVATION_END, model.PAGES
    yield "admitted-map-layouts", "ordinary", boot(seed, "ordinary")
    layouts = (
        ((base, end - base, 1, 1),),
        ((base, model.PAGE, 1, 1), (base + model.PAGE, end - base - model.PAGE, 1, 1)),
        ((base + model.PAGE, end - base - model.PAGE, 1, 1), (base, model.PAGE, 1, 1)),
        ((base, end - base, 1, 1), (base + 1, model.PAGE, 1, 1)),
        ((0, 1 << 52, 1, 1),),
        ((0, model.MASK, 1, 1),),
    )
    for index, rows in enumerate(layouts):
        yield "admitted-map-layouts", "layout-" + str(index), boot(seed, "layout-" + str(index), rows)
    for count in range(1, 129):
        rows = ((base, end - base, 1, 1),) + tuple((0x40000000 + n, 1, 2, 0)
                                                   for n in range(count - 1))
        yield "all-canonical-counts", "maps-" + str(count), boot(seed, "maps-" + str(count), rows)
    for count in range(65):
        modules = tuple((0x800000 + n * model.PAGE, model.PAGE) for n in range(count))
        yield "all-module-counts", "modules-" + str(count), boot(seed, "modules-" + str(count), modules=modules)
    for page in range(pages):
        missing = base + page * model.PAGE + (page % 31)
        rows = tuple((start, length, 1, 1) for start, length in
                     ((base, missing - base), (missing + 1, end - missing - 1)) if length)
        yield "every-reserved-page-RAM-gap", "gap-" + str(page), boot(seed, "gap-" + str(page), rows)
        yield "every-reserved-page-module-overlap", "overlap-" + str(page), boot(
            seed, "overlap-" + str(page), modules=((missing, 1),))
    for kind in (0, 1, 2, 3, 4, 5, 0x80000001, 0xFFFFFFFF):
        for attributes in (0, 1, 2, 3, 4, 5, 6, 7, 0x80000001, 0xFFFFFFFF):
            name = "kind-" + str(kind) + "-attributes-" + str(attributes)
            rows = ((base, end - base, 1, 1), (base + 1, 1, kind, attributes))
            yield "E820-enabled-type-and-full-u32", name, boot(seed, name, rows)
    complete_rows = [(base, end - base, 1, 1)] + [(0x40000000 + n, 1, 2, 0) for n in range(127)]
    for index in range(128):
        for label, malformed in (("zero", (0, 0, 1, 1)), ("overflow", (model.MASK, 1, 1, 1))):
            rows = complete_rows.copy()
            rows[index] = malformed
            name = "row-" + str(index) + "-" + label
            yield "every-E820-row-malformation", name, boot(seed, name, tuple(rows))
    complete_modules = [(0x800000 + n * model.PAGE, model.PAGE) for n in range(64)]
    for index in range(64):
        for label, malformed in (("zero", (0, 0)), ("overflow", (model.MASK, 1))):
            modules = complete_modules.copy()
            modules[index] = malformed
            name = "module-row-" + str(index) + "-" + label
            yield "every-module-row-malformation", name, boot(seed, name, modules=tuple(modules))
    intervals = ((base - 1, 1), (base - 1, 2), (base, 1), (end - 1, 1),
                 (end, 1), (end - 1, 2), (0, base), (0, base + 1),
                 (1 << 52, model.PAGE), (1 << 63, model.PAGE),
                 (model.MASK - model.PAGE, model.PAGE), (model.MASK, 1),
                 (base, 0), (0, model.MASK))
    for index, item in enumerate(intervals):
        name = "boundary-" + str(index)
        yield "reservation-boundaries-and-full-u64", name, boot(seed, name, modules=(item,))
    precedence = (
        (((base, 1, 1, 1),), ((base, 1),)),
        (((base, end - base, 1, 1), (base, 1, 2, 1), (0, 0, 1, 1)), ()),
        (((base, end - base, 1, 1),), ((base, 1), (0, 0))),
        (((base, 1, 1, 1),), ((0, 0),)),
        (((model.MASK, 1, 1, 1),), ((base, 1),)),
    )
    for index, (rows, modules) in enumerate(precedence):
        name = "precedence-" + str(index)
        yield "original-provider-first-refusal", name, boot(seed, name, rows, modules)


def retained(seed, style, *, late=False):
    name = "retained-" + style + ("-late" if late else "-early")
    valid = boot(seed, name, style=style)
    bad = (boot(seed, name + "/bad", ((model.RESERVATION_BASE, 1, 1, 1),), style=style)
           if late else replace_word(valid, 0, model.word(valid, 0) ^ 1))
    states = {"boot": valid + fill(seed, name + "/bt", TAIL_BYTES),
              "bad": bad + fill(seed, name + "/bad-tail", TAIL_BYTES),
              "record": fill(seed, name + "/record", model.RECORD_BYTES + TAIL_BYTES, style),
              "work": fill(seed, name + "/work", model.RECORD_BYTES + TAIL_BYTES, style)}
    operations = [("admit", ("boot", "record")), ("check", ("boot", "record", "work"))]
    if not late:
        operations.append(("check", ("boot", "record", "work")))
    operations.extend((("admit", ("bad", "record")),
                       ("check", ("bad", "record", "work")),
                       ("check", ("boot", "record", "work")),
                       ("admit", ("boot", "record")),
                       ("check", ("boot", "record", "work"))))
    expected = ((0, 0, -12, -5, -5, 0, 0) if late
                else (0, 0, 0, -22, -22, 0, 0, 0))
    assert len(operations) == len(expected)
    live = []
    for index, (entry, keys) in enumerate(operations):
        ids = tuple(name + "/" + key for key in keys)
        reused = tuple(key for key in ids if key in live)
        live.extend(key for key in ids if key not in live)
        before = tuple(states[key] for key in keys)
        result, after, _ = model.predict(entry, before)
        assert result == model.errno(expected[index])
        row = dict(row_protocol=PROTOCOL, name=name + "/" + str(index), lifetime=name,
                   entry=entry, category="retained-late-private-effects" if late else "retained-early-preservation",
                   before=before, lengths=model.SIZES[entry], root_ids=ids, reused=reused,
                   release_after=tuple(live) if index == len(operations) - 1 else (),
                   candidate_record_origin="retained-prior-call-requires-real-byte-continuity",
                   physical_addresses_are_data=True)
        for key, raw in zip(keys, after, strict=True):
            states[key] = raw
        yield row


def rows(seed):
    styles = ("zero", "ff", "ramp", "pattern")
    for category, name, data in fixture_groups(seed):
        for entry in model.SIZES:
            yield single(seed, category, category + "/" + name + "/" + entry, entry, data)
    base = boot(seed, "byte-baseline")
    original = record_for(base)
    for offset in range(model.RECORD_BYTES):
        yield single(seed, "every-record-byte-revalidation", "record-byte/" + str(offset),
                     "check", base, record=toggle(original, offset))
    for offset in range(model.BOOT_BYTES):
        yield single(seed, "every-boot-byte-freshness", "boot-byte/" + str(offset),
                     "check", toggle(base, offset), record=original)
    for offset in range(0, 256, 8):
        for bit in (31, 32, 63):
            yield single(seed, "full-u64-record-header", "record-header/" + str(offset) + "/" + str(bit),
                         "check", base, record=replace_word(original, offset, model.word(original, offset) ^ (1 << bit)))
    for entry, sizes in model.SIZES.items():
        for root_index, size in enumerate(sizes):
            for declared in (0, size - 1, size + 1, size + 16):
                for style in ("zero", "pattern"):
                    lengths = list(sizes)
                    lengths[root_index] = declared
                    name = "shape/" + entry + "/" + str(root_index) + "/" + str(declared) + "/" + style
                    yield single(seed, "fully-backed-shape-refusal", name, entry, base,
                                 record=original, lengths=lengths, style=style)
    offsets = sorted(set(model.boot_model.BOOT_FIXED_WORDS) |
                     {offset for pair in model.boot_model.BOOT_EQUAL_WORDS for offset in pair})
    for offset in offsets:
        for bit in (0, 32, 63):
            data = replace_word(base, offset, model.word(base, offset) ^ (1 << bit))
            for entry in model.SIZES:
                name = "boot-header/" + str(offset) + "/" + str(bit) + "/" + entry
                yield single(seed, "boot-header-full-u64", name, entry, data, record=original)
    for style in styles:
        for tail in (0, 1, 16, 37):
            data = boot(seed, "output/" + style, style=style)
            for entry in model.SIZES:
                name = "output/" + style + "/" + str(tail) + "/" + entry
                yield single(seed, "complete-output-patterns-and-tails", name, entry, data,
                             style=style, tail=tail)
        yield from retained(seed, style)
        yield from retained(seed, style, late=True)


class CaseStream:
    def __init__(self, seed):
        self.seed = bytes(seed)

    def __iter__(self):
        counts = Counter()
        total = 0
        for row in rows(self.seed):
            counts[row["category"]] += 1
            total += 1
            yield row
        assert EXPECTED_CALLS > 0 and total == EXPECTED_CALLS
        assert dict(counts) == EXPECTED_CATEGORIES


def campaign(seed=DEFAULT_SEED):
    seed = bytes(seed)
    assert seed == DEFAULT_SEED and EXPECTED_CALLS > 0 and EXPECTED_CATEGORIES
    return CaseStream(seed), dict(schema="heptakernel.workspace-ordinary-designed-cases.v1",
        status="DESIGNED_NOT_EXECUTED", seed_hex=seed.hex(), row_protocol=PROTOCOL,
        planned_subject_calls=EXPECTED_CALLS, planned_categories=EXPECTED_CATEGORIES,
        every_record_byte_mutated=24576, every_boot_byte_freshness_checked=16384,
        every_reserved_page_RAM_and_module_boundaries=258,
        full_buffers_guards_and_allocation_tails_required=True,
        reused_roots_require_exact_actual_addresses_and_complete_prior_bytes=True,
        final_retirement_requires_complete_live_and_dormant_readback=True,
        actual_subject_calls=0, actual_original_provider_calls=0,
        physical_page_accesses=0, mapping_activations=0, workspace_leases=0,
        guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")

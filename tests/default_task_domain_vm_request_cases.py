#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Designed ordinary VM-request cases with bounded retained-root lifetimes.

CaseStream is repeatable and intentionally replaces the old list-backed Suite.
No HIA, compiler, native loader, physical access or guest is executed here.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import default_task_domain_vm_request_oracle as model
import default_task_domain_vm_state_cases as state_cases
import default_task_domain_owner_cases as owner_cases

MASK, PAGE, VA, WINDOW = model.MASK, model.PAGE, model.ANONYMOUS_BASE, model.WINDOW_BYTES
P, B, C = model.PLAN_BYTES, model.BUNDLE_BYTES, model.CURRENT_BYTES
SIZES = model.SIZES
word, words = model.u64, model.words
changed, toggled = model.state_model.changed, model.state_model.toggled
DEFAULT_SEED = bytes.fromhex("7b52d9644e030c39583b2dd97218ae31a9f09e0a16a67c538b4a88cd83b40f61")
PROTOCOL = "heptakernel.ordinary-retained-lifetime-stream.v1"
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
EXPECTED_CALLS = 4600
EXPECTED_ENTRIES = {"prepare": 2120, "validate": 2480}
EXPECTED_REUSES = 1296
EXPECTED_ALLOCATIONS = 12504
EXPECTED_ARGUMENTS = 13800
EXPECTED_MAX_LIVE_ROOTS = 5
EXPECTED_MAX_LIVE_PAYLOAD_BYTES = 501840
EXPECTED_CATEGORIES = {
    "retained-plan-lifecycle": 128,
    "retained-byte-freshness": 96,
    "fully-allocated-shape": 60,
    "current-provider-first-refusal": 80,
    "phase-full-u64": 10,
    "number-only-low32": 56,
    "policy-before-map-errors": 42,
    "mmap-length-and-generation": 44,
    "mmap-full-u64-address-offset": 60,
    "mmap-first-fit": 80,
    "mprotect-boundaries": 560,
    "mprotect-prefix-holes": 240,
    "munmap-holes-and-count": 384,
    "munmap-full-u64": 96,
    "ignored-request-fields": 80,
    "generation-max-decision-order": 24,
    "generation-full-u64": 28,
    "validate-all-header-bytes": 256,
    "validate-envelope-snapshot": 256,
    "validate-current-snapshot": 222,
    "validate-private-report-bytes": 1354,
    "validate-self-consistent-refusal": 24,
    "first-refusal-combinations": 20,
    "opaque-snapshot-bytes": 128,
    "seeded-request-histories": 256,
    "output-patterns-and-tails": 16,
}
assert sum(EXPECTED_ENTRIES.values()) == sum(EXPECTED_CATEGORIES.values()) == EXPECTED_CALLS
assert EXPECTED_ARGUMENTS == 3 * EXPECTED_CALLS
assert EXPECTED_ALLOCATIONS + EXPECTED_REUSES == EXPECTED_ARGUMENTS


def _fill(seed, label, size):
    tile = hashlib.sha256(bytes(seed) + label.encode("utf-8")).digest()
    return (tile * ((size + len(tile) - 1) // len(tile)))[:size]


def _replace(raw, offset, replacement):
    replacement = bytes(replacement)
    assert 0 <= offset <= len(raw) and len(replacement) <= len(raw) - offset
    result = bytearray(raw)
    result[offset:offset + len(replacement)] = replacement
    return bytes(result)


def envelope(config, number=9, address=0, length=PAGE, protection=3,
             flags=34, fd=MASK, offset=0, phase=0):
    assert len(config) == 64
    return bytes(config) + words(phase, number, address, length, protection, flags, fd, offset)


def _fixtures(seed):
    fixtures = []
    for original in state_cases._fixtures(seed):
        fixture = dict(original)
        context = bytearray(fixture["ready"])
        # This explicitly opaque suffix stays present in every full snapshot.
        context[57344:] = _fill(seed, f"fixture/{fixture['number']}/opaque", C - 57344)
        fixture["ready"] = bytes(context)
        fixtures.append(fixture)
    assert len(fixtures) == 16
    return tuple(fixtures)


def _current(fixture, positions=(), generation=2):
    positions = tuple(positions)
    return state_cases._current(fixture, generation, len(positions), positions=positions)


def _ready_plan(request, current):
    result, after, info = model.predict("prepare", (request, current, bytes(P)))
    assert result == 0 and info["request_prepared"] and after[:2] == (request, current)
    return after[2]


def _bundle(seed, label, plan):
    assert len(plan) == P
    return bytes(plan) + _fill(seed, label + "/work", P)


def _forged(seed, label, request, current):
    # Controlled report data only: no prior preparation or actual return claimed.
    plan = bytearray(_fill(seed, label + "/forged", P))
    plan[:16] = words(model.MAGIC, 1)
    plan[128:256] = request
    plan[256:model.REQUEST_AT] = current
    return _bundle(seed, label, bytes(plan))


class _Counts:
    def __init__(self, seed):
        self.seed = bytes(seed)
        self.names, self.identities = set(), set()
        self.calls = self.reuses = self.allocations = self.arguments = 0
        self.entries, self.categories, self.results = Counter(), Counter(), Counter()
        self.live_roots = self.live_bytes = self.max_roots = self.max_bytes = 0

    def finish(self):
        assert self.calls == EXPECTED_CALLS
        assert self.entries == EXPECTED_ENTRIES
        assert self.categories == EXPECTED_CATEGORIES
        assert self.reuses == EXPECTED_REUSES and self.allocations == EXPECTED_ALLOCATIONS
        assert self.arguments == EXPECTED_ARGUMENTS
        assert self.max_roots == EXPECTED_MAX_LIVE_ROOTS
        assert self.max_bytes == EXPECTED_MAX_LIVE_PAYLOAD_BYTES
        assert self.live_roots == self.live_bytes == 0
        assert len(self.identities) == self.allocations and len(self.names) == self.calls


class _Lifetime:
    def __init__(self, counts, name):
        assert counts.live_roots == counts.live_bytes == 0
        self.counts, self.name, self.states, self.closed = counts, name, {}, False

    def roots(self, identities):
        assert not self.closed
        return tuple(self.states[identity] for identity in identities)

    def emit(self, suffix, entry, bodies, *, category, ids=None, lengths=None,
             result=None, stage=None, close=False):
        assert not self.closed and category in EXPECTED_CATEGORIES
        counts = self.counts
        name = self.name + "/" + suffix
        assert name not in counts.names
        counts.names.add(name)
        sizes = SIZES[entry]
        declared = tuple(sizes if lengths is None else lengths)
        identities = tuple(ids or (self.name + "/root" + str(i) for i in range(3)))
        assert len(identities) == len(set(identities)) == len(bodies) == len(declared) == 3
        roots, reused = [], []
        for identity, body, size, length in zip(identities, bodies, sizes, declared, strict=True):
            body = bytes(body)
            assert len(body) >= size and type(length) is int and 0 <= length <= max(size + 8, len(body))
            if identity in self.states:
                prior = self.states[identity]
                assert body == prior and len(prior) >= max(size, length), (name, identity, "continuity")
                roots.append(prior)
                reused.append(identity)
                counts.reuses += 1
            else:
                assert identity not in counts.identities, (name, identity, "retired identity reused")
                extent = max(size, length, len(body)) + 16
                allocation = body + _fill(counts.seed, identity + "/tail", extent - len(body))
                roots.append(allocation)
                counts.identities.add(identity)
                counts.allocations += 1
                counts.live_roots += 1
                counts.live_bytes += len(allocation)
        before = tuple(roots)
        code, after, info = model.predict(entry, before, declared)
        if result is not None:
            assert code == result & MASK, (name, code, result, info["stage"])
        if stage is not None:
            assert info["stage"] == stage, (name, info["stage"], stage)
        assert after[:2] == before[:2]
        assert tuple(map(len, after)) == tuple(map(len, before))
        for original, actual, size in zip(before, after, sizes, strict=True):
            assert actual[size:] == original[size:], (name, "allocation tail")
        if entry == "validate":
            assert after[2][:P] == before[2][:P]
        if declared != sizes:
            assert code == (-22) & MASK and after == before and info["model_import_path"] == []
        assert info["observed_import_calls"] is info["commit_authorized"] is False
        assert info["stage_commit_authorized"] is info["actual_activation"] is False
        for identity, actual in zip(identities, after, strict=True):
            self.states[identity] = actual
        counts.calls += 1
        counts.arguments += 3
        counts.entries[entry] += 1
        counts.categories[category] += 1
        counts.results[str(code)] += 1
        counts.max_roots = max(counts.max_roots, counts.live_roots)
        counts.max_bytes = max(counts.max_bytes, counts.live_bytes)
        releases = tuple(self.states) if close else ()
        row = dict(name=name, entry=entry, category=category, before=before,
                   lengths=declared, root_ids=identities, reused=tuple(reused),
                   lifetime=self.name, release_after=releases, row_protocol=PROTOCOL)
        if close:
            counts.live_roots -= len(self.states)
            counts.live_bytes -= sum(map(len, self.states.values()))
            self.states.clear()
            self.closed = True
        return row, after, info


def _single(counts, name, entry, request, current, *, category, target=None,
            lengths=None, result=None, stage=None):
    lifetime = _Lifetime(counts, name)
    if target is None:
        assert entry == "prepare"
        target = _fill(counts.seed, name + "/plan", P)
    return lifetime.emit("call", entry, (request, current, target), category=category,
                         lengths=lengths, result=result, stage=stage, close=True)


def _plan_assert(after, *, result=None, first=None, count=None, disposition=None):
    plan = after[2]
    assert word(plan, 0) == model.MAGIC and word(plan, 8) == 1
    for offset, value in ((24, result), (32, first), (40, count), (16, disposition)):
        if value is not None:
            assert word(plan, offset) == value & MASK, (offset, word(plan, offset), value)


def _retained(counts, fixtures):
    category = "retained-plan-lifecycle"
    for fixture in fixtures:
        label = f"retained/{fixture['number']}"
        life = _Lifetime(counts, label)
        request, current = envelope(fixture["config"]), fixture["ready"]
        ids = tuple(label + "/" + role for role in ("request", "current", "bundle"))
        row, after, _ = life.emit("prepare", "prepare",
            (request, current, _fill(counts.seed, label + "/bundle", B)),
            category=category, ids=ids, result=0)
        yield row
        for suffix, entry in (("prepare-again", "prepare"), ("validate", "validate"),
                              ("validate-again", "validate")):
            row, after, _ = life.emit(suffix, entry, life.roots(ids),
                                      category=category, ids=ids, result=0)
            yield row
        bad_id = label + "/bad-request"
        bad_ids = (bad_id, ids[1], ids[2])
        row, after, info = life.emit("bad-phase", "prepare",
            (changed(request, 64, 1 << 32), life.states[ids[1]], life.states[ids[2]]),
            category=category, ids=bad_ids, result=-22, stage="phase-refusal")
        assert not info["request_prepared"] and word(after[2], 0) == model.MAGIC
        yield row
        row, _, _ = life.emit("old-plan-not-fresh", "validate", life.roots(bad_ids),
            category=category, ids=bad_ids, result=-11, stage="stale-input-snapshot")
        yield row
        row, _, _ = life.emit("original-prepare", "prepare", life.roots(ids),
                              category=category, ids=ids, result=0)
        yield row
        row, _, _ = life.emit("original-validate", "validate", life.roots(ids),
                              category=category, ids=ids, result=0, close=True)
        yield row

    category = "retained-byte-freshness"
    for fixture in fixtures:
        label = f"freshness/{fixture['number']}"
        life = _Lifetime(counts, label)
        request, current = envelope(fixture["config"]), fixture["ready"]
        ids = tuple(label + "/" + role for role in ("request", "current", "bundle"))
        row, _, _ = life.emit("prepare", "prepare",
            (request, current, _fill(counts.seed, label + "/bundle", B)),
            category=category, ids=ids, result=0)
        yield row
        row, _, _ = life.emit("validate", "validate", life.roots(ids),
                              category=category, ids=ids, result=0)
        yield row
        other_q, other_current = label + "/other-request", label + "/other-current"
        changed_q = changed(request, 112, 1 << 63)
        changed_current = toggled(current, C - 1, 0x80)
        q_ids = (other_q, ids[1], ids[2])
        row, _, _ = life.emit("changed-ignored-fd", "validate",
            (changed_q, life.states[ids[1]], life.states[ids[2]]),
            category=category, ids=q_ids, result=-11)
        yield row
        c_ids = (ids[0], other_current, ids[2])
        row, _, _ = life.emit("changed-opaque-current", "validate",
            (life.states[ids[0]], changed_current, life.states[ids[2]]),
            category=category, ids=c_ids, result=-11)
        yield row
        final_ids = (other_q, other_current, ids[2])
        row, _, _ = life.emit("prepare-new-snapshots", "prepare", life.roots(final_ids),
                              category=category, ids=final_ids, result=0)
        yield row
        row, _, _ = life.emit("validate-new-snapshots", "validate", life.roots(final_ids),
                              category=category, ids=final_ids, result=0, close=True)
        yield row


def _shapes(counts, fixtures):
    del fixtures
    for slot in range(2):
        for entry, sizes in SIZES.items():
            for root, size in enumerate(sizes):
                for length in (0, 1, size - 1, size + 1, size + 8):
                    label = f"shape/{slot}/{entry}/{root}/{length}"
                    lengths = list(sizes)
                    lengths[root] = length
                    output = bytearray(_fill(counts.seed, label, sizes[2]))
                    output[:16] = words(model.MAGIC, 1)
                    row, _, _ = _single(counts, label, entry, bytes(128), bytes(C),
                        category="fully-allocated-shape", target=bytes(output), lengths=lengths,
                        result=-22, stage="shape")
                    yield row


def _current_refusals(counts, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config, current = fixture["config"], _current(fixture, (0, 1))
        available = owner_cases._available(fixture["domain"])
        extra = owner_cases._bit(current[4096:8736], 0, available[2], True)
        bank = model.state_model.BANKS[word(current, 280)]
        variants = (
            ("config-version", changed(config, 0, 0), current, -22),
            ("config-slot", changed(config, 56, 2), current, -22),
            ("image-unaligned", changed(config, 24, word(config, 24) + 1), current, -22),
            ("copy-overlap", changed(config, 32, word(config, 24)), current, -22),
            ("domain-magic", config, changed(current, 40960, 0), -22),
            ("domain-measure-high", config, changed(current, 40960 + 4464, 1 << 32), -5),
            ("owner-metadata", config, changed(current, 4096, 0), -5),
            ("book-magic", config, changed(current, 8192, 0), -22),
            ("book-generation", config, changed(current, 8208, 0), -22),
            ("book-duplicate", config, changed(current, 8232, word(current, 8224)), -22),
            ("owner-extra-bit", config, _replace(current, 4096, extra), -5),
            ("header-magic", config, changed(current, 0, 0), -22),
            ("header-reserved", config, changed(current, 248, 1), -22),
            ("other-slot", changed(config, 56, 1 - slot), current, -22),
            ("state-version", config, changed(current, 264, 0), -5),
            ("state-generation", config, changed(current, 272, 0), -5),
            ("state-count", config, changed(current, 304, 3), -5),
            ("state-bank", config, changed(current, 280, 2), -5),
            ("history-kind", config, changed(current, 328, 12), -5),
            ("owned-pte", config, changed(current, bank, 0), -5),
        )
        assert len(variants) == 20
        for name, cfg, ctx, wanted in variants:
            for compounded in (False, True):
                request = (envelope(cfg, 12, phase=1 << 63, protection=MASK)
                           if compounded else envelope(cfg))
                row, _, info = _single(counts, f"current/{slot}/{name}/{int(compounded)}",
                    "prepare", request, ctx, category="current-provider-first-refusal",
                    result=wanted, stage="current-refusal")
                assert info["model_import_path"] == [model.STATE_CHECK]
                assert not info["private_plan_written"]
                yield row


def _phase_number_policy(counts, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config, current = fixture["config"], _current(fixture, (0, 1))
        for phase in (1, 2, 1 << 32, 1 << 63, MASK):
            row, _, _ = _single(counts, f"phase/{slot}/{phase}", "prepare",
                envelope(config, 12, phase=phase, protection=MASK), current,
                category="phase-full-u64", result=-22, stage="phase-refusal")
            yield row
        for number in (9, 10, 11, 0, 12, 158, 0xFFFFFFFF):
            for high in (0, 1, 1 << 31, 0xFFFFFFFF):
                raw_number = number | (high << 32)
                request = envelope(config, raw_number, 0 if number == 9 else VA)
                row, after, _ = _single(counts, f"number/{slot}/{number}/{high}", "prepare",
                    request, current, category="number-only-low32",
                    result=0 if number in (9, 10, 11) else -38)
                if number in (9, 10, 11):
                    assert word(after[2], 56) == word(after[2], model.REQUEST_AT + 8) == number
                    assert after[2][128:256] == request
                yield row
        variants = []
        for prot in (0, 1, 2, 4, (1 << 32) | 3, 1 << 63, MASK):
            variants.append((f"map-prot-{prot}", envelope(config, length=0, protection=prot, offset=1), -95))
        for flags in (0, 1, 33, 35, (1 << 32) | 34, MASK):
            variants.append((f"map-flags-{flags}", envelope(config, length=0, flags=flags, offset=1), -95))
        for prot in (4, 7, 8, 1 << 32, (1 << 32) | 3, 1 << 63, MASK):
            variants.append((f"protect-{prot}", envelope(config, 10, 1, 0, prot), -95))
        variants.append(("unknown", envelope(config, 12, length=0, protection=MASK), -38))
        assert len(variants) == 21
        for name, request, wanted in variants:
            row, _, info = _single(counts, f"policy/{slot}/{name}", "prepare",
                request, current, category="policy-before-map-errors", result=wanted)
            assert info["model_import_path"] == [model.STATE_CHECK]
            assert not info["private_plan_written"]
            yield row


def _layouts():
    return (
        ("empty", (), (0, 0, 0, 0, 0)),
        ("full", tuple(range(64)), (None, None, None, None, None)),
        ("even", tuple(range(0, 64, 2)), (1, None, None, None, None)),
        ("odd", tuple(range(1, 64, 2)), (0, None, None, None, None)),
        ("prefix", tuple(range(31)), (31, 31, 31, 31, None)),
        ("suffix", tuple(range(33, 64)), (0, 0, 0, 0, None)),
        ("split", (0, 1, 4, 31, 32, 63), (2, 2, 5, 5, None)),
        ("middle", (31, 32), (0, 0, 0, 0, None)),
    )


def _mmap(counts, fixtures):
    lengths = (0, 1, PAGE - 1, PAGE, PAGE + 1, WINDOW - 1, WINDOW,
               WINDOW + 1, 1 << 32, 1 << 63, MASK)
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config = fixture["config"]
        for generation in (2, MASK):
            current = _current(fixture, generation=generation)
            for length in lengths:
                overflow = generation == MASK and 0 < length <= WINDOW
                row, after, info = _single(counts, f"map-length/{slot}/{generation}/{length}",
                    "prepare", envelope(config, length=length), current,
                    category="mmap-length-and-generation", result=-75 if overflow else 0)
                if overflow:
                    assert info["stage"] == "generation-exhausted"
                    assert info["private_plan_written"] and not info["model_report_ready"]
                    assert after[2][:128] == bytes(128)
                else:
                    wanted = -22 if length == 0 else -12 if length > WINDOW else VA
                    _plan_assert(after, result=wanted, first=0,
                        count=0 if wanted < 0 else (length + PAGE - 1) // PAGE,
                        disposition=1 if wanted < 0 else 2)
                yield row
        current = _current(fixture)
        for address in (0, VA, 1, 1 << 32, 1 << 63, MASK):
            for offset in (0, 1, PAGE, MASK, MASK & ~(PAGE - 1)):
                row, after, _ = _single(counts, f"map-address/{slot}/{address}/{offset}",
                    "prepare", envelope(config, address=address, offset=offset), current,
                    category="mmap-full-u64-address-offset", result=0)
                wanted = -22 if offset % PAGE else -95 if address or offset else VA
                _plan_assert(after, result=wanted, first=0, count=1 if wanted == VA else 0)
                yield row
        for name, occupied, expected_first in _layouts():
            current = _current(fixture, occupied)
            for pages, first in zip((1, 2, 3, 16, 64), expected_first, strict=True):
                row, after, _ = _single(counts, f"map-fit/{slot}/{name}/{pages}",
                    "prepare", envelope(config, length=pages * PAGE), current,
                    category="mmap-first-fit", result=0)
                _plan_assert(after, result=-12 if first is None else VA + first * PAGE,
                    first=0 if first is None else first, count=0 if first is None else pages,
                    disposition=1 if first is None else 2)
                yield row


def _mprotect(counts, fixtures):
    addresses = (0, VA - PAGE, VA, VA + PAGE, VA + 63 * PAGE,
                 VA + WINDOW, 1 << 32, 1 << 63, MASK & ~(PAGE - 1), VA + 1)
    lengths = (0, 1, PAGE, PAGE + 1, WINDOW, MASK - PAGE + 1, MASK)
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config, current = fixture["config"], _current(fixture, range(64))
        for address in addresses:
            for length in lengths:
                for protection in (0, 1, 2, 3):
                    row, after, _ = _single(counts,
                        f"protect-boundary/{slot}/{address}/{length}/{protection}", "prepare",
                        envelope(config, 10, address, length, protection), current,
                        category="mprotect-boundaries", result=0)
                    if address % PAGE:
                        _plan_assert(after, result=-22, first=0, count=0, disposition=1)
                    elif length == 0:
                        _plan_assert(after, result=0, first=MASK, count=0, disposition=1)
                    elif not VA <= address < VA + WINDOW:
                        _plan_assert(after, result=-95, first=0, count=0, disposition=1)
                    yield row
        for first in (0, 8, 31, 59):
            for prefix in range(5):
                positions = tuple(range(first, first + prefix))
                if first + prefix + 1 < 64:
                    positions += (first + prefix + 1,)
                current = _current(fixture, positions)
                for wanted in (1, 2, 3, 4, 5, 64):
                    row, after, _ = _single(counts,
                        f"protect-prefix/{slot}/{first}/{prefix}/{wanted}", "prepare",
                        envelope(config, 10, VA + first * PAGE, wanted * PAGE, 1), current,
                        category="mprotect-prefix-holes", result=0)
                    count = min(prefix, wanted)
                    _plan_assert(after, result=0 if count == wanted else -12,
                        first=first if count else 0, count=count, disposition=2 if count else 1)
                    yield row


def _munmap(counts, fixtures):
    for slot in range(2):
        fixture, config = fixtures[6 + slot], fixtures[6 + slot]["config"]
        for name, occupied, _ in _layouts():
            current = _current(fixture, occupied)
            for first in (0, 1, 31, 63):
                for length in (1, PAGE, PAGE + 1, 4 * PAGE, WINDOW, WINDOW + 1):
                    row, after, _ = _single(counts,
                        f"unmap-holes/{slot}/{name}/{first}/{length}", "prepare",
                        envelope(config, 11, VA + first * PAGE, length), current,
                        category="munmap-holes-and-count", result=0)
                    if length > WINDOW - first * PAGE:
                        _plan_assert(after, result=-95, first=0, count=0, disposition=1)
                    else:
                        count = (length + PAGE - 1) // PAGE
                        any_owned = bool(set(occupied).intersection(range(first, first + count)))
                        _plan_assert(after, result=0, first=first if any_owned else MASK,
                            count=count if any_owned else 0, disposition=2 if any_owned else 1)
                    yield row
        current = _current(fixture, (0, 2, 31, 63))
        for address in (0, VA - PAGE, VA, VA + WINDOW, VA + 1, 1 << 32, 1 << 63, MASK):
            for length in (0, 1, PAGE, MASK - PAGE + 1, MASK - PAGE + 2, MASK):
                row, after, _ = _single(counts, f"unmap-u64/{slot}/{address}/{length}",
                    "prepare", envelope(config, 11, address, length), current,
                    category="munmap-full-u64", result=0)
                if address % PAGE or length == 0 or length > MASK - PAGE + 1:
                    _plan_assert(after, result=-22, first=0, count=0)
                elif not VA <= address < VA + WINDOW or length > VA + WINDOW - address:
                    _plan_assert(after, result=-95, first=0, count=0)
                yield row


def _ignored_fields(counts, fixtures):
    values = (0, 1, 1 << 32, 1 << 63, MASK)
    for slot in range(2):
        fixture = fixtures[6 + slot]
        current = _current(fixture, (0,))
        for number, fields in ((9, (112,)), (10, (104, 112, 120)), (11, (96, 104, 112, 120))):
            baseline = envelope(fixture["config"], number, 0 if number == 9 else VA)
            for offset in fields:
                for value in values:
                    request = changed(baseline, offset, value)
                    row, after, _ = _single(counts,
                        f"ignored/{slot}/{number}/{offset}/{value}", "prepare", request, current,
                        category="ignored-request-fields", result=0)
                    assert after[2][128:256] == request
                    assert word(after[2], model.REQUEST_AT + offset - 64) == value
                    yield row


def _generations(counts, fixtures):
    for slot in range(2):
        fixture, config = fixtures[6 + slot], fixtures[6 + slot]["config"]
        empty = _current(fixture, generation=MASK)
        full = _current(fixture, range(64), MASK)
        one = _current(fixture, (0,), MASK)
        partial = _current(fixture, (0, 2), MASK)
        vectors = (
            ("map-zero", envelope(config, length=0), empty, 0, -22),
            ("map-too-long", envelope(config, length=WINDOW + 1), empty, 0, -12),
            ("map-change", envelope(config), empty, -75, None),
            ("map-full", envelope(config), full, 0, -12),
            ("protect-zero", envelope(config, 10, 0, 0), empty, 0, 0),
            ("protect-hole", envelope(config, 10, VA), empty, 0, -12),
            ("protect-partial", envelope(config, 10, VA, 2 * PAGE), partial, -75, None),
            ("protect-change", envelope(config, 10, VA), one, -75, None),
            ("protect-outside", envelope(config, 10, VA + WINDOW), empty, 0, -95),
            ("unmap-empty", envelope(config, 11, VA), empty, 0, 0),
            ("unmap-change", envelope(config, 11, VA), one, -75, None),
            ("unknown", envelope(config, 12), empty, -38, None),
        )
        assert len(vectors) == 12
        for name, request, current, code, planned in vectors:
            row, after, info = _single(counts, f"generation-max/{slot}/{name}", "prepare",
                request, current, category="generation-max-decision-order", result=code)
            if code == 0:
                _plan_assert(after, result=planned, count=0, disposition=1)
                assert word(after[2], 48) == MASK
            elif code == -75:
                assert info["private_plan_written"] and not info["model_report_ready"]
                assert after[2][:128] == bytes(128)
            else:
                assert not info["private_plan_written"]
            yield row
        for generation in (1, 2, 7, 1 << 32, 1 << 63, MASK - 1, MASK):
            current = _current(fixture, generation=generation)
            for name, request in (("map", envelope(config, length=1)),
                                  ("no-op", envelope(config, 10, 0, 0))):
                code = -75 if generation == MASK and name == "map" else 0
                row, after, _ = _single(counts, f"generation-u64/{slot}/{generation}/{name}",
                    "prepare", request, current, category="generation-full-u64", result=code)
                if code == 0:
                    assert word(after[2], 48) == generation
                    _plan_assert(after, result=VA if name == "map" else 0,
                                 first=0 if name == "map" else MASK,
                                 count=1 if name == "map" else 0)
                yield row


def _validate_bytes(counts, fixtures):
    snapshot_offsets = tuple(offset for page in range(C // PAGE)
                             for offset in (page * PAGE, page * PAGE + PAGE // 2,
                                            (page + 1) * PAGE - 1)) + (
        8, 255, 256, 263, 264, 271, 272, 279, 280, 287, 288, 383, 384,
        8223, 8224, 8735, 8736, 16927, 16928, 65599, 65600)
    assert len(snapshot_offsets) == len(set(snapshot_offsets)) == 111
    private_offsets = (tuple(model.REQUEST_AT + index for index in range(64))
                       + tuple(model.REPLY_AT + index for index in range(32))
                       + tuple(model.OWNER_AT + 8 * index for index in range(580))
                       + (P - 1,))
    assert len(private_offsets) == len(set(private_offsets)) == 677
    for slot in range(2):
        fixture = fixtures[6 + slot]
        request, current = envelope(fixture["config"]), _current(fixture)
        plan = _ready_plan(request, current)
        for offset in range(128):
            label = f"validate-header/{slot}/{offset}"
            row, after, info = _single(counts, label, "validate", request, current,
                category="validate-all-header-bytes",
                target=_bundle(counts.seed, label, toggled(plan, offset, 1)), result=-5)
            if offset < 16:
                assert info["stage"] == "invalid-plan-header"
                assert not info["recompute_attempted"] and info["model_import_path"] == []
                assert after == row["before"]
            else:
                assert info["stage"] == "recomputed-plan-mismatch"
                assert info["private_work_recomputed"] and info["model_report_ready"]
                assert after[2][P:B] == plan
            yield row
        for offset in range(128):
            label = f"validate-envelope/{slot}/{offset}"
            row, after, info = _single(counts, label, "validate", request, current,
                category="validate-envelope-snapshot",
                target=_bundle(counts.seed, label, toggled(plan, 128 + offset, 1)),
                result=-11, stage="stale-input-snapshot")
            assert after == row["before"] and info["model_import_path"] == []
            yield row
        for offset in snapshot_offsets:
            label = f"validate-current/{slot}/{offset}"
            row, after, info = _single(counts, label, "validate", request, current,
                category="validate-current-snapshot",
                target=_bundle(counts.seed, label, toggled(plan, 256 + offset, 1)),
                result=-11, stage="stale-input-snapshot")
            assert after == row["before"] and info["model_import_path"] == []
            yield row
        for offset in private_offsets:
            label = f"validate-private/{slot}/{offset}"
            row, after, info = _single(counts, label, "validate", request, current,
                category="validate-private-report-bytes",
                target=_bundle(counts.seed, label, toggled(plan, offset, 1)),
                result=-5, stage="recomputed-plan-mismatch")
            assert info["private_work_recomputed"] and info["model_report_ready"]
            assert after[2][P:B] == plan
            yield row


def _validate_refusals(counts, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        config, current = fixture["config"], _current(fixture, (0, 2))
        bank = model.state_model.BANKS[word(current, 280)]
        exhausted = _current(fixture, (0, 2), MASK)
        variants = (
            ("config", envelope(changed(config, 0, 0)), current, -22),
            ("book", envelope(config), changed(current, 8208, 0), -22),
            ("header", envelope(config), changed(current, 0, 0), -22),
            ("state", envelope(config), changed(current, 272, 0), -5),
            ("table-tail", envelope(config), changed(current, bank + 511 * 8, 7), -5),
            ("phase", envelope(config, phase=1 << 32), current, -22),
            ("unknown", envelope(config, 12), current, -38),
            ("map-prot", envelope(config, protection=2), current, -95),
            ("map-flags", envelope(config, flags=(1 << 32) | 34), current, -95),
            ("protect-prot", envelope(config, 10, VA, protection=1 << 32), current, -95),
            ("generation-map", envelope(config), exhausted, -75),
            ("generation-partial", envelope(config, 10, VA, 2 * PAGE), exhausted, -75),
        )
        assert len(variants) == 12
        for name, request, context, code in variants:
            label = f"validate-refusal/{slot}/{name}"
            row, after, info = _single(counts, label, "validate", request, context,
                category="validate-self-consistent-refusal",
                target=_forged(counts.seed, label, request, context), result=code)
            assert info["recompute_attempted"] and not info["request_validated"]
            if code == -75:
                assert info["private_work_recomputed"] and not info["model_report_ready"]
                assert after[2][P:P + 128] == bytes(128)
            else:
                assert not info["private_work_recomputed"] and after == row["before"]
            yield row


def _precedence(counts, fixtures):
    for slot in range(2):
        fixture, config = fixtures[6 + slot], fixtures[6 + slot]["config"]
        current = _current(fixture)
        bad_state = changed(current, 272, 0)
        prep = (
            ("config-phase", envelope(changed(config, 0, 0), phase=1), current, -22, "current-refusal"),
            ("state-phase", envelope(config, phase=1), bad_state, -5, "current-refusal"),
            ("phase-unknown", envelope(config, 12, phase=1), current, -22, "phase-refusal"),
            ("unknown-policy", envelope(config, 12, protection=MASK), current, -38, "number-refusal"),
            ("policy-zero-length", envelope(config, length=0, protection=2), current, -95, "policy-refusal"),
        )
        for name, request, context, code, stage in prep:
            row, _, _ = _single(counts, f"precedence/{slot}/{name}", "prepare", request, context,
                category="first-refusal-combinations", result=code, stage=stage)
            yield row
        request = envelope(config)
        baseline = _ready_plan(request, current)
        bad_header_and_snapshot = toggled(toggled(baseline, 0, 1), 128, 1)
        bad_policy = envelope(config, protection=2)
        bad_phase = envelope(config, 12, phase=1)
        definitions = (
            ("header-stale", request, current, bad_header_and_snapshot, -5, "invalid-plan-header"),
            ("stale-before-current", request, bad_state, baseline, -11, "stale-input-snapshot"),
            ("stale-before-policy", bad_policy, current, baseline, -11, "stale-input-snapshot"),
            ("state-before-policy", bad_policy, bad_state, None, -5, "recompute-current-refusal"),
            ("phase-before-unknown", bad_phase, current, None, -22, "recompute-phase-refusal"),
        )
        for name, q, context, plan, code, stage in definitions:
            label = f"precedence/{slot}/{name}"
            target = (_forged(counts.seed, label, q, context) if plan is None
                      else _bundle(counts.seed, label, plan))
            row, after, info = _single(counts, label, "validate", q, context,
                category="first-refusal-combinations", target=target, result=code, stage=stage)
            assert after == row["before"] and not info["private_work_recomputed"]
            yield row


def _opaque(counts, fixtures):
    for fixture in fixtures:
        for offset in (384, 40960 + 320, 65600, C - 1):
            label = f"opaque/{fixture['number']}/{offset}"
            life = _Lifetime(counts, label)
            ids = tuple(label + "/" + role for role in ("request", "current", "bundle"))
            request = envelope(fixture["config"])
            current = toggled(fixture["ready"], offset, 0x80)
            row, after, _ = life.emit("prepare", "prepare",
                (request, current, _fill(counts.seed, label + "/bundle", B)),
                category="opaque-snapshot-bytes", ids=ids, result=0)
            assert after[2][256: model.REQUEST_AT] == current
            yield row
            row, _, _ = life.emit("validate", "validate", life.roots(ids),
                category="opaque-snapshot-bytes", ids=ids, result=0, close=True)
            yield row


def _seeded(counts, fixtures):
    for fixture in fixtures:
        available = owner_cases._available(fixture["domain"])
        for serial in range(4):
            label = f"seeded/{fixture['number']}/{serial}"
            digest = hashlib.sha256(counts.seed + label.encode("ascii")).digest()
            positions = tuple((17 * index + digest[0]) % 64 for index in range(min(8, len(available))))
            current = _current(fixture, positions, 7)
            number = (9, 10, 11)[digest[1] % 3]
            address = 0 if number == 9 else VA + (digest[2] % 64) * PAGE
            length = int.from_bytes(digest[3:7], "little") % (WINDOW + PAGE + 1)
            protection = 3 if number == 9 else digest[7] % 4
            flags = 34 if number == 9 else int.from_bytes(digest[8:16], "little")
            fd = int.from_bytes(digest[16:24], "little")
            offset = 0 if number == 9 else int.from_bytes(digest[24:32], "little")
            request = envelope(fixture["config"], number, address, length, protection, flags, fd, offset)
            life = _Lifetime(counts, label)
            ids = tuple(label + "/" + role for role in ("request", "current", "bundle"))
            row, _, _ = life.emit("prepare", "prepare",
                (request, current, _fill(counts.seed, label + "/bundle", B)),
                category="seeded-request-histories", ids=ids, result=0)
            yield row
            for suffix, entry, last in (("prepare-again", "prepare", False),
                                         ("validate", "validate", False),
                                         ("validate-again", "validate", True)):
                row, _, _ = life.emit(suffix, entry, life.roots(ids),
                    category="seeded-request-histories", ids=ids, result=0, close=last)
                yield row


def _output_patterns(counts, fixtures):
    for slot in range(2):
        fixture = fixtures[6 + slot]
        request, current = envelope(fixture["config"]), _current(fixture)
        plan = _ready_plan(request, current)
        for style in ("zero", "ff", "ramp", "seeded"):
            payload = (bytes(P) if style == "zero" else b"\xff" * P if style == "ff"
                       else (bytes(range(256)) * ((P + 255) // 256))[:P] if style == "ramp"
                       else _fill(counts.seed, f"output/{slot}/seeded", P))
            for entry in SIZES:
                label = f"output/{slot}/{style}/{entry}"
                target = payload if entry == "prepare" else plan + payload
                row, after, _ = _single(counts, label, entry, request, current,
                    category="output-patterns-and-tails", target=target, result=0)
                assert after[2][:P] == plan
                if entry == "validate":
                    assert after[2][P:B] == plan
                yield row


class CaseStream:
    """Repeatable rows; retain only one lifetime and sixteen bounded fixtures."""
    def __init__(self, seed):
        self.seed = bytes(seed)
        if len(self.seed) != 32:
            raise ValueError("the request campaign requires an exact 32-byte seed")

    def __len__(self):
        return EXPECTED_CALLS

    def __iter__(self):
        counts = _Counts(self.seed)
        fixtures = _fixtures(self.seed)
        for build in (_retained, _shapes, _current_refusals, _phase_number_policy,
                      _mmap, _mprotect, _munmap, _ignored_fields, _generations,
                      _validate_bytes, _validate_refusals, _precedence, _opaque,
                      _seeded, _output_patterns):
            yield from build(counts, fixtures)
            assert counts.live_roots == counts.live_bytes == 0
        counts.finish()


def campaign(seed=DEFAULT_SEED):
    """Create a lazy design; construction does not enumerate or predict cases."""
    rows = CaseStream(seed)
    design = dict(
        status=EXPECTED_STATUS, row_protocol=PROTOCOL, seed_hex=rows.seed.hex(),
        planned_subject_entries=EXPECTED_CALLS, planned_by_entry=dict(EXPECTED_ENTRIES),
        planned_root_arguments=EXPECTED_ARGUMENTS, planned_root_reuses=EXPECTED_REUSES,
        planned_distinct_allocations=EXPECTED_ALLOCATIONS,
        planned_categories=dict(EXPECTED_CATEGORIES),
        planned_max_live_roots=EXPECTED_MAX_LIVE_ROOTS,
        planned_max_live_payload_bytes=EXPECTED_MAX_LIVE_PAYLOAD_BYTES,
        allocation_tail_bytes=16, suggested_guard_bytes_per_side=64,
        planned_max_live_guard_bytes=2 * 64 * EXPECTED_MAX_LIVE_ROOTS,
        repeatable_case_stream=True, old_suite_storage_adapter=False,
        root_identity_permanently_retired_after_release=True,
        release_after_requires_complete_actual_after_readback=True,
        release_after_is_not_hia_resource_reclamation=True,
        full_before_after_bytes_required=True, raw_addresses_are_data=True,
        model_provider_attribution_is_not_observed_calls=True,
        current_fixture_history_is_not_observed_execution=True,
        no_interpretation_of_hia=True, actual_subject_calls=0, actual_compiler_executions=0,
        actual_guest_executions=0, actual_physical_accesses=0,
        host_qualified=False, runtime_qualified=False, full_linux_acceptance="HOLD")
    return rows, design

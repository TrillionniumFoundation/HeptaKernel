#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Designed ordinary VM-transition cases with bounded retained lifetimes.

CaseStream is repeatable, emits complete buffers, and permanently retires IDs.
Physical addresses, generation history and pending zeros are controlled data.
No campaign, model, compiler, native subject or guest has run by authoring this file.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import struct
import default_task_domain_vm_transition_oracle as model
import default_task_domain_vm_request_cases as request_cases
import default_task_domain_vm_state_cases as state_cases
import default_task_domain_owner_cases as owner_cases

MASK, PAGE, NX = model.MASK, model.PAGE, model.NX
P, B, C = model.PROPOSAL_BYTES, model.BUNDLE_BYTES, model.CURRENT_BYTES
VA, WINDOW = model.request_model.ANONYMOUS_BASE, model.request_model.WINDOW_BYTES
SIZES = model.SIZES
word, words = model.u64, model.words
changed, toggled = model.state_model.changed, model.state_model.toggled
DEFAULT_SEED = bytes.fromhex("b463e11572ff394b832dc936c4509edce09834c2d7568dbf4171d0a9bb12e663")
PROTOCOL = "heptakernel.ordinary-retained-lifetime-stream.v1"
ORACLE_SHA256 = "db93aefd3022fabf31b015bb4f03be9f7998939af3495c30ef8a9ab78c6c980f"
assert model.SOURCE_SHA256 == "0b66028cf34a63424274d0ac76aa1037d9e9e4baedd7f5a555cb9616fb132a64"
EXPECTED_STATUS = "DESIGNED_NOT_EXECUTED"
EXPECTED_CALLS = 6136
EXPECTED_ENTRIES = {"prepare": 1444, "validate": 4692}
EXPECTED_REUSES = 4308
EXPECTED_ALLOCATIONS = 14100
EXPECTED_ARGUMENTS = 18408
EXPECTED_LIFETIMES = 4684
EXPECTED_RETURNS = {
    "0": 2520, str((-22) & MASK): 198, str((-5) & MASK): 2952,
    str((-11) & MASK): 420, str((-38) & MASK): 14,
    str((-95) & MASK): 24, str((-75) & MASK): 8,
}
EXPECTED_MAX_LIVE_ROOTS = 5
EXPECTED_MAX_LIVE_PAYLOAD_BYTES = 1294672
EXPECTED_RETIRED_NONARGUMENT_ROOTS = 48
EXPECTED_LIFETIMES_WITH_NONARGUMENT_RETIREMENT = 32
EXPECTED_CATEGORIES = {
    "retained-transition-lifecycle": 160,
    "retained-complete-freshness": 96,
    "fully-allocated-shape": 60,
    "current-first-refusal": 80,
    "request-scalar-policy": 88,
    "capacity-and-rounded-length": 224,
    "all-allocation-prefix-lengths": 256,
    "first-fit-layouts": 128,
    "release-holes-and-ranges": 160,
    "all-release-prefix-lengths": 256,
    "protection-and-pte-permissions": 576,
    "partial-enomem-protection": 240,
    "generation-and-full-u64": 168,
    "validate-every-outer-header-byte": 512,
    "validate-complete-snapshot-freshness": 384,
    "validate-every-count-record-byte": 256,
    "validate-all64-metadata-rows": 512,
    "validate-step-header-and-obligation": 128,
    "validate-unused-rows-and-padding": 268,
    "validate-all512-shadow-words": 1084,
    "validate-inner-request-and-owner": 128,
    "validate-late-private-refusal": 16,
    "opaque-input-preservation": 128,
    "seeded-retained-sequences": 192,
    "output-patterns-and-tails": 16,
    "first-refusal-combinations": 20,
}
assert sum(EXPECTED_ENTRIES.values()) == sum(EXPECTED_CATEGORIES.values()) == EXPECTED_CALLS
assert EXPECTED_ARGUMENTS == 3 * EXPECTED_CALLS
assert EXPECTED_ALLOCATIONS + EXPECTED_REUSES == EXPECTED_ARGUMENTS
assert sum(EXPECTED_RETURNS.values()) == EXPECTED_CALLS


def _fill(seed, label, size):
    tile = hashlib.sha256(bytes(seed) + label.encode("utf-8")).digest()
    return (tile * ((size + 31) // 32))[:size]


def _replace(raw, offset, replacement):
    replacement = bytes(replacement)
    assert 0 <= offset <= len(raw) and len(replacement) <= len(raw) - offset
    result = bytearray(raw)
    result[offset:offset + len(replacement)] = replacement
    return bytes(result)


envelope = request_cases.envelope


def _current(fixture, positions=(), generation=2, permission=3, accessed_dirty=0):
    positions = tuple(positions)
    return state_cases._current(fixture, generation, len(positions), positions=positions,
                                permission=permission, accessed_dirty=accessed_dirty)


def _proposal(request, current):
    code, after, info = model.predict("prepare", (request, current, bytes(P)))
    assert code == 0 and info["transition_prepared"] and after[:2] == (request, current)
    _assert_ready(after[2], request, current)
    return after[2]


def _bundle(seed, label, proposal):
    assert len(proposal) == P
    return proposal + _fill(seed, label + "/work", P)


def _forged(seed, label, request, current):
    """Ordinary bytes satisfying only validator preflight; not an earlier result."""
    proposal = bytearray(_fill(seed, label + "/forged", P))
    proposal[:256] = bytes(256)
    for offset, value in ((0, model.MAGIC), (8, 1), (16, 1), (232, 1), (240, P)):
        model.put64(proposal, offset, value)
    proposal[384:512], proposal[512:123392] = request, current
    return _bundle(seed, label, bytes(proposal))


def _assert_ready(proposal, request, current):
    """Whole-record conservation assertions, not an observation of execution."""
    assert len(proposal) >= P
    assert word(proposal, 0) == model.MAGIC and word(proposal, 8) == 1
    assert proposal[384:512] == request[:128]
    assert proposal[512:123392] == current[:C]
    assert proposal[model.PADDING_AT:P] == bytes(model.PADDING_BYTES)
    assert all(word(proposal, at) == 0 for at in (136, 144, 152, 160, 248))
    assert word(proposal, 232) == 1 and word(proposal, 240) == P
    context = proposal[model.CONTEXT_AT:model.CONTEXT_AT + C]
    # Live state, live owner, selected table, domain and opaque suffix never publish.
    assert context[:384] == current[:384]
    assert context[4096:8736] == current[4096:8736]
    assert context[40960:] == current[40960:C]
    selected = model.state_model.BANKS[word(current, 280)]
    assert context[selected:selected + PAGE] == current[selected:selected + PAGE]
    attempted, accepted, obligations = (word(proposal, at) for at in (112, 120, 128))
    assert attempted == accepted <= 64 and obligations <= accepted
    metadata = bytes(proposal[model.INITIAL_METADATA_AT:model.INITIAL_METADATA_AT + PAGE])
    operation = word(proposal, 216)
    for index in range(attempted):
        start = model.ROWS_AT + index * model.ROW_STRIDE
        record = proposal[start:start + model.ROW_STRIDE]
        following = record[128:4224]
        assert len(following) == PAGE and word(record, 32) == word(record, 56) == 0
        if operation == 1:
            assert record[:32] == words(0, 1, 0, 0)
            assert model.allocation_transition(metadata, following, record[:64])
            assert record[64:128] == words(
                1, word(record, 40), word(record, 48), word(current, 288),
                word(current, 112), word(current, 120), index, 1)
            assert word(context, 9312 + 8 * index) == word(record, 40)
        else:
            assert operation == 2 and record[:8] == words(1)
            assert word(record, 8) == word(record, 40)
            assert model.allocation_transition(following, metadata, record[:64])
            assert record[64:128] == bytes(64)
        metadata = bytes(following)
    unused = model.ROWS_AT + attempted * model.ROW_STRIDE
    assert proposal[unused:model.PADDING_AT] == bytes(model.PADDING_AT - unused)
    if word(proposal, 224):
        assert context[12288:16384] == metadata
        assert proposal[model.COUNTS_AT:model.COUNTS_AT + 32] == words(2, 0, 0, 0)
        assert proposal[model.COUNTS_AT + 32:model.COUNTS_AT + 64] == words(0, word(proposal, 96), MASK, 0)
    if word(proposal, 224) == 2:
        assert context[20480:24576] == metadata
        assert proposal[model.COUNTS_AT + 64:model.COUNTS_AT + 96] == words(2, 0, 0, 0)
        assert proposal[model.COUNTS_AT + 96:model.COUNTS_AT + 128] == words(0, word(proposal, 104), MASK, 0)
    elif word(proposal, 224) in (0, 1):
        assert proposal[model.COUNTS_AT + 64:model.COUNTS_AT + 128] == bytes(64)
    else:
        raise AssertionError("count record inventory")
    # Compare all remaining copied-context bytes, not just named sentinel fields.
    allowed = [(9072, 9152)]
    if word(proposal, 224):
        allowed += [(12288, 16928), (20480, 24576)]
    if word(proposal, 16) in (2, 3):
        opposite = model.state_model.BANKS[1 - word(current, 280)]
        allowed += [(448, 480), (736, 752), (9280, 9312),
                    (24576, 29792), (opposite, opposite + PAGE)]
        if operation == 1:
            allowed += [(9312, 9312 + 8 * word(proposal, 48))]
    cursor = 0
    for first, last in sorted(allowed):
        assert cursor <= first <= last <= C
        assert context[cursor:first] == current[cursor:first]
        cursor = last
    assert context[cursor:] == current[cursor:C]
    if word(proposal, 16) == 1:
        assert attempted == accepted == obligations == 0 and word(proposal, 64) == 0
        assert word(proposal, 104) == word(proposal, 96) and word(proposal, 216) == 0
    else:
        assert word(proposal, 224) == 2 and word(proposal, 64) == word(current, 272) + 1
        assert word(proposal, 168) == word(proposal, 176) == word(proposal, 184) == word(proposal, 192) == 0
        assert word(proposal, 200) > 0
        if word(proposal, 16) == 2:
            assert operation == 1 and attempted == obligations == word(proposal, 48)
            assert word(proposal, 104) + attempted == word(proposal, 96)
        else:
            assert word(proposal, 16) == 3 and obligations == 0
            if operation == 2:
                assert attempted <= word(proposal, 48)
                assert word(proposal, 104) == word(proposal, 96) + attempted
            else:
                assert operation in (3, 4, 5) and attempted == 0
                assert word(proposal, 104) == word(proposal, 96)


class _Counts:
    def __init__(self, seed):
        self.seed = bytes(seed)
        self.names, self.identities = set(), set()
        self.calls = self.reuses = self.allocations = self.arguments = self.lifetimes = 0
        self.entries, self.categories, self.results = Counter(), Counter(), Counter()
        self.live_roots = self.live_bytes = self.max_roots = self.max_bytes = 0
        self.retired_nonarguments = self.nonargument_lifetimes = 0

    def finish(self):
        assert self.calls == EXPECTED_CALLS and self.entries == EXPECTED_ENTRIES
        assert self.categories == EXPECTED_CATEGORIES and self.results == EXPECTED_RETURNS
        assert self.reuses == EXPECTED_REUSES and self.allocations == EXPECTED_ALLOCATIONS
        assert self.arguments == EXPECTED_ARGUMENTS and self.lifetimes == EXPECTED_LIFETIMES
        assert self.max_roots == EXPECTED_MAX_LIVE_ROOTS and self.max_bytes == EXPECTED_MAX_LIVE_PAYLOAD_BYTES
        assert self.retired_nonarguments == EXPECTED_RETIRED_NONARGUMENT_ROOTS
        assert self.nonargument_lifetimes == EXPECTED_LIFETIMES_WITH_NONARGUMENT_RETIREMENT
        assert self.live_roots == self.live_bytes == 0
        assert len(self.identities) == self.allocations and len(self.names) == self.calls


class _Lifetime:
    def __init__(self, counts, name):
        assert counts.live_roots == counts.live_bytes == 0
        self.counts, self.name, self.states, self.closed = counts, name, {}, False
        counts.lifetimes += 1

    def roots(self, ids):
        assert not self.closed
        return tuple(self.states[identity] for identity in ids)

    def emit(self, suffix, entry, bodies, *, category, ids=None, lengths=None,
             result=None, stage=None, close=False):
        assert not self.closed and category in EXPECTED_CATEGORIES
        counts, name, sizes = self.counts, self.name + "/" + suffix, SIZES[entry]
        assert name not in counts.names
        counts.names.add(name)
        declared = tuple(sizes if lengths is None else lengths)
        identities = tuple(ids or (self.name + "/root" + str(i) for i in range(3)))
        assert len(identities) == len(set(identities)) == len(bodies) == len(declared) == 3
        roots, reused = [], []
        for identity, raw, size, length in zip(identities, bodies, sizes, declared, strict=True):
            raw = bytes(raw)
            assert len(raw) >= size and type(length) is int and 0 <= length <= max(size + 8, len(raw))
            if identity in self.states:
                prior = self.states[identity]
                assert raw == prior and len(prior) >= max(size, length), (name, identity, "continuity")
                roots.append(prior)
                reused.append(identity)
                counts.reuses += 1
            else:
                assert identity not in counts.identities, (name, identity, "retired ID reused")
                extent = max(size, length, len(raw)) + 16
                allocation = raw + _fill(counts.seed, identity + "/tail", extent - len(raw))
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
        assert after[:2] == before[:2] and tuple(map(len, after)) == tuple(map(len, before))
        for old, new, size in zip(before, after, sizes, strict=True):
            assert new[size:] == old[size:]
        if entry == "validate":
            assert after[2][:P] == before[2][:P]
        if declared != sizes:
            assert code == (-22) & MASK and after == before and info["model_import_path"] == []
        if code == 0:
            _assert_ready(after[2][:P], before[0], before[1])
        assert info["observed_import_calls"] is info["commit_authorized"] is False
        assert info["stage_commit_authorized"] is info["actual_activation"] is False
        assert info["zero_obligations_are_completion"] is False
        for identity, raw in zip(identities, after, strict=True):
            self.states[identity] = raw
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
            dormant = len(set(releases) - set(identities))
            counts.retired_nonarguments += dormant
            counts.nonargument_lifetimes += int(dormant != 0)
            counts.live_roots -= len(self.states)
            counts.live_bytes -= sum(map(len, self.states.values()))
            self.states.clear()
            self.closed = True
        return row, after, info


def _single(counts, name, entry, request, current, *, category, target=None,
            lengths=None, result=None, stage=None):
    life = _Lifetime(counts, name)
    if target is None:
        assert entry == "prepare"
        target = _fill(counts.seed, name + "/proposal", P)
    row, after, info = life.emit("call", entry, (request, current, target), category=category,
                                lengths=lengths, result=result, stage=stage, close=True)
    return row, after, info


def _paired(counts, name, request, current, *, category, result=0, outcome=None,
            attempts=None, planned_result=None, touched=None):
    life = _Lifetime(counts, name)
    ids = tuple(name + "/" + role for role in ("envelope", "current", "bundle"))
    row, after, info = life.emit("prepare", "prepare",
        (request, current, _fill(counts.seed, name + "/bundle", B)),
        category=category, ids=ids, result=result)
    if result == 0:
        for offset, expected in ((16, outcome), (112, attempts), (24, planned_result), (200, touched)):
            if expected is not None:
                assert word(after[2], offset) == expected & MASK, (name, offset)
    yield row
    row, _, _ = life.emit("validate", "validate", life.roots(ids), category=category, ids=ids,
                          result=0 if result == 0 else -5, close=True)
    yield row


def _retained(counts, fixtures):
    for f in fixtures:
        label, category = f"lifecycle/{f['number']}", "retained-transition-lifecycle"
        life = _Lifetime(counts, label)
        q, current = envelope(f["config"]), f["ready"]
        ids = tuple(label + "/" + role for role in ("q", "current", "bundle"))
        row, _, _ = life.emit("prepare", "prepare",
            (q, current, _fill(counts.seed, label + "/bundle", B)),
            category=category, ids=ids, result=0)
        yield row
        for suffix, entry in (("validate", "validate"), ("repeat-prepare", "prepare"),
                              ("repeat-validate", "validate")):
            row, _, _ = life.emit(suffix, entry, life.roots(ids), category=category, ids=ids, result=0)
            yield row
        bad_ids = (label + "/bad-phase", ids[1], ids[2])
        row, after, _ = life.emit("phase-refusal-clears-proposal", "prepare",
            (changed(q, 64, 1 << 32), life.states[ids[1]], life.states[ids[2]]),
            category=category, ids=bad_ids, result=-22, stage="request-phase-refusal")
        assert after[2][:P] == bytes(P)
        yield row
        row, _, _ = life.emit("cleared-proposal-rejected", "validate", life.roots(bad_ids),
                              category=category, ids=bad_ids, result=-5)
        yield row
        for suffix, entry in (("restore-by-real-prepare", "prepare"), ("validate-restored", "validate")):
            row, _, _ = life.emit(suffix, entry, life.roots(ids), category=category, ids=ids, result=0)
            yield row
        row, _, _ = life.emit("shape-preserves-existing-ready", "validate", life.roots(ids),
            category=category, ids=ids, lengths=(127, C, B), result=-22)
        yield row
        row, _, _ = life.emit("validate-after-shape", "validate", life.roots(ids),
                              category=category, ids=ids, result=0, close=True)
        yield row

    for f in fixtures:
        label, category = f"freshness/{f['number']}", "retained-complete-freshness"
        life = _Lifetime(counts, label)
        q, current = envelope(f["config"]), f["ready"]
        ids = tuple(label + "/" + role for role in ("q", "current", "bundle"))
        row, _, _ = life.emit("prepare", "prepare",
            (q, current, _fill(counts.seed, label + "/bundle", B)),
            category=category, ids=ids, result=0)
        yield row
        row, _, _ = life.emit("validate", "validate", life.roots(ids), category=category, ids=ids, result=0)
        yield row
        other_q, other_c = label + "/other-q", label + "/other-current"
        row, _, _ = life.emit("stale-ignored-fd", "validate",
            (changed(q, 112, 1 << 63), life.states[ids[1]], life.states[ids[2]]),
            category=category, ids=(other_q, ids[1], ids[2]), result=-11)
        yield row
        row, _, _ = life.emit("stale-opaque-last-byte", "validate",
            (life.states[ids[0]], toggled(current, C - 1, 0x80), life.states[ids[2]]),
            category=category, ids=(ids[0], other_c, ids[2]), result=-11)
        yield row
        final_ids = (other_q, other_c, ids[2])
        for suffix, entry, close in (("new-prepare", "prepare", False), ("new-validate", "validate", True)):
            row, _, _ = life.emit(suffix, entry, life.roots(final_ids), category=category,
                                  ids=final_ids, result=0, close=close)
            yield row


def _shapes_and_current(counts, fixtures):
    f = fixtures[6]
    q, current = envelope(f["config"]), f["ready"]
    ready = _proposal(q, current)
    for entry in SIZES:
        for root_index, size in enumerate(SIZES[entry]):
            for length in (0, size - 8, size - 1, size + 1, size + 8):
                for style in ("pattern", "ready"):
                    name = f"shape/{entry}/{root_index}/{length}/{style}"
                    target = (_fill(counts.seed, name, SIZES[entry][2]) if style == "pattern"
                              else ready if entry == "prepare" else _bundle(counts.seed, name, ready))
                    declared = list(SIZES[entry])
                    declared[root_index] = length
                    row, _, _ = _single(counts, name, entry, q, current,
                        category="fully-allocated-shape", target=target, lengths=declared, result=-22)
                    yield row
    for f in fixtures:
        q, current = envelope(f["config"]), f["ready"]
        selected = model.state_model.BANKS[word(current, 280)]
        variants = (
            ("config", changed(q, 0, 0), current, -22),
            ("header", q, changed(current, 0, 0), -22),
            ("book", q, changed(current, 8192, 0), -22),
            ("state-free", q, changed(current, 312, word(current, 312) ^ 1), -5),
            ("selected-table", q, toggled(current, selected, 0x80), -5),
        )
        for label, request, context, code in variants:
            row, after, _ = _single(counts, f"current/{f['number']}/{label}", "prepare", request, context,
                                   category="current-first-refusal", result=code)
            assert after[2][:P] == bytes(P)
            yield row


def _request_scalars(counts, fixtures):
    for slot in (0, 1):
        f, category = fixtures[6 + slot], "request-scalar-policy"
        current = f["ready"]
        for phase in (1, 2, 3, 1 << 31, 1 << 32, (1 << 32) + 1, 1 << 63, MASK):
            q = envelope(f["config"], phase=phase, protection=0, length=0)
            yield _single(counts, f"scalar/phase/{slot}/{phase}", "prepare", q, current,
                          category=category, result=-22)[0]
        numbers = (9, 10, 11, 0, 8, 12, (1 << 32) + 9, (1 << 32) + 10, (1 << 32) + 11,
                   (1 << 63) + 9, (1 << 63) + 10, (1 << 63) + 11, MASK, 1 << 32)
        for number in numbers:
            q = envelope(f["config"], number=number, length=0)
            code = 0 if number & 0xFFFFFFFF in (9, 10, 11) else -38
            yield _single(counts, f"scalar/number/{slot}/{number}", "prepare", q, current,
                          category=category, result=code)[0]
        policies = tuple(dict(protection=p) for p in (0, 1, 2, 7, 1 << 63)) + (
            dict(flags=0), dict(flags=35), dict(flags=(1 << 32) | 34),
            dict(number=10, protection=4), dict(number=10, protection=MASK))
        for index, values in enumerate(policies):
            q = envelope(f["config"], address=1, length=0, offset=1, **values)
            yield _single(counts, f"scalar/policy/{slot}/{index}", "prepare", q, current,
                          category=category, result=-95)[0]
        boundaries = (
            dict(address=1 << 32), dict(address=1 << 63), dict(address=MASK),
            dict(offset=1), dict(offset=PAGE), dict(offset=1 << 63),
            dict(length=MASK), dict(length=1 << 32),
            dict(number=10, address=VA, length=MASK),
            dict(number=11, address=VA, length=MASK),
            dict(fd=1 << 63), dict(fd=(1 << 32) + 3),
        )
        for index, values in enumerate(boundaries):
            q = envelope(f["config"], **values)
            yield _single(counts, f"scalar/full64/{slot}/{index}", "prepare", q, current,
                          category=category, result=0)[0]


def _capacity_and_allocations(counts, fixtures):
    for f in fixtures:
        current = f["ready"]
        free = word(current, 312)
        for length in (0, 1, PAGE - 1, PAGE, PAGE + 1, WINDOW, WINDOW + 1):
            q = envelope(f["config"], length=length)
            pages = (length + PAGE - 1) // PAGE
            stage = 0 < length <= WINDOW and pages <= free
            planned = VA if stage else -22 if length == 0 else -12
            yield from _paired(counts, f"capacity/{f['number']}/{length}", q, current,
                category="capacity-and-rounded-length", outcome=2 if stage else 1,
                attempts=pages if stage else 0, planned_result=planned, touched=pages if stage else 0)
    for slot in (0, 1):
        for length in range(1, 65):
            f = fixtures[6 + 2 * (length % 3) + slot]
            current = _current(f, generation=7 + slot)
            q = envelope(f["config"], length=length * PAGE)
            yield from _paired(counts, f"alloc-chain/{slot}/{length}", q, current,
                category="all-allocation-prefix-lengths", outcome=2, attempts=length,
                planned_result=VA, touched=length)
    layouts = ((), (0,), (63,), (0, 2, 4, 6), tuple(range(0, 64, 2)),
               tuple(range(32)), (0, 1, 4, 31, 32, 63), tuple(range(64)))
    for slot in (0, 1):
        f = fixtures[6 + slot]
        for index, positions in enumerate(layouts):
            current = _current(f, positions, generation=7 + slot)
            for pages in (1, 2, 7, 64):
                q = envelope(f["config"], length=pages * PAGE)
                yield from _paired(counts, f"first-fit/{slot}/{index}/{pages}", q, current,
                                   category="first-fit-layouts")


def _release_and_protection(counts, fixtures):
    layouts = ((), (0,), (63,), (0, 2, 4, 6), tuple(range(0, 64, 2)),
               tuple(range(32)), (0, 1, 4, 31, 32, 63), tuple(range(64)))
    ranges = ((0, 1), (63, 1), (0, 64), (1, 31), (30, 34))
    for slot in (0, 1):
        f = fixtures[6 + slot]
        for index, positions in enumerate(layouts):
            current = _current(f, positions, generation=7 + slot)
            for first, count in ranges:
                releases = len(set(positions).intersection(range(first, first + count)))
                q = envelope(f["config"], number=11, address=VA + first * PAGE, length=count * PAGE)
                yield from _paired(counts, f"holes/{slot}/{index}/{first}/{count}", q, current,
                    category="release-holes-and-ranges", outcome=3 if releases else 1,
                    attempts=releases, planned_result=0, touched=releases)
        for count in range(1, 65):
            f = fixtures[6 + 2 * (count % 3) + slot]
            positions = tuple((index * 17) % 64 for index in range(count))
            current = _current(f, positions, generation=7 + slot)
            q = envelope(f["config"], number=11, address=VA, length=WINDOW)
            yield from _paired(counts, f"release-chain/{slot}/{count}", q, current,
                category="all-release-prefix-lengths", outcome=3, attempts=count,
                planned_result=0, touched=count)

    for slot in (0, 1):
        f = fixtures[6 + slot]
        for old_permission in (0, 1, 3):
            for ad in (0, 32, 64, 96):
                current = _current(f, range(64), generation=7 + slot,
                                   permission=old_permission, accessed_dirty=ad)
                for new_protection in range(4):
                    for first, count in ((0, 1), (31, 3), (0, 64)):
                        q = envelope(f["config"], number=10, address=VA + first * PAGE,
                                     length=count * PAGE, protection=new_protection)
                        label = f"protect/{slot}/{old_permission}/{ad}/{new_protection}/{first}/{count}"
                        yield from _paired(counts, label, q, current,
                            category="protection-and-pte-permissions", outcome=3,
                            attempts=0, planned_result=0, touched=count)
        for index, positions in enumerate(((0,), (0, 1), (0, 1, 3), tuple(range(63)), (63,))):
            current = _current(f, positions, generation=7 + slot)
            first = 63 if positions == (63,) else 0
            for protection in range(4):
                for requested in (1, 2, 64):
                    q = envelope(f["config"], number=10, address=VA + first * PAGE,
                                 length=requested * PAGE, protection=protection)
                    owned = set(positions)
                    count = 0
                    while first + count < 64 and count < requested and first + count in owned:
                        count += 1
                    assert count > 0
                    planned = 0 if count == requested else -12
                    yield from _paired(counts, f"partial/{slot}/{index}/{protection}/{requested}", q, current,
                        category="partial-enomem-protection", outcome=3, attempts=0,
                        planned_result=planned, touched=count)


def _generations(counts, fixtures):
    for slot in (0, 1):
        f = fixtures[6 + slot]
        for generation in (1, 2, 7, (1 << 32) + 3, 1 << 63, MASK - 1, MASK):
            current = _current(f, () if generation == 1 else (0, 1), generation=generation)
            variants = (
                ("map", dict(), True),
                ("empty-protect", dict(number=10, length=0), False),
                ("protect-prefix", dict(number=10, address=VA, length=2 * PAGE), True),
                ("empty-unmap", dict(number=11, address=VA + 32 * PAGE, length=2 * PAGE), False),
                ("owned-unmap", dict(number=11, address=VA, length=2 * PAGE), True),
                ("zero-map", dict(length=0), False),
            )
            for name, values, nonempty_at_max in variants:
                q = envelope(f["config"], **values)
                code = -75 if generation == MASK and nonempty_at_max else 0
                yield from _paired(counts, f"generation/{slot}/{generation}/{name}", q, current,
                                   category="generation-and-full-u64", result=code)


def _validation_mutations(counts, fixtures):
    snapshot_offsets = tuple(index * 2039 for index in range(56)) + (
        127, 255, 383, 4095, 8735, 40959, C - 2, C - 1)
    assert len(snapshot_offsets) == len(set(snapshot_offsets)) == 64
    private_offsets = (0, 7, 255, 256, 383, 384, 447, 448, 479, 480, 735, 736, 751,
                       4096, 8735, 9072, 9087, 9088, 9151, 9280, 9311, 9312,
                       9823, 12288, 16927, 20480, 24575, 24576, 29791, C - 1)
    assert len(private_offsets) == len(set(private_offsets)) == 30
    inner_offsets = (tuple(offset + byte for offset in range(0, 128, 8) for byte in (0, 7))
                     + tuple(model.request_model.REQUEST_AT + offset + byte
                             for offset in range(0, 64, 8) for byte in (0, 7))
                     + tuple(model.request_model.REPLY_AT + offset + byte
                             for offset in range(0, 32, 8) for byte in (0, 7))
                     + tuple(model.request_model.OWNER_AT + offset
                             for offset in (0, 7, 16, 23, 64, 4095, 4096, 4639)))
    assert len(inner_offsets) == len(set(inner_offsets)) == 64
    for slot in (0, 1):
        f = fixtures[8 + slot]
        current = _current(f, generation=7 + slot)
        q = envelope(f["config"])
        ready = _proposal(q, current)

        def mutation(category, label, offset, *, base=ready, request=q, old=current, result=-5):
            target = _bundle(counts.seed, label, toggled(base, offset, 0x80))
            return _single(counts, label, "validate", request, old,
                           category=category, target=target, result=result)[0]

        for offset in range(256):
            yield mutation("validate-every-outer-header-byte", f"header/{slot}/{offset}", offset)
        for offset in range(128):
            yield mutation("validate-complete-snapshot-freshness", f"snapshot/q/{slot}/{offset}",
                           384 + offset, result=-11)
        for offset in snapshot_offsets:
            yield mutation("validate-complete-snapshot-freshness", f"snapshot/current/{slot}/{offset}",
                           512 + offset, result=-11)
        for offset in range(128):
            yield mutation("validate-every-count-record-byte", f"counts/{slot}/{offset}",
                           model.COUNTS_AT + offset)
        for index in range(1, 64):
            for edge in (0, model.ROW_STRIDE - 1):
                yield mutation("validate-unused-rows-and-padding", f"unused/{slot}/{index}/{edge}",
                               model.ROWS_AT + index * model.ROW_STRIDE + edge)
        for offset in (0, 1, 7, 8, 1407, 1408, 2808, 2815):
            yield mutation("validate-unused-rows-and-padding", f"padding/{slot}/{offset}",
                           model.PADDING_AT + offset)
        opposite = model.state_model.BANKS[1 - word(current, 280)]
        for index in range(512):
            yield mutation("validate-all512-shadow-words", f"private-table/{slot}/{index}",
                           model.CONTEXT_AT + opposite + index * 8)
        for offset in private_offsets:
            yield mutation("validate-all512-shadow-words", f"private-other/{slot}/{offset}",
                           model.CONTEXT_AT + offset)
        for offset in inner_offsets:
            yield mutation("validate-inner-request-and-owner", f"inner/{slot}/{offset}",
                           model.INNER_AT + offset)

        q64 = envelope(f["config"], length=WINDOW)
        full = _proposal(q64, current)
        before_metadata = full[model.INITIAL_METADATA_AT:model.INITIAL_METADATA_AT + PAGE]
        for index in range(64):
            start = model.ROWS_AT + index * model.ROW_STRIDE
            record = full[start:start + model.ROW_STRIDE]
            arena = word(record, 48)
            begin = word(before_metadata, 24 + 8 * arena)
            page_index = (word(record, 40) - word(before_metadata, begin + 16)) // PAGE
            changed_byte = begin + 64 + page_index // 8
            for field, metadata_offset in (("magic", 0), ("free", begin + 32),
                                           ("bitmap", changed_byte), ("tail", PAGE - 1)):
                yield mutation("validate-all64-metadata-rows", f"metadata/{slot}/{index}/{field}",
                               start + 128 + metadata_offset, base=full, request=q64)
            before_metadata = record[128:4224]
        for index in (0, 63):
            for field in range(16):
                for byte in (0, 7):
                    yield mutation("validate-step-header-and-obligation",
                                   f"step-fields/{slot}/{index}/{field}/{byte}",
                                   model.ROWS_AT + index * model.ROW_STRIDE + field * 8 + byte,
                                   base=full, request=q64)


def _late_refusals_and_precedence(counts, fixtures):
    for slot in (0, 1):
        f, current = fixtures[6 + slot], fixtures[6 + slot]["ready"]
        q = envelope(f["config"])
        selected = model.state_model.BANKS[word(current, 280)]
        exhausted = _current(f, (0, 1), generation=MASK)
        variants = (
            ("header", q, changed(current, 0, 0), -22),
            ("book", q, changed(current, 8192, 0), -22),
            ("state", q, changed(current, 312, word(current, 312) ^ 1), -5),
            ("table", q, toggled(current, selected, 0x80), -5),
            ("phase", changed(q, 64, 1 << 63), current, -22),
            ("policy", envelope(f["config"], protection=1), current, -95),
            ("number", envelope(f["config"], number=12), current, -38),
            ("exhaustion", q, exhausted, -75),
        )
        for name, request, old, code in variants:
            label = f"late-refusal/{slot}/{name}"
            target = _forged(counts.seed, label, request, old)
            row, after, info = _single(counts, label, "validate", request, old,
                category="validate-late-private-refusal", target=target, result=code)
            assert after[2][:P] == target[:P] and word(after[2], P) == 0
            assert info["private_work_recomputed"]
            if name == "exhaustion":
                # Original request wrote snapshots/book/reply before MAX refusal.
                assert after[2][P + 384:P + 512] == request
                assert after[2][P + 512:P + 123392] == old
                assert any(after[2][P + 256:P + model.CONTEXT_AT])
            else:
                assert after[2][P:B] == bytes(P)
            yield row

        category = "first-refusal-combinations"
        prepares = (
            ("current-before-phase", changed(q, 64, 1), changed(current, 0, 0), -22),
            ("state-before-policy", envelope(f["config"], protection=0),
             changed(current, 312, word(current, 312) ^ 1), -5),
            ("number-before-length", envelope(f["config"], number=12, length=MASK), current, -38),
            ("policy-before-map", envelope(f["config"], protection=0, offset=1, length=0), current, -95),
            ("empty-before-max", envelope(f["config"], length=0), exhausted, 0),
        )
        for name, request, old, code in prepares:
            yield _single(counts, f"precedence/{slot}/{name}", "prepare", request, old,
                          category=category, result=code)[0]
        ready = _proposal(q, current)
        stale = toggled(ready, 384 + 112, 0x80)
        invalid_magic = changed(stale, 0, 0)
        invalid_scope = changed(stale, 144, 1)
        changed_current = toggled(current, C - 1, 0x80)
        bad_phase = changed(q, 64, 1)
        validates = (
            ("magic-before-freshness", q, current, _bundle(counts.seed, "p0", invalid_magic), -5),
            ("scope-before-freshness", q, current, _bundle(counts.seed, "p1", invalid_scope), -5),
            ("fresh-q-before-current", q, changed(current, 0, 0), _bundle(counts.seed, "p2", stale), -11),
            ("fresh-current-before-phase", bad_phase, changed_current,
             _bundle(counts.seed, "p3", _replace(ready, 384, bad_phase)), -11),
            ("matching-late-phase", bad_phase, current,
             _forged(counts.seed, "p4", bad_phase, current), -22),
        )
        for name, request, old, target, code in validates:
            yield _single(counts, f"precedence/{slot}/{name}", "validate", request, old,
                          category=category, target=target, result=code)[0]


def _opaque_patterns_and_seeded(counts, fixtures):
    for f in fixtures:
        q = envelope(f["config"])
        for offset in (480, 9151, 29900, C - 1):
            current = toggled(f["ready"], offset, 0x80)
            yield from _paired(counts, f"opaque/{f['number']}/{offset}", q, current,
                               category="opaque-input-preservation")
    for number in range(32):
        label, category = f"seeded/{number}", "seeded-retained-sequences"
        f = fixtures[6 + number % 2]
        digest = hashlib.sha256(counts.seed + number.to_bytes(8, "little")).digest()
        positions = tuple(index for index in range(64) if digest[index % 32] & (1 << (index % 8)))
        generation = (1, 2, (1 << 32) + 3, 1 << 63)[number % 4]
        if generation == 1:
            positions = ()
        current = _current(f, positions, generation=generation,
                           permission=(0, 1, 3)[number % 3], accessed_dirty=(0, 32, 64, 96)[number % 4])
        which = number % 3
        q = (envelope(f["config"], length=(1 + digest[0] % 8) * PAGE) if which == 0
             else envelope(f["config"], number=10, address=VA + (digest[1] % 64) * PAGE,
                           length=(1 + digest[2] % 8) * PAGE, protection=digest[3] % 4) if which == 1
             else envelope(f["config"], number=11, address=VA, length=WINDOW))
        life = _Lifetime(counts, label)
        ids = tuple(label + "/" + role for role in ("q", "current", "bundle"))
        row, _, _ = life.emit("prepare", "prepare",
            (q, current, _fill(counts.seed, label + "/bundle", B)),
            category=category, ids=ids, result=0)
        yield row
        for suffix, entry in (("validate", "validate"), ("prepare-again", "prepare"),
                              ("validate-again", "validate")):
            row, _, _ = life.emit(suffix, entry, life.roots(ids), category=category, ids=ids, result=0)
            yield row
        row, _, _ = life.emit("backed-shape-refusal", "validate", life.roots(ids),
            category=category, ids=ids, lengths=(128, C - 1, B), result=-22)
        yield row
        row, _, _ = life.emit("validate-after-refusal", "validate", life.roots(ids),
                              category=category, ids=ids, result=0, close=True)
        yield row
    for slot in (0, 1):
        f = fixtures[6 + slot]
        q, current = envelope(f["config"]), f["ready"]
        ready = _proposal(q, current)
        for style in ("zero", "ff", "ramp", "seeded"):
            fill = (bytes(P) if style == "zero" else b"\xff" * P if style == "ff"
                    else bytes(range(256)) * (P // 256) if style == "ramp"
                    else _fill(counts.seed, f"pattern/{slot}", P))
            for entry in SIZES:
                target = fill if entry == "prepare" else ready + fill
                yield _single(counts, f"pattern/{slot}/{style}/{entry}", entry, q, current,
                    category="output-patterns-and-tails", target=target, result=0)[0]


class CaseStream:
    """Repeated iteration reconstructs at most one live lifetime, never all roots."""
    def __init__(self, seed):
        self.seed = bytes(seed)
        if len(self.seed) != 32:
            raise ValueError("the complete retained seed is exactly 32 bytes")

    def __len__(self):
        return EXPECTED_CALLS

    def __iter__(self):
        counts = _Counts(self.seed)
        fixtures = request_cases._fixtures(self.seed)
        assert len(fixtures) == 16
        yield from _retained(counts, fixtures)
        yield from _shapes_and_current(counts, fixtures)
        yield from _request_scalars(counts, fixtures)
        yield from _capacity_and_allocations(counts, fixtures)
        yield from _release_and_protection(counts, fixtures)
        yield from _generations(counts, fixtures)
        yield from _validation_mutations(counts, fixtures)
        yield from _late_refusals_and_precedence(counts, fixtures)
        yield from _opaque_patterns_and_seeded(counts, fixtures)
        counts.finish()


def campaign(seed=DEFAULT_SEED):
    """Return a repeatable source design; calling this does not iterate the rows."""
    rows = CaseStream(seed)
    design = dict(
        schema="heptakernel.default-task-domain-vm-transition-designed-cases.v1",
        status=EXPECTED_STATUS, row_protocol=PROTOCOL, seed_hex=rows.seed.hex(),
        planned_subject_entries=EXPECTED_CALLS, planned_by_entry=EXPECTED_ENTRIES.copy(),
        planned_categories=EXPECTED_CATEGORIES.copy(), planned_return_counts=EXPECTED_RETURNS.copy(),
        planned_root_arguments=EXPECTED_ARGUMENTS,
        planned_root_reuses=EXPECTED_REUSES, planned_distinct_allocations=EXPECTED_ALLOCATIONS,
        planned_lifetimes=EXPECTED_LIFETIMES, planned_max_live_roots=EXPECTED_MAX_LIVE_ROOTS,
        planned_max_live_payload_bytes=EXPECTED_MAX_LIVE_PAYLOAD_BYTES,
        planned_max_live_guard_bytes=2 * 64 * EXPECTED_MAX_LIVE_ROOTS,
        planned_retired_nonargument_roots=EXPECTED_RETIRED_NONARGUMENT_ROOTS,
        planned_lifetimes_with_nonargument_retirement=EXPECTED_LIFETIMES_WITH_NONARGUMENT_RETIREMENT,
        fixture_contexts_bounded_to=16, retained_case_rows=False,
        all_declared_lengths_genuinely_backed=True, complete_prior_bytes_required=True,
        retired_ids_never_reused=True, new_ids_may_reuse_only_retired_addresses=True,
        release_after_requires_complete_dormant_readback=True,
        lifetime_release_is_hia_resource_reclamation=False,
        full64_row_metadata_chain=True, full512_shadow_words=True,
        model_import_counts_are_observed=False, pending_zero_is_completion=False,
        proposal_is_publication_authority=False, stage_is_commit_authorization=False,
        actual_native_subject_entries=0, actual_compiler_executions=0, actual_guest_executions=0,
        actual_physical_accesses=0, actual_zeroing_operations=0,
        source_control_compilations=0, deliberate_fault_executions=0,
        protected_memory_probes=0, invalid_pointer_probes=0,
        modified_machine_code_executions=0, full_linux_acceptance="HOLD")
    return rows, design

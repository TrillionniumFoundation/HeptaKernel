# SPDX-License-Identifier: GPL-2.0-only
"""Literal cases for the separately prepared ppoll production router.

Only fixture bytes are constructed. This module does not compile, load, execute
or emulate HIA. It preserves the 85 existing poll production fixtures and adds
a separately counted ppoll matrix and one poll-only-router control.
"""
from __future__ import annotations
import copy
import x86_vfs_poll_zero_v1_dispatch_cases as predecessor

U64 = (1 << 64) - 1
ENTRY = "native_linux_vfs_dispatch"
ARENA_SIZES = (4192, 33264, 33272, 33288)
PREDECESSOR_CASE_COUNT = 85
MATRIX_RECIPE_COUNT = 30
MATRIX_CASE_COUNT = 120
OUTER_SHAPE_COUNT = 6
CANDIDATE_CASE_COUNT = 211
BASELINE_CONTROL_COUNT = 1
PREDECESSOR_CASES_GIT_BLOB = "b2220fda5f0434cc0d444c54c5433d86861d8243"
BASELINE_ROUTER_GIT_BLOB = "0995ecdad841107b4f1ab7f003ea6b360c37a9ac"
CANDIDATE_ROUTER_GIT_BLOB = "8454196873c5ff8081a6eb5e80eb54250e58f681"
CANDIDATE_BUILDER_GIT_BLOB = "f734049295ac5c9009c27df86f09e6935e243fe8"
QUALIFIED_STANDALONE_LEAF_GIT_BLOB = "f342712a6d1b67f8285f48bbf17809b6d6ff59da"
EIO = 18446744073709551611
ENOSYS = 18446744073709551578
EFAULT = 18446744073709551602
EINVAL = 18446744073709551594

# Each recipe is (label, complete lengths, state template, exact input patches,
# complete unsigned64 return in decimal, exact output patches).
# Every supported outer arena size is exercised for every matrix recipe.
PPOLL_MATRIX = (
    ("ppoll-empty-uint32-count-null-mask-ignores-size", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "0000000001000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "ffffffffffffffff"), (1, 128, "00000000000000000000000000000000")), "0", ((0, 4, "00000000"),)),
    ("ppoll-single-last-pollfd", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 4088, "00000000ffff5aa5"), (1, 128, "00000000000000000000000000000000")), "1", ((0, 4, "00000000"), (1, 4094, "4501"))),
    ("ppoll-six-independent-records", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "0000600000000000"), (0, 32, "0600000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 0, "ffffffffffff5aa50800000000005aa500000000ffff5aa50000000002005aa502000000ffff5aa50000000004005aa5"), (1, 128, "00000000000000000000000000000000")), "4", ((0, 4, "00000000"), (1, 6, "0000"), (1, 14, "2000"), (1, 22, "4501"), (1, 30, "0000"), (1, 38, "2000"), (1, 46, "0400"))),
    ("ppoll-last-complete-timespec", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "0000600000000000"), (0, 32, "0100000000000000"), (0, 40, "f00f600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 0, "00000000ffff5aa5"), (1, 4080, "00000000000000000000000000000000")), "1", ((0, 4, "00000000"), (1, 6, "4501"))),
    ("ppoll-count-low32-one", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000001000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 4088, "00000000ffff5aa5"), (1, 128, "00000000000000000000000000000000")), "1", ((0, 4, "00000000"), (1, 4094, "4501"))),
    ("ppoll-null-mask-ignores-zero-size", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0000000000000000"), (1, 4088, "00000000ffff5aa5"), (1, 128, "00000000000000000000000000000000")), "1", ((0, 4, "00000000"), (1, 4094, "4501"))),
    ("ppoll-null-mask-ignores-allbits-size", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "ffffffffffffffff"), (1, 4088, "00000000ffff5aa5"), (1, 128, "00000000000000000000000000000000")), "1", ((0, 4, "00000000"), (1, 4094, "4501"))),
    ("ppoll-null-timeout-domain-refusal", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "0000000000000000"), (0, 64, "ffffffffffffffff"), (0, 48, "0800000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("ppoll-timeout-below-user-before-empty-and-mask", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "0000000000000000"), (0, 40, "ffff5f0000000000"), (0, 64, "ffffffffffffffff"), (0, 48, "0800000000000000")), "18446744073709551602", ((0, 4, "00000000"),)),
    ("ppoll-timeout-at-user-end", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "0010600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000")), "18446744073709551602", ((0, 4, "00000000"),)),
    ("ppoll-timeout-only-fifteen-bytes-left", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "f10f600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000")), "18446744073709551602", ((0, 4, "00000000"),)),
    ("ppoll-negative-seconds-before-empty-and-mask", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "0000000000000000"), (0, 40, "8000600000000000"), (0, 64, "ffffffffffffffff"), (0, 48, "0800000000000000"), (1, 128, "ffffffffffffffff0000000000000000")), "18446744073709551594", ((0, 4, "00000000"),)),
    ("ppoll-negative-nanoseconds", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 128, "0000000000000000ffffffffffffffff")), "18446744073709551594", ((0, 4, "00000000"),)),
    ("ppoll-nanoseconds-one-billion", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 128, "000000000000000000ca9a3b00000000")), "18446744073709551594", ((0, 4, "00000000"),)),
    ("ppoll-positive-seconds-domain-refusal", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 128, "01000000000000000000000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("ppoll-positive-nanoseconds-domain-refusal", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 128, "00000000000000000100000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("ppoll-nonnull-inrange-mask-domain-refusal", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "0000000000000000"), (0, 40, "8000600000000000"), (0, 64, "0001600000000000"), (0, 48, "0800000000000000"), (1, 128, "00000000000000000000000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("ppoll-nonnull-poison-mask-domain-refusal", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "0000000000000000"), (0, 40, "8000600000000000"), (0, 64, "ffffffffffffffff"), (0, 48, "0800000000000000"), (1, 128, "00000000000000000000000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("ppoll-capacity-before-fd-pointer", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "0102000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 128, "00000000000000000000000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("ppoll-fd-pointer-below-user", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffff5f0000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 128, "00000000000000000000000000000000")), "18446744073709551602", ((0, 4, "00000000"),)),
    ("ppoll-fd-pointer-at-user-end", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "0010600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 128, "00000000000000000000000000000000")), "18446744073709551602", ((0, 4, "00000000"),)),
    ("ppoll-fd-record-only-seven-bytes-left", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "f90f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 128, "00000000000000000000000000000000")), "18446744073709551602", ((0, 4, "00000000"),)),
    ("ppoll-owner-before-user-publication", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 4088, "00000000ffff5aa5"), (1, 128, "00000000000000000000000000000000"), (2, 24, "0100000000000000")), "18446744073709551611", ((0, 4, "00000000"),)),
    ("ppoll-owner-before-negative-fd", (224, "arena_size", 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 4088, "ffffffffffff5aa5"), (1, 128, "00000000000000000000000000000000")), "18446744073709551611", ((0, 4, "00000000"),)),
    ("ppoll-live-descriptor-zero-events", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 4088, "0000000000005aa5"), (1, 128, "00000000000000000000000000000000")), "0", ((0, 4, "00000000"), (1, 4094, "0000"))),
    ("ppoll-negative-fd-clears-revents", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 4088, "ffffffffffff5aa5"), (1, 128, "00000000000000000000000000000000")), "0", ((0, 4, "00000000"), (1, 4094, "0000"))),
    ("ppoll-closed-fd-zero-events", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 4088, "0100000000005aa5"), (1, 128, "00000000000000000000000000000000")), "1", ((0, 4, "00000000"), (1, 4094, "2000"))),
    ("ppoll-out-of-table-fd-zero-events", (224, "arena_size", 9024), "live_fd0", ((0, 0, "0f010000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "8000600000000000"), (0, 64, "0000000000000000"), (0, 48, "0800000000000000"), (1, 4088, "0800000000005aa5"), (1, 128, "00000000000000000000000000000000")), "1", ((0, 4, "00000000"), (1, 4094, "2000"))),
    ("ppoll-neighbor-number-270", (224, "arena_size", 9024), "poison", ((0, 0, "0e010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "ffffffffffffffff"), (0, 64, "ffffffffffffffff"), (0, 48, "0800000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("ppoll-neighbor-number-272", (224, "arena_size", 9024), "poison", ((0, 0, "10010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "ffffffffffffffff"), (0, 64, "ffffffffffffffff"), (0, 48, "0800000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
)

OUTER_SHAPE_ROWS = (
    ("ppoll-outer-malformed-0", (128, 4192, 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "ffffffffffffffff"), (0, 64, "ffffffffffffffff"), (0, 48, "ffffffffffffffff")), "18446744073709551611", ()),
    ("ppoll-outer-malformed-1", (223, 4192, 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "ffffffffffffffff"), (0, 64, "ffffffffffffffff"), (0, 48, "ffffffffffffffff")), "18446744073709551611", ()),
    ("ppoll-outer-malformed-2", (224, 4096, 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "ffffffffffffffff"), (0, 64, "ffffffffffffffff"), (0, 48, "ffffffffffffffff")), "18446744073709551611", ()),
    ("ppoll-outer-malformed-3", (224, 4193, 9024), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "ffffffffffffffff"), (0, 64, "ffffffffffffffff"), (0, 48, "ffffffffffffffff")), "18446744073709551611", ()),
    ("ppoll-outer-malformed-4", (224, 4192, 8992), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "ffffffffffffffff"), (0, 64, "ffffffffffffffff"), (0, 48, "ffffffffffffffff")), "18446744073709551611", ()),
    ("ppoll-outer-malformed-5", (224, 4192, 9023), "poison", ((0, 0, "0f010000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "ffffffffffffffff"), (0, 64, "ffffffffffffffff"), (0, 48, "ffffffffffffffff")), "18446744073709551611", ()),
)

def _need(condition, message):
    if condition is not True:
        raise ValueError(message)


def _word(value):
    _need(type(value) is int and 0 <= value <= U64, "exact unsigned64 required")
    return value


def _bytes(text):
    _need(type(text) is str, "literal lowercase owner hex required")
    raw = bytes.fromhex(text)
    _need(raw.hex() == text, "noncanonical literal hex")
    return raw


def _patch(roots, changes):
    for change in changes:
        _need(type(change) is tuple and len(change) == 3, "literal three-field patch required")
        role, offset, text = change
        _need(type(role) is int and role in (0, 1, 2), "one of three roots required")
        _word(offset)
        raw = _bytes(text)
        _need(offset <= len(roots[role]) and len(raw) <= len(roots[role]) - offset,
              "literal patch outside its complete owner")
        roots[role][offset:offset + len(raw)] = raw


def _row(recipe, identifier, category, arena_size=None):
    _need(type(recipe) is tuple and len(recipe) == 6, "literal recipe shape")
    label, declared_lengths, template, before_patches, decimal_return, after_patches = recipe
    _need(type(label) is str and type(category) is str, "literal fixture label/category")
    _word(identifier)
    lengths = [arena_size if item == "arena_size" else item for item in declared_lengths]
    allowed = ({128, 223, 224}, {4096, 4192, 4193, 33264, 33272, 33288}, {8992, 9023, 9024})
    _need(len(lengths) == 3 and all(type(n) is int and n in domain
          for n, domain in zip(lengths, allowed)), "fixed complete-owner geometry")
    roots = [bytearray(b"\xD3" * lengths[0]), bytearray(b"\xA7" * lengths[1]),
             bytearray(b"\xF3" * lengths[2])]
    if template == "live_fd0":
        _need(lengths[2] == 9024, "live owner requires 8992 core bytes and 32 pin bytes")
        roots[2][:8992] = bytes(8992)
        _patch(roots, predecessor.LIVE_STATE_PATCHES)
    else:
        _need(template == "poison", "unknown literal state template")
    _patch(roots, before_patches)
    expected = [bytearray(owner) for owner in roots]
    _patch(expected, after_patches)
    _need(type(decimal_return) is str and decimal_return.isascii(), "literal decimal return")
    result = int(decimal_return, 10)
    _need(str(result) == decimal_return, "canonical unsigned decimal required")
    _word(result)
    return {"id": identifier, "label": label + "-arena-" + str(lengths[1]),
            "entry": ENTRY, "category": category, "lengths": lengths,
            "roots_hex": [owner.hex() for owner in roots],
            "expected_return_u64": result,
            "expected_roots_after_hex": [owner.hex() for owner in expected]}


def _predecessor_cases():
    _need(predecessor.ENTRY == ENTRY and predecessor.ARENA_SIZES == ARENA_SIZES and
          predecessor.CASE_COUNT == PREDECESSOR_CASE_COUNT and
          predecessor.CANDIDATE_DISPATCHER_GIT_BLOB == BASELINE_ROUTER_GIT_BLOB,
          "fixed predecessor source contract differs")
    rows = predecessor.cases()
    _need(len(rows) == PREDECESSOR_CASE_COUNT and
          [row["id"] for row in rows] == list(range(PREDECESSOR_CASE_COUNT)),
          "complete predecessor fixture inventory differs")
    return copy.deepcopy(rows)


def cases():
    """211 fresh literal candidate fixtures; no target/model result supplies expectations."""
    rows = _predecessor_cases()
    _need(len(PPOLL_MATRIX) == MATRIX_RECIPE_COUNT and
          len(OUTER_SHAPE_ROWS) == OUTER_SHAPE_COUNT, "fixed new recipe inventory")
    for recipe in PPOLL_MATRIX:
        category = ("ppoll-number-boundary" if recipe[0].startswith("ppoll-neighbor-number-")
                    else "ppoll-route")
        for arena_size in ARENA_SIZES:
            rows.append(_row(recipe, len(rows), category, arena_size))
    for recipe in OUTER_SHAPE_ROWS:
        rows.append(_row(recipe, len(rows), "ppoll-outer-shape"))
    _need(len(rows) == CANDIDATE_CASE_COUNT and
          len({row["label"] for row in rows}) == CANDIDATE_CASE_COUNT and
          [row["id"] for row in rows] == list(range(CANDIDATE_CASE_COUNT)),
          "fixed 211 candidate fixture identity inventory")
    return rows


def baseline_control_case():
    """One nr271 positive witness sent separately to the unchanged poll-only router."""
    label, lengths, template, before, ignored_return, ignored_after = PPOLL_MATRIX[1]
    recipe = ("poll-only-dispatcher-suppressed-ppoll-control", lengths, template, before,
              str(ENOSYS), ((0, 4, "00000000"),))
    return _row(recipe, CANDIDATE_CASE_COUNT, "poll-only-router-control", ARENA_SIZES[0])


def plan(*, include_baseline_control=True):
    _need(type(include_baseline_control) is bool, "exact baseline-control flag")
    for row in cases():
        yield {"group": "candidate", "variant": "candidate", "case": row}
    if include_baseline_control:
        yield {"group": "poll-only-router-control", "variant": "poll-only-baseline",
               "case": baseline_control_case()}

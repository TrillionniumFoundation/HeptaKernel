# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-owner fixtures for the real poll0 dispatcher.

Prepared as SOURCE ONLY: the author did not import or execute this module.
The 85 correct-candidate recipes are copied as literal byte patches from
dispatcher-integration-source-plan-r1.json, Git blob
0c5d75002c9c2e0acb3bfc37eef03ec1d8738e03, 54,112 bytes, SHA256
bae89a301d3a631db4cf93a2c9579c64f6e861a293e9abb448e7f55f8ef25313.

cases() returns 57 ordinary regression/admission fixtures and 28 real nr7
fixtures. original_control_case() returns one separately counted fixture
for the immutable original router, whose nr7 result is ENOSYS. It is not
part of cases(). These are expected data, not native observations.

Expected return values and complete after owners come only from the literal
patches below. No leaf catalog/model, HIA interpreter, compiler, library,
subprocess, original-C oracle or guest is imported or called. The helper
only expands bytes, validates patch bounds and packages complete owners.
The observing caller must create distinct physical allocations and capture
complete canaries independently; this module contains no native transport.

The real dispatcher has three mutable views:224 request, one of the four
arena sizes,9024 state; its result is full unsigned64. Its normalization
writes request bytes4..7 after outer-shape admission. A leaf result does
not qualify default104, frame staging or a guest image.

The FIONREAD past-EOF fixture preserves the existing provider's four-byte
signed difference representation. Poll readiness is specified separately.
"""

from __future__ import annotations

ENTRY = "native_linux_vfs_dispatch"
U64 = 18446744073709551615
CASE_COUNT = 85
NONPOLL_COUNT = 57
POLL_COUNT = 28
ORIGINAL_CONTROL_COUNT = 1
SOURCE_PLAN_GIT_BLOB = "0c5d75002c9c2e0acb3bfc37eef03ec1d8738e03"
SOURCE_PLAN_SHA256 = "bae89a301d3a631db4cf93a2c9579c64f6e861a293e9abb448e7f55f8ef25313"
CANDIDATE_DISPATCHER_GIT_BLOB = "0995ecdad841107b4f1ab7f003ea6b360c37a9ac"
ORIGINAL_DISPATCHER_GIT_BLOB = "f353cd7c91e2a376de177b3787416d5c3fcfa7d2"

# Each recipe is (label, root_sizes, state_template, before_patches,
# expected_return_decimal, expected_after_patches). All patches are
# (root_index, absolute_owner_offset, literal_lowercase_hex).
ARENA_SIZES = (4192, 33264, 33272, 33288)
LIVE_STATE_PATCHES = ((2, 0, "0900000000000000"), (2, 8, "0100000000000000"), (2, 16, "0100000000000000"), (2, 256, "0900000000000000"), (2, 384, "1100000000000000"), (2, 392, "0100000000000000"), (2, 408, "0100000000000000"), (2, 424, "0100000000000000"), (2, 768, "1300000000000000"), (2, 776, "1000000000000000"))

NONPOLL_MATRIX = (
    ("unknown-positive-low32", (224, "arena_size", 9024), "poison", ((0, 0, "e7030000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("unknown-negative-low32", (224, "arena_size", 9024), "poison", ((0, 0, "ffffffffdf9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551578", ((0, 4, "ffffffff"),)),
    ("fionread-16-bytes", (224, "arena_size", 9024), "live_fd0", ((0, 0, "10000000df9b5713"), (0, 24, "00000000df9b5713"), (0, 32, "1b540000df9b5713"), (0, 40, "1f00600000000000")), "0", ((0, 4, "00000000"), (1, 31, "10000000"))),
    ("fionread-past-eof-minus-four", (224, "arena_size", 9024), "live_fd0", ((0, 0, "10000000df9b5713"), (0, 24, "00000000df9b5713"), (0, 32, "1b540000df9b5713"), (0, 40, "1f00600000000000"), (2, 400, "1400000000000000")), "0", ((0, 4, "00000000"), (1, 31, "fcffffff"))),
    ("fionread-badfd-before-command-pointer-state", (224, "arena_size", 9024), "poison", ((0, 0, "10000000df9b5713"), (0, 24, "08000000df9b5713"), (0, 32, "2a00000000000000"), (0, 40, "0000000000000000")), "18446744073709551607", ((0, 4, "00000000"),)),
    ("fionread-command-before-pointer", (224, "arena_size", 9024), "live_fd0", ((0, 0, "10000000df9b5713"), (0, 24, "00000000df9b5713"), (0, 32, "2a00000000000000"), (0, 40, "0000000000000000")), "18446744073709551521", ((0, 4, "00000000"),)),
    ("fionread-four-byte-span-fault", (224, "arena_size", 9024), "live_fd0", ((0, 0, "10000000df9b5713"), (0, 24, "00000000df9b5713"), (0, 32, "1b540000df9b5713"), (0, 40, "fd0f600000000000")), "18446744073709551602", ((0, 4, "00000000"),)),
    ("fionread-selected-slot-corruption", (224, "arena_size", 9024), "live_fd0", ((0, 0, "10000000df9b5713"), (0, 24, "00000000df9b5713"), (0, 32, "1b540000df9b5713"), (0, 40, "1f00600000000000"), (2, 24, "0100000000000000")), "18446744073709551611", ((0, 4, "00000000"),)),
    ("fcntl-getfd-cloexec-one", (224, "arena_size", 9024), "live_fd0", ((0, 0, "48000000df9b5713"), (0, 24, "00000000df9b5713"), (0, 32, "01000000df9b5713"), (0, 40, "ffffffffffffffff"), (2, 264, "0100000000000000")), "1", ((0, 4, "00000000"), (1, 4096, "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"))),
    ("fcntl-getfd-badfd", (224, "arena_size", 9024), "poison", ((0, 0, "48000000df9b5713"), (0, 24, "08000000df9b5713"), (0, 32, "01000000df9b5713"), (0, 40, "ffffffffffffffff")), "18446744073709551607", ((0, 4, "00000000"), (1, 4096, "f7ffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"))),
    ("close-range-invalid-order-before-state", (224, "arena_size", 9024), "poison", ((0, 0, "b4010000df9b5713"), (0, 24, "08000000df9b5713"), (0, 32, "07000000df9b5713"), (0, 40, "0000000000000000")), "18446744073709551594", ((0, 4, "00000000"), (1, 4096, "eaffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"))),
    ("close-range-unshare-before-state", (224, "arena_size", 9024), "poison", ((0, 0, "b4010000df9b5713"), (0, 24, "00000000df9b5713"), (0, 32, "07000000df9b5713"), (0, 40, "02000000df9b5713")), "18446744073709551521", ((0, 4, "00000000"), (1, 4096, "a1ffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"))),
)

VECTOR_SHAPE_ROWS = (
    ("readv-small-ordinary-arena", (224, 4192, 9024), "poison", ((0, 0, "13000000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ((0, 4, "00000000"),)),
    ("preadv-iovec-arena-too-small", (224, 33264, 9024), "poison", ((0, 0, "27010000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ((0, 4, "00000000"),)),
    ("preadv2-predecessor-arena-refused", (224, 33272, 9024), "poison", ((0, 0, "47010000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ((0, 4, "00000000"),)),
)

OUTER_SHAPE_ROWS = (
    ("outer-malformed-0", (128, 4192, 9024), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ()),
    ("outer-malformed-1", (223, 4192, 9024), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ()),
    ("outer-malformed-2", (224, 4096, 9024), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ()),
    ("outer-malformed-3", (224, 4193, 9024), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ()),
    ("outer-malformed-4", (224, 4192, 8992), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ()),
    ("outer-malformed-5", (224, 4192, 9023), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "0000000000000000"), (0, 32, "0000000000000000"), (0, 40, "0000000000000000")), "18446744073709551611", ()),
)

POLL_MATRIX = (
    ("poll-empty-full64-alias-ignored-pointer", (224, "arena_size", 9024), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "0000000001000000"), (0, 40, "0000000001000000")), "0", ((0, 4, "00000000"),)),
    ("poll-single-last-record", (224, "arena_size", 9024), "live_fd0", ((0, 0, "07000000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "0000000000000000"), (1, 4088, "00000000ffff5aa5")), "1", ((0, 4, "00000000"), (1, 4094, "4501"))),
    ("poll-six-independent-records", (224, "arena_size", 9024), "live_fd0", ((0, 0, "07000000df9b5713"), (0, 24, "0000600000000000"), (0, 32, "0600000000000000"), (0, 40, "0000000000000000"), (1, 0, "ffffffffffff5aa50800000000005aa500000000ffff5aa50000000002005aa502000000ffff5aa50000000004005aa5")), "4", ((0, 4, "00000000"), (1, 6, "0000"), (1, 14, "2000"), (1, 22, "4501"), (1, 30, "0000"), (1, 38, "2000"), (1, 46, "0400"))),
    ("poll-nonzero-timeout-domain-refusal", (224, "arena_size", 9024), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "ffffffffffffffff"), (0, 40, "0100000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("poll-capacity-domain-refusal", (224, "arena_size", 9024), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "ffffffffffffffff"), (0, 32, "0102000000000000"), (0, 40, "0000000000000000")), "18446744073709551578", ((0, 4, "00000000"),)),
    ("poll-span-before-poison-owner", (224, "arena_size", 9024), "poison", ((0, 0, "07000000df9b5713"), (0, 24, "fd0f600000000000"), (0, 32, "0100000000000000"), (0, 40, "0000000000000000")), "18446744073709551602", ((0, 4, "00000000"),)),
    ("poll-owner-before-user-publication", (224, "arena_size", 9024), "live_fd0", ((0, 0, "07000000df9b5713"), (0, 24, "0000600000000000"), (0, 32, "0100000000000000"), (0, 40, "0000000000000000"), (2, 24, "0100000000000000"), (1, 0, "00000000ffff5aa5")), "18446744073709551611", ((0, 4, "00000000"),)),
)

ORIGINAL_CONTROL = ("original-dispatcher-suppressed-poll-route-control", (224, 4192, 9024), "live_fd0", ((0, 0, "07000000df9b5713"), (0, 24, "f80f600000000000"), (0, 32, "0100000000000000"), (0, 40, "0000000000000000"), (1, 4088, "00000000ffff5aa5")), "18446744073709551578", ((0, 4, "00000000"),))

def _bytes(hex_text):
    if type(hex_text) is not str:
        raise ValueError("literal lowercase hex required")
    raw = bytes.fromhex(hex_text)
    if raw.hex() != hex_text:
        raise ValueError("noncanonical fixture hex")
    return raw


def _patch(roots, patches):
    for role, offset, encoded in patches:
        if type(role) is not int or role not in (0, 1, 2):
            raise ValueError("literal patch requires one of three roots")
        if type(offset) is not int or offset < 0:
            raise ValueError("literal patch requires nonnegative byte offset")
        raw = _bytes(encoded)
        if offset > len(roots[role]) or len(raw) > len(roots[role]) - offset:
            raise ValueError("literal patch leaves complete fixture owner")
        roots[role][offset:offset + len(raw)] = raw


def _row(recipe, identifier, category, arena_size=None):
    label, declared_lengths, state_template, before_patches, expected_decimal, after_patches = recipe
    lengths = [arena_size if value == "arena_size" else value for value in declared_lengths]
    if (len(lengths) != 3 or any(type(n) is not int or n < 0 for n in lengths) or
            type(identifier) is not int or identifier < 0):
        raise ValueError("three bounded complete fixture lengths and integer id required")
    roots = [bytearray(b"\xD3" * lengths[0]),
             bytearray(b"\xA7" * lengths[1]),
             bytearray(b"\xF3" * lengths[2])]
    if state_template == "live_fd0":
        if lengths[2] != 9024:
            raise ValueError("the hand live state has8992core bytes and32pin bytes")
        roots[2][:8992] = b"\0" * 8992
        _patch(roots, LIVE_STATE_PATCHES)
    elif state_template != "poison":
        raise ValueError("unknown literal state template")
    _patch(roots, before_patches)
    expected = [bytearray(owner) for owner in roots]
    _patch(expected, after_patches)
    result = int(expected_decimal, 10)
    if not 0 <= result <= U64:
        raise ValueError("hand return must fit complete unsigned64 without masking")
    return {
        "id": identifier,
        "label": label + "-arena-" + str(lengths[1]),
        "entry": ENTRY,
        "category": category,
        "lengths": lengths,
        "roots_hex": [owner.hex() for owner in roots],
        "expected_return_u64": result,
        "expected_roots_after_hex": [owner.hex() for owner in expected],
    }


def cases():
    """Fresh complete bytes for85 hand recipes; no model/native execution."""
    result = []
    for recipe in NONPOLL_MATRIX:
        for arena_size in ARENA_SIZES:
            result.append(_row(recipe, len(result), "nonpoll", arena_size))
    for recipe in VECTOR_SHAPE_ROWS:
        result.append(_row(recipe, len(result), "nonpoll-vector-shape"))
    for recipe in OUTER_SHAPE_ROWS:
        result.append(_row(recipe, len(result), "outer-shape"))
    if len(result) != NONPOLL_COUNT:
        raise ValueError("the frozen nonpoll/admission plan has57 fixtures")
    for recipe in POLL_MATRIX:
        for arena_size in ARENA_SIZES:
            result.append(_row(recipe, len(result), "poll", arena_size))
    if len(result) != CASE_COUNT or len({row["label"] for row in result}) != CASE_COUNT:
        raise ValueError("the frozen correct-candidate plan has85 unique fixtures")
    return result


def original_control_case():
    """One separately counted old-router nr7 control with full ENOSYS result."""
    return _row(ORIGINAL_CONTROL, CASE_COUNT, "original-router-control")

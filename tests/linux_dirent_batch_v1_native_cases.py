#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Returning controls and protected captures for LP64 legacy getdents.

Prepared source only. This module contains no compiler, native decoder, FFI,
allocation, process launcher, source interpreter or Linux syscall oracle.
Wrong results are explicit complete-owner hand expectations. No expected value
is obtained from catalog.model() or from executing a deliberate wrong program.

The frozen nineteen-file leaf package is unchanged. Native access permissions
come only from protection_contract.views_with_inaccessible_payload. The old
expected_no_payload_read_views integer list describes logical reads: output
role 2 appears there even on successful writes, so it must not drive PROT_NONE.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import linux_dirent_batch_v1_cases as catalog

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "native_linux_dirent_batch_v1"
SOURCE = "src/linux_dirent_batch_v1.hepta"
SELF = "tests/linux_dirent_batch_v1_native_cases.py"
BASE_CATALOG = "tests/linux_dirent_batch_v1_cases.py"
U64 = 18446744073709551615
EINVAL = 18446744073709551594
VARIANT_COUNT = 3
PROTECTED_COUNT = 4

PINS = {
    "compatibility/native-linux-dirent-batch-v1-abi.json": {
        "bytes": 6336,
        "sha256": "18854a3bb2ed14de4df1dd814bbe500fbf94a600a903c446f63601c37696195b",
        "git_blob": "8ef6970a23d6647375975b1a7b703beeb82c5cf5"
    },
    "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json": {
        "bytes": 13834,
        "sha256": "74c854b03c26a373fe467cc8ed7623ef73b8481a98bd3328d00ff45db13abd10",
        "git_blob": "c338a7ad2ebddbb2149fa593e5c2bf2936386cab"
    },
    "src/linux_dirent_batch_v1.hepta": {
        "bytes": 15466,
        "sha256": "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731",
        "git_blob": "69c1b10148a538135c0caf4e2d0c80e302393250"
    },
    "tests/linux_dirent_batch_v1_cases.py": {
        "bytes": 19046,
        "sha256": "4b7338fc8e3ee79ef6f7038811f6020ad6cfd8bcd4fb77c26565a1346d30165d",
        "git_blob": "d74af3fb9de42d2ef74e6dd9acd1bf2c6ef8e8fd"
    }
}

# All six complete original functions must remain, including the five functions
# outside the one explicit mutation window.
FUNCTIONS = (
    ENTRY, "ldent_v1_snapshot_word", "ldent_v1_request_word",
    "ldent_v1_name_check", "ldent_v1_write_word", "ldent_v1_emit_record",
)

# These are complete view payloads, not model-produced expected values.
SINGLE_REQUEST_BEFORE_HEX = (
    "0100000000000000000000000000000044332211000000001800000000000000"
)
SINGLE_REQUEST_AFTER_HEX = (
    "0100000000000000010000000000000009000000000000001800000000000000"
)
CORRECT_OUTPUT24_HEX = "0100000000000000090000000000000018006100a5a5a508"
WRONG_NAME19_OUTPUT24_HEX = "010000000000000009000000000000001800a56100a5a508"
WRONG_TYPE18_OUTPUT24_HEX = "0100000000000000090000000000000018006100a5a5a5a5"

# name, target function, unique original text, exact replacement text,
# full unsigned64 wrong return, literal output[0:24], and safety statement.
# The first two replacements change one line. The last replaces one return
# line with three lines; it is deliberately not described as a one-line edit.
SPECS = (
    (
        "name-offset19", "ldent_v1_emit_record",
        '  output_name_member:u64 = const() {"value":18}\n',
        '  output_name_member:u64 = const() {"value":19}\n',
        24, WRONG_NAME19_OUTPUT24_HEX,
        "One one-byte name moves to 19 and its NUL to 20; both remain inside "
        "the admitted 24-byte record. Byte 18 retains A5 and type 08 remains at 23.",
    ),
    (
        "dtype-fixed18", "ldent_v1_emit_record",
        "  dtype_delta:u64 = int.sub.wrap(emit_record_bytes,dtype_last)\n",
        '  dtype_delta:u64 = const() {"value":18}\n',
        24, WRONG_TYPE18_OUTPUT24_HEX,
        "The original type store now writes 18 before the unchanged name "
        "copy overwrites 18 with 61. Byte 23 remains A5; all stores are bounded. "
        "The unused dtype_last constant is retained exactly.",
    ),
    (
        "publish-return-plus-u32-range", ENTRY,
        "  ret(publish_written)\n",
        '  publish_wrong_high:u64 = const() {"value":4294967296}\n'
        "  publish_wrong_result:u64 = int.add.wrap(publish_written,publish_wrong_high)\n"
        "  ret(publish_wrong_result)\n",
        4294967320, CORRECT_OUTPUT24_HEX,
        "The complete committed owners stay correct. Only the returned word "
        "becomes 0x100000018. No loop, extent, call or pointer is changed.",
    ),
)


def _need(value, message):
    if not value:
        raise ValueError(message)


def _exact_equal(left, right):
    """Reject bool/float substitutions as well as different values."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return (left.keys() == right.keys() and
                all(_exact_equal(left[key], right[key]) for key in left))
    if type(left) in (list, tuple):
        return len(left) == len(right) and all(
            _exact_equal(a, b) for a, b in zip(left, right))
    return left == right


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _git_blob(data):
    prefix = b"blob " + str(len(data)).encode("ascii") + b"\0"
    return hashlib.sha1(prefix + data).hexdigest()


def _hex(value):
    _need(type(value) is str and len(value) % 2 == 0, "hex string")
    raw = bytes.fromhex(value)
    _need(raw.hex() == value, "canonical complete-owner hex")
    return raw


def _source_text(source):
    if type(source) is bytes:
        source = source.decode("utf-8")
    _need(type(source) is str, "exact source bytes or text")
    raw = source.encode("utf-8")
    pin = PINS[SOURCE]
    _need(len(raw) == pin["bytes"] and _sha(raw) == pin["sha256"] and
          _git_blob(raw) == pin["git_blob"], "complete frozen HIA identity")
    return source


def _function_names(source):
    # This is a lexical identity check, not an AST or an HIA interpreter.
    return tuple(line[3:].split("(", 1)[0]
                 for line in source.splitlines() if line.startswith("fn "))


def _function_window(source, name):
    marker = "fn " + name + "("
    _need(source.count(marker) == 1, "one complete named function")
    start = source.index(marker)
    end = source.index("\nend\n", start) + len("\nend\n")
    return start, end


def _function_text(source, name):
    start, end = _function_window(source, name)
    return source[start:end]


def _spec(name):
    _need(type(name) is str, "control name is text")
    found = [row for row in SPECS if row[0] == name]
    _need(len(found) == 1, "known unique control")
    return found[0]


def _ordinary_witness():
    """The exact frozen single-a row, assembled from independent literals."""
    snapshot = (
        "c1" * 3 +
        "010000000000000009000000000000000100000008000000" +
        "b4" * 8 + "61" + "d6" * 4095 + "e9" * 9
    )
    before_request = "cc" * 5 + SINGLE_REQUEST_BEFORE_HEX + "e2" * 11
    after_request = "cc" * 5 + SINGLE_REQUEST_AFTER_HEX + "e2" * 11
    before_output = "d7" * 7 + "a5" * 32 + "db" * 13
    after_output = "d7" * 7 + CORRECT_OUTPUT24_HEX + "a5" * 8 + "db" * 13
    _need([len(_hex(x)) for x in (snapshot, before_request, before_output)] ==
          [4140, 48, 52], "manual owner dimensions")
    _need(len(_hex(SINGLE_REQUEST_BEFORE_HEX)) ==
          len(_hex(SINGLE_REQUEST_AFTER_HEX)) == 32, "manual request words")
    return {
        "id": 3, "label": "single-a", "entry": ENTRY, "category": "ordinary",
        "lengths": [4128, 32, 32],
        "views": [
            {"root": 0, "offset": 3, "length": 4128},
            {"root": 1, "offset": 5, "length": 32},
            {"root": 2, "offset": 7, "length": 32},
        ],
        "roots_hex": [snapshot, before_request, before_output],
        "expected_return_u64": 24,
        "expected_roots_after_hex": [snapshot, after_request, after_output],
        "expected_write_spans": [[2, 0, 18], [2, 18, 2], [2, 23, 1], [1, 8, 16]],
        "expected_no_payload_read_views": [2],
        "original_c": None,
    }


def _scope_proof(original, changed, spec):
    name, function, before, after, wrong_return, _, _ = spec
    _need(_function_names(original) == _function_names(changed) == FUNCTIONS,
          "retain all six complete original functions in order")
    old_start, old_end = _function_window(original, function)
    new_start, new_end = _function_window(changed, function)
    old_body, new_body = original[old_start:old_end], changed[new_start:new_end]
    _need(original.count(before) == old_body.count(before) == 1,
          "unique complete-source and function mutation anchor")
    _need(changed.count(after) == new_body.count(after) == 1,
          "unique replacement text")
    _need(new_body.replace(after, before, 1) == old_body and
          changed.replace(after, before, 1) == original, "complete inverse equality")
    _need(original[:old_start] == changed[:new_start] and
          original[old_end:] == changed[new_end:], "outside function unchanged")
    unchanged = []
    for other in FUNCTIONS:
        if other == function:
            continue
        left, right = _function_text(original, other), _function_text(changed, other)
        _need(left == right, "complete other function changed: " + other)
        unchanged.append({"name": other, "sha256": _sha(left.encode("utf-8")),
                          "complete_bytes_unchanged": True})
    _need(len(unchanged) == 5, "five complete other functions")
    return {
        "name": name, "target_function": function,
        "anchor_occurrences": 1, "original_text": before, "replacement_text": after,
        "original_line_count": before.count("\n"),
        "replacement_line_count": after.count("\n"),
        "complete_inverse_equal": True, "outside_target_function_equal": True,
        "original_functions": list(FUNCTIONS),
        "unchanged_other_functions": unchanged,
        "source_bytes": len(changed.encode("utf-8")),
        "source_sha256": _sha(changed.encode("utf-8")),
        "source_git_blob": _git_blob(changed.encode("utf-8")),
        "original_function_sha256": _sha(old_body.encode("utf-8")),
        "changed_function_sha256": _sha(new_body.encode("utf-8")),
        "manual_wrong_return_u64": wrong_return,
        "ordinary_witness_only": True,
        "status": "SOURCE_MUTATION_AND_MANUAL_EXPECTATION_ONLY",
    }


def variants(source):
    """Three source strings and their one ordinary, fully accessible witness."""
    original = _source_text(source)
    _need(len(SPECS) == VARIANT_COUNT and
          len({row[0] for row in SPECS}) == VARIANT_COUNT, "three distinct controls")
    results = []
    for spec in SPECS:
        name, function, before, after, _, _, safety = spec
        start, end = _function_window(original, function)
        body = original[start:end]
        _need(original.count(before) == body.count(before) == 1, "unique source anchor")
        changed = original[:start] + body.replace(before, after, 1) + original[end:]
        proof = _scope_proof(original, changed, spec)
        witness = _ordinary_witness()
        witness["variant_name"] = name
        witness["variant_witness_ordinary_only"] = True
        witness["variant_source_scope"] = proof
        witness["variant_safety_scope"] = safety
        results.append((name, changed, witness))
    return results


def incorrect_outcome(name, case):
    """The hand-written complete wrong owners for only the exact single-a row."""
    spec = _spec(name)
    canonical = _ordinary_witness()
    _need(type(case) is dict, "ordinary witness dictionary")
    for key, expected in canonical.items():
        _need(key in case and _exact_equal(case[key], expected),
              "wrong expectation only for exact single-a field: " + key)
    extra = set(case) - set(canonical)
    permitted = {"variant_name", "variant_witness_ordinary_only",
                 "variant_source_scope", "variant_safety_scope"}
    _need(extra <= permitted, "no raw/protected/retained or unknown witness metadata")
    if "variant_name" in case:
        _need(type(case["variant_name"]) is str and case["variant_name"] == name,
              "same control identity")
    if "variant_witness_ordinary_only" in case:
        _need(case["variant_witness_ordinary_only"] is True, "ordinary mapping only")
    wrong_return, output24 = spec[4], spec[5]
    _need(type(wrong_return) is int and 0 <= wrong_return <= U64, "full unsigned64")
    _need(len(_hex(output24)) == 24, "complete literal wrong record")
    after = [
        canonical["roots_hex"][0],
        "cc" * 5 + SINGLE_REQUEST_AFTER_HEX + "e2" * 11,
        "d7" * 7 + output24 + "a5" * 8 + "db" * 13,
    ]
    _need([len(_hex(x)) for x in after] == [4140, 48, 52], "complete owners retained")
    _need(wrong_return != canonical["expected_return_u64"] or
          after != canonical["expected_roots_after_hex"], "distinguishing hand witness")
    return {"return_u64": wrong_return, "roots_after_hex": after, "original_c": None}


def protected_cases():
    """Four declarations; future mappings and events must establish protection.

    A capture ends at the complete owner end. That declaration alone is not
    evidence that the owner actually ends at an inaccessible guard page.
    Snapshot is normally read-only; request/output are normally read-write.
    Explicit PROT_NONE roles are restored before any after-owner snapshot.
    """
    geometry = {"offsets": (0, 0, 0), "tails": (0, 0, 0), "category": "protected"}
    short = catalog.slot(1, 9, b"a", 8)
    longest = b"M" * 4095
    rows = [
        catalog.fixture(
            "protected-single-a-exact-end", short,
            catalog.request(1, cookie=0x11223344, capacity=24),
            b"\xa5" * 24, 24,
            catalog.record_patches(0, 24, 1, 9, b"a", 8) + catalog.progress(1, 9),
            **geometry),
        catalog.fixture(
            "protected-max-name-exact-end", catalog.slot(U64, U64, longest, 14),
            catalog.request(1, capacity=4120), b"\xa5" * 4120, 4120,
            catalog.record_patches(0, 4120, U64, U64, longest, 14) +
            catalog.progress(1, U64), **geometry),
        catalog.fixture(
            "protected-request31-no-payload-access", short,
            catalog.request(1, capacity=24), b"\xa5" * 24, EINVAL,
            lengths=(4128, 31, 24), no_read=(0, 1, 2), **geometry),
        catalog.fixture(
            "protected-eof-no-snapshot-output-access", catalog.slot(7, 4, b"/", 8),
            catalog.request(1, cursor=1, cookie=U64, capacity=24),
            b"\xa5" * 24, 0, no_read=(0, 2), **geometry),
    ]
    inaccessible = ([], [], [0, 1, 2], [0, 2])
    expected_lengths = ([4128, 32, 24], [4128, 32, 4120],
                        [4128, 31, 24], [4128, 32, 24])
    _need(len(rows) == PROTECTED_COUNT, "four protected declarations")
    for index, (row, denied, lengths) in enumerate(zip(rows, inaccessible, expected_lengths)):
        _need(_exact_equal(row["lengths"], lengths), "fixed exact capture lengths")
        _need(len(row["views"]) == len(row["roots_hex"]) == 3, "three independent owners")
        for role, view in enumerate(row["views"]):
            _need(_exact_equal(view, {"root": role, "offset": 0, "length": lengths[role]}),
                  "capture starts at complete owner")
            _need(len(_hex(row["roots_hex"][role])) ==
                  len(_hex(row["expected_roots_after_hex"][role])) == lengths[role],
                  "capture and complete owner end together")
        row["id"] = index
        row["protection_contract"] = {
            "capture_offsets_zero": True,
            "capture_tails_zero": True,
            "guard_immediately_after_each_capture": True,
            "views_physically_readonly": [0],
            "views_physically_readwrite": [1, 2],
            "views_with_inaccessible_payload": list(denied),
            "deny_after_before_snapshot": True,
            "restore_before_after_snapshot": True,
            "layout": [
                {"root": role, "owner_bytes": lengths[role],
                 "view_offset": 0, "view_length": lengths[role],
                 "view_end_equals_owner_end": True}
                for role in range(3)
            ],
            "expected_only": True,
            "executed": False,
        }
    return rows


def source_paths(root=ROOT):
    """Only ordinary source dependencies plus this new file; no artifact walk."""
    root = Path(root)
    return [root / name for name in sorted(set(PINS) | {SELF})]


def verify_inputs(root=ROOT):
    """Read and bind exact source files and declared hand expectations only."""
    root = Path(root)
    inputs = []
    raw_sources = {}
    for name, pin in sorted(PINS.items()):
        raw = (root / name).read_bytes()
        _need(len(raw) == pin["bytes"] and _sha(raw) == pin["sha256"] and
              _git_blob(raw) == pin["git_blob"], "frozen input differs: " + name)
        raw_sources[name] = raw
        inputs.append({"path": name, "bytes": len(raw), "sha256": _sha(raw),
                       "git_blob": _git_blob(raw)})
    original = _source_text(raw_sources[SOURCE])
    # The witness here is independently assembled from literals. The catalog
    # comparison checks the frozen source interface; it does not supply a wrong
    # expected value and never calls the catalog's model.
    frozen = [row for row in catalog.cases() if row["label"] == "single-a"]
    _need(len(frozen) == 1 and _exact_equal(frozen[0], _ordinary_witness()),
          "independent single-a literals differ from frozen catalog")
    controls = []
    for name, changed, witness in variants(original):
        wrong = incorrect_outcome(name, witness)
        controls.append({
            "name": name, "witness_label": witness["label"],
            "source_bytes": len(changed.encode("utf-8")),
            "source_sha256": _sha(changed.encode("utf-8")),
            "source_git_blob": _git_blob(changed.encode("utf-8")),
            "wrong_return_u64": wrong["return_u64"],
            "wrong_complete_owner_sha256": [
                _sha(_hex(value)) for value in wrong["roots_after_hex"]],
            "scope": witness["variant_source_scope"],
        })
    protected = protected_cases()
    return {
        "schema": "heptakernel.linux-dirent-batch-v1-native-controls-source.v1",
        "status": "SOURCE_DEFINITIONS_BOUND",
        "inputs": inputs,
        "ordinary_witness": {
            "label": "single-a",
            "full_owner_lengths": [4140, 48, 52],
            "same_hand_witness_for_all_three_independent_variants": True,
            "protected_mapping_allowed": False,
        },
        "variants": controls,
        "variant_count": len(controls),
        "protected_count": len(protected),
        "protected_captures": [
            {"label": row["label"], "lengths": row["lengths"],
             "return_u64": row["expected_return_u64"],
             "protection_contract": row["protection_contract"]}
            for row in protected
        ],
        "result_scope": (
            "Literal source transformations, complete wrong owner definitions "
            "and protected capture declarations. This is not a compiler, stack, "
            "machine access, model differential, target or Linux oracle result."
        ),
        "original_c": None,
    }

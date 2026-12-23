#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure, exact-source contract leaf for the three supplied-value ktime order exports.

This module imports only hashlib/json. It does not read paths, parse ELF, import
a builder, decode instructions, invoke a gate, or load/call a subject. Callers
supply complete immutable source and ABI bytes and an unmodified JSON contract.
"""
from __future__ import annotations

import hashlib
import json

SOURCE_PATH = "src/linux_ktime_order_v1.hepta"
ABI_PATH = "compatibility/native-linux-ktime-order-v1-abi.json"
SOURCE_COMMIT = "2fea0e62c13007998ffc33cd78e9dc3788e9c602"
PINS = {
    "source": {
        "path": SOURCE_PATH, "bytes": 1589,
        "sha256": "dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce",
        "git_blob": "75c9d406932ce08f9b860eca087eb98d181d1707",
    },
    "abi": {
        "path": ABI_PATH, "bytes": 5078,
        "sha256": "3be4b1315f3acdcd9bb9d19f2fff206c11e576c1dc1d7ce5cce03dc9d36186e8",
        "git_blob": "327b01bd195d4e446e854519caeed5394ee3a0f4",
    },
}
SIGNATURES = (
    ("native_linux_ktime_compare_v1", "u64", 1),
    ("native_linux_ktime_after_v1", "bool", 5),
    ("native_linux_ktime_before_v1", "bool", 5),
)
METADATA_BYTES = 992
MASK = (1 << 64) - 1


class OrderContractError(ValueError):
    """The data is not the one fixed order source/ABI/metadata contract."""


def _require(condition, label):
    if not condition:
        raise OrderContractError(label)


def _same_json(actual, expected, label):
    """Strict JSON tree equality: bool, float, tuples, and subclasses do not alias ints/lists."""
    _require(type(actual) is type(expected), label + ": type")
    if type(expected) is dict:
        _require(all(type(key) is str for key in actual), label + ": key type")
        _require(actual.keys() == expected.keys(), label + ": keys")
        for key in expected:
            _same_json(actual[key], expected[key], label + "." + key)
    elif type(expected) is list:
        _require(len(actual) == len(expected), label + ": length")
        for index, (left, right) in enumerate(zip(actual, expected, strict=True)):
            _same_json(left, right, label + "[" + str(index) + "]")
    else:
        _require(type(expected) in (str, int, bool, type(None)), label + ": non-JSON type")
        _require(actual == expected, label + ": value")


def _pinned_bytes(role, raw):
    _require(type(raw) is bytes, role + ": immutable exact bytes required")
    pin = PINS[role]
    digest = hashlib.sha256(raw).hexdigest()
    git = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    _require((len(raw), digest, git) == (pin["bytes"], pin["sha256"], pin["git_blob"]),
             role + ": complete byte identity")


def pinned_order_records(contract, source_raw, abi_raw):
    """Return fresh ABI rows after checking both whole files and the complete JSON tree.

    Row layout matches the existing ordinary static observer:
    [name, kind, parameters, result, effects, register_words, calls, contract].
    This is source/contract validation; it is not an ELF or execution certificate.
    """
    _pinned_bytes("source", source_raw)
    _pinned_bytes("abi", abi_raw)
    pinned = json.loads(abi_raw)
    _same_json(contract, pinned, "contract")
    _same_json(contract["source"], SOURCE_PATH, "source path")
    _same_json(contract["profile"], "hepta.hia.program.disjoint.v1", "profile")
    _same_json(contract["metadata_contract"], 1, "metadata contract")
    _same_json(contract["imports"], [], "imports")
    _same_json(contract["import_count"], 0, "import count")
    _same_json(contract["export_count"], 3, "export count")
    _same_json(contract["buffer_roots"], 0, "buffer roots")
    records = []
    for row, (name, result_name, result_code) in zip(contract["exports"], SIGNATURES, strict=True):
        _same_json(row["name"], name, "export name")
        _same_json(row["parameters"], ["lhs:u64", "rhs:u64"], name + ": scalar parameters")
        _same_json(row["parameter_codes"], [1, 1], name + ": parameter codes")
        _same_json(row["result"], result_name, name + ": result name")
        _same_json(row["result_code"], result_code, name + ": result code")
        _same_json(row["effect_mask"], 0, name + ": effect mask")
        _same_json(row["effects"], [], name + ": effects")
        _same_json(row["scalar_register_words"], 2, name + ": words")
        _same_json(row["metadata_contract"], 1, name + ": contract")
        raw_returns = [0, 1, MASK] if result_code == 1 else [0, 1]
        _same_json(row["canonical_raw_returns"], raw_returns, name + ": raw results")
        if result_code == 5:
            _same_json(row["canonical_result_values"], [0, 1], name + ": canonical bool")
        records.append([name, 2, [1, 1], result_code, 0, 2, 0, 1])
    _require(32 + 320 * len(records) == METADATA_BYTES, "metadata extent")
    return records


def validate_order_metadata(records, contract, source_raw, abi_raw):
    """Check all three already-parsed metadata rows, including exact Python scalar types.

    Parsing/validating the ELF and the full metadata section remains the existing
    caller's responsibility. No coercion, masking, bool conversion, or sorting is
    performed here. Return fresh expected rows, not an alias of caller data.
    """
    expected = pinned_order_records(contract, source_raw, abi_raw)
    _same_json(records, expected, "observed metadata")
    return expected

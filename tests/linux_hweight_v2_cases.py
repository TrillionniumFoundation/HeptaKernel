#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain every original hweight label and scalar word with independently typed C calls."""
from __future__ import annotations

import ast
from copy import deepcopy
from functools import lru_cache
import hashlib
from pathlib import Path
import re

import linux_hweight_native_cases as original
import linux_hweight_v1_reference as independent

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EXPORTS = {"hweight" + str(width): "native_linux_hweight" + str(width) + "_v1" for width in (8, 16, 32, 64)}
WIDTHS = {EXPORTS["hweight" + str(width)]: width for width in (8, 16, 32, 64)}
RETURN_TYPES = {entry: "unsigned long" if width == 64 else "unsigned int" for entry, width in WIDTHS.items()}
EXPECTED_COUNTS = dict(zip(WIDTHS, (3733, 69013, 3477, 3477)))
ROOT = Path(__file__).resolve().parents[1]

def case(name, entry, value):
    assert type(name) is str and name
    assert type(entry) is str and entry in WIDTHS
    assert type(value) is int and 0 <= value <= MASK
    return dict(id=name, entry=entry, value=value)

def model(row):
    assert type(row) is dict and set(row) == {"id", "entry", "value"}
    case(row["id"], row["entry"], row["value"])
    entry, value = row["entry"], row["value"]
    result = independent.expected(entry, value)
    assert type(result) is int and 0 <= result <= WIDTHS[entry]
    return dict(return_u64=result,
                original_c_args=[value if WIDTHS[entry] == 64 else value & U32],
                original_c_return=result, original_c_return_type=RETURN_TYPES[entry])

def cases():
    rows = original.selected_cases()
    assert len(rows) == 79700 and len({r["id"] for r in rows}) == 79700
    counts = {entry: 0 for entry in WIDTHS}
    for row in rows:
        assert row["entry"] in WIDTHS and row["output_index"] is None and len(row["args"]) == 1
        counts[row["entry"]] += 1
        yield case(row["id"], row["entry"], row["args"][0])
    assert counts == EXPECTED_COUNTS

@lru_cache(maxsize=1)
def original_mutations():
    path = ROOT / "tests/test_linux_hweight_v1.py"
    raw = path.read_bytes()
    assert len(raw) == 35253 and hashlib.sha256(raw).hexdigest() == "97614c632cae5c4bb6e540b40d3a435d5925431625ddfc91331992422c647c16"
    tree = ast.parse(raw)
    matches = [node for node in tree.body if isinstance(node, ast.Assign) and len(node.targets) == 1
               and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "MUTATIONS"]
    assert len(matches) == 1
    rows = ast.literal_eval(matches[0].value)
    assert type(rows) is tuple and len(rows) == 24
    for width, label, old, new, value, wrong in rows:
        assert type(width) is int and width in (8, 16, 32, 64)
        assert type(label) is str and re.fullmatch(r"[a-z0-9-]+", label)
        assert type(old) is str and type(new) is str and old and old != new
        assert type(value) is int and 0 <= value <= MASK
        assert type(wrong) is int and 0 <= wrong <= MASK
    return rows

def changes():
    result = {"hweight" + str(width) + "-" + label: (width, value, old, new, wrong)
              for width, label, old, new, value, wrong in original_mutations()}
    result["hweight64-return-plus-u32-limit"] = (64, 0, "  ret(result)\n",
        '  wide_increment:u64 = const() {"value":4294967296}\n'
        '  wrong_result:u64 = int.add.wrap(result,wide_increment)\n  ret(wrong_result)\n', 4294967296)
    assert len(result) == 25
    return result

def variants(source):
    for name, (width, value, old, new, wrong) in changes().items():
        entry = EXPORTS["hweight" + str(width)]
        start = source.index("fn " + entry + "(")
        end = source.index("\nend\n", start) + len("\nend\n")
        body = source[start:end]
        assert body.count(old) == 1, name
        changed = body.replace(old, new, 1)
        candidate = source[:start] + changed + source[end:]
        assert candidate[:start] == source[:start] and candidate[start + len(changed):] == source[end:]
        witness = case("incorrect/" + name, entry, value)
        assert model(witness)["return_u64"] != wrong, name
        yield name, candidate, deepcopy(witness)

def incorrect_outcome(name, witness):
    width, value, old, new, wrong = changes()[name]
    assert witness == case("incorrect/" + name, EXPORTS["hweight" + str(width)], value)
    result = model(witness)
    assert result["return_u64"] != wrong, name
    result["return_u64"] = wrong
    return result

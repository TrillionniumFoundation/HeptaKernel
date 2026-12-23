"""Adapt unchanged supplied-value ktime ordering cases to scalar observer fields."""
from __future__ import annotations

import linux_ktime_order_v1_cases as original
import linux_ktime_order_v1_reference as reference

EXPORTS = tuple(reference.ENTRIES)


def expected(case):
    if type(case) is not dict or case.get("output_index", "missing") is not None:
        raise ValueError("ktime ordering has no output view")
    arguments = case.get("args")
    if type(arguments) is not tuple or len(arguments) != 2:
        raise ValueError("ktime ordering needs an immutable pair of raw u64 words")
    entry = case.get("entry")
    if type(entry) is not str or entry not in EXPORTS:
        raise ValueError("unknown ktime ordering export")
    words = tuple(reference.raw_u64(value) for value in arguments)
    return reference.expected(entry, words), words


def selected_cases():
    names, vectors = set(), set()
    for row in original.selected_cases():
        if type(row) is not dict:
            raise ValueError("original case must be a mapping")
        name = row.get("id")
        if type(name) is not str or not name or name in names:
            raise ValueError("invalid or repeated original case identity")
        case = {"id": name, "entry": row.get("entry"),
                "args": row.get("arguments"), "output_index": None}
        result, words = expected(case)
        vector = (case["entry"], words)
        if vector in vectors:
            raise ValueError("repeated original export/argument vector")
        encoding = ("signed-int-sign-extended-u64" if case["entry"] == EXPORTS[0]
                    else "canonical-bool")
        if type(row.get("expected_return")) is not int or row["expected_return"] != result:
            raise ValueError("original expected raw result changed")
        if row.get("expected_encoding") != encoding:
            raise ValueError("original result encoding changed")
        names.add(name)
        vectors.add(vector)
        yield case


def corpus_summary():
    rows = list(selected_cases())
    counts = {entry: 0 for entry in EXPORTS}
    for row in rows:
        counts[row["entry"]] += 1
    return {
        "scope": "complete unchanged supplied-value ktime ordering corpus",
        "vectors": len(rows), "unique_case_ids": len({row["id"] for row in rows}),
        "unique_entry_argument_vectors": len({(row["entry"], row["args"]) for row in rows}),
        "unique_ordered_argument_pairs": len({row["args"] for row in rows}),
        "exports": counts, "scalar_argument_words": 2, "output_buffers": 0,
        "result_codes": [1, 5, 5],
        "compare_encoding": "sign-extended Linux int -1/0/1 as full raw u64 comparison data",
        "predicate_encoding": "canonical full-word integer 0 or 1; HIA bool result code 5",
    }

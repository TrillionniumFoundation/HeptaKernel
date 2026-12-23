"""Adapt the unchanged full-word ktime corpus to the ordinary native observer."""
from __future__ import annotations

import linux_ktime_units_v1_cases as original
import linux_ktime_units_v1_reference as reference

EXPORTS = tuple(reference.DIVISORS)


def expected(case):
    if case["output_index"] is not None or len(case["args"]) != 1:
        raise ValueError("ktime unit conversions accept one scalar and no buffers")
    word = reference.raw_word(case["args"][0])
    return reference.expected(case["entry"], word), (word,)


def selected_cases():
    names = set()
    for row in original.corpus():
        name = row["name"]
        if type(name) is not str or not name or name in names:
            raise ValueError("invalid or repeated original ktime case identity")
        names.add(name)
        word = reference.raw_word(row["input_raw"])
        if row["input_signed"] != reference.decode(word):
            raise ValueError("original input encoding changed")
        if row["divisor"] != reference.DIVISORS[row["export"]]:
            raise ValueError("original divisor changed")
        result = reference.expected(row["export"], word)
        if row["expected_raw"] != result or row["expected_signed"] != reference.decode(result):
            raise ValueError("original golden changed")
        yield {"id": name, "entry": row["export"], "args": (word,), "output_index": None}


def corpus_summary():
    rows = list(selected_cases())
    counts = {entry: 0 for entry in EXPORTS}
    for row in rows:
        counts[row["entry"]] += 1
    return {
        "scope": "complete unchanged supplied-value ktime corpus",
        "vectors": len(rows), "unique_case_ids": len({row["id"] for row in rows}),
        "unique_entry_argument_vectors": len({(row["entry"], row["args"]) for row in rows}),
        "exports": counts, "input_words": len({row["args"][0] for row in rows}),
        "result_encoding": "complete raw u64 encoding of signed64 quotient toward zero; never errno",
        "output_buffers": 0,
    }

"""Map the frozen ktime delta corpus to the ordinary scalar observer interface."""
from __future__ import annotations

import linux_ktime_delta_v1_cases as original
import linux_ktime_delta_v1_reference as reference

EXPORTS = tuple(reference.EXPORTS)


def expected(case):
    if type(case) is not dict or case.get("output_index", "missing") is not None:
        raise ValueError("ktime delta has no output view")
    entry = case.get("entry")
    arguments = case.get("args")
    if type(entry) is not str or entry not in EXPORTS:
        raise ValueError("unknown ktime delta export")
    if type(arguments) is not tuple or len(arguments) != 2:
        raise ValueError("ktime delta needs an immutable pair of raw u64 words")
    words = tuple(reference.word(value) for value in arguments)
    return reference.expected(entry, *words), words


def adapt_case(row):
    if type(row) is not dict:
        raise ValueError("original case must be a mapping")
    name, category = row.get("id"), row.get("category")
    if type(name) is not str or not name:
        raise ValueError("original case identity must be a nonempty string")
    if type(category) is not str or not category:
        raise ValueError("original category must be a nonempty string")
    arguments = row.get("arguments")
    if type(arguments) is not list or len(arguments) != 2:
        raise ValueError("original arguments must remain the two-word list")
    case = {"id": name, "category": category, "entry": row.get("entry"),
            "args": tuple(arguments), "output_index": None}
    result, _ = expected(case)
    if type(row.get("expected")) is not int or row["expected"] != result:
        raise ValueError("original full-word golden changed")
    return case


def selected_cases():
    rows = original.cases()
    if type(rows) is not list or len(rows) != original.EXPECTED_CASE_COUNT or len(rows) != 3314:
        raise ValueError("the complete frozen 3314-row corpus is required")
    names = set()
    for old in rows:
        case = adapt_case(old)
        if case["id"] in names:
            raise ValueError("repeated original case identity")
        names.add(case["id"])
        # Identical argument pairs under different original labels are retained.
        yield case


def corpus_summary():
    rows = list(selected_cases())
    counts = {entry: 0 for entry in EXPORTS}
    categories = {}
    for row in rows:
        counts[row["entry"]] += 1
        categories[row["category"]] = categories.get(row["category"], 0) + 1
    unique = len({(row["entry"], row["args"]) for row in rows})
    return {
        "scope": "complete unchanged supplied-value ktime delta corpus",
        "corpus": original.CORPUS_VERSION,
        "vectors": len(rows), "unique_case_ids": len({row["id"] for row in rows}),
        "unique_entry_argument_vectors": unique,
        "repeated_vector_rows_retained": len(rows) - unique,
        "exports": counts, "categories": categories,
        "scalar_argument_words": 2, "output_buffers": 0, "result_codes": [1, 1],
        "result_encoding": "complete raw u64 signed quotient toward zero; never errno",
        "argument_order": ["later", "earlier"],
    }

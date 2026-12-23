"""Preserve the original named jiffies corpus for the ordinary native API."""
from __future__ import annotations

import linux_jiffies64_v1_cases as original_cases
import linux_jiffies64_v1_reference as reference

ENTRY_TO_OPERATION = {
    f"native_linux_{operation}_v1": operation
    for operation in reference.OPERATIONS
}
EXPORTS = tuple(ENTRY_TO_OPERATION)
OPERATION_TO_ENTRY = {operation: entry for entry, operation in ENTRY_TO_OPERATION.items()}


def clone_args(args):
    return tuple(reference.validate_word(value) for value in args)


def evaluate(entry, *args):
    if entry not in ENTRY_TO_OPERATION:
        raise ValueError("unknown jiffies64 native entry")
    return int(reference.evaluate(ENTRY_TO_OPERATION[entry], *args))


def expected(case):
    if case["output_index"] is not None:
        raise ValueError("jiffies64 predicates have no output buffer")
    args = clone_args(case["args"])
    return evaluate(case["entry"], *args), args


def selected_cases():
    names = set()
    for original in original_cases.cases():
        name = original["name"]
        if type(name) is not str or not name or name in names:
            raise ValueError("invalid or repeated original jiffies64 case identity")
        names.add(name)
        args = clone_args(original["arguments"])
        operation = original["operation"]
        result = reference.evaluate(operation, *args)
        if original["expected"] is not result:
            raise ValueError("original jiffies64 golden differs from its reference")
        yield {"id": name, "entry": OPERATION_TO_ENTRY[operation],
               "args": args, "output_index": None}


def corpus_summary():
    counts = {entry: {"vectors": 0, "true": 0, "false": 0} for entry in EXPORTS}
    rows = list(selected_cases())
    for case in rows:
        result, _ = expected(case)
        count = counts[case["entry"]]
        count["vectors"] += 1
        count["true" if result else "false"] += 1
    return {
        "scope": "original named full-width supplied-value jiffies64 goldens",
        "vectors": len(rows),
        "unique_case_ids": len({case["id"] for case in rows}),
        "unique_entry_argument_vectors": len({(case["entry"], case["args"]) for case in rows}),
        "parameter_words": sum(len(case["args"]) for case in rows),
        "exports": counts,
        "original_categories": original_cases.summary()["categories"],
        "result_encoding": "canonical integer 0 or 1; HIA bool result code 5",
        "output_buffers": 0,
    }

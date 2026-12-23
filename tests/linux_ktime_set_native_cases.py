"""Adapt the fixed ktime_set corpus to the ordinary scalar native interface."""
import linux_ktime_set_v1_cases as source_cases
import linux_ktime_set_v1_reference as reference

EXPORTS = reference.EXPORTS


def _arguments(case, entry_key):
    if type(case) is not dict or set(case) != {"id", entry_key, "args", "output_index"}:
        raise ValueError("exact scalar case fields")
    if type(case["id"]) is not str or not case["id"]:
        raise ValueError("nonempty string case identity")
    if type(case[entry_key]) is not str or case[entry_key] not in EXPORTS:
        raise ValueError("exact scalar entry")
    if type(case["args"]) not in (list, tuple) or len(case["args"]) != 2:
        raise ValueError("two complete raw words")
    if case["output_index"] is not None:
        raise ValueError("scalar case has no output view")
    return tuple(reference.raw_word(value) for value in case["args"])


def selected_cases():
    rows = []
    for original in source_cases.selected_cases():
        arguments = _arguments(original, "export")
        rows.append({"id": original["id"], "entry": original["export"],
                     "args": arguments, "output_index": None})
    return rows


def expected(case):
    arguments = _arguments(case, "entry")
    return reference.expected_words(*arguments), list(arguments)

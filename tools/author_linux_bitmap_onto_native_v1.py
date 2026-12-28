#!/usr/bin/env python3
"""Check the exact retained-source derivation for native bitmap_onto execution."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_onto_native_v1"


def identity(path):
    raw = path.read_bytes()
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def function_text(source, name):
    tree = ast.parse(source)
    matches = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
               and node.name == name]
    assert len(matches) == 1
    node = matches[0]
    return "\n".join(source.splitlines()[node.lineno - 1:node.end_lineno])


def validate():
    assert __debug__ and not sys.flags.optimize
    derivation = json.loads((FIXTURES / "source-derivation.json").read_bytes())
    assert derivation["whole_file_inverse_required"] is True
    assert derivation["source_hia_unchanged"] is True
    assert derivation["original_performance_status"] == "BLOCKED"
    for key in ("parent_runner", "parent_adapter"):
        pin = derivation[key]
        observed = identity(ROOT / pin["path"])
        for field in ("bytes", "sha256", "git_blob"):
            if field in pin:
                assert observed[field] == pin[field], (key, field)
    original = (ROOT / derivation["parent_runner"]["path"]).read_text()
    successor = (ROOT / derivation["runner_path"]).read_text()
    derived = original
    edits = derivation["runner_replacements"]
    assert len(edits) == 6
    for edit in edits:
        assert derived.count(edit["before"]) == 1
        derived = derived.replace(edit["before"], edit["after"])
    assert successor == derived
    inverse = successor
    for edit in reversed(edits):
        assert inverse.count(edit["after"]) == 1
        inverse = inverse.replace(edit["after"], edit["before"])
    assert inverse == original
    parent_adapter = (ROOT / derivation["parent_adapter"]["path"]).read_text()
    adapter = (ROOT / derivation["adapter_path"]).read_text()
    for name in derivation["unchanged_adapter_functions"]:
        assert function_text(parent_adapter, name) == function_text(adapter, name)
    manifest_path = ROOT / derivation["frozen_source_manifest"]["path"]
    assert identity(manifest_path)["git_blob"] == derivation["frozen_source_manifest"]["git_blob"]
    manifest = json.loads(manifest_path.read_bytes())
    assert manifest["count"] == len(manifest["files"]) == 78
    sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
    import linux_bitmap_onto_native_cases_v1 as cases
    projected = [{key: row[key] for key in ("path", "bytes", "sha256", "git_blob", "mode")}
                 for row in manifest["files"]]
    assert projected == list(cases.AUTHOR_DATA_PINS)
    paths = cases.author_data_paths(ROOT, component="bitmap_onto")
    assert len(paths) == 86
    assert cases.PLANNED_ALIGNMENTS == tuple(range(8))
    all_rows = cases.selected_cases()
    assert len(all_rows) == 4112 and len({row["id"] for row in all_rows}) == 4112
    protected = {}
    before_functions = {node.name: node for node in ast.parse(original).body
                        if isinstance(node, ast.FunctionDef)}
    after_functions = {node.name: node for node in ast.parse(successor).body
                       if isinstance(node, ast.FunctionDef)}
    assert before_functions.keys() == after_functions.keys()
    for name in before_functions:
        if name in ("source_paths", "campaign_alignments", "decode_saved"):
            continue
        assert ast.dump(before_functions[name], include_attributes=False) == ast.dump(
            after_functions[name], include_attributes=False), name
        protected[name] = "UNCHANGED"
    return dict(schema="heptakernel.bitmap-onto-native-source-derivation-check.v1",
                status="PASS", frozen_original_sources=78, bound_author_inputs=len(paths),
                whole_file_inverse=True, runner_edit_groups=6,
                unchanged_runner_functions=protected, unchanged_pin_validator=True,
                source_cases=3984, literal_cases=128, planned_native_calls=32896,
                source_identity=identity(ROOT / "src/linux_bitmap_onto_v1.hepta"),
                original_performance_status="BLOCKED", new_subject_calls=0,
                new_guest_executions=0, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
    output = args.output
    assert output.is_absolute() and output.resolve() == output
    output.mkdir(parents=True, exist_ok=False)
    result = validate()
    (output / "report.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in ("status", "frozen_original_sources",
          "source_cases", "literal_cases", "planned_native_calls", "new_subject_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()

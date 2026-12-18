#!/usr/bin/env python3
"""Read local source copies, parse syntax and check literal pins; execute no candidate."""
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_ALL_BYTES = 128 * 1024 * 1024

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read_local(relative):
    p = ROOT / relative
    assert p.is_relative_to(ROOT) and p.resolve(strict=True) == p
    before = p.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    assert stat.S_IMODE(before.st_mode) == 0o600 and before.st_size <= MAX_FILE_BYTES
    raw = p.read_bytes()
    after = p.lstat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode)
    assert len(raw) == after.st_size
    return raw

def constants(tree):
    result = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                result[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                pass
    return result

assert not sys.flags.optimize and __debug__
inputs_raw = read_local("inputs.json")
inputs = json.loads(inputs_raw)
assert len(inputs["fixed_sources"]) == inputs["expected_FIXED_source_count"] == 36
source_rows = {row["local_path"]: row for row in inputs["fixed_sources"]}
for pair in inputs["sources"]:
    for name in ("baseline", "candidate"):
        row = pair[name]
        if row["local_path"] in source_rows:
            assert source_rows[row["local_path"]] == row
        else:
            source_rows[row["local_path"]] = row
expected = set(source_rows) | {"inputs.json", "checks/verify_source_delta.py"}
actual = {str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file()}
assert actual == expected
raws = {path: read_local(path) for path in sorted(expected)}
assert sum(map(len, raws.values())) <= MAX_ALL_BYTES
for path, row in source_rows.items():
    assert identity(raws[path]) == row["identity"], path
assert sum(row["identity"]["bytes"] for row in inputs["fixed_sources"]) == inputs["expected_FIXED_source_bytes"] == 814996

trees = {}
for path, row in source_rows.items():
    name = row["repository_path"]
    if name.endswith(".py") or name.endswith(".py.in") or name.endswith(".py.txt"):
        trees[path] = ast.parse(raws[path].decode("utf-8"), filename=path)

results, pins = [], {}
for pair in inputs["sources"]:
    old_path, new_path = pair["baseline"]["local_path"], pair["candidate"]["local_path"]
    old_text, new_text = raws[old_path].decode("utf-8"), raws[new_path].decode("utf-8")
    old_tree, new_tree = trees[old_path], trees[new_path]
    before = {n.name: ast.get_source_segment(old_text, n) for n in old_tree.body
              if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    after = {n.name: ast.get_source_segment(new_text, n) for n in new_tree.body
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    assert before == after, pair["role"]
    old_constants, new_constants = constants(old_tree), constants(new_tree)
    assert old_constants["ACTUAL_BINDING"] is None and new_constants["ACTUAL_BINDING"] is None
    pins[pair["role"]] = new_constants
    results.append({"role": pair["role"], "baseline": identity(raws[old_path]),
                    "candidate": identity(raws[new_path]), "unchanged_definition_names": list(before),
                    "ACTUAL_BINDING": None})

contract_row = inputs["output_contract"]
contract_raw = raws[contract_row["local_path"]]
assert identity(contract_raw) == contract_row["identity"]
contract = json.loads(contract_raw)
contract_pin = {"path": contract_row["repository_path"], **identity(contract_raw)}
native = contract["producers"]["whole_link_binding"]
assert pins["context"]["HELPER_SOURCES"]["native"] == native
assert pins["encloser"]["NATIVE"] == native
assert pins["observer"]["HELPER_SOURCES"]["native"] == native
for role in ("context", "encloser", "observer"):
    assert pins[role]["OUTPUT_CONTRACT"] == contract_pin
for role in ("context", "encloser"):
    row = next(item for item in inputs["sources"] if item["role"] == role)["candidate"]
    pin = {"path": row["repository_path"], **row["identity"]}
    if role == "context":
        assert pins["encloser"]["CONTEXT"] == pin
        assert pins["observer"]["CONTEXT_BASE"] == pin
    else:
        assert pins["saved-review"]["ENCLOSER"] == pin
assert pins["saved-review"]["BUILDER"] == inputs["bound_builder"]
assert pins["saved-review"]["WORKFLOW"] == inputs["workflow"]
assert pins["saved-review"]["SOURCE_COMMIT"] == "b1161076e2717739daf7df8b403bcd9b95598b23"
assert pins["saved-review"]["RUN_ID"] == "50261991063"
assert contract["graph_provenance"]["unmodified_byte_helpers"] == ["e3c89ed7767fbe587157c38ac169e7585f174e7d"]
repair = contract["graph_provenance"]["terminal_admission_repair"]
assert repair["changed_function"] == "admit_objects" and len(repair["byte_identical_functions"]) == 9
for path, raw in raws.items():
    assert read_local(path) == raw, path

result = {"schema": "heptakernel.vm-account-terminal-closure-local-AST-check.v1",
          "status": "SOURCE_AST_AND_FIXED36_INTERFACE_PASS",
          "python": {"version": sys.version, "implementation": sys.implementation.name,
                     "optimize": sys.flags.optimize, "executable": sys.executable},
          "method": identity(raws["checks/verify_source_delta.py"]),
          "input_manifest": identity(inputs_raw),
          "fixed_source_count": 36, "fixed_source_bytes": 814996,
          "parsed_python_source_count": len(trees),
          "sources": results, "literal_pin_interfaces_equal": True,
          "actual_bindings_remain_None": True,
          "complete_local_source_readback": {p: {"mode": 384, **identity(raws[p])} for p in sorted(raws)},
          "local_inputs_bytes": sum(map(len, raws.values())),
          "candidate_module_imports": 0, "candidate_function_calls": 0,
          "original_subject_processes": 0,
          "scope": "Syntax and literal/source identity checks only. No loader, context, observer, saved review, prove, Analyzer, native or guest invocation."}
encoded = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
assert len(encoded) <= MAX_FILE_BYTES and result["local_inputs_bytes"] + len(encoded) <= MAX_ALL_BYTES
target = ROOT / "checks/result.json"
fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "wb") as stream:
    stream.write(encoded)
    stream.flush()
    os.fsync(stream.fileno())
assert target.read_bytes() == encoded
print(json.dumps({"status": result["status"], "report": identity(encoded),
                  "fixed_sources": 36, "parsed_python_sources": len(trees),
                  "original_subject_processes": 0}, sort_keys=True))

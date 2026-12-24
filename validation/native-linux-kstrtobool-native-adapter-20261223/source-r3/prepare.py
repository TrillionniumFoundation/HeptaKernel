#!/usr/bin/env python3
"""Prepare an immutable adapter candidate with stdlib I/O and AST only."""
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

FIELDS = ("bytes", "sha256", "git_blob", "mode")

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw, mode):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}

def stable(path):
    before = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "canonical regular file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    keys = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in keys), "changed file: " + str(path))
    return raw, identity(raw, stat.S_IMODE(before.st_mode))

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode), "symlink")
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode), "special file")
        result[path.relative_to(root).as_posix()] = stable(path)[1]
    return result

def write(path, raw, mode=0o644):
    require(not path.exists() and not path.is_symlink(), "fresh file")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    require(stable(path)[1] == identity(raw, mode), "full file readback")
    return identity(raw, mode)

def emit(path, value):
    return write(path, (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())

def literal(tree, name):
    nodes = [n.value for n in tree.body if isinstance(n, ast.Assign) and
             len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    require(len(nodes) == 1, "unique literal " + name)
    value = nodes[0]
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "tuple":
        require(len(value.args) == 1 and not value.keywords, "tuple literal wrapper")
        value = value.args[0]
    if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and
            isinstance(value.func.value, ast.Name) and value.func.value.id == "json" and
            value.func.attr == "loads"):
        require(len(value.args) == 1 and not value.keywords, "json literal wrapper")
        return json.loads(ast.literal_eval(value.args[0]))
    return ast.literal_eval(value)

def apply_inverse(parent, current, proof):
    parent_pin = proof["parent_identity"]
    current_pin = proof.get("current_identity", proof.get("candidate_identity"))
    for text, pin in ((parent, parent_pin), (current, current_pin)):
        measured = identity(text.encode(), 0o644)
        require(pin is not None and measured["bytes"] == pin["bytes"] and
                measured["sha256"] == pin["sha256"] and
                measured["git_blob"] == pin["git_blob_sha"], "whole proof identity")
    forward = parent
    positions = []
    for edit in proof["edits"]:
        position, old, new = edit["position"], edit["old"], edit["new"]
        require(set(edit) in ({"label", "position", "old", "new"},
                              {"label", "position", "count", "old", "new"}) and
                type(edit["label"]) is str and bool(edit["label"]) and
                ("count" not in edit or
                 (type(edit["count"]) is int and edit["count"] == 1)) and
                type(position) is int and type(old) is str and type(new) is str and
                0 <= position <= len(forward) and
                forward[position:position + len(old)] == old, "exact sequential span")
        if old:
            require(forward.count(old) == 1 and forward.index(old) == position,
                    "unique sequential old span")
        positions.append(position)
        forward = forward[:position] + new + forward[position + len(old):]
    require(forward == current, "whole forward")
    restored = current
    for edit in reversed(proof["edits"]):
        position, old, new = edit["position"], edit["old"], edit["new"]
        require(restored[position:position + len(new)] == new, "exact inverse span")
        restored = restored[:position] + old + restored[position + len(new):]
    require(restored == parent, "whole inverse")
    return positions

def no_machine(event, args):
    if (event.startswith(("subprocess.", "ctypes.", "socket.", "os.exec", "os.spawn")) or
            event in ("os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp", "pty.spawn")):
        raise PermissionError("pure preparation refuses " + event)

def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and not sys.flags.optimize, "isolated source preparation")
    sys.addaudithook(no_machine)
    stdin = sys.stdin.buffer.read()
    payload = json.loads(stdin)
    base, original = Path(payload["base"]), Path(payload["original_root"])
    require(base.is_absolute() and base.resolve() == base and not base.exists(), "fresh canonical base")
    require(original.is_absolute() and original.resolve(strict=True) == original, "canonical original root")
    require(base not in original.parents and original not in base.parents, "disjoint original and candidate")
    expected_original = {row["path"]: {k: row[k] for k in FIELDS} for row in payload["original_files"]}
    require(len(expected_original) == len(payload["original_files"]), "unique original rows")
    before = inventory(original)
    require(before == expected_original, "complete original source tree")
    replacements = {row["path"]: row for row in payload["new_files"] if row["path"] in before}
    require(set(replacements) == {
        "compatibility/native-linux-kstrtobool-v1-linux-source-lock.json",
        "tools/author_linux_kstrtobool_v1.py"}, "only the two explicit discovery replacements")
    for relative, row in replacements.items():
        require(row["expected_old"] == before[relative], "complete replacement preimage")
    require(len({row["path"] for row in payload["new_files"]}) == len(payload["new_files"]),
            "unique new source rows")
    require(len({row["path"] for row in payload["review_files"]}) == len(payload["review_files"]),
            "unique review rows")
    for row in payload["new_files"] + payload["review_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and relative.as_posix() == row["path"] and
                relative.parts and all(part not in ("", ".", "..") for part in relative.parts),
                "normalized relative payload path")
        require(identity(row["text"].encode(), row["mode"]) ==
                {key: row[key] for key in FIELDS}, "full payload bytes SHA Git and mode")
    base.mkdir(mode=0o700)
    root, review, out = base / "HeptaKernel", base / "review", base / "preparation-r1"
    root.mkdir(); review.mkdir(); out.mkdir()
    write(review / "preparation-input.json", stdin)
    write(review / "prepare.py", payload["driver"].encode())
    for relative, pin in before.items():
        raw, actual = stable(original / relative)
        require(actual == pin, "original changed")
        if relative not in replacements:
            write(root / relative, raw, pin["mode"])
    new_rows = []
    for row in payload["new_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts, "new relative path")
        raw = row["text"].encode()
        require(identity(raw, row["mode"]) == {key: row[key] for key in FIELDS},
                "new whole bytes SHA Git and mode")
        pin = write(root / relative, raw, row["mode"])
        new_rows.append({"path": row["path"], **pin})
    review_rows = []
    for row in payload["review_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts, "review relative path")
        raw = row["text"].encode()
        require(identity(raw, row["mode"]) == {key: row[key] for key in FIELDS},
                "review whole bytes SHA Git and mode")
        pin = write(review / relative, raw, row["mode"])
        review_rows.append({"path": row["path"], **pin})
    staged = inventory(root)
    require(set(staged) == set(before) | {row["path"] for row in new_rows}, "exact staged tree")
    require(all(staged[p] == pin for p, pin in before.items() if p not in replacements),
            "all unmodified original bytes and modes retained")
    require(all(staged[p] == {key: row[key] for key in FIELDS}
                for p, row in replacements.items()), "exact two fresh-target replacements")
    trees = {p: ast.parse(stable(root / p)[0], filename=str(root / p))
             for p in staged if p.endswith(".py")}
    for row in review_rows:
        if row["path"].endswith((".py", ".py.txt")):
            ast.parse(stable(review / row["path"])[0], filename=str(review / row["path"]))
    lookup = {Path(p).stem: p for p in trees}
    require(len(lookup) == len(trees), "unique source module names")
    edges, stdlib = {}, set()
    for p, tree in trees.items():
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom):
                require(node.level == 0, "explicit import")
                names = [node.module]
            else:
                continue
            for name in names:
                if name in lookup:
                    found.add(lookup[name])
                else:
                    require(name is not None and name.split(".")[0] in sys.stdlib_module_names, "stdlib import only")
                    stdlib.add(name)
        edges[p] = sorted(found)
    test_path = "tests/test_linux_kstrtobool_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_kstrtobool_native_cases",
            "linux_kstrtobool_native_cases",
            "linux_kstrtobool_v1_cases",
            "linux_kstrtobool_v1_reference"}, "exact four functional modules")
    cls = [n for n in trees[test_path].body if isinstance(n, ast.ClassDef) and
           n.name == "AdapterControls"]
    require(len(cls) == 1, "one control class")
    methods = [n.name for n in cls[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    require(len(methods) == 17, "seventeen data/ABI and pure JSON controls")
    frozen = literal(trees[test_path], "FROZEN_INPUTS")
    author_path = "tools/author_linux_kstrtobool_v1.py"
    pins = literal(trees[author_path], "PINS")
    require(len(frozen) == len({row["path"] for row in frozen}) == 19, "nineteen unique frozen data rows")
    require(len(pins) == len({row["path"] for row in pins}) == 10, "ten unique author data pins")
    for row in frozen:
        require(staged[row["path"]] == {k: row[k] for k in FIELDS}, "frozen complete data")
    for row in pins:
        require(staged[row["path"]] == {k: row[k] for k in FIELDS}, "complete author pin")
    fixture = "tests/fixtures/linux_kstrtobool_native_adapter/"
    source16_raw, source16_identity = stable(root / (fixture + "source16-report.json"))
    source16 = json.loads(source16_raw)
    require(source16_identity["git_blob"] == "f5355178e5b4fff63c5b5f00087d2bf4a13eee66" and
            source16["status"] == "PASS" and source16["tests"] == 16 and
            source16["failures"] == source16["errors"] == 0 and
            source16["source_input_count"] == 19 and source16["loaded_project_module_count"] == 5 and
            source16["source_inputs_before"] == source16["source_inputs_after"] == before and
            source16["root"] == str(original) and
            source16["inputs_manifest"]["git_blob"] == payload["original_input_manifest_git"],
            "complete actual SOURCE16 lineage, not a new tuple execution")
    functional = ({r["path"] for r in frozen} | {r["path"] for r in pins} |
                  closure | set(source16["source_inputs_before"]))
    require(functional <= set(staged), "complete declared functional reads")
    adapter_parent = stable(root / (fixture + "linux_kstrtoull_native_cases.py.txt"))[0].decode()
    adapter_text = stable(root / "tests/linux_kstrtobool_native_cases.py")[0].decode()
    adapter_proof = json.loads(stable(root / (fixture + "adapter-whole-inverse.json"))[0])
    adapter_positions = apply_inverse(adapter_parent, adapter_text, adapter_proof)
    alias_proof = json.loads(stable(root / (fixture + "discovery-alias-whole-inverse.json"))[0])
    require({item["path"] for item in alias_proof["changed"]} == set(replacements) and
            len(alias_proof["changed"]) == 2, "exact two discovery alias proofs")
    alias_positions = {}
    for item in alias_proof["changed"]:
        old_raw, old_pin = stable(original / item["path"])
        new_raw, new_pin = stable(root / item["path"])
        require(old_pin == replacements[item["path"]]["expected_old"] and
                new_pin == staged[item["path"]], "whole alias preimage and candidate")
        alias_positions[item["path"]] = apply_inverse(old_raw.decode(), new_raw.decode(), item)
    lock_path = "compatibility/native-linux-kstrtobool-v1-linux-source-lock.json"
    lock_raw = stable(root / lock_path)[0]
    lock = json.loads(lock_raw)
    abi = json.loads(stable(root / "compatibility/native-linux-kstrtobool-v1-abi.json")[0])
    require(lock["commit"] == lock["linux"]["commit"] == abi["linux_reference"]["commit"] and
            {row["commit"] for row in lock["files"]} == {lock["commit"]} and
            len(lock["files"]) == 8, "same-value complete eight-file Linux discovery alias")
    require(literal(trees[author_path], "LINUX_LOCK_BYTES").encode() == lock_raw,
            "complete author lock literal")
    native_parent = stable(root / (fixture + "linux_time64_native.7c49adaa.py.txt"))[0].decode()
    native_proof = json.loads(stable(root / (fixture + "private-runner-proposal.json"))[0])
    native_candidate = native_parent
    for edit in native_proof["edits"]:
        position = edit["position"]
        require(type(position) is int and 0 <= position <= len(native_candidate) and
                native_candidate[position:position + len(edit["old"])] == edit["old"],
                "private proposal sequential span")
        native_candidate = (native_candidate[:position] + edit["new"] +
                            native_candidate[position + len(edit["old"]):])
    native_positions = apply_inverse(native_parent, native_candidate, native_proof)
    require(identity(native_parent.encode(), 0o644)["git_blob"] ==
            "5b3cfed0879095ee570e2cafd629322562af6d92" and
            identity(native_candidate.encode(), 0o644)["git_blob"] ==
            "40ac361c835ffbc1a0072f15c5f184b3f70674a4", "complete private proposal identity")
    require(stable(root / (fixture + "linux_time64_native.kstrtobool.proposed.py.txt"))[0].decode() ==
            native_candidate, "complete private candidate retained only as a text fixture")
    controls_current = stable(root / test_path)[0].decode()
    controls_identity = identity(controls_current.encode(), 0o644)
    require(controls_identity["git_blob"] == "fa4723c31f4acf6ed7491b9df839c8cac9611a48",
            "complete reviewed independent controls")
    controls_parent = stable(root / (fixture + "test_linux_kstrtoull_native_cases.py.txt"))[0].decode()
    controls_proof = json.loads(stable(review / "controls-whole-inverse.json")[0])
    controls_positions = apply_inverse(controls_parent, controls_current, controls_proof)
    auditor_parent = stable(review / "adapter16-auditor.parent.py.txt")[0].decode()
    auditor = stable(review / "adapter-source-audit.py")[0].decode()
    auditor_proof = json.loads(stable(review / "auditor-whole-inverse.json")[0])
    auditor_positions = apply_inverse(auditor_parent, auditor, auditor_proof)
    def functions(text):
        lines = text.splitlines(keepends=True)
        result = {}
        for node in ast.parse(text).body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                result[node.name] = "".join(lines[start - 1:node.end_lineno])
        return result
    parent_adapter_functions, adapter_functions = functions(adapter_parent), functions(adapter_text)
    require(parent_adapter_functions["_checked_pin"] == adapter_functions["_checked_pin"],
            "complete original canonical source reader")
    old_native_functions, new_native_functions = functions(native_parent), functions(native_candidate)
    require(set(old_native_functions) == set(new_native_functions), "complete native function names")
    unchanged_native = [name for name in old_native_functions
                        if name not in {"source_paths", "campaign_alignments", "validate_observation"}]
    require(unchanged_native == native_proof["unchanged_function_names"] and
            len(unchanged_native) == 35 and
            all(old_native_functions[name] == new_native_functions[name] for name in unchanged_native),
            "all thirty-five unchanged complete native functions")
    classes = [{node.name: ast.get_source_segment(text, node)
                for node in ast.parse(text).body if isinstance(node, ast.ClassDef)}
               for text in (native_parent, native_candidate)]
    require(set(classes[0]) == {"GuardedRoot"} and classes[0] == classes[1], "complete GuardedRoot unchanged")
    pure_names = ("guard", "encoded_arguments", "validate_observation")
    allowed_calls = {"bytes", "range", "isinstance", "enumerate", "encoded_arguments",
                     "type", "set", "all", "len", "zip", "guard"}
    allowed_attributes = {"expected", "hex", "sort", "append"}
    pure_function_identities = {}
    for label, text in (("parent", native_parent), ("candidate", native_candidate)):
        top = ast.parse(text)
        selected = []
        for name in pure_names:
            nodes = [node for node in top.body if isinstance(node, ast.FunctionDef) and node.name == name]
            require(len(nodes) == 1, "one complete pure observer function " + name)
            selected.append(nodes[0])
        for node in ast.walk(ast.Module(body=selected, type_ignores=[])):
            require(not isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal,
                    ast.AsyncFunctionDef, ast.Await, ast.Yield, ast.YieldFrom)),
                    "pure extracted AST has no imports or dynamic global statements")
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    require(node.func.id in allowed_calls, "pure extracted named call")
                else:
                    require(isinstance(node.func, ast.Attribute) and
                            node.func.attr in allowed_attributes, "pure extracted attribute call")
        complete = functions(text)
        pure_function_identities[label] = {name: identity(complete[name].encode(), 0o644) for name in pure_names}
    pure_json_observer = {
        "functions": list(pure_names),
        "source_files": {fixture + name: staged[fixture + name] for name in (
            "linux_time64_native.7c49adaa.py.txt", "linux_time64_native.kstrtobool.proposed.py.txt")},
        "allowed_named_calls": sorted(allowed_calls), "allowed_attribute_calls": sorted(allowed_attributes),
        "code_filename": str(root / test_path), "complete_runner_module_imported_or_executed": False,
        "preparation_compiles_or_executes_extracted_functions": False,
    }
    audit_classes = []
    for text in (auditor_parent, auditor):
        lines = text.splitlines(keepends=True)
        nodes = [node for node in ast.parse(text).body if isinstance(node, ast.ClassDef) and node.name == "Audit"]
        require(len(nodes) == 1, "one complete audit boundary")
        audit_classes.append("".join(lines[nodes[0].lineno - 1:nodes[0].end_lineno]))
    require(audit_classes[0] == audit_classes[1], "complete unchanged Audit class")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    selection = {
        "schema": "heptakernel.kstrtobool-adapter-source-selection.v1",
        "base": str(base), "root": str(root),
        "source_context_commit": payload["source_context_commit"],
        "source16_input_manifest": payload["original_input_manifest_git"],
        "original_source_root": str(original),
        "files": [{"path": path, **pin} for path, pin in sorted(staged.items())],
        "functional_source_paths": sorted(functional),
        "expected_project_modules": modules, "test_methods": methods,
        "stdlib_files": stdlib_files,
        "new_project_imports": sorted(modules),
        "source16_reruns": 0, "new_machine_executions": 0,
        "pure_json_observer": pure_json_observer,
        "shared_registration": "Independent adapter and three reviewed pure JSON functions only; no complete native runner module is imported or executed."
    }
    selection_id = emit(review / "selection.json", selection)
    inputs_id = emit(out / "inputs.json", {"root": str(root), "files": staged})
    auditor_id = stable(review / "adapter-source-audit.py")[1]
    source_output = base / "source-controls-r1"
    request = {
        "host": "desktop", "executable": "/usr/bin/python3",
        "args": ["-I", "-S", "-B", str(review / "adapter-source-audit.py"),
                 "--selection", str(review / "selection.json"),
                 "--selection-sha256", selection_id["sha256"],
                 "--driver-sha256", auditor_id["sha256"],
                 "--inputs", str(out / "inputs.json"),
                 "--inputs-sha256", inputs_id["sha256"],
                 "--output", str(source_output)],
        "cwd": str(base), "stdin": "",
        "env": {"LC_ALL": "C.UTF-8", "TZ": "UTC",
                "TMPDIR": str(source_output / "temporary")},
        "timeout_seconds": 900, "memory_max_bytes": 2147483648, "nice": 10,
        "idempotency_key": "hepta-kstrtobool-native-adapter-17-source-controls-r3-6caa"
    }
    request_id = emit(review / "exact-source-request.NOT-EXECUTED.json", request)
    after_original = inventory(original)
    after_candidate = inventory(root)
    require(before == after_original == expected_original, "original source tree unchanged")
    require(staged == after_candidate, "new candidate unchanged")
    require(not any(getattr(m, "__file__", None) and
                    str(getattr(m, "__file__")).startswith(str(root))
                    for m in sys.modules.values()), "no project modules imported")
    report = {
        "schema": "heptakernel.kstrtobool-native-adapter-preparation.v1",
        "status": "PREPARED", "base": str(base), "root": str(root),
        "original_root": str(original), "original_before": before,
        "original_after": after_original, "original_source_file_count": len(before),
        "source_inputs_before": staged, "source_inputs_after": after_candidate,
        "physical_source_count": len(staged), "python_ast_count": len(trees),
        "functional_source_paths": sorted(functional), "functional_source_count": len(functional),
        "functional_ast_modules": modules, "functional_ast_count": len(modules),
        "ast_import_edges": edges, "stdlib_import_names": sorted(stdlib),
        "new_files": new_rows, "review_files": review_rows,
        "source16_original_tree_unchanged": True, "source16_reruns": 0,
        "source16_original_report": source16_identity,
        "fresh_candidate_alias_replacements": sorted(replacements),
        "test_methods": methods, "source_controls": 17,
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_discovery_alias_inverse_positions": alias_positions,
        "complete_private_proposal_inverse_positions": native_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "complete_controls_inverse_positions": controls_positions,
        "independent_controls": controls_identity,
        "independent_controls_parentage": "Seventeen reviewed adapter/JSON methods derived by full inverse from the executed unsigned sixteen-method suite; no candidate execution inherited.",
        "complete_Audit_class_unchanged": True,
        "complete_adapter_checked_pin_unchanged": True,
        "unchanged_native_functions": unchanged_native, "complete_GuardedRoot_unchanged": True,
        "pure_json_observer": pure_json_observer,
        "pure_function_ast_identities": pure_function_identities,
        "private_runner_module_imported_or_executed": False,
        "private_candidate_retained_as_text_fixture": True,
        "author_data_pins": pins, "stdlib_files": stdlib_files,
        "selection": selection_id, "input_manifest": inputs_id,
        "auditor": auditor_id, "exact_source_request": request_id,
        "exact_source_request_state": "UNEXECUTED_PENDING_ROOT_REVIEW",
        "execution": {"project_imports": 0, "model_calls": 0, "source_tests": 0,
                      "compiler": 0, "decoder": 0, "gate": 0,
                      "subject_load": 0, "subject_call": 0, "guest": 0}
    }
    report_id = emit(out / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(staged),
                      "functional_reads": len(functional), "functional_modules": len(modules),
                      "python_asts": len(trees), "new_tests": 17,
                      "project_execution": 0, "report": str(out / "report.json"),
                      "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

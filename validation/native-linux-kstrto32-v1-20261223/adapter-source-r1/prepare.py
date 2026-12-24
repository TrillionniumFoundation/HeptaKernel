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
        require(type(position) is int and type(edit["count"]) is int and
                edit["count"] == 1 and 0 <= position <= len(forward) and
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
    require(len(expected_original) == len(payload["original_files"]) == 32, "exact32 unique original rows")
    before = inventory(original)
    require(before == expected_original, "complete original source tree")
    replacements = {row["path"]: row for row in payload["new_files"] if row["path"] in before}
    require(not replacements, "all32 core files are unchanged; no replacement is admitted")
    for relative, row in replacements.items():
        require(row["expected_old"] == before[relative], "complete replacement preimage")
    require(len({row["path"] for row in payload["new_files"]}) == len(payload["new_files"]) == 13,
            "exact13 unique new source rows")
    require(len({row["path"] for row in payload["review_files"]}) == len(payload["review_files"]) == 7,
            "exact7 unique review rows")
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
    require(len(staged) == 45 and set(staged) == set(before) | {row["path"] for row in new_rows},
            "exact45 staged tree")
    require(all(staged[p] == pin for p, pin in before.items()),
            "all32 original bytes and modes retained")
    require(not replacements, "zero fresh-target replacements")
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
    test_path = "tests/test_linux_kstrto32_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_kstrto32_native_cases",
            "linux_kstrto32_native_cases",
            "linux_kstrto32_v1_cases",
            "linux_kstrto32_v1_reference"}, "exact four functional modules")
    require(len(trees) == 7, "exact seven source ASTs; only four functional modules")
    cls = [n for n in trees[test_path].body if isinstance(n, ast.ClassDef) and
           n.name == "AdapterControls"]
    require(len(cls) == 1, "one control class")
    methods = [n.name for n in cls[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    require(len(methods) == len(set(methods)) == 22, "twenty-two distinct adapter data/ABI controls")
    frozen = literal(trees[test_path], "FROZEN_INPUTS")
    author_path = "tools/author_linux_kstrto32_v1.py"
    pins = literal(trees[author_path], "PINS")
    require(len(frozen) == len({row["path"] for row in frozen}) == 18, "eighteen unique frozen data rows")
    require(len(pins) == len({row["path"] for row in pins}) == 23, "twenty-three unique author data pins")
    for row in frozen:
        require(staged[row["path"]] == {k: row[k] for k in FIELDS}, "frozen complete data")
    for row in pins:
        require(staged[row["path"]] == {k: row[k] for k in FIELDS}, "complete author pin")
    functional = {r["path"] for r in frozen} | {r["path"] for r in pins} | closure | set(before)
    require(len(functional) == 44 and
            functional == set(staged) - {"docs/native-linux-kstrto32-native-adapter.md"},
            "exact44 functional reads include complete original32 core")
    fixture = "tests/fixtures/linux_kstrto32_native_adapter/"
    adapter_parent = stable(root / (fixture + "linux_kstrtoll_native_cases.py.txt"))[0].decode()
    adapter_text = stable(root / "tests/linux_kstrto32_native_cases.py")[0].decode()
    adapter_proof = json.loads(stable(root / (fixture + "adapter-whole-inverse.json"))[0])
    adapter_positions = apply_inverse(adapter_parent, adapter_text, adapter_proof)
    core_expected_raw = stable(root / (fixture + "core-source-expected-inputs.json"))[0]
    core_expected = json.loads(core_expected_raw)
    require(core_expected["files"] == before, "complete original32 expected bytes and modes")
    unsigned_adapter = stable(root / (fixture + "linux_kstrtoull_native_cases.py.txt"))[0].decode()
    ancestor_proof = json.loads(stable(root / (fixture + "unsigned-to-signed-adapter-whole-inverse.json"))[0])
    unsigned_adapter_positions = apply_inverse(unsigned_adapter, adapter_parent, ancestor_proof)
    lock_path = "compatibility/native-linux-kstrto32-v1-linux-source-lock.json"
    lock_raw = stable(root / lock_path)[0]
    lock = json.loads(lock_raw)
    abi = json.loads(stable(root / "compatibility/native-linux-kstrto32-v1-abi.json")[0])
    require(lock["commit"] == lock["linux"]["commit"] == abi["linux_reference"]["commit"],
            "same-value Linux discovery alias")
    require(literal(trees[author_path], "LINUX_LOCK_BYTES").encode() == lock_raw,
            "complete author lock literal")
    native_parent = stable(root / (fixture + "linux_time64_native.a44a18c3.py.txt"))[0].decode()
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
            "b59b75cf7ed4d3f7cb8dbcb33aa1b91f17467f9c" and
            identity(native_candidate.encode(), 0o644)["git_blob"] ==
            "4338f4711cdd644ddae0628c386d62eb378af813", "complete private proposal identity")
    require(len(native_proof["edits"]) == 4, "only four private registration additions")
    controls_parent = stable(root / (fixture + "test_linux_kstrtoll_native_cases.py.txt"))[0].decode()
    controls_current = stable(root / test_path)[0].decode()
    controls_identity = identity(controls_current.encode(), 0o644)
    require(controls_identity["git_blob"] == "e4357854d7270b6a2627b19c823f9b8dae0142d0",
            "complete reviewed two-entry data controls")
    controls_proof = json.loads(stable(review / "controls-whole-inverse.json")[0])
    controls_positions = apply_inverse(controls_parent, controls_current, controls_proof)
    auditor_parent = stable(review / "adapter19-auditor.parent.py.txt")[0].decode()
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
    for name in ("clone_args", "_checked_pin"):
        require(parent_adapter_functions[name] == adapter_functions[name],
                "complete original adapter helper " + name)
    old_controls_helpers, controls_helpers = functions(controls_parent), functions(controls_current)
    require(set(old_controls_helpers) == set(controls_helpers) and len(controls_helpers) == 13,
            "all thirteen original control helper names retained")
    changed_control_helpers = {name for name in controls_helpers
                               if old_controls_helpers[name] != controls_helpers[name]}
    require(changed_control_helpers == {"row", "check_synthetic"},
            "only explicit entry routing changes two control helpers")
    audit_classes = []
    for text in (auditor_parent, auditor):
        lines = text.splitlines(keepends=True)
        nodes = [node for node in ast.parse(text).body if isinstance(node, ast.ClassDef) and node.name == "Audit"]
        require(len(nodes) == 1, "one complete audit boundary")
        audit_classes.append("".join(lines[nodes[0].lineno - 1:nodes[0].end_lineno]))
    require(audit_classes[0] == audit_classes[1], "complete unchanged Audit class")
    preparer_parent = stable(review / "adapter-preparer.parent.py.txt")[0].decode()
    preparer_current = stable(review / "prepare.py")[0].decode()
    preparer_proof = json.loads(stable(review / "preparer-whole-inverse.json")[0])
    preparer_positions = apply_inverse(preparer_parent, preparer_current, preparer_proof)
    require(len(adapter_positions) == 6 and len(unsigned_adapter_positions) == 8 and
            len(controls_positions) == 27 and len(auditor_positions) == 6,
            "exact complete derivation counts")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    selection = {
        "schema": "heptakernel.kstrto32-adapter-source-selection.v1",
        "base": str(base), "root": str(root),
        "source_context_commit": payload["source_context_commit"],
        "source_core_packet": payload["source_core_packet"],
        "source22_expected_input_selection": payload["original_selection_git"],
        "original_source_root": str(original),
        "files": [{"path": path, **pin} for path, pin in sorted(staged.items())],
        "functional_source_paths": sorted(functional),
        "expected_project_modules": modules, "test_methods": methods,
        "stdlib_files": stdlib_files,
        "new_project_imports": sorted(modules),
        "source22_reruns": 0, "new_machine_executions": 0,
        "shared_registration": "Independent adapter only; no shared source proposal is installed, imported or executed."
    }
    selection_id = emit(review / "selection.json", selection)
    require(selection_id == payload["expected_selection_identity"], "exact independently predicted selection")
    inputs_id = emit(out / "inputs.json", {
        "schema": "heptakernel.kstrto32-native-adapter-inputs.v1",
        "root": str(root), "files": staged})
    expected_inputs_raw, expected_inputs_id = stable(review / "independent-expected-inputs.json")
    require(inputs_id == expected_inputs_id == payload["expected_inputs_identity"] and
            stable(out / "inputs.json")[0] == expected_inputs_raw,
            "complete independent45 manifest bytes and identities")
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
        "timeout_seconds": 1200, "memory_max_bytes": 1073741824, "nice": 10,
        "idempotency_key": "hepta-kstrto32-native-adapter-22-source-controls-r1-6caa"
    }
    require(request == payload["expected_source_request"], "exact independently reviewed future request")
    request_id = emit(review / "exact-source-request.NOT-EXECUTED.json", request)
    after_original = inventory(original)
    after_candidate = inventory(root)
    require(before == after_original == expected_original, "original source tree unchanged")
    require(staged == after_candidate, "new candidate unchanged")
    require(not any(getattr(m, "__file__", None) and
                    str(getattr(m, "__file__")).startswith(str(root))
                    for m in sys.modules.values()), "no project modules imported")
    report = {
        "schema": "heptakernel.kstrto32-native-adapter-preparation.v1",
        "status": "PREPARED", "base": str(base), "root": str(root),
        "original_root": str(original), "original_before": before,
        "original_after": after_original, "original_source_file_count": len(before),
        "source_inputs_before": staged, "source_inputs_after": after_candidate,
        "physical_source_count": len(staged), "python_ast_count": len(trees),
        "functional_source_paths": sorted(functional), "functional_source_count": len(functional),
        "functional_ast_modules": modules, "functional_ast_count": len(modules),
        "ast_import_edges": edges, "stdlib_import_names": sorted(stdlib),
        "new_files": new_rows, "review_files": review_rows,
        "source22_original_tree_unchanged": True, "source22_reruns": 0,
        "fresh_candidate_replacements": sorted(replacements),
        "test_methods": methods, "source_controls": 22,
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_unsigned_to_signed_adapter_positions": unsigned_adapter_positions,
        "complete_private_proposal_inverse_positions": native_positions,
        "complete_controls_inverse_positions": controls_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "complete_preparer_inverse_positions": preparer_positions,
        "independent_controls": controls_identity,
        "independent_controls_parentage": "Passed signed19 data parent, twenty-seven whole edits and twenty-two new data methods; original core SOURCE22 is data only. Parent qualification is not inherited.",
        "complete_control_helper_count": len(controls_helpers),
        "complete_control_helpers_unchanged": sorted(set(controls_helpers) - changed_control_helpers),
        "explicit_entry_control_helpers": sorted(changed_control_helpers),
        "complete_adapter_helpers_unchanged": ["clone_args", "_checked_pin"],
        "complete_Audit_class_unchanged": True,
        "complete_adapter_checked_pin_unchanged": True,
        "private_runner_installed_or_imported": False,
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
                      "python_asts": len(trees), "new_tests": 22,
                      "project_execution": 0, "report": str(out / "report.json"),
                      "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

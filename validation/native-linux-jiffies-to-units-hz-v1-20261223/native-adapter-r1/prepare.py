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
    forward = parent
    positions = []
    for edit in proof["edits"]:
        count, position = forward.count(edit["old"]), forward.index(edit["old"])
        require(count == edit["count"] and position == edit["position"], "exact sequential edit")
        positions.append(position)
        forward = forward.replace(edit["old"], edit["new"], edit["count"])
    require(forward == current, "whole forward")
    restored = current
    for edit in reversed(proof["edits"]):
        require(restored.count(edit["new"]) == edit["count"], "unique inverse")
        restored = restored.replace(edit["new"], edit["old"], edit["count"])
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
    before = inventory(original)
    require(before == expected_original, "complete original source tree")
    base.mkdir(mode=0o700)
    root, review, out = base / "HeptaKernel", base / "review", base / "preparation-r1"
    root.mkdir(); review.mkdir(); out.mkdir()
    write(review / "preparation-input.json", stdin)
    write(review / "prepare.py", payload["driver"].encode())
    for relative, pin in before.items():
        raw, actual = stable(original / relative)
        require(actual == pin, "original changed")
        write(root / relative, raw, pin["mode"])
    new_rows = []
    for row in payload["new_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts, "new relative path")
        raw = row["text"].encode()
        require(identity(raw, row["mode"])["git_blob"] == row["git_blob"], "new whole Git identity")
        pin = write(root / relative, raw, row["mode"])
        new_rows.append({"path": row["path"], **pin})
    review_rows = []
    for row in payload["review_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts, "review relative path")
        raw = row["text"].encode()
        require(identity(raw, row["mode"])["git_blob"] == row["git_blob"], "review whole Git identity")
        pin = write(review / relative, raw, row["mode"])
        review_rows.append({"path": row["path"], **pin})
    staged = inventory(root)
    require(set(staged) == set(before) | {row["path"] for row in new_rows}, "exact additive tree")
    require(all(staged[p] == pin for p, pin in before.items()), "all original bytes and modes retained")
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
    test_path = "tests/test_linux_jiffies_to_units_hz_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_jiffies_to_units_hz_native_cases",
            "linux_jiffies_to_units_hz_native_cases",
            "linux_jiffies_to_units_hz_v1_cases",
            "linux_jiffies_to_units_hz_v1_reference"}, "exact four functional modules")
    cls = [n for n in trees[test_path].body if isinstance(n, ast.ClassDef) and
           n.name == "JiffiesToUnitsNativeCasesControls"]
    require(len(cls) == 1, "one control class")
    methods = [n.name for n in cls[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    require(len(methods) == 16, "sixteen new data/ABI controls")
    frozen = literal(trees[test_path], "FROZEN_INPUTS")
    author_path = "tools/author_linux_jiffies_to_units_hz_v1.py"
    pins = literal(trees[author_path], "PINS")
    for row in frozen:
        require({k: staged[row["path"]][k] for k in ("bytes", "git_blob", "mode")} ==
                {k: row[k] for k in ("bytes", "git_blob", "mode")}, "frozen complete data")
    for row in pins:
        require(staged[row["path"]] == {k: row[k] for k in FIELDS}, "complete author pin")
    functional = {r["path"] for r in frozen} | {r["path"] for r in pins} | closure
    require(functional <= set(staged), "complete declared functional reads")
    fixture = "tests/fixtures/linux_jiffies_to_units_hz_native_adapter/"
    adapter_parent = stable(root / (fixture + "linux_jiffies64_to_units_hz_native_cases.py.txt"))[0].decode()
    adapter_text = stable(root / "tests/linux_jiffies_to_units_hz_native_cases.py")[0].decode()
    adapter_proof = json.loads(stable(root / (fixture + "adapter-whole-inverse.json"))[0])
    adapter_positions = apply_inverse(adapter_parent, adapter_text, adapter_proof)
    native_parent = stable(root / (fixture + "linux_time64_native.0b8c.py.txt"))[0].decode()
    controls_parent = stable(review / "adapter16-controls.parent.py.txt")[0].decode()
    controls_current = stable(root / test_path)[0].decode()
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
    old_functions, new_functions = functions(controls_parent), functions(controls_current)
    require(set(old_functions) == set(new_functions), "complete control helper set retained")
    changed_functions = [n for n in old_functions if old_functions[n] != new_functions[n]]
    require(changed_functions == [], "all original top-level control helpers unchanged")
    require(identity(native_parent.encode(), 0o644)["git_blob"] ==
            "37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9", "unchanged generic interface fixture")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    selection = {
        "schema": "heptakernel.jiffies-word-units-adapter-source-selection.v1",
        "base": str(base), "root": str(root),
        "source_context_commit": payload["source_context_commit"],
        "source26_input_selection": payload["original_selection_git"],
        "original_source_root": str(original),
        "files": [{"path": path, **pin} for path, pin in sorted(staged.items())],
        "functional_source_paths": sorted(functional),
        "expected_project_modules": modules, "test_methods": methods,
        "stdlib_files": stdlib_files,
        "new_project_imports": sorted(modules),
        "source26_reruns": 0, "new_machine_executions": 0,
        "shared_registration": "Independent adapter only; no shared source proposal is installed, imported or executed."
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
        "timeout_seconds": 1200, "memory_max_bytes": 1073741824, "nice": 10,
        "idempotency_key": "hepta-jiffies-word-units-hz-native-adapter-16-source-controls-r1-6caa"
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
        "schema": "heptakernel.jiffies-word-units-native-adapter-preparation.v1",
        "status": "PREPARED", "base": str(base), "root": str(root),
        "original_root": str(original), "original_before": before,
        "original_after": after_original, "original_source_file_count": len(before),
        "source_inputs_before": staged, "source_inputs_after": after_candidate,
        "physical_source_count": len(staged), "python_ast_count": len(trees),
        "functional_source_paths": sorted(functional), "functional_source_count": len(functional),
        "functional_ast_modules": modules, "functional_ast_count": len(modules),
        "ast_import_edges": edges, "stdlib_import_names": sorted(stdlib),
        "new_files": new_rows, "review_files": review_rows,
        "source26_files_unchanged": True, "source26_reruns": 0,
        "test_methods": methods, "source_controls": 16,
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_controls_inverse_positions": controls_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "controls_changed_helpers": changed_functions,
        "controls_unchanged_helpers": [n for n in old_functions if n not in changed_functions],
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
                      "python_asts": len(trees), "new_tests": 16,
                      "project_execution": 0, "report": str(out / "report.json"),
                      "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

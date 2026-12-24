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
                measured["git_blob"] == pin["git_blob"], "whole proof identity")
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
    require(len({row["path"] for row in payload["new_files"]}) == len(payload["new_files"]) == 12,
            "exact12 unique new source rows")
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
    root, review, out = base / "HeptaKernel", base / "review", base / "preparation-r3"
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
    require(len(staged) == 44 and set(staged) == set(before) | {row["path"] for row in new_rows},
            "exact44 staged tree")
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
    test_path = "tests/test_linux_hweight_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_hweight_native_cases",
            "linux_hweight_native_cases",
            "linux_hweight_v1_cases",
            "linux_hweight_v1_reference"}, "exact four functional modules")
    require(len(trees) == 7, "exact seven source ASTs; only four functional modules")
    cls = [n for n in trees[test_path].body if isinstance(n, ast.ClassDef) and
           n.name == "HweightNativeAdapterTests"]
    require(len(cls) == 1, "one control class")
    methods = [n.name for n in cls[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    require(len(methods) == len(set(methods)) == 16, "sixteen distinct scalar adapter data/ABI controls")
    frozen = literal(trees[test_path], "SOURCE_PINS")
    fixture_pins = literal(trees[test_path], "FIXTURE_PINS")
    declared = literal(trees[test_path], "ALL_INPUT_PATHS")
    author_path = "tools/author_linux_hweight_v1.py"
    pins = literal(trees[author_path], "PINS")
    adapter_path = "tests/linux_hweight_native_cases.py"
    adapter_pins = literal(trees[adapter_path], "AUTHOR_DATA_PINS")
    require(type(frozen) is dict and frozen == before and len(frozen) == 32,
            "exact complete original32 data identity mapping")
    require(type(fixture_pins) is dict and len(fixture_pins) == 6,
            "six whole parent/private data fixtures")
    require(type(declared) is list and len(declared) == len(set(declared)) == 44
            and set(declared) == set(staged), "exact44 source-control declaration")
    require(len(pins) == len({row["path"] for row in pins}) == 23 and adapter_pins == pins,
            "complete identical23 author/adapter data pins")
    for name, pin in frozen.items():
        require(staged[name] == pin, "frozen complete original source data")
    for name, pin in fixture_pins.items():
        require(staged[name] == pin, "complete literal fixture identity")
    for row in pins:
        require(staged[row["path"]] == {k: row[k] for k in FIELDS}, "complete author pin")
    functional = set(declared)
    require(functional == set(staged), "all44 functional reads include full snapshot/doc/proof controls")
    fixture = "tests/fixtures/linux_hweight_native_adapter/"
    adapter_parent = stable(root / (fixture + "adapter-parent.py.txt"))[0].decode()
    adapter_text = stable(root / adapter_path)[0].decode()
    adapter_proof = json.loads(stable(root / (fixture + "adapter-whole-inverse.json"))[0])
    adapter_positions = apply_inverse(adapter_parent, adapter_text, adapter_proof)
    pin_reader_parent = stable(root / (fixture + "pin-reader-parent.py.txt"))[0].decode()
    lock_path = "compatibility/native-linux-hweight-v1-linux-source-lock.json"
    lock_raw = stable(root / lock_path)[0]
    lock = json.loads(lock_raw)
    abi = json.loads(stable(root / "compatibility/native-linux-hweight-v1-abi.json")[0])
    require(lock["commit"] == abi["linux_reference"]["commit"] ==
            literal(trees[author_path], "LINUX_COMMIT") ==
            "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d", "fixed Linux commit")
    require(abi["linux_reference"]["lock"] == lock_path, "exact Linux discovery lock")
    require(type(lock["files"]) is list and len(lock["files"]) == 14,
            "fourteen explicit Linux source-lock rows")
    author_by_path = {row["path"]: row for row in pins}
    for row in lock["files"]:
        require(row["local_path"] == row["path"] and row["repository"] == "gregkh/linux"
                and row["commit"] == lock["commit"], "explicit Linux local-path identity")
        require({k: row[k] for k in FIELDS} ==
                {k: author_by_path[row["local_path"]][k] for k in FIELDS},
                "full Linux row equals original author pin")
    source_raw = stable(root / "src/linux_hweight_v1.hepta")[0]
    require({k: identity(source_raw, 0o644)[k] for k in ("bytes", "sha256", "git_blob")} ==
            abi["source_identity"], "complete immutable source/ABI identity")
    names = ["native_linux_hweight" + str(width) + "_v1" for width in (8, 16, 32, 64)]
    require(abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["imports"] == []
            and abi["import_count"] == abi["buffers"] == abi["state"] == 0,
            "original scalar Disjoint/no-memory/import contract")
    require([row["name"] for row in abi["exports"]] == names and
            abi["export_count"] == abi["record_count_expected"] == 4 and
            abi["metadata_bytes_expected"] == 32 + 320 * 4 == 1312 and
            abi["relocations_expected"] == 0, "exact four scalar records/metadata")
    for row in abi["exports"]:
        require(row["parameter_codes"] == [1] and row["result"] == "u64" and
                row["result_code"] == row["scalar_register_words"] == row["metadata_contract"] == 1
                and row["effect_mask"] == 8, "fixed raw-u64 count/trap-effect signature")
    require(literal(trees[adapter_path], "PLANNED_ALIGNMENTS") == (0,) and
            literal(trees[adapter_path], "EXPECTED_TOTAL") == 79700,
            "single scalar pass over complete original corpus")
    native_parent = stable(root / (fixture + "native-parent.py.txt"))[0].decode()
    native_candidate = stable(root / (fixture + "native-candidate.py.txt"))[0].decode()
    native_proof = json.loads(stable(root / (fixture + "private-runner-proposal.json"))[0])
    native_positions = apply_inverse(native_parent, native_candidate, native_proof)
    require(identity(native_parent.encode(), 0o644)["git_blob"] ==
            "3a92f4112a2ae725ddbc33672702a2ad612f4efb" and
            identity(native_candidate.encode(), 0o644)["git_blob"] ==
            "12bd4bf45aa9c22c8f0d71d792487c415872399d",
            "complete historical private proposal identities, not fresh shared preimage")
    require(len(native_proof["edits"]) == 5, "three private registration/data changes plus strict encoded-argument and roots-list validation")
    static_raw = stable(root / (fixture + "static-parent.py.txt"))[0]
    require(identity(static_raw, 0o644)["git_blob"] == "8ee2dcae191015a71a8301a4559e853da09a16a6",
            "whole unchanged ordinary static helper")
    controls_parent = stable(root / (fixture + "controls-parent.py.txt"))[0].decode()
    controls_current = stable(root / test_path)[0].decode()
    controls_identity = identity(controls_current.encode(), 0o644)
    require(controls_identity["git_blob"] == "1d944ce283c8188dc7eaeb99cbe4d4dc490961eb",
            "complete reviewed scalar adapter controls")
    controls_proof = json.loads(stable(root / (fixture + "controls-whole-inverse.json"))[0])
    controls_positions = apply_inverse(controls_parent, controls_current, controls_proof)
    auditor_parent = stable(review / "adapter22-auditor.parent.py.txt")[0].decode()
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
    adapter_functions = functions(adapter_text)
    pin_reader_functions = functions(pin_reader_parent)
    require(adapter_functions["_checked_pin"] == pin_reader_functions["_checked_pin"],
            "complete original checked-pin helper")
    old_controls_helpers, controls_helpers = functions(controls_parent), functions(controls_current)
    native_functions_before, native_functions_after = functions(native_parent), functions(native_candidate)
    require(set(native_functions_before) == set(native_functions_after),
            "all existing native function names retained")
    native_changed = [name for name in native_functions_before
                      if native_functions_before[name] != native_functions_after[name]]
    require(native_changed == ["source_paths", "validate_observation"] and len(native_functions_before) == 38,
            "only source_paths and strict data validation change;36 entire bodies retained")
    native_guards = []
    for text in (native_parent, native_candidate):
        lines = text.splitlines(keepends=True)
        nodes = [node for node in ast.parse(text).body
                 if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
        require(len(nodes) == 1, "one complete ordinary GuardedRoot")
        native_guards.append("".join(lines[nodes[0].lineno - 1:nodes[0].end_lineno]))
    require(native_guards[0] == native_guards[1], "complete unchanged GuardedRoot")
    control_tree = trees[test_path]
    scalar_loader = [node for node in control_tree.body
                     if isinstance(node, ast.FunctionDef) and node.name == "scalar_functions"]
    require(len(scalar_loader) == 1, "one explicit pure native function extractor")
    pure_native_names = literal(ast.Module(body=scalar_loader[0].body, type_ignores=[]), "names")
    require(pure_native_names == ("sha", "component", "expected_records", "validate_cases",
                                 "encoded_arguments", "validate_observation", "campaign_alignments", "guard"),
            "exact8 ordinary pure function names")
    require(all(name in native_functions_before for name in pure_native_names) and
            [name for name in pure_native_names if native_functions_before[name] != native_functions_after[name]]
            == ["validate_observation"],
            "eight explicit pure functions; only strict encoded-argument/roots validator differs")
    static_loader = [node for node in control_tree.body
                     if isinstance(node, ast.FunctionDef) and node.name == "scalar_static"]
    require(len(static_loader) == 1, "one explicit pure static-record extractor")
    returns = [node.value for node in static_loader[0].body if isinstance(node, ast.Return)]
    require(len(returns) == 1 and isinstance(returns[0], ast.Call)
            and isinstance(returns[0].func, ast.Name) and returns[0].func.id == "pure_functions",
            "explicit static pure-function call")
    pure_static_names = ast.literal_eval(returns[0].args[1])
    require(pure_static_names == ("expected_records", "composition"),
            "exact2 original ordinary static-record functions")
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
    require(len(adapter_positions) == 6 and len(native_positions) == 5 and
            len(controls_positions) == 3 and len(auditor_positions) == 7,
            "exact complete derivation counts")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    selection = {
        "schema": "heptakernel.hweight-adapter-source-selection.v1",
        "source_basis_commit": payload["source_context_commit"],
        "repository_context_at_review": payload["repository_context_at_review"],
        "adapter_core_packet": payload["adapter_core_packet"],
        "historical_private_native_parent": "3a92f4112a2ae725ddbc33672702a2ad612f4efb",
        "base": str(base), "root": str(root),
        "source_context_commit": payload["source_context_commit"],
        "source_core_packet": payload["source_core_packet"],
        "source16_expected_input_selection": payload["original_selection_git"],
        "original_source_root": str(original),
        "files": [{"path": path, **pin} for path, pin in sorted(staged.items())],
        "functional_source_paths": sorted(functional),
        "expected_project_modules": modules, "test_methods": methods,
        "stdlib_files": stdlib_files,
        "new_project_imports": sorted(modules),
        "source16_reruns": 0, "new_machine_executions": 0,
        "shared_registration": "Independent adapter only; no shared source proposal is installed, imported or executed."
    }
    selection_id = emit(review / "selection.json", selection)
    require(selection_id == payload["expected_selection_identity"], "exact independently predicted selection")
    inputs_id = emit(out / "inputs.json", {
        "schema": "heptakernel.hweight-native-adapter-inputs.v1",
        "root": str(root), "files": staged})
    expected_inputs_raw, expected_inputs_id = stable(review / "independent-expected-inputs.json")
    require(inputs_id == expected_inputs_id == payload["expected_inputs_identity"] and
            stable(out / "inputs.json")[0] == expected_inputs_raw,
            "complete independent44 manifest bytes and identities")
    auditor_id = stable(review / "adapter-source-audit.py")[1]
    source_output = base / "source-controls-r3"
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
        "idempotency_key": "kernel-boot-ci-hweight-native-adapter-16-source-controls-r3"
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
        "schema": "heptakernel.hweight-native-adapter-preparation.v1",
        "source_basis_commit": payload["source_context_commit"],
        "repository_context_at_review": payload["repository_context_at_review"],
        "adapter_core_packet": payload["adapter_core_packet"],
        "historical_private_native_parent": "3a92f4112a2ae725ddbc33672702a2ad612f4efb",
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
        "fresh_candidate_replacements": sorted(replacements),
        "test_methods": methods, "source_controls": 16,
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_private_proposal_inverse_positions": native_positions,
        "complete_controls_inverse_positions": controls_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "complete_preparer_inverse_positions": preparer_positions,
        "independent_controls": controls_identity,
        "independent_controls_parentage": "Complete order-control parent restored by3 whole edits;16 new scalar-data methods. Original hweight source16 and typed interpreter stay data only.",
        "original_control_helper_names": sorted(old_controls_helpers),
        "new_control_helper_names": sorted(controls_helpers),
        "complete_control_helpers_unchanged": sorted(name for name in
            set(old_controls_helpers) & set(controls_helpers)
            if old_controls_helpers[name] == controls_helpers[name]),
        "old_order_control_methods_executed": 0,
        "complete_adapter_helpers_unchanged": ["_checked_pin"],
        "complete_native_functions_unchanged": sorted(set(native_functions_before) - set(native_changed)),
        "complete_GuardedRoot_unchanged": True,
        "pure_native_function_names": list(pure_native_names),
        "pure_static_function_names": list(pure_static_names),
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
                      "python_asts": len(trees), "new_tests": 16,
                      "project_execution": 0, "report": str(out / "report.json"),
                      "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

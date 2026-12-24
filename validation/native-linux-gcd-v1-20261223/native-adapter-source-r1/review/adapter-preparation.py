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
    require(len(expected_original) == len(payload["original_files"]) == 35, "exact35 unique original rows")
    before = inventory(original)
    require(before == expected_original, "complete original source tree")
    replacements = {row["path"]: row for row in payload["new_files"] if row["path"] in before}
    require(not replacements, "all35 core files are unchanged; no replacement is admitted")
    for relative, row in replacements.items():
        require(row["expected_old"] == before[relative], "complete replacement preimage")
    require(len({row["path"] for row in payload["new_files"]}) == len(payload["new_files"]) == 12,
            "exact12 new candidate paths; no original source replacements")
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
    require(len(staged) == 47 and set(staged) == set(before) | {row["path"] for row in new_rows},
            "exact47 staged tree")
    require(all(staged[p] == pin for p, pin in before.items()),
            "all35 original bytes and modes retained")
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
    test_path = "tests/test_linux_gcd_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_gcd_native_cases",
            "linux_gcd_native_cases",
            "linux_gcd_v1_cases",
            "linux_gcd_v1_reference"}, "exact four functional modules")
    require(len(trees) == 7, "exact seven source ASTs; only four functional modules")
    cls = [n for n in trees[test_path].body if isinstance(n, ast.ClassDef) and
           n.name == "GcdNativeAdapterTests"]
    require(len(cls) == 1, "one control class")
    methods = [n.name for n in cls[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    require(len(methods) == len(set(methods)) == 16, "sixteen distinct scalar adapter data/ABI controls")
    frozen = literal(trees[test_path], "SOURCE_PINS")
    fixture_pins = literal(trees[test_path], "FIXTURE_PINS")
    declared = literal(trees[test_path], "ALL_INPUT_PATHS")
    author_path = "tools/author_linux_gcd_v1.py"
    pins = literal(trees[author_path], "PINS")
    adapter_path = "tests/linux_gcd_native_cases.py"
    adapter_pins = literal(trees[adapter_path], "AUTHOR_DATA_PINS")
    require(type(frozen) is dict and frozen == before and len(frozen) == 35,
            "exact complete original35 data identity mapping")
    require(type(fixture_pins) is dict and len(fixture_pins) == 6,
            "six whole parent/private data fixtures")
    require(type(declared) is list and len(declared) == len(set(declared)) == 47
            and set(declared) == set(staged), "exact47 source-control declaration")
    require(len(pins) == len({row["path"] for row in pins}) == 26 and adapter_pins == pins,
            "complete identical26 author/adapter data pins")
    for name, pin in frozen.items():
        require(staged[name] == pin, "frozen complete original source data")
    for name, pin in fixture_pins.items():
        require(staged[name] == pin, "complete literal fixture identity")
    for row in pins:
        require(staged[row["path"]] == {k: row[k] for k in FIELDS}, "complete author pin")
    functional = set(declared)
    require(functional == set(staged), "all47 functional reads include full snapshot/doc/proof controls")
    fixture = "tests/fixtures/linux_gcd_native_adapter/"
    adapter_parent = stable(root / (fixture + "adapter-parent.py.txt"))[0].decode()
    adapter_text = stable(root / adapter_path)[0].decode()
    adapter_proof = json.loads(stable(root / (fixture + "adapter-whole-inverse.json"))[0])
    adapter_positions = apply_inverse(adapter_parent, adapter_text, adapter_proof)
    pin_reader_parent = stable(root / (fixture + "pin-reader-parent.py.txt"))[0].decode()
    lock_path = "compatibility/native-linux-gcd-v1-linux-source-lock.json"
    lock_raw = stable(root / lock_path)[0]
    lock = json.loads(lock_raw)
    abi = json.loads(stable(root / "compatibility/native-linux-gcd-v1-abi.json")[0])
    require(lock["commit"] == abi["linux_reference"]["commit"] ==
            literal(trees[author_path], "LINUX_COMMIT") ==
            "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d", "fixed Linux commit")
    require(abi["linux_reference"]["lock"] == lock_path, "exact Linux discovery lock")
    require(type(lock["files"]) is list and len(lock["files"]) == 18,
            "eighteen explicit Linux source-lock rows")
    author_by_path = {row["path"]: row for row in pins}
    for row in lock["files"]:
        require(row["local_path"] == row["path"] and row["repository"] == "torvalds/linux"
                and row["commit"] == lock["commit"], "explicit Linux local-path identity")
        require({k: row[k] for k in FIELDS} ==
                {k: author_by_path[row["local_path"]][k] for k in FIELDS},
                "full Linux row equals original author pin")
    source_raw = stable(root / "src/linux_gcd_v1.hepta")[0]
    require({k: identity(source_raw, 0o644)[k] for k in ("bytes", "sha256", "git_blob")} ==
            abi["source_identity"], "complete immutable source/ABI identity")
    names = ["native_linux_gcd" + str(width) + "_v1" for width in (32, 64)]
    require(abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["imports"] == []
            and abi["import_count"] == abi["buffers"] == abi["state"] == 0,
            "original scalar Disjoint/no-memory/import contract")
    require([row["name"] for row in abi["exports"]] == names and
            abi["export_count"] == abi["record_count_expected"] == 2 and
            abi["metadata_bytes_expected"] == 32 + 320 * 2 == 672 and
            abi["relocations_expected"] == 0, "exact two scalar records/metadata")
    for row in abi["exports"]:
        require(row["parameter_codes"] == [1, 1] and row["result"] == "u64" and
                row["result_code"] == row["metadata_contract"] == 1
                and row["scalar_register_words"] == 2
                and row["effect_mask"] == 8, "fixed two-raw-u64 GCD/trap-effect signature")
    require(literal(trees[adapter_path], "PLANNED_ALIGNMENTS") == (0,) and
            literal(trees[adapter_path], "EXPECTED_TOTAL") == 14880,
            "single scalar pass over complete original corpus")
    native_parent = stable(root / (fixture + "native-parent.py.txt"))[0].decode()
    native_candidate = stable(root / (fixture + "native-candidate.py.txt"))[0].decode()
    native_proof = json.loads(stable(root / (fixture + "private-runner-proposal.json"))[0])
    native_positions = apply_inverse(native_parent, native_candidate, native_proof)
    require(identity(native_parent.encode(), 0o644)["git_blob"] ==
            "d27f800650dd034e4e6888026b83e18863344709" and
            identity(native_candidate.encode(), 0o644)["git_blob"] ==
            "415852751ea8bff942835bc53716c40197fb526c",
            "complete fixed shared25 parent and independent private candidate identities")
    require(len(native_proof["edits"]) == 3, "three private registration/data changes only")
    strict_donor_path = fixture + "native-parent.py.txt"
    strict_donor = native_parent
    require(identity(strict_donor.encode(), 0o644)["git_blob"] ==
            "d27f800650dd034e4e6888026b83e18863344709",
            "whole published shared25 strict-validator parent retained as data")
    static_raw = stable(root / (fixture + "static-parent.py.txt"))[0]
    require(identity(static_raw, 0o644)["git_blob"] == "8ee2dcae191015a71a8301a4559e853da09a16a6",
            "whole unchanged ordinary static helper")
    controls_parent = stable(root / (fixture + "controls-parent.py.txt"))[0].decode()
    controls_current = stable(root / test_path)[0].decode()
    controls_identity = identity(controls_current.encode(), 0o644)
    require(controls_identity["git_blob"] == "ff78223cfc394ff437ec32f152da45faf41e51cf",
            "complete reviewed scalar adapter controls")
    controls_proof = json.loads(stable(root / (fixture + "controls-whole-inverse.json"))[0])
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
    adapter_functions = functions(adapter_text)
    pin_reader_functions = functions(pin_reader_parent)
    require(adapter_functions["_checked_pin"] == pin_reader_functions["_checked_pin"],
            "complete original checked-pin helper")
    old_controls_helpers, controls_helpers = functions(controls_parent), functions(controls_current)
    unchanged_control_helpers = ("identity", "snapshot", "literal_constant", "whole_definitions",
                                 "inverse", "pure_functions", "good_observation", "write_jsonl")
    require(all(old_controls_helpers[name] == controls_helpers[name]
                for name in unchanged_control_helpers), "eight entire control helpers unchanged")
    unchanged_methods = ()
    control_methods = []
    recording_classes = []
    for text, class_name in ((controls_parent, "IntSqrtNativeAdapterTests"),
                             (controls_current, "GcdNativeAdapterTests")):
        lines = text.splitlines(keepends=True)
        body = ast.parse(text).body
        classes = [node for node in body if isinstance(node, ast.ClassDef) and node.name == class_name]
        require(len(classes) == 1, "one complete parent/current control class")
        control_methods.append({node.name: "".join(lines[node.lineno - 1:node.end_lineno])
                                for node in classes[0].body if isinstance(node, ast.FunctionDef)})
        recording = [node for node in body if isinstance(node, ast.ClassDef) and node.name == "RecordingResult"]
        require(len(recording) == 1, "one complete original RecordingResult")
        recording_classes.append("".join(lines[recording[0].lineno - 1:recording[0].end_lineno]))
    parent_method_names = [name for name in control_methods[0] if name.startswith("test_")]
    current_method_names = [name for name in control_methods[1] if name.startswith("test_")]
    require(len(parent_method_names) == len(current_method_names) == 16 and
            current_method_names == methods, "complete ordered sixteen parent/current methods")
    adapted_method_pairs = []
    for index, (parent_name, current_name) in enumerate(zip(parent_method_names, current_method_names)):
        prefix = "test_" + str(index + 1).zfill(2) + "_"
        require(parent_name.startswith(prefix) and current_name.startswith(prefix),
                "explicit method-to-method derivation")
        same = control_methods[0][parent_name] == control_methods[1][current_name]
        require(not same, "all sixteen methods have explicit gcd adaptations")
        adapted_method_pairs.append({"parent": parent_name, "current": current_name,
                                     "whole_body_equal": same})
    require(recording_classes[0] == recording_classes[1], "complete original RecordingResult unchanged")
    native_functions_before, native_functions_after = functions(native_parent), functions(native_candidate)
    require(set(native_functions_before) == set(native_functions_after),
            "all existing native function names retained")
    native_changed = [name for name in native_functions_before
                      if native_functions_before[name] != native_functions_after[name]]
    require(native_changed == ["source_paths"] and len(native_functions_before) == 38,
            "only source_paths changes;37 entire function bodies retained")
    require(native_functions_after["validate_observation"] == functions(strict_donor)["validate_observation"],
            "complete published shared25 strict observer retained unchanged")
    native_guards = []
    for text in (native_parent, native_candidate):
        lines = text.splitlines(keepends=True)
        nodes = [node for node in ast.parse(text).body
                 if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
        require(len(nodes) == 1, "one complete ordinary GuardedRoot")
        native_guards.append("".join(lines[nodes[0].lineno - 1:nodes[0].end_lineno]))
    require(native_guards[0] == native_guards[1], "complete unchanged GuardedRoot")
    control_tree = trees[test_path]
    # Bind the helper lookup to the complete fixed literal declaration before any SOURCE run.
    literal_path = "tests/fixtures/linux_gcd_v1/literals.py.txt"
    literal_raw, literal_identity = stable(root / literal_path)
    literal_tree = ast.parse(literal_raw, filename=str(root / literal_path))
    literal_rows = literal(literal_tree, "LITERALS")
    require(type(literal_rows) is tuple and len(literal_rows) == 112,
            "exact112 fixed LITERALS rows")
    literal_entry_counts = {name: 0 for name in names}
    for row in literal_rows:
        require(type(row) is tuple and len(row) == 4, "four-field literal tuple")
        entry, left, right, expected = row
        require(type(entry) is str and entry in literal_entry_counts and
                type(left) is int and 0 <= left < (1 << 64) and
                type(right) is int and 0 <= right < (1 << 64) and
                type(expected) is int and 0 <= expected < (1 << (32 if entry == names[0] else 64)),
                "exact entries and both integer word/result carriers")
        literal_entry_counts[entry] += 1
    require(all(count == 56 for count in literal_entry_counts.values()),
            "two complete56-row literal export groups")
    literal_helpers = [node for node in control_tree.body
                       if isinstance(node, ast.FunctionDef) and node.name == "literals"]
    require(len(literal_helpers) == 1, "one literal helper")
    literal_calls = [node for node in ast.walk(literal_helpers[0])
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                     and node.func.id == "literal_constant"]
    require(len(literal_calls) == 1 and len(literal_calls[0].args) == 2 and
            not literal_calls[0].keywords and
            isinstance(literal_calls[0].args[0], ast.Name) and
            literal_calls[0].args[0].id == "text" and
            isinstance(literal_calls[0].args[1], ast.Constant) and
            type(literal_calls[0].args[1].value) is str and
            literal_calls[0].args[1].value == "LITERALS",
            "control helper requests the exact fixed literal declaration")
    scalar_loader = [node for node in control_tree.body
                     if isinstance(node, ast.FunctionDef) and node.name == "scalar_functions"]
    require(len(scalar_loader) == 1, "one explicit pure native function extractor")
    pure_native_names = literal(ast.Module(body=scalar_loader[0].body, type_ignores=[]), "names")
    require(pure_native_names == ("sha", "component", "expected_records", "validate_cases",
                                 "encoded_arguments", "validate_observation", "campaign_alignments", "guard"),
            "exact8 ordinary pure function names")
    require(all(name in native_functions_before for name in pure_native_names) and
            all(native_functions_before[name] == native_functions_after[name]
                for name in pure_native_names),
            "eight explicit original pure functions all retained unchanged")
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
    require(len(adapter_positions) == 7 and len(native_positions) == 3 and
            len(controls_positions) == 25 and len(auditor_positions) == 7,
            "exact complete derivation counts")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    selection = {
        "schema": "heptakernel.gcd-adapter-source-selection.v1",
        "source_basis_commit": payload["source_context_commit"],
        "repository_context_at_review": payload["repository_context_at_review"],
        "adapter_core_packet": payload["adapter_core_packet"],
        "fixed_private_native_parent": "d27f800650dd034e4e6888026b83e18863344709",
        "base": str(base), "root": str(root),
        "source_context_commit": payload["source_context_commit"],
        "source_core_packet": payload["source_core_packet"],
        "source20_expected_input_selection": payload["original_selection_git"],
        "original_source_root": str(original),
        "files": [{"path": path, **pin} for path, pin in sorted(staged.items())],
        "functional_source_paths": sorted(functional),
        "expected_project_modules": modules, "test_methods": methods,
        "stdlib_files": stdlib_files,
        "new_project_imports": sorted(modules),
        "source20_reruns": 0, "new_machine_executions": 0,
        "shared_registration": "Independent adapter only; no shared source proposal is installed, imported or executed."
    }
    selection_id = emit(review / "selection.json", selection)
    require(selection_id == payload["expected_selection_identity"], "exact independently predicted selection")
    inputs_id = emit(out / "inputs.json", {
        "schema": "heptakernel.gcd-native-adapter-inputs.v1",
        "root": str(root), "files": staged})
    expected_inputs_raw, expected_inputs_id = stable(review / "independent-expected-inputs.json")
    require(inputs_id == expected_inputs_id == payload["expected_inputs_identity"] and
            stable(out / "inputs.json")[0] == expected_inputs_raw,
            "complete independent47 manifest bytes and identities")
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
        "idempotency_key": "kernel-boot-ci-gcd-native-adapter-16-source-controls-r1"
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
        "schema": "heptakernel.gcd-native-adapter-preparation.v1",
        "source_basis_commit": payload["source_context_commit"],
        "repository_context_at_review": payload["repository_context_at_review"],
        "adapter_core_packet": payload["adapter_core_packet"],
        "fixed_private_native_parent": "d27f800650dd034e4e6888026b83e18863344709",
        "status": "PREPARED", "base": str(base), "root": str(root),
        "original_root": str(original), "original_before": before,
        "original_after": after_original, "original_source_file_count": len(before),
        "source_inputs_before": staged, "source_inputs_after": after_candidate,
        "physical_source_count": len(staged), "python_ast_count": len(trees),
        "functional_source_paths": sorted(functional), "functional_source_count": len(functional),
        "functional_ast_modules": modules, "functional_ast_count": len(modules),
        "ast_import_edges": edges, "stdlib_import_names": sorted(stdlib),
        "new_files": new_rows, "review_files": review_rows,
        "source20_original_tree_unchanged": True, "source20_reruns": 0,
        "fresh_candidate_replacements": sorted(replacements),
        "test_methods": methods, "source_controls": 16,
        "fixed_literal_admission": {"path": literal_path, **literal_identity,
                                    "declaration": "LITERALS", "rows": len(literal_rows),
                                    "entry_counts": literal_entry_counts,
                                    "helper_lookup_ast_equal": True, "project_calls": 0},
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_private_proposal_inverse_positions": native_positions,
        "complete_controls_inverse_positions": controls_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "complete_preparer_inverse_positions": preparer_positions,
        "independent_controls": controls_identity,
        "independent_controls_parentage": "Complete actual int_sqrt R2 controls restored by25 whole edits; all16 methods are explicitly adapted to gcd and are new qualification. Original gcd source20 and typed interpreter stay data only.",
        "original_control_helper_names": sorted(old_controls_helpers),
        "new_control_helper_names": sorted(controls_helpers),
        "complete_control_helpers_unchanged": sorted(name for name in
            set(old_controls_helpers) & set(controls_helpers)
            if old_controls_helpers[name] == controls_helpers[name]),
        "old_int_sqrt_source_or_adapter_suite_executions": 0,
        "complete_generic_control_methods_unchanged": list(unchanged_methods),
        "explicit_adapted_control_methods": adapted_method_pairs,
        "complete_RecordingResult_unchanged": True,
        "published_strict_observer_donor": {"path": strict_donor_path, **staged[strict_donor_path]},
        "new_candidate_path_count": 12, "retained_existing_donor_path_count": 0,
        "new_staged_insertion_count": len(new_rows),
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

#!/usr/bin/env python3
"""Prepare exact immutable bounded kstrtoll sources using file I/O, AST and text only."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

FIELDS = ("bytes", "sha256", "git_blob", "mode")
SELECTION_SHA256 = "92956ab3a9ffbe6c2a3a4c59f3dc3095de6cc5431f11517113e9718eeeca885f"
BUNDLE_SHA256 = "a14674c5281fa22cb27b1dff0529248544a945439eb45790930ae60654d2a64e"
AUDITOR_SHA256 = "4d438c51d8e03fcfb58bbad49ca10a510c51c56e423fc7b50ef0430326cf3611"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw, mode):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}

def stable(path):
    path = Path(path)
    first = path.lstat()
    require(path.is_absolute() and path.resolve() == path and
            stat.S_ISREG(first.st_mode) and first.st_nlink == 1, "canonical regular file: " + str(path))
    raw = path.read_bytes()
    last = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(first, k) == getattr(last, k) for k in fields), "changed during read: " + str(path))
    return raw, identity(raw, stat.S_IMODE(first.st_mode))

def identity_fields(row):
    return {key: row[key] for key in FIELDS}

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode), "symlink in inventory")
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode), "special inventory entry")
        _, result[path.relative_to(root).as_posix()] = stable(path)
    return result

def static_assignment(tree, name):
    matches = [node.value for node in tree.body if isinstance(node, ast.Assign)
               and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
               and node.targets[0].id == name]
    require(len(matches) == 1, "one static assignment: " + name)
    value = matches[0]
    if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and
            isinstance(value.func.value, ast.Name) and value.func.value.id == "json" and
            value.func.attr == "loads" and len(value.args) == 1 and not value.keywords):
        return json.loads(ast.literal_eval(value.args[0]))
    return ast.literal_eval(value)

def write_exact(path, raw, mode):
    require(not path.exists(), "refuse to overwrite: " + str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    require(stable(path)[1] == identity(raw, mode), "new-file full readback")

def dump(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    write_exact(path, raw, 0o644)
    return identity(raw, 0o644)

def no_machine(event, args):
    if (event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                  "os.posix_spawn", "os.posix_spawnp", "pty.spawn") or
            event.startswith(("os.exec", "os.spawn", "ctypes.", "socket."))):
        raise PermissionError("pure preparation rejects " + event)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selection", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--source-audit", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "required -I -S -B")
    sys.addaudithook(no_machine)
    original_modules = set(sys.modules)
    review_paths = (args.selection, args.bundle, args.source_audit, Path(__file__).resolve())
    review_before = {str(p): stable(p)[1] for p in review_paths}
    selection_raw, selection_id = stable(args.selection)
    bundle_raw, bundle_id = stable(args.bundle)
    audit_raw, auditor_id = stable(args.source_audit)
    require(selection_id["sha256"] == SELECTION_SHA256, "exact selection")
    require(bundle_id["sha256"] == BUNDLE_SHA256, "exact complete source text bundle")
    require(auditor_id["sha256"] == AUDITOR_SHA256, "exact future source-only auditor")
    selection, bundle = json.loads(selection_raw), json.loads(bundle_raw)
    root, base, output = Path(selection["root"]), Path(selection["base"]), args.output
    for path in (root, base, output):
        require(path.is_absolute() and path.resolve() == path, "absolute canonical path")
    require(base.is_dir() and not root.exists() and not output.exists(), "fresh source and preparation output")
    require(root.parent == output.parent == base and root not in output.parents and output not in root.parents,
            "separate sibling root and output")
    rows = selection["files"]
    expected = {row["path"]: identity_fields(row) for row in rows}
    require(len(rows) == len(expected) == 30, "exact 30 source paths")
    require(bundle["schema"] == "heptakernel.linux-kstrtoll-v1-source-candidate-bundle.v1",
            "reviewed source bundle schema")
    bundled = {row["path"]: row for row in bundle["files"]}
    require(len(bundle["files"]) == len(bundled) == 30 and set(bundled) == set(expected),
            "all and only 30 immutable Git text inputs")
    require(selection["expected_counts"] == {
        "source_files": 30, "ast_modules": 5, "test_methods": 19, "author_pins": 21,
        "linux_files": 18, "literal_facts": 64, "literal_offsets": 8,
        "semantic_mutants": 33, "parser_refusals": 12,
        "typed_interpreter_edits": 1, "hia_derivation_edits": 6},
        "reviewed signed-source counts, not actual source execution")
    source_data = {}
    for row in rows:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == row["path"], "canonical relative path")
        require(row["origin"] == "immutable_git_bundle", "explicit immutable input origin")
        supplied = bundled[row["path"]]
        require(supplied["actual_git"] == supplied["git_blob"] == row["git_blob"],
                "actual Git object identity")
        raw = supplied["content"].encode("utf-8")
        require(identity(raw, row["mode"]) == identity_fields(supplied) == expected[row["path"]],
                "full input byte/mode pin: " + row["path"])
        source_data[row["path"]] = raw
    require(sum(map(len, source_data.values())) < 1 << 20, "bounded source materialization")
    root.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    for relative, raw in source_data.items():
        write_exact(root / relative, raw, expected[relative]["mode"])
    staged_before = inventory(root)
    require(staged_before == expected, "complete newly staged source tree")
    py_trees = {relative: ast.parse(raw.decode("utf-8"), filename=str(root / relative))
                for relative, raw in source_data.items() if relative.endswith(".py")}
    lookup = {Path(relative).stem: relative for relative in py_trees}
    require(len(lookup) == len(py_trees) == 5, "exact five project Python modules")
    imports, external = {}, set()
    for relative, tree in py_trees.items():
        local = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                require(node.level == 0, "no implicit relative module dependency")
                names = [node.module]
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
                  isinstance(node.func.value, ast.Name) and node.func.value.id == "importlib" and
                  node.func.attr == "import_module"):
                require(len(node.args) == 1 and not node.keywords, "one explicit dynamic module literal")
                name = ast.literal_eval(node.args[0])
                require(type(name) is str, "literal module name")
                names = [name]
            else:
                continue
            for name in names:
                if name in lookup:
                    local.add(lookup[name])
                else:
                    require(name is not None and name.split(".", 1)[0] in sys.stdlib_module_names,
                            "undeclared external import: " + str(name))
                    external.add(name)
        imports[relative] = sorted(local)
    start = "tests/test_linux_kstrtoll_v1.py"
    pending, closure = [start], set()
    while pending:
        path = pending.pop()
        if path in closure:
            continue
        closure.add(path)
        pending.extend(imports[path])
    require(closure == set(py_trees), "complete static and literal-dynamic AST module closure")
    require(sorted(lookup) == sorted(selection["expected_project_modules"]), "expected module names")
    test_class = [node for node in py_trees[start].body if isinstance(node, ast.ClassDef)
                  and node.name == "Controls"]
    require(len(test_class) == 1, "exact source control class")
    methods = [node.name for node in test_class[0].body if isinstance(node, ast.FunctionDef)
               and node.name.startswith("test_")]
    require(methods == selection["test_methods"] and len(methods) == 19, "complete 19 original methods")
    author_path = "tools/author_linux_kstrtoll_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == 21, "all 21 original author data pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author pin identity")
    names = {name: static_assignment(author, name) for name in ("SOURCE", "ABI", "LINUX_LOCK")}
    core_nodes = [node.value for node in author.body if isinstance(node, ast.Assign) and
                  len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                  node.targets[0].id == "CORE_PATHS"]
    require(len(core_nodes) == 1 and isinstance(core_nodes[0], ast.Tuple), "one literal core-path tuple")
    core_paths = [names[node.id] if isinstance(node, ast.Name) and node.id in names
                  else ast.literal_eval(node) for node in core_nodes[0].elts]
    require(len(core_paths) == len(set(core_paths)) == 9 and
            set(core_paths) | {row["path"] for row in pins} == set(expected),
            "author full source declaration equals exact staged set")
    abi_raw = static_assignment(author, "ABI_BYTES").encode("ascii")
    lock_raw = static_assignment(author, "LINUX_LOCK_BYTES").encode("ascii")
    require(source_data[names["ABI"]] == abi_raw, "whole ABI literal")
    require(source_data[names["LINUX_LOCK"]] == lock_raw, "whole selected Linux lock literal")
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    require(len(linux) == len(lock["files"]) == 18 and
            set(linux) == {row["path"] for row in pins if row["path"].startswith("tests/linux_reference/")},
            "exact complete 18 Linux input files")
    require(all(expected[path] == pin for path, pin in linux.items()),
            "all Linux identities equal author pins and source stage")
    require(lock["linux"]["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "fixed complete upstream semantic sources")
    source_path = names["SOURCE"]
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE"), "whole canonical HIA literal")
    counts = {"functions": sum(line.startswith("fn ") for line in hia.splitlines()),
              "blocks": sum(line.startswith("block ") for line in hia.splitlines()),
              "instructions": sum(line.startswith("  ") for line in hia.splitlines())}
    require(counts == abi["source_counts"] == {"functions": 5, "blocks": 53, "instructions": 235},
            "complete HIA text census")
    require({k: expected[source_path][k] for k in ("bytes", "sha256", "git_blob")} ==
            abi["source_identity"], "ABI complete source identity")
    require(hia.endswith("\n") and "\n\n" not in hia, "fixed complete HIA line grammar")
    ssa, active = {}, None
    for line in hia.splitlines():
        if line.startswith("fn "):
            require(active is None, "closed previous HIA function")
            match = re.fullmatch(r"fn ([A-Za-z_][A-Za-z_0-9]*)\(.*", line)
            require(match is not None and match.group(1) not in ssa, "unique HIA function")
            active = match.group(1)
            ssa[active] = set()
        elif line == "end":
            require(active is not None, "matched HIA function end")
            active = None
        elif line.startswith("block "):
            require(active is not None, "block inside HIA function")
            fields = line[line.index("(") + 1:-1]
            defined = [field.split(":")[0] for field in fields.split(",")] if fields else []
            require(len(defined) == len(set(defined)) and ssa[active].isdisjoint(defined),
                    "function-wide block SSA uniqueness")
            ssa[active].update(defined)
        else:
            match = re.match(r"  ([A-Za-z_][A-Za-z_0-9]*):(?:u64|usize|u8|bool) = ", line)
            if match:
                require(active is not None and match.group(1) not in ssa[active],
                        "function-wide instruction SSA uniqueness")
                ssa[active].add(match.group(1))
    require(active is None and list(ssa) == [
        "native_linux_kstrtoll_v1", "kstrtoll_v1_nul", "kstrtoll_v1_at",
        "kstrtoll_v1_digit", "kstrtoll_v1_radix"], "exact closed five-function source")
    require(abi["profile"] == "hepta.hia.program.disjoint.v1" and
            abi["exports"] == [{
                "name": "native_linux_kstrtoll_v1",
                "parameters": ["captured:readbuf", "raw_base:u64", "output:mutbuf"],
                "parameter_codes": [6, 1, 7], "result": "u64", "result_code": 1,
                "effects": ["read", "write", "trap"], "effect_mask": 14,
                "scalar_register_words": 5, "metadata_contract": 1}] and
            abi["imports"] == [] and abi["export_count"] == 1 and abi["import_count"] == 0,
            "exact public ABI records and five flattened words")
    compiler = json.loads(source_data["compatibility/hia-link-disjoint-toolchain-lock.json"])
    require(compiler["profile"] == abi["profile"] and not compiler["alloc_allowed_in_link_profile"],
            "unchanged ordinary Disjoint source profile")
    require(all(counts[k] <= compiler["link_payload_limits"][k]
                for k in ("functions", "blocks", "instructions")), "original compiler payload limits")
    text_edits = static_assignment(py_trees[start], "VM_EDITS")
    require(len(text_edits) == 1, "exact typed interpreter full preamble change")
    vm_parent = selection["parent_vm"]
    require(vm_parent["path"] == "tests/fixtures/linux_kstrtoll_v1/typed-parent.py.txt" and
            vm_parent["git_blob"] == "62f83a92a418104e354504fdd6a48ee9caddffc3" and
            identity_fields(vm_parent) == expected[vm_parent["path"]],
            "complete approved unsigned typed-interpreter parent")
    old_text = source_data[vm_parent["path"]].decode("ascii")
    new_text = source_data["tests/linux_kstrtoll_v1_text.py"].decode("ascii")
    forward = old_text
    transformations = []
    for index, edit in enumerate(text_edits):
        count = forward.count(edit["old"])
        position = forward.index(edit["old"])
        require(count == edit["count"] == 1 and position == edit["position"], "exact typed edit")
        forward = forward.replace(edit["old"], edit["new"], 1)
        transformations.append({"index": index, "count": count, "position": position})
    require(forward == new_text, "whole typed interpreter forward equality")
    inverse = new_text
    for edit in reversed(text_edits):
        require(inverse.count(edit["new"]) == 1 and inverse.index(edit["new"]) == edit["position"],
                "unique exact-position typed inverse")
        inverse = inverse.replace(edit["new"], edit["old"], 1)
    require(inverse == old_text, "whole typed interpreter inverse equality")
    hia_parent = selection["parent_hia"]
    require(hia_parent["path"] == "tests/fixtures/linux_kstrtoll_v1/hia-parent.hepta.txt" and
            hia_parent["git_blob"] == "a87252559eed7a75df1cb85fc1a9c509abd03924" and
            identity_fields(hia_parent) == expected[hia_parent["path"]],
            "complete approved unsigned HIA parent")
    hia_edits = static_assignment(py_trees[start], "HIA_EDITS")
    require(len(hia_edits) == 6, "six complete HIA source regions")
    old_hia = source_data[hia_parent["path"]].decode("ascii")
    hia_forward = old_hia
    hia_transformations = []
    for index, edit in enumerate(hia_edits):
        require(type(edit["old"]) is str and type(edit["new"]) is str and
                edit["old"] and edit["new"] and edit["count"] == 1,
                "complete nonempty HIA source regions")
        count = hia_forward.count(edit["old"])
        position = hia_forward.index(edit["old"])
        require(count == 1 and position == edit["position"], "exact HIA source edit")
        hia_forward = hia_forward.replace(edit["old"], edit["new"], 1)
        hia_transformations.append({"index": index, "count": count, "position": position})
    require(hia_forward == hia, "whole HIA source forward equality")
    hia_inverse = hia
    for edit in reversed(hia_edits):
        require(hia_inverse[edit["position"]:edit["position"]+len(edit["new"])] == edit["new"],
                "exact-position complete HIA inverse")
        hia_inverse = (hia_inverse[:edit["position"]] + edit["old"] +
                       hia_inverse[edit["position"]+len(edit["new"]):])
    require(hia_inverse == old_hia, "whole HIA source inverse equality")
    for edit in hia_edits[2:5]:
        require(edit["old"].replace("kstrtoull", "kstrtoll") == edit["new"],
                "three readonly private HIA helpers are complete renames")
    case_tree = py_trees["tests/linux_kstrtoll_v1_cases.py"]
    literals = [node.value for node in case_tree.body if isinstance(node, ast.Assign) and
                len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                node.targets[0].id == "LITERALS"]
    require(len(literals) == 1 and isinstance(literals[0], ast.Tuple) and len(literals[0].elts) == 64,
            "exact 64 literal witness rows")
    for row in literals[0].elts:
        require(isinstance(row, ast.Tuple) and len(row.elts) == 5, "five literal witness fields")
        for index, item in enumerate(row.elts):
            if isinstance(item, ast.Name):
                require(index == 3 and item.id in ("EINVAL", "ERANGE"), "only named literal errno")
            else:
                value = ast.literal_eval(item)
                require((index == 0 and type(value) is str) or
                        (index == 1 and type(value) is bytes) or
                        (index in (2, 3) and type(value) is int and 0 <= value <= (1 << 64) - 1) or
                        (index == 4 and (value is None or type(value) is int and -(1 << 63) <= value <= (1 << 63) - 1)),
                        "complete raw literal witness type")
    mutation_rows = []
    mutation_definitions = {}
    for method_name, count, width in (
            ("test_11_explicit_semantic_mutants_are_observed", 33, 5),
            ("test_13_typed_parser_refuses_malformed_or_duplicate_ssa", 12, 3)):
        method = [node for node in test_class[0].body if isinstance(node, ast.FunctionDef)
                  and node.name == method_name]
        require(len(method) == 1, "one complete fixed mutation method")
        definition_nodes = [node.value for node in method[0].body if isinstance(node, ast.Assign)
                            and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                            and node.targets[0].id == "definitions"]
        require(len(definition_nodes) == 1 and isinstance(definition_nodes[0], ast.Tuple) and
                len(definition_nodes[0].elts) == count, "complete mutation tuple count")
        labels = []
        for node in definition_nodes[0].elts:
            require(isinstance(node, ast.Tuple) and len(node.elts) == width,
                    "complete mutation tuple width")
            label, original, replacement = (ast.literal_eval(value) for value in node.elts[:3])
            require(all(type(value) is str for value in (label, original, replacement)) and
                    label and original and hia.count(original) == 1,
                    "one explicit original HIA mutation literal")
            if width == 5:
                witness = node.elts[3]
                require(isinstance(witness, ast.Call) and isinstance(witness.func, ast.Attribute) and
                        isinstance(witness.func.value, ast.Name) and witness.func.value.id == "cases" and
                        witness.func.attr == "Case" and len(witness.args) in (3, 4) and not witness.keywords and
                        type(ast.literal_eval(node.elts[4])) is bool,
                        "explicit inert witness constructor and private-trace flag")
            labels.append(label)
            mutation_rows.append({"method": method_name, "label": label,
                                  "old": identity(original.encode("ascii"), 0o644),
                                  "new": identity(replacement.encode("ascii"), 0o644),
                                  "original_occurrences": 1})
        require(len(labels) == len(set(labels)) == count, "unique complete mutation labels")
        mutation_definitions[method_name] = labels
    staged_after = inventory(root)
    review_after = {str(p): stable(p)[1] for p in review_paths}
    require(staged_after == staged_before == expected, "staged complete bytes/modes unchanged")
    require(review_after == review_before, "all original review inputs unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "no project imports")
    inputs = {"schema": "heptakernel.linux-kstrtoll-v1-source-inputs.v1",
              "root": str(root), "files": expected}
    inputs_id = dump(output / "inputs.json", inputs)
    source_request = {
        "host": "desktop", "executable": "/usr/bin/python3", "cwd": str(base),
        "env": {"LC_ALL": "C.UTF-8", "TZ": "UTC"}, "memory_max_bytes": 1073741824, "nice": 10,
        "args": ["-I", "-S", "-B", str(args.source_audit), "--selection", str(args.selection),
                 "--inputs", str(output / "inputs.json"), "--inputs-sha256", inputs_id["sha256"],
                 "--output", str(base / "source-controls-r1")],
        "timeout_seconds": 1200,
        "idempotency_key": "hepta-kstrtoll-v1-19-source-controls-r1-6caa"}
    future_id = dump(output / "future-source-request.json", source_request)
    report = {
        "schema": "heptakernel.linux-kstrtoll-v1-source-preparation.v1", "status": "PREPARED",
        "root": str(root), "source_count": len(expected),
        "source_inputs_before": staged_before, "source_inputs_after": staged_after,
        "input_origin": "Complete immutable Git byte bundle; no pre-existing remote source tree is asserted.",
        "review_inputs_before": review_before, "review_inputs_after": review_after,
        "input_manifest": inputs_id, "future_source_request": source_request,
        "future_source_request_file": future_id,
        "ast_modules": sorted(closure), "ast_module_count": len(closure), "ast_import_edges": imports,
        "stdlib_import_names": sorted(external), "test_methods": methods,
        "author_pins": pins, "linux_input_count": len(linux), "hia_source_counts": counts,
        "whole_hia_literal_equal": True, "function_wide_ssa_unique": True,
        "ssa_definition_counts": {name: len(values) for name, values in ssa.items()},
        "typed_interpreter_full_forward": True, "typed_interpreter_full_inverse": True,
        "typed_interpreter_edits": transformations, "typed_interpreter_parent": vm_parent,
        "whole_hia_source_forward": True, "whole_hia_source_inverse": True,
        "hia_source_parent": hia_parent, "hia_source_edits": hia_transformations,
        "literal_rows": len(literals[0].elts), "semantic_mutants": 33, "parser_mutants": 12,
        "mutation_definitions": mutation_definitions, "mutation_literals": mutation_rows,
        "metadata_bytes_expected_only": 32 + 320,
        "loaded_new_standard_library_modules": new_modules,
        "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0,
                      "compiler": 0, "decoder": 0, "gate": 0, "native_load": 0,
                      "native_calls": 0, "guest": 0},
        "source19": "Prepared only; execution requires the separately reviewed exact request."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Prepare exact immutable LP64 jiffies-to-units sources using file I/O and AST only."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

FIELDS = ("bytes", "sha256", "git_blob", "mode")
SELECTION_SHA256 = "1fb3c3c6641e298a1c467c894ba3679a2c9dd388c6cf663090a2860398ef2099"
BUNDLE_SHA256 = "8bfb0361835646fe8d7e47d33cc790df93e75ef70ca038b11096ff89a611b1b6"
AUDITOR_SHA256 = "b3a5efe9825ae5fddc047388aa9a2943601c4075936ac92c1932fd2b4adf1f4b"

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
    def literal(value):
        if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and
                isinstance(value.func.value, ast.Name) and value.func.value.id == "json" and
                value.func.attr == "loads" and len(value.args) == 1 and not value.keywords):
            return json.loads(ast.literal_eval(value.args[0]))
        return ast.literal_eval(value)
    result = literal(matches[0])
    additions = [node for node in tree.body if isinstance(node, ast.AugAssign)
                 and isinstance(node.target, ast.Name) and node.target.id == name]
    if additions:
        require(name in ("TEXT_EDITS", "HIA_EDITS") and len(additions) == 1
                and isinstance(additions[0].op, ast.Add),
                "one explicit append to a complete inverse list")
        extra = literal(additions[0].value)
        require(type(result) is list and type(extra) is list, "literal inverse lists")
        result = result + extra
    return result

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
    require(bundle_id["sha256"] == BUNDLE_SHA256, "exact input text bundle")
    require(auditor_id["sha256"] == AUDITOR_SHA256, "exact future auditor")
    selection, bundle = json.loads(selection_raw), json.loads(bundle_raw)
    root, draft, api, parent = map(Path, (selection["root"], selection["draft_root"], selection["api_root"], selection["parent_root"]))
    output = args.output
    for path in (root, draft, api, parent, output):
        require(path.is_absolute() and path.resolve() == path, "absolute canonical path")
    require(not root.exists() and not output.exists(), "fresh root and preparation output")
    require(root.parent == output.parent and root not in output.parents and output not in root.parents,
            "separate sibling root and output")
    for original in (draft, api, parent):
        require(all(new != original and new not in original.parents and original not in new.parents
                    for new in (root, output)), "new paths separate from immutable original roots")
    draft_before = inventory(draft)
    require(draft_before == selection["draft_files"], "all twelve original draft identities")
    draft_report_raw, draft_report_id = stable(Path(selection["draft_report"]))
    require(draft_report_id == selection["draft_report_identity"], "exact original draft report")
    require(json.loads(draft_report_raw)["files"] == draft_before, "original report complete draft mapping")
    api_before = inventory(api)
    require(api_before == selection["api_files"], "all four original API identities")
    api_report_raw, api_report_id = stable(Path(selection["api_report"]))
    require(api_report_id == selection["api_report_identity"], "exact original API report")
    require(json.loads(api_report_raw)["files"] == api_before, "original report complete API mapping")
    rows = selection["files"]
    expected = {row["path"]: identity_fields(row) for row in rows}
    require(len(rows) == len(expected) == 33, "exact 33 source paths")
    source_data, parent_before = {}, {}
    for row in rows:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == row["path"], "canonical relative path")
        if row["origin"] == "bundle":
            require(row["path"] in bundle["files"], "bundle file missing")
            raw = bundle["files"][row["path"]].encode("utf-8")
            actual = identity(raw, row["mode"])
        elif row["origin"] in ("draft", "api", "parent"):
            original = {"draft": draft, "api": api, "parent": parent}[row["origin"]] / relative
            raw, actual = stable(original)
            if row["origin"] == "parent":
                parent_before[row["path"]] = actual
        else:
            raise ValueError("unknown input origin")
        require(actual == expected[row["path"]], "input bytes/mode pin: " + row["path"])
        source_data[row["path"]] = raw
    require(set(bundle["files"]) == {r["path"] for r in rows if r["origin"] == "bundle"}, "exact eight bundle paths")
    require(len(parent_before) == 17, "17 existing locked inputs")
    root.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    for relative, raw in source_data.items():
        write_exact(root / relative, raw, expected[relative]["mode"])
    staged_before = inventory(root)
    require(staged_before == expected, "complete newly staged tree")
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
    start = "tests/test_linux_jiffies_to_units_hz_v1.py"
    pending, closure = [start], set()
    while pending:
        path = pending.pop()
        if path in closure:
            continue
        closure.add(path)
        pending.extend(imports[path])
    require(closure == set(py_trees), "complete actual AST module closure")
    require(sorted(lookup) == sorted(selection["expected_project_modules"]), "expected module names")
    test_class = [node for node in py_trees[start].body if isinstance(node, ast.ClassDef)
                  and node.name == "JiffiesToUnitsHzControls"]
    require(len(test_class) == 1, "exact control class")
    methods = [node.name for node in test_class[0].body if isinstance(node, ast.FunctionDef)
               and node.name.startswith("test_")]
    require(methods == selection["test_methods"] and len(methods) == 28, "complete reviewed methods")
    author_path = "tools/author_linux_jiffies_to_units_hz_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == 23, "all 23 original author pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author pin identity")
    abi = static_assignment(author, "ABI_BASE")
    lock = static_assignment(author, "LOCK_BASE")
    canonical = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    require(source_data["compatibility/native-linux-jiffies-to-units-hz-v1-abi.json"] == canonical(abi), "complete ABI literal")
    require(source_data["compatibility/native-linux-jiffies-to-units-hz-v1-linux-source-lock.json"] == canonical(lock), "complete Linux lock literal")
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    require(len(linux) == 20 and set(linux) == {p["path"] for p in pins if p["path"].startswith("tests/linux_reference/")},
            "exact complete 20 Linux inputs")
    require(all(expected[path] == pin for path, pin in linux.items()), "all Linux identities equal author and stage")
    source_path = "src/linux_jiffies_to_units_hz_v1.hepta"
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE") + static_assignment(author, "EXPECTED_HELPERS"), "whole canonical HIA constants")
    parent_source_path = static_assignment(author, "PARENT_PATH")
    parent_source = source_data[parent_source_path].decode("ascii")
    marker = "fn jiffies64_units_gcd("
    require(parent_source.count(marker) == 1, "one parent complete arithmetic-helper suffix")
    old_helpers = parent_source[parent_source.index(marker):]
    renamed = old_helpers.replace("jiffies64_units_", "jiffies_word_units_")
    require(renamed == static_assignment(author, "EXPECTED_HELPERS"), "complete GCD/divider rename-only inverse")
    counts = {"functions": sum(line.startswith("fn ") for line in hia.splitlines()),
              "blocks": sum(line.startswith("block ") for line in hia.splitlines()),
              "instructions": sum(line.startswith("  ") for line in hia.splitlines())}
    require(counts == abi["source_counts"] == {"functions": 6, "blocks": 26, "instructions": 149}, "complete HIA syntax census")
    require(expected[source_path] == abi["source_identity"], "ABI complete source identity")
    require(abi["expected_object"]["metadata_bytes"] == 32 + 320 * 3 == 992, "unchanged source-only metadata arithmetic")
    hia_edits = static_assignment(py_trees[start], "HIA_EDITS")
    require(len(hia_edits) == 11, "exact HIA whole-source changes")
    hia_forward = parent_source
    hia_transformation_rows = []
    for index, edit in enumerate(hia_edits):
        count, position = hia_forward.count(edit["old"]), hia_forward.index(edit["old"])
        require(count == edit["count"] and position == edit["position"], "exact HIA edit")
        hia_forward = hia_forward.replace(edit["old"], edit["new"], edit["count"])
        hia_transformation_rows.append({"index": index, "label": edit["label"], "count": count, "position": position})
    require(hia_forward == hia, "whole HIA forward equality")
    hia_inverse = hia
    for edit in reversed(hia_edits):
        require(hia_inverse.count(edit["new"]) == edit["count"], "exact HIA inverse")
        hia_inverse = hia_inverse.replace(edit["new"], edit["old"], edit["count"])
    require(hia_inverse == parent_source, "whole HIA inverse equality")
    text_edits = static_assignment(py_trees[start], "TEXT_EDITS")
    require(len(text_edits) == 10, "exact typed interpreter full changes")
    old_text = source_data["tests/fixtures/linux_jiffies_to_units_hz_v1/linux_jiffies64_to_units_hz_v1_text.py.txt"].decode("ascii")
    new_text = source_data["tests/linux_jiffies_to_units_hz_v1_text.py"].decode("ascii")
    forward = old_text
    transformation_rows = []
    for index, edit in enumerate(text_edits):
        count = forward.count(edit["old"])
        position = forward.index(edit["old"])
        require(count == edit["count"] == 1 and position == edit["position"], "exact typed edit")
        forward = forward.replace(edit["old"], edit["new"], 1)
        transformation_rows.append({"index": index, "label": edit["label"], "count": count, "position": position})
    require(forward == new_text, "whole typed interpreter forward equality")
    inverse = new_text
    for edit in reversed(text_edits):
        require(inverse.count(edit["new"]) == 1, "unique typed inverse")
        inverse = inverse.replace(edit["new"], edit["old"], 1)
    require(inverse == old_text, "whole typed interpreter inverse equality")
    literal = ast.parse(source_data["tests/fixtures/linux_jiffies_to_units_hz_v1/literal_goldens.py.txt"].decode("ascii"))
    goldens = static_assignment(literal, "GOLDENS")
    require(len(literal.body) == 1 and type(goldens) is tuple and len(goldens) == 72
            and all(type(row) is tuple and len(row) == 7 for row in goldens), "literal-only 72 full-width rows")
    staged_after = inventory(root)
    draft_after = inventory(draft)
    api_after = inventory(api)
    parent_after = {relative: stable(parent / relative)[1] for relative in parent_before}
    review_after = {str(p): stable(p)[1] for p in review_paths}
    require(staged_after == staged_before == expected, "staged bytes/modes unchanged")
    require(draft_after == draft_before, "original draft twelve files unchanged")
    require(api_after == api_before, "original API four files unchanged")
    require(stable(Path(selection["api_report"]))[1] == api_report_id, "original API report unchanged")
    require(stable(Path(selection["draft_report"]))[1] == draft_report_id, "original draft report unchanged")
    require(parent_after == parent_before and review_after == review_before, "all original inputs unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root)) for name in new_modules), "no project imports")
    inputs = {"schema": "heptakernel.jiffies-word-units-source-inputs.v1",
              "root": str(root), "files": expected}
    inputs_id = dump(output / "inputs.json", inputs)
    report = {"schema": "heptakernel.jiffies-word-units-source-preparation.v1", "status": "PREPARED",
              "root": str(root), "source_count": len(expected), "source_inputs_before": staged_before,
              "source_inputs_after": staged_after, "draft_before": draft_before, "draft_after": draft_after,
              "api_before": api_before, "api_after": api_after,
              "parent_selected_before": parent_before, "parent_selected_after": parent_after,
              "review_inputs_before": review_before, "review_inputs_after": review_after,
              "original_draft_report": draft_report_id, "original_api_report": api_report_id, "input_manifest": inputs_id,
              "ast_modules": sorted(closure), "ast_module_count": len(closure), "ast_import_edges": imports,
              "stdlib_import_names": sorted(external), "test_methods": methods,
              "author_pins": pins, "linux_input_count": len(linux), "hia_source_counts": counts,
              "whole_hia_literal_equal": True, "whole_private_helpers_inverse": True,
              "whole_hia_forward": True, "whole_hia_inverse": True, "hia_whole_edits": hia_transformation_rows,
              "typed_interpreter_full_forward": True, "typed_interpreter_full_inverse": True,
              "typed_interpreter_edits": transformation_rows, "literal_rows": len(goldens),
              "root_author13_inverse_evidence": selection["author13_inverse"],
              "author13_inverse_scope": "Existing root whole-source derivation bound by actual Git; this preparation separately proves eleven HIA and ten typed-text edits and the complete renamed arithmetic helpers.",
              "independent_model_peer": selection["independent_model_peer"],
              "source_ssa_revision": selection["ssa_revision"],
              "loaded_new_standard_library_modules": new_modules,
              "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0,
                            "compiler": 0, "decoder": 0, "gate": 0, "native_load": 0, "native_calls": 0, "guest": 0},
              "source28": "Prepared only; execution requires the separate reviewed exact request."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

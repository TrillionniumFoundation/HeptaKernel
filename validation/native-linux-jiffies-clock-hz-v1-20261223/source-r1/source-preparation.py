#!/usr/bin/env python3
"""Prepare immutable LP64 jiffies/clock sources using file I/O and AST only."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

FIELDS = ("bytes", "sha256", "git_blob", "mode")
SELECTION_SHA256 = "adf8f6a5c63c3baf6afcc7041cff15c271f84d19ab976f774dfbefb6ded448c9"
BUNDLE_SHA256 = "2e1cc0bf9f3a4373d4027ac83b0af0280ac5e7d9ff7042e37b953926fce82802"
AUDITOR_SHA256 = "1c1d86605b5e98718772ffd946f739a10b29f50bffde4ac73d1962b92de0fa74"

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
    require(bundle_id["sha256"] == BUNDLE_SHA256, "exact input text bundle")
    require(auditor_id["sha256"] == AUDITOR_SHA256, "exact future auditor")
    selection, bundle = json.loads(selection_raw), json.loads(bundle_raw)
    root, output = Path(selection["root"]), args.output
    require(root.is_absolute() and root.resolve() == root and
            output.is_absolute() and output.resolve() == output, "absolute canonical paths")
    require(not root.exists() and not output.exists(), "fresh source and preparation outputs")
    require(root.parent == output.parent and root not in output.parents and output not in root.parents,
            "separate sibling root and output")
    retained = selection["retained_prior_cohort"]
    retained_root = Path(retained["root"])
    require(retained_root.is_absolute() and retained_root.resolve() == retained_root and
            retained_root != root and retained_root.is_dir(), "separate published forward R2 source tree")
    retained_expected = {row["path"]: identity_fields(row) for row in retained["files"]}
    retained_before = inventory(retained_root)
    require(len(retained_expected) == 39 and retained_before == retained_expected,
            "all 39 retained published forward source files")
    rows = selection["files"]
    expected = {row["path"]: identity_fields(row) for row in rows}
    require(len(rows) == len(expected) == 46, "exact 46 physical source paths")
    require(set(bundle["files"]) == set(expected), "complete exact Git-byte bundle")
    source_data = {}
    for row in rows:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == row["path"], "canonical relative path")
        require(row["origin"] == "fixed_git_blob_bundle", "immutable complete byte origin")
        text = bundle["files"][row["path"]]
        require(type(text) is str, "UTF-8 source text")
        raw = text.encode("utf-8")
        require(identity(raw, row["mode"]) == expected[row["path"]], "exact source Git/SHA/bytes/mode")
        source_data[row["path"]] = raw
    root.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    for relative, raw in source_data.items():
        write_exact(root / relative, raw, expected[relative]["mode"])
    staged_before = inventory(root)
    require(staged_before == expected, "complete staged tree")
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
    start = "tests/test_linux_jiffies_clock_hz_v1.py"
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
                  and node.name == "JiffiesClockSourceControls"]
    require(len(test_class) == 1, "exact control class")
    methods = [node.name for node in test_class[0].body if isinstance(node, ast.FunctionDef)
               and node.name.startswith("test_")]
    require(methods == selection["test_methods"] and len(methods) == 26, "complete 26 reviewed method names")
    author_path = "tools/author_linux_jiffies_clock_hz_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == 34, "34 exact author data pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author pin identity")
    abi, lock = static_assignment(author, "ABI_BASE"), static_assignment(author, "LOCK_BASE")
    canonical = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    require(source_data["compatibility/native-linux-jiffies-clock-hz-v1-abi.json"] == canonical(abi),
            "canonical ABI bytes equal author literal")
    require(source_data["compatibility/native-linux-jiffies-clock-hz-v1-linux-source-lock.json"] == canonical(lock),
            "canonical source lock bytes equal author literal")
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    require(len(linux) == 29 and set(linux) ==
            {p["path"] for p in pins if p["path"].startswith("tests/linux_reference/")},
            "exact 29 complete Linux files")
    require(all(expected[path] == pin for path, pin in linux.items()), "Linux identities equal author and stage")
    implementation = abi["implementation_reference"]
    require(identity_fields(implementation) == expected[implementation["local_path"]] and
            lock["semantic_target"]["compiler_integer_implementation"] == implementation,
            "complete separately pinned signed-integer implementation source")
    definitions = static_assignment(author, "LINUX_DEFINITIONS")
    require(len(definitions) == 12, "complete twelve selected primary-definition bindings")
    for name, definition in definitions.items():
        require(source_data[definition["path"]].decode("utf-8").count(definition["text"]) == 1,
                "complete original selected definition: " + name)
    source_path = "src/linux_jiffies_clock_hz_v1.hepta"
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE") +
            static_assignment(author, "EXPECTED_HELPERS"), "canonical whole HIA literal")
    parent_source_path = static_assignment(author, "PARENT_PATH")
    parent_source = source_data[parent_source_path].decode("ascii")
    marker = "fn units_jiffies_div_u64_u32("
    require(parent_source.count(marker) == 1, "one complete parent divider suffix")
    old_helpers = parent_source[parent_source.index(marker):]
    renamed = old_helpers.replace("units_jiffies_div_u64_u32", "jiffies_clock_div_u64_u32")
    require(old_helpers.count("units_jiffies_div_u64_u32") == 1 and
            renamed == static_assignment(author, "EXPECTED_HELPERS"), "one complete rename-only divider")
    require(static_assignment(author, "EXPECTED_PARENT_PUBLIC") + old_helpers == parent_source,
            "complete retained parent prefix and divider")
    counts = {"functions": sum(line.startswith("fn ") for line in hia.splitlines()),
              "blocks": sum(line.startswith("block ") for line in hia.splitlines()),
              "instructions": sum(line.startswith("  ") for line in hia.splitlines())}
    require(counts == abi["source_counts"] == {"functions": 6, "blocks": 35, "instructions": 253},
            "actual HIA text census")
    require(expected[source_path] == abi["source_identity"], "ABI source identity")
    require(abi["expected_object"]["metadata_bytes"] == 32 + 320 * 4 == 1312,
            "independent one-header four-record source expectation")
    functional = sorted(set(p["path"] for p in pins) | set(py_trees) | {
        source_path, "compatibility/native-linux-jiffies-clock-hz-v1-abi.json",
        "compatibility/native-linux-jiffies-clock-hz-v1-linux-source-lock.json",
        "tests/fixtures/linux_jiffies_clock_hz_v1/literal_goldens.py.txt",
        "tests/fixtures/linux_jiffies_clock_hz_v1/profile_goldens.py.txt",
        "tests/fixtures/linux_jiffies_clock_hz_v1/whole-parent-inverse.json"})
    require(functional == selection["functional_source_paths"] and len(functional) == 45,
            "exact explicit functional declaration; documentation only in full inventory")

    lineage_path = "tests/fixtures/linux_jiffies_clock_hz_v1/whole-parent-inverse.json"
    require(bundle["lineage_file"] == lineage_path, "exact full inverse input path")
    lineage = json.loads(source_data[lineage_path])
    targets = {
        "source": (source_path, parent_source_path, 2),
        "author": (author_path,
                   "tests/fixtures/linux_jiffies_clock_hz_v1/author_linux_units_to_jiffies_hz_v1.py.txt", 17),
        "typed": ("tests/linux_jiffies_clock_hz_v1_text.py",
                  "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1_text.py.txt", 18)}
    unchanged_names = {
        "source": (),
        "author": ("_identity", "stable_read", "_root", "read_pins",
                   "verify_linux_definitions", "source_census", "_canonical_json", "main"),
        "typed": ("require", "annotation", "parameters", "arguments", "checked_value")}
    transformation_reports = {}
    for role, (current_path, parent_path, count) in targets.items():
        record = lineage[role]
        current, parent = source_data[current_path].decode("ascii"), source_data[parent_path].decode("ascii")
        require(record["candidate_path"] == current_path and record["parent_path"] == parent_path and
                {k: expected[current_path][k] for k in FIELDS if k != "mode"} == record["candidate_identity"]
                and {k: expected[parent_path][k] for k in FIELDS if k != "mode"} == record["parent_identity"],
                "complete lineage input paths and identities")
        edits = record["edits"]
        require(len(edits) == count, "complete lineage edit count")
        forward, applied = parent, []
        for index, edit in enumerate(edits):
            occurrences = forward.count(edit["old"])
            position = forward.index(edit["old"])
            require(occurrences == edit.get("count", 1) and position == edit["position"],
                    "complete forward edit position/count")
            forward = forward.replace(edit["old"], edit["new"], occurrences)
            applied.append({"index": index, "position": position,
                            "count": occurrences, "label": edit["label"]})
        require(forward == current, "whole forward equality: " + role)
        inverse = current
        for edit in reversed(edits):
            position, count = edit["position"], edit.get("count", 1)
            if count == 1:
                require(0 <= position <= len(inverse) and
                        inverse[position:position + len(edit["new"])] == edit["new"],
                        "exact position-bound inverse, including deleted text")
                inverse = inverse[:position] + edit["old"] + inverse[position + len(edit["new"]):]
            else:
                require(bool(edit["new"]) and inverse.count(edit["new"]) == count and
                        inverse.index(edit["new"]) == position, "complete multiple inverse count/position")
                inverse = inverse.replace(edit["new"], edit["old"], count)
        require(inverse == parent, "whole inverse equality: " + role)
        unchanged = []
        for name in unchanged_names[role]:
            texts = []
            for text in (parent, current):
                tree = ast.parse(text)
                selected = [i for i, node in enumerate(tree.body)
                            if isinstance(node, ast.FunctionDef) and node.name == name]
                require(len(selected) == 1, "one complete named top-level function")
                index = selected[0]
                node = tree.body[index]
                start_line = node.lineno - 1
                end_line = tree.body[index + 1].lineno - 1 if index + 1 < len(tree.body) else len(text.splitlines())
                texts.append("".join(text.splitlines(keepends=True)[start_line:end_line]))
            require(texts[0] == texts[1],
                    "complete unchanged function including trailing block: " + name)
            unchanged.append({"name": name, **identity(texts[0].encode(), 0o644)})
        transformation_reports[role] = {"whole_forward": True, "whole_inverse": True,
                                         "edits": applied, "unchanged_whole_functions": unchanged}

    literal_counts = {}
    for relative, symbol, width, count in (
            ("tests/fixtures/linux_jiffies_clock_hz_v1/literal_goldens.py.txt", "GOLDENS", 7, 112),
            ("tests/fixtures/linux_jiffies_clock_hz_v1/profile_goldens.py.txt", "PROFILE_GOLDENS", 4, 27)):
        tree = ast.parse(source_data[relative].decode("ascii"))
        values = static_assignment(tree, symbol)
        require(len(tree.body) == 1 and type(values) is tuple and len(values) == count and
                all(type(row) is tuple and len(row) == width for row in values), "bounded literal-only data")
        require(not any(isinstance(node, (ast.Call, ast.Import, ast.ImportFrom)) for node in ast.walk(tree)),
                "literal data has no execution or imports")
        literal_counts[symbol] = len(values)
    semantic = static_assignment(py_trees[start], "SEMANTIC_MUTANTS")
    require(type(semantic) is tuple and len(semantic) == 32,
            "32 literal-only actual-source semantic mutations")
    for row in semantic:
        require(type(row) is tuple and len(row) == 6, "complete semantic mutant row")
        old, new = row[1], row[2]
        require(type(old) is str and type(new) is str and hia.count(old) == 1 and old != new,
                "one actual semantic source mutation site")
    parser_rows = static_assignment(py_trees[start], "PARSER_MUTANTS")
    require(type(parser_rows) is tuple and len(parser_rows) == 28,
            "28 literal-only parser refusals")
    for row in parser_rows:
        require(type(row) is tuple and len(row) == 4, "complete parser mutant row")
        old, new = row[1], row[2]
        require(old is None or
                (type(old) is str and type(new) is str and hia.count(old) == 1 and old != new),
                "one actual parser mutation site or final-newline truncation")
    staged_after = inventory(root)
    review_after = {str(p): stable(p)[1] for p in review_paths}
    retained_after = inventory(retained_root)
    require(retained_after == retained_before == retained_expected, "published forward R2 source bytes/modes unchanged")
    require(staged_after == staged_before == expected, "staged source bytes/modes unchanged")
    require(review_after == review_before, "all original review bytes/modes unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "no project imports")
    inputs = {"schema": "heptakernel.jiffies-clock-hz-source-inputs.v1",
              "root": str(root), "files": expected}
    inputs_id = dump(output / "inputs.json", inputs)
    report = {"schema": "heptakernel.jiffies-clock-hz-source-preparation.v1",
              "status": "PREPARED", "root": str(root), "source_count": len(expected),
              "source_inputs_before": staged_before, "source_inputs_after": staged_after,
              "review_inputs_before": review_before, "review_inputs_after": review_after,
              "retained_prior_cohort": retained,
              "retained_prior_sources_before": retained_before,
              "retained_prior_sources_after": retained_after,
              "input_manifest": inputs_id, "ast_modules": sorted(closure),
              "ast_module_count": len(closure), "ast_import_edges": imports,
              "stdlib_import_names": sorted(external), "test_methods": methods,
              "author_pins": pins, "linux_input_count": len(linux),
              "integer_implementation_source": implementation, "hia_source_counts": counts,
              "complete_lineage": transformation_reports,
              "literal_rows": literal_counts, "semantic_mutation_sites": 32, "parser_mutation_sites": 28,
              "functional_source_paths": functional, "functional_source_count": len(functional),
              "independent_arithmetic_reviews": selection["independent_arithmetic_reviews"],
              "original_model_draft_packet": selection["original_model_draft_packet"],
              "loaded_new_standard_library_modules": new_modules,
              "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0,
                            "compiler": 0, "decoder": 0, "gate": 0, "native_load": 0,
                            "native_calls": 0, "guest": 0},
              "source26": "Prepared only; execution requires the separate reviewed exact request."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Prepare immutable software hweight scalar sources using file I/O, AST and text only."""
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
SELECTION_SHA256 = "04ded96298b3bd94118b7a247a31b5b173e9333fb534bfc5c0821c7aefbe15e5"
BUNDLE_SHA256 = "7b294fedde4b09f919e3899a822bbad76bf3220ba3f23a63bf0f3e7bcb2a2761"
AUDITOR_SHA256 = "df67d06cf466d95c96683772e2d63668821760b1d6bda070cc0455a8423f8fce"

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
    require(len(rows) == len(expected) == 32, "exact 32 source paths")
    require(bundle["schema"] == "heptakernel.linux-hweight-v1-source-bundle.v1",
            "reviewed source bundle schema")
    bundled = {row["path"]: row for row in bundle["files"]}
    require(len(bundle["files"]) == len(bundled) == 32 and set(bundled) == set(expected),
            "all and only 32 immutable Git text inputs")
    require(selection["expected_counts"] == {
        "source_files": 32, "ast_modules": 5, "test_methods": 16, "author_pins": 23,
        "linux_files": 14, "literal_facts": 96, "literal_offsets": 0,
        "semantic_mutants": 24, "parser_refusals": 18,
        "typed_interpreter_edits": 10, "author_derivation_edits": 10,
        "hweight_functions": 4, "hia_blocks": 4, "hia_instructions": 100},
        "reviewed four-scalar source counts, not actual source execution")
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
    start = "tests/test_linux_hweight_v1.py"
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
    require(methods == selection["test_methods"] and len(methods) == 16, "complete 16 original methods")
    author_path = "tools/author_linux_hweight_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == 23, "all 23 complete author data pins")
    require(len({row["path"] for row in pins}) == 23, "distinct author data paths")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author pin identity")
    names = {name: static_assignment(author, name) for name in ("SOURCE_REL", "ABI_REL", "LOCK_REL")}
    core_nodes = [node.value for node in author.body if isinstance(node, ast.Assign) and
                  len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                  node.targets[0].id == "NEW_INPUTS"]
    require(len(core_nodes) == 1 and isinstance(core_nodes[0], ast.Tuple), "one literal core-path tuple")
    core_paths = [names[node.id] if isinstance(node, ast.Name) and node.id in names
                  else ast.literal_eval(node) for node in core_nodes[0].elts]
    require(len(core_paths) == len(set(core_paths)) == 9 and
            set(core_paths) | {row["path"] for row in pins} == set(expected),
            "author full source declaration equals exact staged set")
    abi_raw, lock_raw = source_data[names["ABI_REL"]], source_data[names["LOCK_REL"]]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require((json.dumps(abi, sort_keys=True, indent=2) + "\n").encode() == abi_raw and
            (json.dumps(lock, sort_keys=True, indent=2) + "\n").encode() == lock_raw,
            "canonical complete ABI and lock bytes")
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    require(len(linux) == len(lock["files"]) == 14 and
            set(linux) == {row["path"] for row in pins if row["repository"] == "gregkh/linux"},
            "complete fourteen selected Linux files")
    require(all(expected[path] == pin for path, pin in linux.items()),
            "all Linux identities equal author pins and source stage")
    require(lock["repository"] == "gregkh/linux" and
            lock["commit"] == static_assignment(author, "LINUX_COMMIT") ==
            "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "one fixed complete upstream semantic source")
    require(lock["files"] == [{**row, "local_path": row["path"]}
                              for row in pins if row["repository"] == "gregkh/linux"],
            "full original Linux row fields are retained")
    require(lock["selection"] == {"architecture": "x86_64", "abi": "LP64",
                                  "CONFIG_64BIT": True, "BITS_PER_LONG": 64,
                                  "implementation": "software non-fast-multiplier branch"},
            "explicit selected word width and software branch")
    c_source = source_data["tests/linux_reference/hweight_locked/lib/hweight.c"].decode("ascii")
    c_definitions, normalized = {}, static_assignment(author, "EXPECTED_FUNCTIONS")
    require(set(normalized) == {"__sw_hweight8", "__sw_hweight16",
                                "__sw_hweight32", "__sw_hweight64"},
            "all four complete Linux definitions")
    for name, body in normalized.items():
        pattern = r"^unsigned (?:int|long) " + re.escape(name) + r"\([^\n]*\)\n\{\n.*?^\}"
        matches = re.findall(pattern, c_source, re.MULTILINE | re.DOTALL)
        require(len(matches) == 1 and re.sub(r"\s+", "", matches[0]) == body,
                "whole conditional C function: " + name)
        raw = matches[0].encode("ascii")
        c_definitions[name] = {"text": matches[0],
                               **{key: value for key, value in identity(raw, 0o644).items() if key != "mode"}}
    require(lock["definitions"] == c_definitions, "complete fixed C text and byte identities")
    require("#ifdef CONFIG_ARCH_HAS_FAST_MULTIPLIER" in c_definitions["__sw_hweight32"]["text"] and
            "#if BITS_PER_LONG == 32" in c_definitions["__sw_hweight64"]["text"] and
            "#elif BITS_PER_LONG == 64" in c_definitions["__sw_hweight64"]["text"],
            "all Linux conditional branches retained as source data")
    source_path = names["SOURCE_REL"]
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "HIA_SOURCE"), "whole authored HIA literal")
    counts = {"functions": sum(line.startswith("fn ") for line in hia.splitlines()),
              "blocks": sum(line.startswith("block ") for line in hia.splitlines()),
              "instructions": sum(line.startswith("  ") for line in hia.splitlines())}
    require(counts == abi["source_counts"] == {"functions": 4, "blocks": 4, "instructions": 100},
            "complete HIA text census")
    require({key: expected[source_path][key] for key in ("bytes", "sha256", "git_blob")} ==
            abi["source_identity"], "ABI complete source identity")
    export_names = tuple("native_linux_hweight" + str(width) + "_v1" for width in (8, 16, 32, 64))
    require(hia.endswith("\n") and "\n\n" not in hia and "\r" not in hia,
            "fixed complete HIA line grammar")
    require(hia.splitlines()[:2] == ["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                                    "exports(" + ",".join(export_names) + ")"],
            "exact ordinary source profile and ordered exports")
    ssa, constant_values, shift_values, active, blocks = {}, {}, {}, None, {}
    for line in hia.splitlines()[2:]:
        match = re.fullmatch(r"fn ([a-z][a-z_0-9]*)\(value:u64\) -> \(u64\) effects\(trap\) entry\(start\)", line)
        if match:
            require(active is None and match.group(1) not in ssa, "one complete scalar function")
            active = match.group(1)
            require(active in export_names, "one expected public function")
            ssa[active], constant_values[active], shift_values[active], blocks[active] = set(), {}, [], 0
        elif line.startswith("block "):
            require(active is not None and line == "block start(value:u64)" and blocks[active] == 0,
                    "one exact typed entry block")
            ssa[active].add("value")
            blocks[active] += 1
        elif line == "end":
            require(active is not None and blocks[active] == 1, "closed exact block")
            active = None
        elif line.startswith("  ret("):
            require(active is not None and re.fullmatch(r"  ret\([a-z][a-z_0-9]*\)", line) and
                    line[6:-1] in ssa[active], "known complete u64 return")
        else:
            match = re.fullmatch(r"  ([a-z][a-z_0-9]*):u64 = ([a-z.]+)\(([^()]*)\)(?: (\{.*\}))?", line)
            require(active is not None and blocks[active] == 1 and match is not None,
                    "scalar-only source instruction")
            name, operation, arguments, annotation = match.groups()
            require(name not in ssa[active], "function-wide unique SSA")
            if operation == "const":
                require(arguments == "" and annotation is not None and
                        re.fullmatch(r'\{"value":[0-9]+\}', annotation), "one canonical unsigned literal")
                value = json.loads(annotation)["value"]
                require(type(value) is int and 0 <= value <= (1 << 64) - 1, "raw-u64 constant")
                constant_values[active][name] = value
            else:
                operands = arguments.split(",")
                require(operation in ("int.add.wrap", "int.sub.wrap", "bit.and", "int.shr.checked") and
                        annotation is None and len(operands) == 2 and
                        all(value in ssa[active] for value in operands), "known scalar operands")
                if operation == "int.shr.checked":
                    require(operands[1] in constant_values[active] and
                            0 <= constant_values[active][operands[1]] < 64,
                            "canonical total checked shift under existing effect8")
                    shift_values[active].append(constant_values[active][operands[1]])
            ssa[active].add(name)
    require(active is None and tuple(ssa) == export_names and
            [shift_values[name] for name in export_names] ==
            [[1, 2, 4], [1, 2, 4, 8], [1, 2, 4, 8, 16], [1, 2, 4, 8, 16, 32]],
            "four closed scalar functions and exact constant shifts")
    require([constant_values[name]["input_mask"] for name in export_names] ==
            [0xffffffff, 0xffffffff, 0xffffffff, (1 << 64) - 1],
            "first three C unsigned-int carriers and complete u64 carrier")
    require(abi["profile"] == "hepta.hia.program.disjoint.v1" and
            abi["exports"] == [{
                "name": name, "linux_name": "__sw_hweight" + str(width),
                "parameters": ["value:u64"], "parameter_codes": [1],
                "scalar_register_words": 1, "result": "u64", "result_code": 1,
                "effects": ["trap"], "effect_mask": 8, "metadata_contract": 1,
                "selected_bits": width, "c_parameter_bits": 64 if width == 64 else 32,
                "result_range": [0, width]}
                for width, name in zip((8, 16, 32, 64), export_names)] and
            abi["export_count"] == abi["record_count_expected"] == 4 and
            abi["import_count"] == 0 and abi["imports"] == [] and
            abi["buffers"] == abi["state"] == abi["relocations_expected"] == 0 and
            abi["metadata_bytes_expected"] == 32 + 320 * 4 == 1312 and
            abi["metadata_contract"] == 1 and
            abi["linux_reference"] == {"commit": lock["commit"], "lock": names["LOCK_REL"]},
            "four scalar metadata records, no imports or views and unchanged effect8")
    compiler = json.loads(source_data["compatibility/hia-link-disjoint-toolchain-lock.json"])
    require(compiler["profile"] == abi["profile"] and not compiler["alloc_allowed_in_link_profile"] and
            compiler["metadata_contract"] == 1 and compiler["public_exports"] >= 4,
            "unchanged ordinary Disjoint profile")
    require(all(counts[key] <= compiler["link_payload_limits"][key]
                for key in ("functions", "blocks", "instructions")), "original payload limits")
    def whole_inverse(lineage, parent, candidate, expected_edits, label):
        for field, raw in (("parent", parent), ("candidate", candidate)):
            require(all(lineage[field][key] == identity(raw, 0o644)[key]
                        for key in ("bytes", "sha256", "git_blob")),
                    label + " complete original identity")
        require(len(lineage["edits"]) == expected_edits, label + " exact region count")
        forward = parent.decode("utf-8")
        recorded = []
        for index, edit in enumerate(lineage["edits"]):
            position, old, new = edit["position"], edit["old"], edit["new"]
            require(type(position) is int and 0 <= position <= len(forward) and
                    type(old) is str and old and type(new) is str and old != new and
                    forward[position:position+len(old)] == old and forward.count(old) == 1,
                    label + " complete unique positioned source region")
            forward = forward[:position] + new + forward[position+len(old):]
            recorded.append({"index": index, "position": position,
                             "old": identity(old.encode(), 0o644), "new": identity(new.encode(), 0o644)})
        require(forward.encode() == candidate, label + " complete forward equality")
        inverse = candidate.decode("utf-8")
        for edit in reversed(lineage["edits"]):
            position, old, new = edit["position"], edit["old"], edit["new"]
            require(inverse[position:position+len(new)] == new, label + " exact inverse position")
            inverse = inverse[:position] + old + inverse[position+len(new):]
        require(inverse.encode() == parent, label + " complete inverse equality")
        return recorded
    def function_bodies(raw):
        text = raw.decode("utf-8")
        tree, lines = ast.parse(text), text.splitlines(keepends=True)
        return {node.name: "".join(lines[node.lineno-1:node.end_lineno]).encode()
                for node in tree.body if isinstance(node, ast.FunctionDef)}
    vm_parent, author_parent = selection["parent_vm"], selection["parent_author"]
    require(identity_fields(vm_parent) == expected[vm_parent["path"]] and
            vm_parent["git_blob"] == "c73c4e69047c6f31a9f0c27fc45bc0bb150a26e2" and
            identity_fields(author_parent) == expected[author_parent["path"]] and
            author_parent["git_blob"] == "9fcb3eb19f62f503ccc8e1786b38af88001a8d5e",
            "complete immutable scalar interpreter and author parents")
    vm_lineage_path = "tests/fixtures/linux_hweight_v1/typed-whole-inverse.json"
    require(identity_fields(selection["vm_lineage"]) == expected[vm_lineage_path],
            "whole interpreter lineage is a declared data input")
    vm_lineage = json.loads(source_data[vm_lineage_path])
    vm_edits = whole_inverse(vm_lineage, source_data[vm_parent["path"]],
                             source_data["tests/linux_hweight_v1_text.py"], 10, "typed interpreter")
    author_edits = whole_inverse(selection["author_lineage"], source_data[author_parent["path"]],
                                 source_data[author_path], 10, "author")
    helper_comparison = {}
    for label, parent, candidate, same_names in (
            ("typed_interpreter", source_data[vm_parent["path"]],
             source_data["tests/linux_hweight_v1_text.py"], ("require",)),
            ("author", source_data[author_parent["path"]], source_data[author_path],
             ("identity", "json_bytes", "read_pins", "emit", "main"))):
        old_bodies, new_bodies = function_bodies(parent), function_bodies(candidate)
        require(set(old_bodies) == set(new_bodies), label + " complete function set")
        require(all(old_bodies[name] == new_bodies[name] for name in same_names),
                label + " exact unchanged full functions")
        helper_comparison[label] = {name: {
            "parent": identity(old_bodies[name], 0o644),
            "candidate": identity(new_bodies[name], 0o644),
            "whole_text_equal": old_bodies[name] == new_bodies[name]} for name in old_bodies}
    literal_tree = ast.parse(source_data["tests/fixtures/linux_hweight_v1/literals.py.txt"].decode("ascii"))
    facts = static_assignment(literal_tree, "LITERALS")
    require(type(facts) is tuple and len(facts) == 96, "complete literal witness tuple")
    fact_labels, fact_entries = [], {name: 0 for name in export_names}
    for row in facts:
        require(type(row) is tuple and len(row) == 4, "four scalar literal fields")
        label, entry, word, expected_count = row
        require(type(label) is str and label and type(entry) is str and entry in export_names and
                type(word) is int and 0 <= word <= (1 << 64) - 1 and
                type(expected_count) is int and
                0 <= expected_count <= (8, 16, 32, 64)[export_names.index(entry)],
                "literal exact types, raw input and population-count domain")
        fact_labels.append(label)
        fact_entries[entry] += 1
    require(len(set(fact_labels)) == 96 and set(fact_entries.values()) == {24},
            "all ninety-six named scalar literal facts")
    function_regions = {match.group(1): match.group(0) for match in re.finditer(
        r"^fn ([a-z][a-z_0-9]*)\([^\n]*\n.*?^end\n", hia, re.MULTILINE | re.DOTALL)}
    require(tuple(function_regions) == export_names and
            "".join(hia.splitlines(keepends=True)[:2]) + "".join(function_regions.values()) == hia,
            "four complete contiguous HIA regions")
    mutations = static_assignment(py_trees[start], "MUTATIONS")
    require(type(mutations) is tuple and len(mutations) == 24, "all inert semantic mutant definitions")
    mutant_labels, mutation_rows = [], []
    for row in mutations:
        require(type(row) is tuple and len(row) == 6, "complete six-field scalar mutation")
        width, label, old, new, word, wrong = row
        require(type(width) is int and width in (8, 16, 32, 64) and
                type(label) is str and label and type(old) is str and old and
                type(new) is str and new and old != new and
                type(word) is int and 0 <= word <= (1 << 64) - 1 and
                type(wrong) is int and 0 <= wrong <= (1 << 64) - 1,
                "exact scalar mutation types and full raw witness")
        entry = "native_linux_hweight" + str(width) + "_v1"
        require(function_regions[entry].count(old) == 1, "one explicit mutation in its complete function")
        mutated = function_regions[entry].replace(old, new, 1)
        require(mutated != function_regions[entry] and mutated.startswith("fn " + entry + "(") and
                mutated.endswith("end\n"), "single-function mutation preserves full boundary")
        mutant_labels.append((width, label))
        mutation_rows.append({"width": width, "label": label, "entry": entry,
                              "old": identity(old.encode(), 0o644), "new": identity(new.encode(), 0o644),
                              "input_raw": word, "input_hex": format(word, "016x"),
                              "expected_wrong_literal": wrong, "original_occurrences_in_function": 1})
    require(len(set(mutant_labels)) == 24 and
            all(sum(width == value for value, _ in mutant_labels) == 6 for width in (8, 16, 32, 64)),
            "six distinct typed-source semantic mutants per export")
    parser_methods = [node for node in test_class[0].body if isinstance(node, ast.FunctionDef) and
                      node.name == "test_11_eighteen_typed_parser_refusals"]
    require(len(parser_methods) == 1, "one complete parser refusal method")
    variants = [node.value for node in parser_methods[0].body if isinstance(node, ast.Assign) and
                len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                node.targets[0].id == "variants"]
    require(len(variants) == 1 and isinstance(variants[0], ast.List) and len(variants[0].elts) == 18,
            "all eighteen parser mutation expressions are present")
    parser_labels = []
    for row in variants[0].elts:
        require(isinstance(row, ast.Tuple) and len(row.elts) == 2, "complete named parser expression")
        label = ast.literal_eval(row.elts[0])
        require(type(label) is str and label, "literal parser refusal name")
        parser_labels.append(label)
    require(len(set(parser_labels)) == 18, "distinct parser refusal labels")
    # This stage examines inert AST and exact bytes only. It does not evaluate
    # project functions, mutation expressions, the oracle or the typed VM.
    staged_after = inventory(root)
    review_after = {str(path): stable(path)[1] for path in review_paths}
    require(staged_after == staged_before == expected, "staged complete bytes/modes unchanged")
    require(review_after == review_before, "all original review inputs unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "no project imports")
    inputs = {"schema": "heptakernel.linux-hweight-v1-source-inputs.v1",
              "root": str(root), "files": expected}
    inputs_id = dump(output / "inputs.json", inputs)
    source_request = {
        "host": "desktop", "executable": "/usr/bin/python3", "cwd": str(base),
        "env": {"LC_ALL": "C.UTF-8", "TZ": "UTC"}, "memory_max_bytes": 1073741824, "nice": 10,
        "args": ["-I", "-S", "-B", str(args.source_audit), "--selection", str(args.selection),
                 "--inputs", str(output / "inputs.json"), "--inputs-sha256", inputs_id["sha256"],
                 "--output", str(base / "source-controls-r1")],
        "timeout_seconds": 1200,
        "idempotency_key": "kernel-boot-ci-hweight-v1-16-source-controls-r1"}
    future_id = dump(output / "future-source-request.json", source_request)
    report = {
        "schema": "heptakernel.linux-hweight-v1-source-preparation.v1", "status": "PREPARED",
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
        "canonical_checked_shifts": shift_values, "abi_effect_mask": 8,
        "typed_interpreter_full_forward": True, "typed_interpreter_full_inverse": True,
        "typed_interpreter_edits": vm_edits, "typed_interpreter_parent": vm_parent,
        "author_full_forward": True, "author_full_inverse": True,
        "author_edits": author_edits, "author_parent": author_parent,
        "whole_function_comparison": helper_comparison,
        "literal_rows": len(facts), "literal_entries": fact_entries,
        "semantic_mutants": 24, "parser_mutants": 18,
        "mutation_literals": mutation_rows, "parser_mutation_labels": parser_labels,
        "metadata_bytes_expected_only": 32 + 4 * 320,
        "linux_definitions": c_definitions,
        "loaded_new_standard_library_modules": new_modules,
        "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0,
                      "compiler": 0, "decoder": 0, "gate": 0, "native_load": 0,
                      "native_calls": 0, "guest": 0},
        "source16": "Prepared only; execution requires the separately reviewed exact request.",
        "qualification_limit": "No C build, HIA compilation, native call, Kconfig closure or Linux family completion."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Prepare exact immutable bounded kstrto32 sources using file I/O, AST and text only."""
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
SELECTION_SHA256 = "c6a34ed006ff8fa881a6d072fa7b387c180b56779ee8a6fd4d1f28e237d78db5"
BUNDLE_SHA256 = "d0bd34013f653994af3821a57249d86be3ad34f63328d1360930b5f50eedc83d"
AUDITOR_SHA256 = "40d2ea5401fb05cc2d87bb5168481e8c9d53c39dd8ebd5a17c0c56b161dfa9a7"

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
    require(bundle["schema"] == "heptakernel.linux-kstrto32-v1-source-candidate-bundle.v1",
            "reviewed source bundle schema")
    bundled = {row["path"]: row for row in bundle["files"]}
    require(len(bundle["files"]) == len(bundled) == 32 and set(bundled) == set(expected),
            "all and only 32 immutable Git text inputs")
    require(selection["expected_counts"] == {
        "source_files": 32, "ast_modules": 5, "test_methods": 22, "author_pins": 23,
        "linux_files": 19, "literal_facts": 110, "literal_offsets": 8,
        "semantic_mutants": 62, "parser_refusals": 16,
        "typed_interpreter_edits": 6, "hia_derivation_edits": 6,
        "unsigned_projection_edits": 6},
        "reviewed two-entry source counts, not actual source execution")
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
    start = "tests/test_linux_kstrto32_v1.py"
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
    require(methods == selection["test_methods"] and len(methods) == 22, "complete 22 original methods")
    author_path = "tools/author_linux_kstrto32_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == 23, "all 23 original author data pins")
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
    require(len(linux) == len(lock["files"]) == 19 and
            set(linux) == {row["path"] for row in pins if row["path"].startswith("tests/linux_reference/")},
            "exact complete 19 Linux input files")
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
    require(counts == abi["source_counts"] == {"functions": 7, "blocks": 90, "instructions": 378},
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
    export_names = ("native_linux_kstrtouint_v1", "native_linux_kstrtoint_v1")
    require(active is None and list(ssa) == [
        *export_names, "kstrto32_v1_nul", "kstrto32_v1_at", "kstrto32_v1_digit",
        "kstrto32_v1_unsigned_radix", "kstrto32_v1_signed_radix"],
        "exact closed seven-function source")
    require(abi["profile"] == "hepta.hia.program.disjoint.v1" and
            abi["exports"] == [{
                "name": name,
                "parameters": ["captured:readbuf", "raw_base:u64", "output:mutbuf"],
                "parameter_codes": [6, 1, 7], "result": "u64", "result_code": 1,
                "effects": ["read", "write", "trap"], "effect_mask": 14,
                "scalar_register_words": 5, "metadata_contract": 1}
                for name in export_names] and
            abi["imports"] == [] and abi["export_count"] == 2 and abi["import_count"] == 0 and
            abi["output"]["bytes"] == 4 and abi["failure_preserves_entire_output_root"] is True,
            "exact two public ABI records, four-byte outputs and five flattened words")
    compiler = json.loads(source_data["compatibility/hia-link-disjoint-toolchain-lock.json"])
    require(compiler["profile"] == abi["profile"] and not compiler["alloc_allowed_in_link_profile"],
            "unchanged ordinary Disjoint source profile")
    require(all(counts[k] <= compiler["link_payload_limits"][k]
                for k in ("functions", "blocks", "instructions")), "original compiler payload limits")
    text_edits = static_assignment(py_trees[start], "VM_EDITS")
    require(len(text_edits) == 6, "exact six typed interpreter whole-region changes")
    vm_parent = selection["parent_vm"]
    require(vm_parent["path"] == "tests/fixtures/linux_kstrto32_v1/typed-parent.py.txt" and
            vm_parent["git_blob"] == "ded39232756db9f831060b54c5d5859d4e7cec0d" and
            identity_fields(vm_parent) == expected[vm_parent["path"]],
            "complete approved signed typed-interpreter parent")
    old_text = source_data[vm_parent["path"]].decode("ascii")
    new_text = source_data["tests/linux_kstrto32_v1_text.py"].decode("ascii")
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
    require(hia_parent["path"] == "tests/fixtures/linux_kstrto32_v1/signed-hia-parent.hepta.txt" and
            hia_parent["git_blob"] == "11b607515db47e0d8a22a383c1922107e8e9b145" and
            identity_fields(hia_parent) == expected[hia_parent["path"]],
            "complete approved signed HIA parent")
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
        require(edit["old"].replace("kstrtoll", "kstrto32") == edit["new"],
                "three readonly private HIA helpers are complete renames")
    function_regions = {match.group(1): match.group(0) for match in re.finditer(
        r"^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n", hia, re.MULTILINE | re.DOTALL)}
    require(list(function_regions) == list(ssa) and
            "".join(hia.splitlines(keepends=True)[:2]) + "".join(function_regions.values()) == hia,
            "complete contiguous seven HIA function regions")
    unsigned_parent = selection["parent_unsigned_hia"]
    require(unsigned_parent["path"] == "tests/fixtures/linux_kstrto32_v1/unsigned-hia-parent.hepta.txt" and
            unsigned_parent["git_blob"] == "a87252559eed7a75df1cb85fc1a9c509abd03924" and
            identity_fields(unsigned_parent) == expected[unsigned_parent["path"]],
            "complete approved unsigned HIA parent")
    unsigned_source = source_data[unsigned_parent["path"]].decode("ascii")
    projection_names = (export_names[0], "kstrto32_v1_nul", "kstrto32_v1_at",
                        "kstrto32_v1_digit", "kstrto32_v1_unsigned_radix")
    projection = ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n" +
                  "exports(" + export_names[0] + ")\n" +
                  "".join(function_regions[name] for name in projection_names))
    unsigned_edits = static_assignment(py_trees[start], "UNSIGNED_HIA_EDITS")
    require(len(unsigned_edits) == 6, "six complete unsigned HIA projection regions")
    unsigned_forward, unsigned_transformations = unsigned_source, []
    for index, edit in enumerate(unsigned_edits):
        require(type(edit["old"]) is str and type(edit["new"]) is str and
                edit["old"] and edit["new"] and edit["count"] == 1,
                "complete nonempty unsigned HIA source regions")
        count = unsigned_forward.count(edit["old"])
        position = unsigned_forward.index(edit["old"])
        require(count == 1 and position == edit["position"], "exact unsigned HIA source edit")
        unsigned_forward = unsigned_forward.replace(edit["old"], edit["new"], 1)
        unsigned_transformations.append({"index": index, "count": count, "position": position})
    require(unsigned_forward == projection, "whole unsigned HIA projection forward equality")
    unsigned_inverse = projection
    for edit in reversed(unsigned_edits):
        require(unsigned_inverse[edit["position"]:edit["position"]+len(edit["new"])] == edit["new"],
                "exact-position complete unsigned HIA projection inverse")
        unsigned_inverse = (unsigned_inverse[:edit["position"]] + edit["old"] +
                            unsigned_inverse[edit["position"]+len(edit["new"]):])
    require(unsigned_inverse == unsigned_source, "whole unsigned HIA projection inverse equality")
    for edit in unsigned_edits[2:5]:
        require(edit["old"].replace("kstrtoull", "kstrto32") == edit["new"],
                "three readonly helpers preserve complete unsigned parent bodies")
    require(identity(projection.encode("ascii"), 0o644) == {"bytes":14179,"sha256":"c0adccfe3b783ed21ab022635d4bc5551aaf5ea7cf4a847a1c436c3471ad205a","git_blob":"bc32620669e2954e7a97818991711f9d2f32c814","mode":420},
            "fixed complete unsigned projection text identity")
    case_tree = py_trees["tests/linux_kstrto32_v1_cases.py"]
    literals = [node.value for node in case_tree.body if isinstance(node, ast.Assign) and
                len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                node.targets[0].id == "LITERALS"]
    require(len(literals) == 1 and isinstance(literals[0], ast.Tuple) and len(literals[0].elts) == 110,
            "exact 110 literal witness rows")
    literal_names, literal_entries = [], {name: 0 for name in export_names}
    named_entries = {"UNSIGNED_EXPORT": export_names[0], "SIGNED_EXPORT": export_names[1]}
    for row in literals[0].elts:
        require(isinstance(row, ast.Tuple) and len(row.elts) == 6, "six literal witness fields")
        require(isinstance(row.elts[1], ast.Name) and row.elts[1].id in named_entries,
                "literal witness exact public entry")
        entry = named_entries[row.elts[1].id]
        literal_entries[entry] += 1
        for index, item in enumerate(row.elts):
            if index == 1:
                continue
            if isinstance(item, ast.Name):
                require(index == 4 and item.id in ("EINVAL", "ERANGE"), "only named literal errno")
            else:
                value = ast.literal_eval(item)
                require((index == 0 and type(value) is str and value) or
                        (index == 2 and type(value) is bytes) or
                        (index in (3, 4) and type(value) is int and 0 <= value <= (1 << 64) - 1) or
                        (index == 5 and (value is None or type(value) is int and
                         (0 <= value <= (1 << 32) - 1 if entry == export_names[0] else
                          -(1 << 31) <= value <= (1 << 31) - 1))),
                        "complete raw literal witness type and mathematical32 domain")
        literal_names.append(ast.literal_eval(row.elts[0]))
    require(len(set(literal_names)) == 110 and
            literal_entries == {export_names[0]: 50, export_names[1]: 60},
            "all original distinct unsigned and signed literal facts")
    mutation_rows = []
    mutation_definitions = {}
    mutations = static_assignment(py_trees[start], "MUTATIONS")
    require(type(mutations) is list and len(mutations) == 62, "complete inert semantic mutation table")
    mutation_fields = {"name", "function", "old", "new", "entry", "captured_hex",
                       "raw_base", "output_hex", "private_trace", "expected_difference"}
    labels, private_labels = [], []
    for definition in mutations:
        require(type(definition) is dict and set(definition) == mutation_fields,
                "exact semantic mutation fields")
        label, function = definition["name"], definition["function"]
        original, replacement = definition["old"], definition["new"]
        require(all(type(value) is str and value for value in (label, function, original)) and
                type(replacement) is str and
                (replacement or (label, function, original) in (
                    ("u-last-output-byte", "native_linux_kstrtouint_v1",
                     "  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n"),
                    ("s-last-output-byte", "native_linux_kstrtoint_v1",
                     "  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n"))) and
                function in function_regions and function_regions[function].count(original) == 1,
                "one explicit original literal; empty replacement only for the two named final-byte stores")
        require(definition["entry"] in export_names and
                type(definition["private_trace"]) is bool and
                type(definition["expected_difference"]) is str and definition["expected_difference"],
                "exact public mutation entry and explicit private-trace purpose")
        for field in ("captured_hex", "output_hex"):
            require(type(definition[field]) is str and
                    bytes.fromhex(definition[field]).hex() == definition[field],
                    "complete canonical mutation byte witness")
        raw_base = definition["raw_base"]
        require(type(raw_base) is str and raw_base.isascii() and raw_base.isdecimal() and
                str(int(raw_base)) == raw_base and 0 <= int(raw_base) <= (1 << 64) - 1,
                "original raw-u64 witness remains exact decimal text")
        labels.append(label)
        if definition["private_trace"]:
            private_labels.append(label)
        mutation_rows.append({"method": "test_11_explicit_semantic_mutants_are_observed",
                              "label": label, "function": function, "entry": definition["entry"],
                              "old": identity(original.encode("ascii"), 0o644),
                              "new": identity(replacement.encode("ascii"), 0o644),
                              "original_occurrences_in_function": 1,
                              "witness": {key: definition[key] for key in
                                          ("captured_hex", "raw_base", "output_hex", "private_trace",
                                           "expected_difference")}})
    require(len(labels) == len(set(labels)) == 62 and
            private_labels == ["u-private-saturation", "s-private-saturation"] and
            "shared-scan-bound" in labels, "distinct complete semantic witnesses and explicit exception roles")
    mutation_definitions["test_11_explicit_semantic_mutants_are_observed"] = labels
    parser_name = "test_13_typed_parser_refuses_malformed_or_duplicate_ssa"
    parser_methods = [node for node in test_class[0].body
                      if isinstance(node, ast.FunctionDef) and node.name == parser_name]
    require(len(parser_methods) == 1, "one complete fixed parser mutation method")
    parser_method = parser_methods[0]
    for local_name, attribute in (("unsigned", "UNSIGNED_EXPORT"), ("signed", "SIGNED_EXPORT")):
        assignments = [node.value for node in parser_method.body if isinstance(node, ast.Assign) and
                       len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                       node.targets[0].id == local_name]
        require(len(assignments) == 1 and isinstance(assignments[0], ast.Attribute) and
                isinstance(assignments[0].value, ast.Name) and assignments[0].value.id == "ref" and
                assignments[0].attr == attribute,
                "parser local entry alias remains an explicit reference constant")
    definition_nodes = [node.value for node in parser_method.body if isinstance(node, ast.Assign) and
                        len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                        node.targets[0].id == "definitions"]
    require(len(definition_nodes) == 1 and isinstance(definition_nodes[0], ast.Tuple) and
            len(definition_nodes[0].elts) == 16, "complete sixteen scoped parser mutation tuples")
    parser_labels = []
    for node in definition_nodes[0].elts:
        require(isinstance(node, ast.Tuple) and len(node.elts) == 4, "four parser mutation fields")
        label = ast.literal_eval(node.elts[0])
        original, replacement = (ast.literal_eval(value) for value in node.elts[2:])
        function_node = node.elts[1]
        if isinstance(function_node, ast.Constant) and function_node.value is None:
            function = None
        elif isinstance(function_node, ast.Name) and function_node.id in ("unsigned", "signed"):
            function = export_names[0 if function_node.id == "unsigned" else 1]
        else:
            require(isinstance(function_node, ast.Attribute) and
                    isinstance(function_node.value, ast.Name) and function_node.value.id == "vm" and
                    function_node.attr == "NUL", "only explicit known parser mutation function")
            function = "kstrto32_v1_nul"
        scoped_source = hia if function is None else function_regions[function]
        require(all(type(value) is str and value for value in (label, original, replacement)) and
                scoped_source.count(original) == 1, "one explicit scoped parser mutation literal")
        parser_labels.append(label)
        mutation_rows.append({"method": parser_name, "label": label, "function": function,
                              "old": identity(original.encode("ascii"), 0o644),
                              "new": identity(replacement.encode("ascii"), 0o644),
                              "original_occurrences_in_scope": 1})
    require(len(set(parser_labels)) == 16, "distinct complete parser mutation labels")
    mutation_definitions[parser_name] = parser_labels
    staged_after = inventory(root)
    review_after = {str(p): stable(p)[1] for p in review_paths}
    require(staged_after == staged_before == expected, "staged complete bytes/modes unchanged")
    require(review_after == review_before, "all original review inputs unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "no project imports")
    inputs = {"schema": "heptakernel.linux-kstrto32-v1-source-inputs.v1",
              "root": str(root), "files": expected}
    inputs_id = dump(output / "inputs.json", inputs)
    source_request = {
        "host": "desktop", "executable": "/usr/bin/python3", "cwd": str(base),
        "env": {"LC_ALL": "C.UTF-8", "TZ": "UTC"}, "memory_max_bytes": 1073741824, "nice": 10,
        "args": ["-I", "-S", "-B", str(args.source_audit), "--selection", str(args.selection),
                 "--inputs", str(output / "inputs.json"), "--inputs-sha256", inputs_id["sha256"],
                 "--output", str(base / "source-controls-r2")],
        "timeout_seconds": 1200,
        "idempotency_key": "hepta-kstrto32-v1-22-source-controls-r2-6caa"}
    future_id = dump(output / "future-source-request.json", source_request)
    report = {
        "schema": "heptakernel.linux-kstrto32-v1-source-preparation.v1", "status": "PREPARED",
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
        "unsigned_hia_projection_parent": unsigned_parent,
        "unsigned_hia_projection_full_forward": True, "unsigned_hia_projection_full_inverse": True,
        "unsigned_hia_projection_edits": unsigned_transformations,
        "unsigned_hia_projection_identity": identity(projection.encode("ascii"), 0o644),
        "literal_rows": len(literals[0].elts), "literal_entries": literal_entries,
        "semantic_mutants": 62, "parser_mutants": 16,
        "mutation_definitions": mutation_definitions, "mutation_literals": mutation_rows,
        "metadata_bytes_expected_only": 32 + 2 * 320,
        "loaded_new_standard_library_modules": new_modules,
        "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0,
                      "compiler": 0, "decoder": 0, "gate": 0, "native_load": 0,
                      "native_calls": 0, "guest": 0},
        "source22": "Prepared only; execution requires the separately reviewed exact request."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

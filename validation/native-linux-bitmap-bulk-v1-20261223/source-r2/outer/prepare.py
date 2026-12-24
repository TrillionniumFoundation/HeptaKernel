#!/usr/bin/env python3
"""Prepare fixed bounded bitmap bulk sources using exact bytes,AST/text and independent literal data only."""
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
SELECTION_SHA256 = "eb924b875f28a6bc20a1aaebed539bfeaa1e9b7d44798e7c0fb9eb6b5791a450"
BUNDLE_SHA256 = "d85032bbd71283f0a4f4efec27e5af9368ff32c7afffc1fbf97d1d267d596c3b"
AUDITOR_SHA256 = "dd8fa621861251084d03a14ce12aa332f1e41926c8390797389e503421f20278"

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
    require(len(rows) == len(expected) == 39, "exact39 source paths")
    require(bundle["schema"] == "heptakernel.bitmap-bulk-complete-source-bundle.v1",
            "reviewed complete original source bundle schema")
    bundled = {row["path"]: row for row in bundle["files"]}
    require(len(bundle["files"]) == len(bundled) == 39 and set(bundled) == set(expected),
            "all and only39 immutable Git text inputs")
    require(selection["expected_counts"] == {
      "ast_modules": 5,
      "author_derivation_edits": 3,
      "author_pins": 28,
      "controls_derivation_edits": 3,
      "hia_blocks": 52,
      "hia_functions": 6,
      "hia_instructions": 232,
      "linux_files": 22,
      "literal_facts": 144,
      "literal_offsets": 8,
      "parser_refusals": 32,
      "semantic_mutants": 70,
      "source_files": 39,
      "test_methods": 20,
      "typed_interpreter_edits": 5
    },
            "reviewed bounded source counts, not actual source execution")
    source_data = {}
    for row in rows:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == row["path"], "canonical relative path")
        require(row["origin"] == "immutable_git_bundle", "explicit immutable input origin")
        supplied = bundled[row["path"]]
        require(supplied["actual_git"] == supplied["git_blob"] == row["git_blob"],
                "actual Git object identity")
        raw = supplied["text"].encode("utf-8")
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
    start = "tests/test_linux_bitmap_bulk_v1.py"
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
    require(methods == selection["test_methods"] and len(methods) == 20, "complete20 current bounded bitmap bulk methods")
    author_path = "tools/author_linux_bitmap_bulk_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == 28 and
            len({row["path"] for row in pins}) == 28, "all28 complete original author data pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author data identity")
    names = {name: static_assignment(author, name) for name in ("SOURCE", "ABI", "LINUX_LOCK")}
    core_nodes = [node.value for node in author.body if isinstance(node, ast.Assign) and
                  len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                  node.targets[0].id == "CORE_PATHS"]
    require(len(core_nodes) == 1 and isinstance(core_nodes[0], ast.Tuple), "one core-path tuple")
    core_paths = [names[node.id] if isinstance(node, ast.Name) and node.id in names
                  else ast.literal_eval(node) for node in core_nodes[0].elts]
    require(len(core_paths) == len(set(core_paths)) == 11 and
            set(core_paths).isdisjoint({row["path"] for row in pins}) and
            set(core_paths) | {row["path"] for row in pins} == set(expected),
            "eleven core paths plus28 data paths equal all39 declared files")
    abi_raw, lock_raw = source_data[names["ABI"]], source_data[names["LINUX_LOCK"]]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require((json.dumps(abi, sort_keys=True, indent=2) + "\n").encode() == abi_raw and
            (json.dumps(lock, sort_keys=True, indent=2) + "\n").encode() == lock_raw and
            static_assignment(author, "ABI_BYTES").encode("ascii") == abi_raw and
            static_assignment(author, "LINUX_LOCK_BYTES").encode("ascii") == lock_raw,
            "canonical complete ABI/lock and whole author literals")
    fixed_commit = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    require(set(lock) == {"schema", "repository", "commit", "scope", "files", "definitions",
                          "selected_functions", "exact_source_notes"} and
            lock["schema"] == "heptakernel.native-linux-bitmap-bulk-source-lock.v1" and
            lock["repository"] == "gregkh/linux" and lock["commit"] == fixed_commit,
            "complete original Linux lock schema and fixed identity")
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    prefix = "tests/linux_reference/bitmap_bulk_locked/"
    require(len(linux) == len(lock["files"]) == 22 and
            set(linux) == {row["path"] for row in pins if row["path"].startswith(prefix)},
            "all22 original Linux files; no assumed extra closure")
    for row in lock["files"]:
        require(set(row) == {"bytes", "git_blob", "local_path", "mode", "sha256", "upstream_path"} and
                row["local_path"] == prefix + row["upstream_path"] and
                identity_fields(row) == expected[row["local_path"]], "full Linux row binding")
    require(type(lock["definitions"]) is list and len(lock["definitions"]) == 10,
            "ten complete original Linux implementation/declaration/macro regions")
    c_definitions = []
    for definition in lock["definitions"]:
        raw = source_data[prefix + definition["upstream_path"]]
        text = raw.decode("ascii")
        body = definition["text"]
        require(type(body) is str and body and text.count(body) == 1 and
                type(definition["first_line"]) is int and
                text[:text.index(body)].count("\n") + 1 == definition["first_line"] and
                identity(body.encode("ascii"), definition["mode"]) == identity_fields(definition),
                "whole original Linux definition bytes and exact original line")
        c_definitions.append(definition)
    source_path = names["SOURCE"]
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE"), "entire authored HIA literal")
    export_names = ("native_linux_bitmap_zero32_v1", "native_linux_bitmap_fill32_v1",
                    "native_linux_bitmap_copy32_v1", "native_linux_bitmap_zero64_v1",
                    "native_linux_bitmap_fill64_v1", "native_linux_bitmap_copy64_v1")
    require(tuple(static_assignment(author, "EXPORTS")) == export_names ==
            tuple(selection["export_order"]), "fixed six-function order")
    require(hia.endswith("end\n") and "\n\n" not in hia and "\r" not in hia and
            hia.splitlines()[:2] == [
                "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                "exports(" + ",".join(export_names) + ")"], "exact complete HIA grammar/header")
    function_regions = {match.group(1): match.group(0) for match in re.finditer(
        r"^fn ([a-z][a-z_0-9]*)\([^\n]*\n.*?^end\n", hia, re.MULTILINE | re.DOTALL)}
    require(tuple(function_regions) == export_names and
            "".join(hia.splitlines(keepends=True)[:2]) + "".join(function_regions.values()) == hia,
            "six complete contiguous function regions")
    shapes = selection["hia_shape_census"]
    require([row["entry"] for row in shapes] == list(export_names) and
            [row["blocks"] for row in shapes] == [8, 8, 10, 8, 8, 10] and
            [row["instructions"] for row in shapes] == [36, 36, 44, 36, 36, 44] and
            [row["unique_ssa"] for row in shapes] == [42, 42, 59, 42, 42, 59],
            "independent fixed six-function census")
    ssa, shift_values, constant_values, measured_shapes = {}, {}, {}, {}
    scalar_limits = {"u64": (1 << 64) - 1, "usize": (1 << 64) - 1, "u8": 255, "bool": 1}
    for function_index, name in enumerate(export_names):
        text = function_regions[name]
        lines = text.splitlines()
        width, operation = (32 if function_index < 3 else 64), ("zero", "fill", "copy")[function_index % 3]
        is_copy = operation == "copy"
        signature = ([("captured", "readbuf")] if is_copy else []) + [
            ("destination", "mutbuf"), ("raw_nbits", "u64")]
        header = ("fn " + name + "(" + ",".join(key + ":" + kind for key, kind in signature) +
                  ") -> (u64) effects(" + ("read,write,trap" if is_copy else "write,trap") + ") entry(start)")
        require(lines[0] == header and lines[-1] == "end", "six exact operation-specific buffer signatures")
        blocks, current = {}, None
        for line in lines[1:-1]:
            match = re.fullmatch(r"block ([a-z][a-z_0-9]*)\(([^()]*)\)", line)
            if match:
                label = match[1]
                require(label not in blocks, "one definition for every block")
                parameters = [] if not match[2] else [tuple(item.split(":")) for item in match[2].split(",")]
                require(all(len(item) == 2 and re.fullmatch(r"[a-z][a-z_0-9]*", item[0]) and
                            item[1] in ("u64", "usize", "u8", "bool", "readbuf", "mutbuf")
                            for item in parameters) and
                        len(parameters) == len({item[0] for item in parameters}), "complete typed block parameters")
                current = {"parameters": parameters, "lines": []}
                blocks[label] = current
            else:
                require(current is not None and line.startswith("  "), "fixed instruction indentation")
                current["lines"].append(line)
        shape = shapes[function_index]
        require(list(blocks) == [row["name"] for row in shape["block_costs"]] and
                1 <= len(blocks) <= 32 and blocks["start"]["parameters"] == signature,
                "complete ordered blocks and original entry binding")
        definitions, constants, checked_shifts, edges = set(), {}, [], {}
        total_instructions = load_sites = store_sites = parameter_count = result_count = 0
        for label, block in blocks.items():
            require(1 <= len(block["lines"]) <= 16 and
                    len(block["lines"]) == next(row["instructions"] for row in shape["block_costs"]
                                               if row["name"] == label), "exact block cost within unchanged limit")
            scope = dict(block["parameters"])
            require(definitions.isdisjoint(scope), "function-wide unique block parameters")
            definitions.update(scope)
            parameter_count += len(scope)
            local_constants = {}
            for instruction_index, line in enumerate(block["lines"]):
                total_instructions += 1
                last = instruction_index == len(block["lines"]) - 1
                assigned = re.fullmatch(
                    r"  ([a-z][a-z_0-9]*):(u64|usize|u8|bool) = ([a-z.]+)\(([^()]*)\)(?: (\{.*\}))?", line)
                if assigned:
                    result, kind, operation, argument_text, annotation = assigned.groups()
                    operands = [] if not argument_text else argument_text.split(",")
                    require(not last and result not in definitions and
                            all(operand in scope for operand in operands), "unique block-local typed assignment")
                    types = [scope[operand] for operand in operands]
                    if operation == "const":
                        require(not operands and annotation is not None and
                                re.fullmatch(r'\{"value":[0-9]+\}', annotation), "exact integer constant syntax")
                        value = json.loads(annotation)["value"]
                        require(type(value) is int and 0 <= value <= scalar_limits[kind], "typed full-width constant")
                        constants[result] = local_constants[result] = value
                    elif operation in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
                        require(annotation is None and kind in ("u64", "usize") and types == [kind, kind],
                                "typed wrapping unsigned arithmetic")
                    elif operation in ("bit.and", "bit.or", "int.shl.checked", "int.shr.checked"):
                        require(annotation is None and kind == "u64" and types == ["u64", "u64"],
                                "fixed unsigned bit/shift types")
                        if operation.startswith(("int.shl", "int.shr")):
                            require(operands[1] in local_constants and
                                    local_constants[operands[1]] < 64, "only fixed constant shifts within u64")
                            checked_shifts.append(local_constants[operands[1]])
                    elif operation in ("compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"):
                        require(annotation is None and kind == "bool" and len(types) == 2 and
                                types[0] == types[1] and types[0] in ("u64", "usize"), "unsigned comparison")
                    elif operation == "buffer.len":
                        require(annotation is None and kind == "usize" and
                                types in (["readbuf"], ["mutbuf"]), "typed original view length")
                    elif operation == "buffer.load":
                        require(annotation is None and kind == "u8" and types == ["readbuf", "usize"] and
                                is_copy and label == "copy", "readonly bounded byte load site")
                        load_sites += 1
                    elif operation == "int.cast":
                        require(annotation == '{"mode":"wrap"}' and kind in ("u64", "usize", "u8") and
                                len(types) == 1 and types[0] in ("u64", "usize", "u8"), "unsigned wrapping cast")
                    else:
                        raise ValueError("operation outside fixed call-free source: " + operation)
                    definitions.add(result)
                    scope[result] = kind
                    result_count += 1
                    continue
                stored = re.fullmatch(r"  _ = buffer.store\(([^()]*)\)", line)
                if stored:
                    operands = stored[1].split(",")
                    require(not last and label == ("copy" if is_copy else "write") and
                            [scope.get(operand) for operand in operands] == ["mutbuf", "usize", "u8"],
                            "only the admitted bounded byte loop may store")
                    store_sites += 1
                    continue
                branch = re.fullmatch(
                    r"  branch ([a-z][a-z_0-9]*) ([a-z][a-z_0-9]*)\(([^()]*)\) ([a-z][a-z_0-9]*)\(([^()]*)\)", line)
                jump = re.fullmatch(r"  jump ([a-z][a-z_0-9]*)\(([^()]*)\)", line)
                returned = re.fullmatch(r"  ret\(([a-z][a-z_0-9]*)\)", line)
                require(last, "complete terminal is last in its block")
                if branch:
                    require(scope.get(branch[1]) == "bool", "strict typed branch condition")
                    successors = [(branch[2], branch[3]), (branch[4], branch[5])]
                elif jump:
                    successors = [(jump[1], jump[2])]
                else:
                    require(returned is not None and scope.get(returned[1]) == "u64" and
                            label in ("success", "invalid"), "exact full-word return sites")
                    successors = []
                edges[label] = []
                for target, arguments in successors:
                    operands = [] if not arguments else arguments.split(",")
                    require(target in blocks and target != "start" and
                            [scope.get(operand) for operand in operands] ==
                            [kind for _, kind in blocks[target]["parameters"]], "all complete typed edges")
                    edges[label].append(target)
            require(label in edges, "every block has exactly one complete terminal")
        pending, reached = ["start"], set()
        while pending:
            label = pending.pop()
            if label not in reached:
                reached.add(label)
                pending.extend(edges[label])
        require(reached == set(blocks) and len(definitions) == shape["unique_ssa"] and
                total_instructions == shape["instructions"] and parameter_count == shape["ssa_parameters"] and
                result_count == shape["ssa_results"] and load_sites == (1 if is_copy else 0) and store_sites == 1 and
                constants["no_mask"] == (1 << 32) - 1 and constants["st_cap"] == 4096 and
                constants["bo_limit"] == 32768 and constants["ex_log_word"] == (5 if width == 32 else 6) and
                constants["ex_log_bytes"] == (2 if width == 32 else 3) and
                constants["success_status"] == 0 and constants["invalid_errno"] == (1 << 64) - 22 and
                (constants["cp_cap"] == 4096 if is_copy else constants["in_value"] == (255 if function_index % 3 == 1 else 0)),
                "all fixed low32 masks,word extents,byte sites and complete reachable graph")
        ssa[name], constant_values[name], shift_values[name] = definitions, constants, checked_shifts
        measured_shapes[name] = {"blocks": len(blocks), "instructions": total_instructions,
                                 "ssa_definitions": len(definitions), "typed_edges": edges,
                                 "load_sites": load_sites, "store_sites": store_sites,
                                 "internal_calls": [], "maximum_frames": 1}
    counts = {"functions": len(function_regions), "blocks": sum(row["blocks"] for row in measured_shapes.values()),
              "instructions": sum(row["instructions"] for row in measured_shapes.values())}
    require(counts == abi["source_counts"] == {"functions": 6, "blocks": 52, "instructions": 232} and
            {key: expected[source_path][key] for key in ("bytes", "sha256", "git_blob")} == abi["source_identity"],
            "entire six-function HIA bytes and ABI census")
    exports = []
    for index, name in enumerate(export_names):
        width, operation = (32 if index < 3 else 64), ("zero", "fill", "copy")[index % 3]
        is_copy = operation == "copy"
        exports.append({"name": name, "unsigned_long_bits": width, "unsigned_int_bits": 32,
                        "operation": operation, "normalization": "raw_nbits modulo 2^32 in both profiles",
                        "parameters": (["captured:readbuf"] if is_copy else []) +
                                      ["destination:mutbuf", "raw_nbits:u64"],
                        "parameter_codes": [6, 7, 1] if is_copy else [7, 1],
                        "scalar_register_words": 5 if is_copy else 3,
                        "result": "u64", "result_code": 1,
                        "effects": ["read", "write", "trap"] if is_copy else ["write", "trap"],
                        "effect_mask": 14 if is_copy else 12, "metadata_contract": 1,
                        "output_argument_index": 1 if is_copy else 0})
    require(abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["exports"] == exports and
            abi["export_count"] == 6 and abi["import_count"] == 0 and abi["imports"] == [] and
            abi["expected_metadata_bytes"] == 32 + 320 * 6 == 1952 and abi["metadata_contract"] == 1 and
            abi["linux_reference"] == {"commit": fixed_commit, "lock": names["LINUX_LOCK"]} and
            abi["source"] == source_path and abi["failure_preserves_entire_output_root"] is True and
            abi["output"]["dynamic_bytes"] is True and abi["output"]["in_place"] is True and
            abi["output"]["success_status"] == 0 and
            abi["output"]["failure_return_u64"] == {"invalid": "18446744073709551594"} and
            abi["source_interpreter_bounds"] == {
                "active_frames": 1, "block_fuel": 8192, "blocks_per_function": 32,
                "instruction_fuel": 65536, "instructions_per_block": 16,
                "max_source_bytes": 65536, "max_source_lines": 1024},
            "six exact bounded byte-view ABI records and unchanged source fuel")
    compiler = json.loads(source_data["compatibility/hia-link-disjoint-toolchain-lock.json"])
    require(compiler["profile"] == abi["profile"] and not compiler["alloc_allowed_in_link_profile"] and
            compiler["metadata_contract"] == 1 and compiler["public_exports"] >= 6 and
            all(counts[key] <= compiler["link_payload_limits"][key]
                for key in ("functions", "blocks", "instructions")), "unchanged ordinary Disjoint profile limits")
    def whole_inverse(lineage, parent, candidate, expected_edits, label):
        for field, raw in (("parent", parent), ("candidate", candidate)):
            actual = identity(raw, 0o644)
            require(lineage[field]["bytes"] == actual["bytes"] and
                    lineage[field]["sha256"] == actual["sha256"] and
                    lineage[field]["git_blob"] == actual["git_blob"],
                    label + " complete original identity")
        require(len(lineage["edits"]) == expected_edits, label + " exact region count")
        forward = parent.decode("utf-8")
        recorded = []
        for index, edit in enumerate(lineage["edits"]):
            position, old, new = edit["position"], edit["old"], edit["new"]
            require(type(position) is int and 0 <= position <= len(forward) and
                    type(old) is str and type(new) is str and old != new and
                    forward[position:position + len(old)] == old and
                    old and forward.count(old) == 1,
                    label + " complete unique positioned source region")
            forward = forward[:position] + new + forward[position + len(old):]
            recorded.append({"index": index, "position": position,
                             "old": identity(old.encode(), 0o644), "new": identity(new.encode(), 0o644)})
        require(forward.encode() == candidate, label + " complete forward equality")
        inverse = candidate.decode("utf-8")
        for edit in reversed(lineage["edits"]):
            position, old, new = edit["position"], edit["old"], edit["new"]
            require(inverse[position:position + len(new)] == new, label + " exact inverse position")
            inverse = inverse[:position] + old + inverse[position + len(new):]
        require(inverse.encode() == parent, label + " complete inverse equality")
        return recorded
    def function_bodies(raw):
        text = raw.decode("utf-8")
        tree, lines = ast.parse(text), text.splitlines(keepends=True)
        return {node.name: "".join(lines[node.lineno - 1:node.end_lineno]).encode()
                for node in tree.body if isinstance(node, ast.FunctionDef)}
    vm_parent, author_parent, controls_parent = (selection["parent_vm"], selection["parent_author"],
                                                 selection["parent_controls"])
    parent_rows = ((vm_parent, "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0"),
                   (author_parent, "1dc1da1dd1646145a152cbe8f6e99965c7aebef4"),
                   (controls_parent, "88109d994ce763d4639d1d863c86dac6ee1b0cca"))
    for row, fixed_git in parent_rows:
        require(identity_fields(row) == expected[row["path"]] and row["git_blob"] == fixed_git,
                "complete immutable parent data and identity")
    lineage_specs = (
        ("vm", "vm_lineage", vm_parent, "tests/linux_bitmap_bulk_v1_text.py", 5),
        ("author", "author_lineage", author_parent, author_path, 3),
        ("controls", "controls_lineage", controls_parent, start, 3))
    derivation_edits, helper_comparison = {}, {}
    for label, key, parent, candidate_path, count in lineage_specs:
        declared = selection[key]
        require(identity_fields(declared) == expected[declared["path"]], "complete declared lineage fixture")
        derivation_edits[label] = whole_inverse(
            json.loads(source_data[declared["path"]]), source_data[parent["path"]],
            source_data[candidate_path], count, label)
        old_bodies = function_bodies(source_data[parent["path"]])
        new_bodies = function_bodies(source_data[candidate_path])
        same_names = selection["whole_unchanged_functions"][label]
        require(type(same_names) is list and same_names and
                all(name in old_bodies and name in new_bodies and old_bodies[name] == new_bodies[name]
                    for name in same_names), "complete preserved parent helpers: " + label)
        helper_comparison[label] = {name: {
            "parent": identity(old_bodies[name], 0o644), "candidate": identity(new_bodies[name], 0o644),
            "whole_text_equal": True} for name in same_names}
    require(selection["whole_unchanged_functions"] == {
        "author": ["require", "identity", "read_pin", "source_paths", "derive_source", "abi_contract", "check", "main"],
        "vm": ["require", "annotation", "parameters", "arguments", "checked_value"],
        "controls": ["identity", "snapshot", "replace_once", "scoped_replace", "require_case", "full_inverse"]},
        "all19 complete selected author/VM/control helpers")
    literal_path = "tests/fixtures/linux_bitmap_bulk_v1/literal-goldens.py.txt"
    facts = static_assignment(ast.parse(source_data[literal_path].decode("ascii")), "LITERALS")
    require(type(facts) is tuple and len(facts) == 144, "all144 literal eight-field facts")
    fact_labels, fact_entries = [], {name: 0 for name in export_names}
    for row in facts:
        require(type(row) is tuple and len(row) == 8 and
                all(type(row[index]) is str for index in (0, 1, 3, 6)) and
                all(type(row[index]) is int and 0 <= row[index] < (1 << 64) for index in (4, 5)) and
                (row[2] is None or type(row[2]) is str) and
                (row[7] is None or type(row[7]) is int and 0 <= row[7] <= 4096),
                "literal complete shape and exact full-width carriers")
        label, entry, captured_hex, initial_hex, raw_nbits, result, output_hex, declared_extent = row
        require(label and entry in export_names, "named literal with one exact export")
        index = export_names.index(entry)
        width, operation = (32 if index < 3 else 64), ("zero", "fill", "copy")[index % 3]
        is_copy = operation == "copy"
        require((type(captured_hex) is str) if is_copy else captured_hex is None,
                "copy has one complete source; zero/fill has no invented source")
        initial, output_bytes = bytes.fromhex(initial_hex), bytes.fromhex(output_hex)
        captured = bytes.fromhex(captured_hex) if is_copy else None
        require(initial.hex() == initial_hex and output_bytes.hex() == output_hex and
                (captured.hex() == captured_hex if is_copy else True) and
                len(initial) <= 4097 and (not is_copy or len(captured) <= 4097),
                "bounded complete canonical literal views")
        nbits = raw_nbits & ((1 << 32) - 1)
        computed_return, computed_output, extent = (1 << 64) - 22, initial, None
        if len(initial) <= 4096 and (not is_copy or len(captured) <= 4096):
            if nbits == 0:
                computed_return, extent = 0, 0
            elif nbits <= 32768:
                # Independent whole-word accumulation and bit copying; no project model or HIA call.
                covered, wanted_bytes = 0, 0
                while covered < nbits:
                    covered += width
                    wanted_bytes += width // 8
                if len(initial) >= wanted_bytes and (not is_copy or len(captured) >= wanted_bytes):
                    target = bytearray(initial)
                    for at in range(wanted_bytes):
                        value = 0
                        for bit in range(8):
                            set_bit = ((captured[at] >> bit) & 1) if is_copy else operation == "fill"
                            if set_bit:
                                value |= 1 << bit
                        target[at] = value
                    computed_return, computed_output, extent = 0, bytes(target), wanted_bytes
        require(result == computed_return and output_bytes == computed_output and declared_extent == extent and
                (declared_extent is None or type(declared_extent) is int),
                "complete independent literal status,whole destination and exact optional extent")
        fact_labels.append(label)
        fact_entries[entry] += 1
    require(len(set(fact_labels)) == 144 and set(fact_entries.values()) == {24},
            "all144 unique names and24 facts per export")
    def inert_table(name):
        assignments = [node.value for node in py_trees[start].body if isinstance(node, ast.Assign) and
                       len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                       node.targets[0].id == name]
        require(len(assignments) == 1, "one original static descriptor table")
        return ast.literal_eval(assignments[0])
    semantic_rows, parser_rows = inert_table("SEMANTIC_MUTANTS"), inert_table("PARSER_REFUSALS")
    require(type(semantic_rows) is tuple and len(semantic_rows) == 70 and
            type(parser_rows) is tuple and len(parser_rows) == 32, "all original scoped mutation descriptors")
    mutation_checks = []
    for label, table, arity in (("semantic", semantic_rows, 7), ("parser", parser_rows, 4)):
        labels = []
        for row in table:
            require(type(row) is tuple and len(row) == arity, "complete mutation tuple")
            name, entry, old, new = row[:4]
            require(type(name) is str and name and (entry is None or entry in export_names) and
                    type(old) is str and old and type(new) is str and old != new,
                    "one exact scoped source replacement")
            region = hia if entry is None else function_regions[entry]
            require(region.count(old) == 1, "mutation old text occurs exactly once in its original scope")
            if label == "semantic":
                initial_hex, count, captured_hex = row[4:]
                require(entry in export_names and type(initial_hex) is str and
                        bytes.fromhex(initial_hex).hex() == initial_hex and len(initial_hex) <= 4097 * 2 and
                        type(count) is int and 0 <= count < (1 << 64),
                        "complete original semantic destination and full raw word")
                is_copy = "_copy" in entry
                require((type(captured_hex) is str and bytes.fromhex(captured_hex).hex() == captured_hex and
                         len(captured_hex) <= 4097 * 2) if is_copy else captured_hex is None,
                        "operation-specific complete semantic source view")
            labels.append(name)
            mutation_checks.append({"family": label, "label": name, "function": entry,
                                    "old": old, "new": new, "original_occurrences": 1,
                                    "expression_executed": False})
        require(len(labels) == len(set(labels)), "unique original mutation labels")
    # This stage examines inert AST, exact text, and independent literal arithmetic only.
    # It never imports or calls a project function, oracle, source test, parser or VM.
    staged_after = inventory(root)
    review_after = {str(path): stable(path)[1] for path in review_paths}
    require(staged_after == staged_before == expected, "staged complete bytes/modes unchanged")
    require(review_after == review_before, "all original review inputs unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "no project imports")
    inputs = {"schema": "heptakernel.linux-bitmap-bulk-v1-source-inputs.v1",
              "root": str(root), "files": expected}
    inputs_id = dump(output / "inputs.json", inputs)
    source_request = {
        "host": "desktop", "executable": "/usr/bin/python3", "cwd": str(base),
        "env": {"LC_ALL": "C.UTF-8", "TZ": "UTC"}, "memory_max_bytes": 1073741824, "nice": 10,
        "args": ["-I", "-S", "-B", str(args.source_audit), "--selection", str(args.selection),
                 "--inputs", str(output / "inputs.json"), "--inputs-sha256", inputs_id["sha256"],
                 "--output", str(base / "source-controls-r2")],
        "timeout_seconds": 1200, "idempotency_key": selection["future_source_key"]}
    future_id = dump(output / "future-source-request.json", source_request)
    report = {
        "schema": "heptakernel.linux-bitmap-bulk-v1-source-preparation.v1", "status": "PREPARED",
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
        "canonical_checked_shifts": shift_values,
        "abi_effect_masks": {row["name"]: row["effect_mask"] for row in exports},
        "measured_static_function_shapes": measured_shapes,
        "canonical_internal_calls": {name: [] for name in export_names},
        "canonical_call_depths": {name: 1 for name in export_names},
        "typed_interpreter_full_forward": True, "typed_interpreter_full_inverse": True,
        "author_full_forward": True, "author_full_inverse": True,
        "controls_full_forward": True, "controls_full_inverse": True,
        "complete_derivation_edits": derivation_edits,
        "typed_interpreter_parent": vm_parent, "author_parent": author_parent,
        "controls_parent": controls_parent, "whole_function_comparison": helper_comparison,
        "literal_rows": len(facts), "literal_entries": fact_entries,
        "literal_alignment_offsets_planned_only": list(range(8)),
        "semantic_mutants": 70, "parser_mutants": 32,
        "mutation_descriptors": mutation_checks,
        "planned_observation_counts": selection["planned_observation_counts"],
        "planned_counter_subset_not_execution": selection["planned_counter_subset"],
        "planned_admitted_refusals_not_execution": selection["planned_admitted_refusals"],
        "metadata_bytes_expected_only": 32 + 6 * 320,
        "linux_definitions": c_definitions,
        "loaded_new_standard_library_modules": new_modules,
        "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0,
                      "compiler": 0, "decoder": 0, "gate": 0, "native_load": 0,
                      "native_calls": 0, "guest": 0},
        "source20": "Prepared only; execution requires the separately reviewed exact request.",
        "qualification_limit": "No C build, HIA compilation, native call, bitmap/cpumask subsystem, Kconfig closure or Linux family completion."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

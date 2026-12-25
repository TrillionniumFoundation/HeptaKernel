#!/usr/bin/env python3
"""Prepare four bounded bitmap/arr64 conversion profiles using exact bytes, AST/text and independent literal data only."""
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
SELECTION_SHA256 = "b59222587f98ecbb2df7b07035b4c819aa5467ec478ffe71a66a644eb978f284"
BUNDLE_SHA256 = "6bfac7ae9798ed20f660787fea461455a1b197c6131a73b8b8d9fc44b53fc3e8"
AUDITOR_SHA256 = "ae2ae84c24156e368e0969035d331a93707818f7422b065c882238875e990a0c"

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

def arr64_mathematics(capture, initial, raw_count, width, direction):
    """Independent per-bit conversion with separate complete array/bitmap extents."""
    count = raw_count & ((1 << 32) - 1)
    invalid = (1 << 64) - 22
    if len(initial) > 4096 or len(capture) > 4096:
        return invalid, None, None, initial
    if count == 0:
        return 0, 0, 0, initial
    if count > 32768:
        return invalid, None, None, initial
    array_bytes = ((count + 63) // 64) * 8
    bitmap_bytes = ((count + width - 1) // width) * (width // 8)
    source_bytes, output_bytes = ((array_bytes, bitmap_bytes) if direction == "from"
                                  else (bitmap_bytes, array_bytes))
    if output_bytes > len(initial) or source_bytes > len(capture):
        return invalid, None, None, initial
    result = bytearray(initial)
    result[:output_bytes] = b"\0" * output_bytes
    for bit_index in range(count):
        bit = (capture[bit_index // 8] >> (bit_index % 8)) & 1
        result[bit_index // 8] |= bit << (bit_index % 8)
    return 0, source_bytes, output_bytes, bytes(result)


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
    require(len(rows) == len(expected) == 58, "exact58 source paths")
    require(set(bundle) == {"schema", "component", "file_count", "files"} and
            bundle["schema"] == "heptakernel.complete-source-bundle.v1" and
            bundle["component"] == "linux_bitmap_arr64_v1" and
            type(bundle["file_count"]) is int and bundle["file_count"] == 58,
            "actual complete original arr64 source bundle schema")
    bundled = {row["path"]: row for row in bundle["files"]}
    require(len(bundle["files"]) == len(bundled) == 58 and set(bundled) == set(expected),
            "all and only58 immutable Git text inputs")
    require(selection["expected_counts"] == {
    "ast_modules": 5,
    "author_pins": 40,
    "core_paths": 18,
    "hia_blocks": 48,
    "hia_functions": 4,
    "hia_instructions": 278,
    "lineage_edits": 20,
    "lineage_files": 9,
    "linux_definitions": 32,
    "linux_files": 29,
    "literal_facts": 128,
    "literal_offsets": 8,
    "numeric_mutants": 96,
    "parser_refusals": 48,
    "source_file_bytes": 1677139,
    "source_files": 58,
    "test_methods": 20,
    "whole_preserved_core_helpers": 29
},
            "reviewed arr64 counts; no source execution is credited")
    source_data = {}
    for row in rows:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == row["path"], "canonical relative path")
        require(row["origin"] == "immutable_git_bundle", "explicit immutable input origin")
        supplied = bundled[row["path"]]
        require(set(supplied) == {"role", "path", "bytes", "sha256", "git_blob", "mode", "content"} and
                type(supplied["role"]) is str and supplied["role"] == row["role"] and
                type(supplied["content"]) is str and supplied["git_blob"] == row["git_blob"],
                "actual immutable bundle content schema and fixed Git identity")
        raw = supplied["content"].encode("utf-8")
        require(identity(raw, row["mode"]) == identity_fields(supplied) == expected[row["path"]],
                "full input byte/mode pin: " + row["path"])
        source_data[row["path"]] = raw
    require(sum(map(len, source_data.values())) == 1677139, "fixed complete58 source bytes")
    # The complete original bundle is transported outside stdin in two fixed byte slices.
    # This source-data census changes no process resource or HIA/interpreter limit.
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
    start = "tests/test_linux_bitmap_arr64_v1.py"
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
    require(methods == selection["test_methods"] and len(methods) == 20, "complete20 original bounded arr64 methods")
    author_path = "tools/author_linux_bitmap_arr64_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == 40 and
            len({row["path"] for row in pins}) == 40, "all40 complete original author data pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author data identity")
    names = {name: static_assignment(author, name) for name in ("SOURCE", "ABI", "LINUX_LOCK")}
    core_nodes = [node.value for node in author.body if isinstance(node, ast.Assign) and
                  len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                  node.targets[0].id == "CORE_PATHS"]
    require(len(core_nodes) == 1 and isinstance(core_nodes[0], ast.Tuple), "one core-path tuple")
    core_paths = [names[node.id] if isinstance(node, ast.Name) and node.id in names
                  else ast.literal_eval(node) for node in core_nodes[0].elts]
    require(len(core_paths) == len(set(core_paths)) == 18 and
            set(core_paths).isdisjoint({row["path"] for row in pins}) and
            set(core_paths) | {row["path"] for row in pins} == set(expected),
            "eighteen core paths plus40 data paths equal all58 declared files")
    abi_raw, lock_raw = source_data[names["ABI"]], source_data[names["LINUX_LOCK"]]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require(type(abi) is dict and type(lock) is dict and
            static_assignment(author, "ABI_BYTES").encode("ascii") == abi_raw and
            static_assignment(author, "LINUX_LOCK_BYTES").encode("ascii") == lock_raw,
            "complete original ABI/lock text equals both whole author literals")
    fixed_commit = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    require(set(lock) == {"schema", "repository", "commit", "scope", "files", "definitions",
                          "selected_functions", "exact_source_notes"} and
            lock["schema"] == "heptakernel.native-linux-bitmap-arr64-source-lock.v1" and
            lock["repository"] == "https://github.com/gregkh/linux" and lock["commit"] == fixed_commit,
            "actual flat8-field Linux lock; repository and commit belong to the top level")
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    prefix = "tests/linux_reference/bitmap_arr64_locked/"
    require(len(linux) == len(lock["files"]) == 29 and
            set(linux) == {row["path"] for row in pins if row["path"].startswith(prefix)},
            "all29 original Linux files; no assumed additional closure")
    for row in lock["files"]:
        require(set(row) == {"bytes", "git_blob", "local_path", "mode", "sha256", "upstream_path"} and
                row["local_path"] == prefix + row["upstream_path"] and
                identity_fields(row) == expected[row["local_path"]] and row["mode"] == 0o644,
                "complete actual six-field Linux row binding")
    require(lock["selected_functions"] == ["bitmap_from_arr64", "bitmap_to_arr64",
                                                "bitmap_copy_clear_tail", "bitmap_copy"],
            "both complete32 C conversions and the separate64 macro/copy-tail paths")
    require(type(lock["definitions"]) is list and len(lock["definitions"]) == 32,
            "all32 complete Linux conditional implementations and supporting regions")
    c_definitions = []
    for definition in lock["definitions"]:
        require(set(definition) == {"upstream_path", "first_line", "text",
                                   "bytes", "sha256", "git_blob", "mode"},
                "actual seven-field definition schema")
        raw = source_data[prefix + definition["upstream_path"]]
        text, body = raw.decode("ascii"), definition["text"]
        require(type(body) is str and body and text.count(body) == 1 and
                type(definition["first_line"]) is int and definition["first_line"] > 0 and
                text[:text.index(body)].count("\n") + 1 == definition["first_line"] and
                identity(body.encode("ascii"), 0o644) == identity_fields(definition),
                "whole original definition bytes, physical mode and first source line")
        c_definitions.append(definition)
    source_path = names["SOURCE"]
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE"), "entire authored HIA literal")
    export_names = ("native_linux_bitmap_from_arr64_32_v1", "native_linux_bitmap_to_arr64_32_v1",
                    "native_linux_bitmap_from_arr64_64_v1", "native_linux_bitmap_to_arr64_64_v1")
    require(tuple(static_assignment(author, "EXPORTS")) == export_names ==
            tuple(selection["export_order"]), "fixed four-function order")
    require(hia.endswith("end\n") and "\n\n" not in hia and "\r" not in hia and
            hia.splitlines()[:2] == [
                "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                "exports(" + ",".join(export_names) + ")"], "exact complete HIA grammar/header")
    require(len(hia.encode("ascii")) <= 65536 and len(hia.splitlines()) <= 1024,
            "unchanged source text byte and line limits")
    function_regions = {match.group(1): match.group(0) for match in re.finditer(
        r"^fn ([a-z][a-z_0-9]*)\([^\n]*\n.*?^end\n", hia, re.MULTILINE | re.DOTALL)}
    require(tuple(function_regions) == export_names and
            "".join(hia.splitlines(keepends=True)[:2]) + "".join(function_regions.values()) == hia,
            "four complete contiguous function regions")
    shapes = selection["hia_shape_census"]
    require([row["entry"] for row in shapes] == list(export_names) and
            [row["blocks"] for row in shapes] == [12, 12, 12, 12] and
            [row["instructions"] for row in shapes] == [72, 72, 67, 67] and
            [row["unique_ssa"] for row in shapes] == [99, 99, 94, 94] and
            [row["ssa_parameters"] for row in shapes] == [42, 42, 42, 42] and
            [row["ssa_results"] for row in shapes] == [57, 57, 52, 52],
            "independent fixed four-function census")
    ssa, shift_values, constant_values, measured_shapes = {}, {}, {}, {}
    scalar_limits = {"u64": (1 << 64) - 1, "usize": (1 << 64) - 1, "u8": 255, "bool": 1}
    for function_index, name in enumerate(export_names):
        text = function_regions[name]
        lines = text.splitlines()
        width = 32 if function_index < 2 else 64
        direction = "from" if function_index % 2 == 0 else "to"
        signature = [("captured", "readbuf"), ("destination", "mutbuf"), ("raw_nbits", "u64")]
        header = ("fn " + name + "(" + ",".join(key + ":" + kind for key, kind in signature) +
                  ") -> (u64) effects(read,write,trap) entry(start)")
        require(lines[0] == header and lines[-1] == "end", "four exact independent captured-view and one unsigned-int carrier signatures")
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
                        len(parameters) == len({item[0] for item in parameters}) and len(parameters) <= 16 and
                        sum(2 if kind in ("readbuf", "mutbuf") else 1 for _, kind in parameters) <= 16,
                        "complete typed block parameters within fixed compiler16 and conservative physical16 caps")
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
        incoming_parameters, assignment_expressions = {}, {}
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
                            checked_shifts.append({"block": label, "result": result, "operation": operation,
                                                   "value_operand": operands[0], "count_operand": operands[1]})
                    elif operation in ("compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"):
                        require(annotation is None and kind == "bool" and len(types) == 2 and
                                types[0] == types[1] and types[0] in ("u64", "usize"), "unsigned comparison")
                    elif operation == "buffer.len":
                        require(annotation is None and kind == "usize" and
                                types in (["readbuf"], ["mutbuf"]), "typed original view length")
                    elif operation == "buffer.load":
                        require(annotation is None and kind == "u8" and types == ["readbuf", "usize"] and
                                label in ("copy", "tail") and
                                operands == (["co_source", "co_at"] if label == "copy" else ["ta_source", "ta_at"]),
                                "two readonly logical-byte load sites after both complete extent checks")
                        load_sites += 1
                    elif operation == "int.cast":
                        require(annotation == '{"mode":"wrap"}' and kind in ("u64", "usize", "u8") and
                                len(types) == 1 and types[0] in ("u64", "usize", "u8"), "unsigned wrapping cast")
                    else:
                        raise ValueError("operation outside fixed call-free source: " + operation)
                    definitions.add(result)
                    scope[result] = kind
                    result_count += 1
                    assignment_expressions[result] = {"operation": operation, "operands": operands, "kind": kind}
                    continue
                stored = re.fullmatch(r"  _ = buffer.store\(([a-z][a-z_0-9]*),([a-z][a-z_0-9]*),([a-z][a-z_0-9]*)\)", line)
                if stored:
                    operands = list(stored.groups())
                    allowed_stores = {"copy": ["co_destination", "co_at", "co_value"],
                                      "tail": ["ta_destination", "ta_at", "ta_byte"],
                                      "zero_pad": ["ze_destination", "ze_at", "ze_zero"]}
                    require(not last and label in allowed_stores and operands == allowed_stores[label] and
                            [scope.get(operand) for operand in operands] == ["mutbuf", "usize", "u8"],
                            "exact separate destination prefix/tail/padding byte store sites after admission")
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
                            label in ("success", "invalid"), "exact captured conversion status result sites")
                    successors = []
                edges[label] = []
                for target, arguments in successors:
                    operands = [] if not arguments else arguments.split(",")
                    require(target in blocks and target != "start" and len(operands) <= 16 and
                            sum(2 if scope.get(operand) in ("readbuf", "mutbuf") else 1
                                for operand in operands) <= 16 and
                            [scope.get(operand) for operand in operands] ==
                            [kind for _, kind in blocks[target]["parameters"]], "all complete typed edges")
                    edges[label].append(target)
                    for (parameter, _), operand in zip(blocks[target]["parameters"], operands):
                        incoming_parameters.setdefault(parameter, []).append(operand)
            require(label in edges, "every block has exactly one complete terminal")
        pending, reached = ["start"], set()
        while pending:
            label = pending.pop()
            if label not in reached:
                reached.add(label)
                pending.extend(edges[label])
        require(reached == set(blocks) and len(definitions) == shape["unique_ssa"] and
                total_instructions == shape["instructions"] and parameter_count == shape["ssa_parameters"] and
                result_count == shape["ssa_results"] and load_sites == 2 and store_sites == 3 and
                constants["st_cap"] == constants["cp_cap"] == 4096 and
                constants["no_mask"] == (1 << 32) - 1 and constants["bo_limit"] == 32768 and
                constants["ex_one"] == 1 and constants["ex_log_arr"] == 6 and
                constants["ex_log_arr_bytes"] == 3 and
                (width == 64 or constants["ex_log_bitmap"] == 5 and constants["ex_log_bitmap_bytes"] == 2) and
                constants["in_log_byte"] == 3 and constants["in_bit_mask"] == 7 and
                constants["in_one64"] == constants["in_one"] == 1 and
                constants["success_status"] == 0 and constants["invalid_errno"] == (1 << 64) - 22,
                "low32 carrier, separate complete source/destination extents and reachable typed graph")
        expected_counts = (["ex_log_arr", "ex_log_arr_bytes"] +
                           ([] if width == 64 else ["ex_log_bitmap", "ex_log_bitmap_bytes"]) +
                           ["in_log_byte", "in_kept"])
        require([site["count_operand"] for site in checked_shifts] == expected_counts,
                "all four/six checked-shift sites, including the1..8 logical-tail mask")
        # Finite abstract sets are computed from immutable SSA declarations and edges.
        # No control-flow execution, project parser or interpreter is invoked.
        finite = {key: {value} for key, value in constants.items()}
        for _ in range(len(definitions) + 1):
            changed = False
            for result, expression in assignment_expressions.items():
                operation, operands, kind = expression["operation"], expression["operands"], expression["kind"]
                values = None
                if operation == "bit.and":
                    masks = [constants[operand] for operand in operands
                            if operand in constants and 0 <= constants[operand] < 64]
                    if masks:
                        values = set(range(min(masks) + 1))
                elif operation in ("int.add.wrap", "int.sub.wrap"):
                    if all(operand in finite for operand in operands):
                        modulus = 1 << (8 if kind == "u8" else 64)
                        values = {((left + right) if operation == "int.add.wrap" else (left - right)) % modulus
                                  for left in finite[operands[0]] for right in finite[operands[1]]}
                elif operation == "int.cast" and all(operand in finite for operand in operands):
                    mask = (1 << (8 if kind == "u8" else 64)) - 1
                    values = {value & mask for value in finite[operands[0]]}
                if values is not None and 0 < len(values) <= 64 and finite.get(result) != values:
                    finite[result] = values
                    changed = True
            for parameter, sources in incoming_parameters.items():
                sources = set(sources) - {parameter}
                if sources and all(source in finite for source in sources):
                    values = set().union(*(finite[source] for source in sources))
                    if 0 < len(values) <= 64 and finite.get(parameter) != values:
                        finite[parameter] = values
                        changed = True
            if not changed:
                break
        else:
            raise ValueError("finite static shift-count ranges did not reach a fixed point")
        expected_values = {"ex_log_arr": [6], "ex_log_arr_bytes": [3],
                           "ex_log_bitmap": [5], "ex_log_bitmap_bytes": [2],
                           "in_log_byte": [3], "in_kept": list(range(1, 9))}
        resolved_shifts = []
        for site in checked_shifts:
            operand = site["count_operand"]
            require(operand in finite and sorted(finite[operand]) == expected_values[operand] and
                    all(type(value) is int and 0 <= value < 64 for value in finite[operand]),
                    "complete immutable SSA proof of every checked-shift count")
            resolved_shifts.append({**site, "values": sorted(finite[operand]),
                                    "proof": "finite constant/mask/subtraction sets and all incoming SSA edges"})
        checked_shifts = resolved_shifts
        ssa[name], constant_values[name], shift_values[name] = definitions, constants, checked_shifts
        measured_shapes[name] = {"blocks": len(blocks), "instructions": total_instructions,
                                 "ssa_definitions": len(definitions), "typed_edges": edges,
                                 "load_sites": load_sites, "store_sites": store_sites,
                                 "block_parameters": {label: {"typed": len(block["parameters"]),
                                     "physical_words": sum(2 if kind in ("readbuf", "mutbuf") else 1
                                                           for _, kind in block["parameters"])}
                                                      for label, block in blocks.items()},
                                 "internal_calls": [], "maximum_frames": 1}
    counts = {"functions": len(function_regions), "blocks": sum(row["blocks"] for row in measured_shapes.values()),
              "instructions": sum(row["instructions"] for row in measured_shapes.values())}
    require(counts == abi["source_counts"] == {"functions": 4, "blocks": 48, "instructions": 278} and
            {key: expected[source_path][key] for key in ("bytes", "sha256", "git_blob")} == abi["source_identity"],
            "entire four-function HIA bytes and ABI census")
    exports = []
    for name, width, direction in zip(export_names, (32, 32, 64, 64), ("from", "to", "from", "to")):
        exports.append({"name": name, "unsigned_long_bits": width, "unsigned_int_bits": 32,
                        "operation": direction + "_arr64",
                        "parameters": ["captured:readbuf", "destination:mutbuf", "raw_nbits:u64"],
                        "parameter_codes": [6, 7, 1], "scalar_register_words": 5,
                        "result": "u64", "result_code": 1,
                        "effects": ["read", "write", "trap"], "effect_mask": 14, "metadata_contract": 1,
                        "output_argument_index": 1, "normalization": "raw_nbits modulo 2^32",
                        "input_extent": "ceil(nbits/64)*8" if direction == "from" else "ceil(nbits/W)*(W/8)",
                        "output_extent": "ceil(nbits/W)*(W/8)" if direction == "from" else "ceil(nbits/64)*8"})
    require(abi == selection["abi_expected"] and
            abi["schema"] == "heptakernel.native-linux-bitmap-arr64-v1-abi.v1" and
            abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["exports"] == exports and
            abi["export_count"] == 4 and abi["import_count"] == 0 and abi["imports"] == [] and
            abi["expected_metadata_bytes"] == 32 + 320 * 4 == 1312 and abi["metadata_contract"] == 1 and
            abi["linux_reference"] == {"commit": fixed_commit, "lock": names["LINUX_LOCK"]} and
            abi["linux_source_lock"] == names["LINUX_LOCK"] and abi["source"] == source_path and
            abi["output"]["failure_return_u64"] == {"invalid": "18446744073709551594"} and
            abi["output"]["failure_errno"] == {"invalid": -22} and
            abi["output"]["success_status"] == 0 and abi["output"]["dynamic_bytes"] is True and
            abi["output"]["output_argument_index"] == 1 and abi["failure_preserves_entire_output_root"] is True and
            abi["source_interpreter_bounds"] == {
                "active_frames": 1, "block_fuel": 8192, "blocks_per_function": 32,
                "instruction_fuel": 65536, "instructions_per_block": 16,
                "max_source_bytes": 65536, "max_source_lines": 1024},
            "all original ABI bytes, independent-view signature and unchanged fuel")
    require(abi["exact_cost"]["max_instructions32"] == 56 + 4096 + 4 * 4096 == 20536 < 65536 and
            abi["exact_cost"]["max_instructions64"] == 51 + 4096 + 4 * 4096 == 20531 < 65536 and
            abi["exact_cost"]["max_blocks"] == 4096 + 8 == 4104 < 8192 and
            abi["exact_cost"]["word32"] == "56+V+4*D instructions; D+8 blocks; V loads, D stores" and
            abi["exact_cost"]["word64"] == "51+V+4*D instructions; D+8 blocks; V loads, D stores" and
            abi["exact_cost"]["refusal_instructions"] == {
                "count_bound": 18, "destination_cap": 6, "short_destination32": 34,
                "short_destination64": 29, "short_source32": 38, "short_source64": 33, "source_cap": 10},
            "complete4096-byte conversion fits both unchanged VM budgets")
    compiler = json.loads(source_data["compatibility/hia-link-disjoint-toolchain-lock.json"])
    require(compiler["profile"] == abi["profile"] and not compiler["alloc_allowed_in_link_profile"] and
            compiler["metadata_contract"] == 1 and compiler["public_exports"] >= 4 and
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
    fixed_parents = {
    "hia": {
        "git_blob": "bed52b1611b08c985900c6ff634682eea5b43703",
        "edits": 5
    },
    "abi": {
        "git_blob": "897c84f7529f609dcd1766ad2835686221e4b7e9",
        "edits": 1
    },
    "lock": {
        "git_blob": "6a45bf760f309b644bda2377b123019ebcf7b89c",
        "edits": 1
    },
    "author": {
        "git_blob": "8b06a0ea2cfbbfe883d6f59dd266231d8f0b3a66",
        "edits": 2
    },
    "reference": {
        "git_blob": "d52109ab9c41596f243a2f301aa9dcebf0a4a885",
        "edits": 3
    },
    "cases": {
        "git_blob": "14470fe4956b0a37f861687f158355596d5b971b",
        "edits": 1
    },
    "vm": {
        "git_blob": "eef605bdb61ffdd34ef6cdcbb89b67aec68d5dc1",
        "edits": 1
    },
    "controls": {
        "git_blob": "4aa07e13e14c0c8df9a57881f6e1d8f4d2dd7166",
        "edits": 5
    },
    "doc": {
        "git_blob": "c374dab74e5fddfba973cc3101cd9f1b33d5de87",
        "edits": 1
    }
}
    require(type(selection["lineages"]) is list and len(selection["lineages"]) == 9 and
            {row["role"] for row in selection["lineages"]} == set(fixed_parents),
            "all nine complete parent/candidate pairs")
    derivation_edits, helper_comparison, parent_rows = {}, {}, {}
    for lineage in selection["lineages"]:
        label, parent, candidate, proof = (lineage["role"], lineage["parent"],
                                          lineage["candidate"], lineage["proof"])
        require(all(identity_fields(row) == expected[row["path"]]
                    for row in (parent, candidate, proof)) and
                parent["git_blob"] == fixed_parents[label]["git_blob"] and
                lineage["edits"] == fixed_parents[label]["edits"],
                "exact complete original parent, candidate and inverse fixture")
        parent_rows[label] = parent
        derivation_edits[label] = whole_inverse(
            json.loads(source_data[proof["path"]]), source_data[parent["path"]],
            source_data[candidate["path"]], lineage["edits"], label)
        if label not in selection["whole_unchanged_functions"]:
            require(label in ("hia", "abi", "lock", "doc"), "non-Python full inverse only")
            continue
        old_bodies = function_bodies(source_data[parent["path"]])
        new_bodies = function_bodies(source_data[candidate["path"]])
        same_names = selection["whole_unchanged_functions"][label]
        require(type(same_names) is list and same_names and
                all(name in old_bodies and name in new_bodies and old_bodies[name] == new_bodies[name]
                    for name in same_names), "complete preserved parent helpers: " + label)
        helper_comparison[label] = {name: {
            "parent": identity(old_bodies[name], 0o644), "candidate": identity(new_bodies[name], 0o644),
            "whole_text_equal": True} for name in same_names}
    require(sum(len(rows) for rows in derivation_edits.values()) == 20 and
            selection["whole_unchanged_functions"] == {
    "author": [
        "require",
        "identity",
        "read_pin",
        "source_paths",
        "derive_source",
        "abi_contract",
        "check",
        "main"
    ],
    "vm": [
        "require",
        "annotation",
        "parameters",
        "arguments",
        "parse",
        "checked_value",
        "run"
    ],
    "controls": [
        "identity",
        "snapshot",
        "replace_once",
        "scoped_replace",
        "literal_rows",
        "make_case",
        "record_case",
        "validate_observation",
        "require_case",
        "full_inverse"
    ],
    "reference": [
        "raw_word",
        "byte_view"
    ],
    "cases": [
        "patterned",
        "selected_cases"
    ]
},
            "20 exact positioned edits and29 complete preserved core helpers")
    literal_path = "tests/fixtures/linux_bitmap_arr64_v1/literal-goldens.py.txt"
    facts = static_assignment(ast.parse(source_data[literal_path].decode("ascii")), "LITERALS")
    require(type(facts) is tuple and len(facts) == 128, "all128 original nine-field literal facts")
    fact_labels, fact_entries = [], {name: 0 for name in export_names}
    for row in facts:
        require(type(row) is tuple and len(row) == 9 and
                all(type(row[index]) is str for index in (0, 1, 2, 3, 6)) and
                all(type(row[index]) is int and 0 <= row[index] < (1 << 64) for index in (4, 5)) and
                all(row[index] is None or type(row[index]) is int and 0 <= row[index] <= 4096
                    for index in (7, 8)),
                "literal complete shape, exact raw count/status and distinct optional extents")
        label, entry, capture_hex, initial_hex, raw_count, result, output_hex, input_extent, output_extent = row
        require(label and entry in export_names, "named literal with one exact export")
        profile_index = export_names.index(entry)
        width, direction = (32 if profile_index < 2 else 64), ("from" if profile_index % 2 == 0 else "to")
        capture, initial, declared_output = (bytes.fromhex(value)
                                            for value in (capture_hex, initial_hex, output_hex))
        require(capture.hex() == capture_hex and initial.hex() == initial_hex and
                declared_output.hex() == output_hex and
                len(capture) <= 4097 and len(initial) <= 4097 and len(declared_output) == len(initial),
                "bounded complete canonical source and destination literals")
        computed_return, source_extent, destination_extent, output_bytes = arr64_mathematics(
            capture, initial, raw_count, width, direction)
        require(result == computed_return and input_extent == source_extent and
                output_extent == destination_extent and output_bytes == declared_output,
                "independent per-bit conversion, both extent rules, padding, complete suffix and refusal bytes")
        fact_labels.append((entry, label))
        fact_entries[entry] += 1
    require(len(set(fact_labels)) == 128 and set(fact_entries.values()) == {32},
            "all128 unique names and32 facts per direction/word-width profile")
    semantic_descriptors = static_assignment(py_trees[start], "SEMANTIC_MUTANTS")
    parser_descriptors = static_assignment(py_trees[start], "PARSER_REFUSALS")
    require(type(semantic_descriptors) is tuple and len(semantic_descriptors) == 96 and
            type(parser_descriptors) is tuple and len(parser_descriptors) == 48 and
            len(selection["mutation_plan"]) == 96 and len(selection["parser_plan"]) == 48,
            "96 original numeric and48 original parser literal descriptors; no builder call")
    mutation_checks, mutation_labels, observed_empty_deletions = [], set(), set()
    allowed_empty_deletions = {(prefix + "/" + entry, entry, original)
                              for entry in export_names for prefix, original in (
        ("delete-prefix-store", "  _ = buffer.store(co_destination,co_at,co_value)\n"),
        ("delete-padding-store", "  _ = buffer.store(ze_destination,ze_at,ze_zero)\n"))}
    for kind, descriptors, plans in (
            ("numeric", semantic_descriptors, selection["mutation_plan"]),
            ("parser", parser_descriptors, selection["parser_plan"])):
        for descriptor, row in zip(descriptors, plans):
            require(type(descriptor) is tuple and len(descriptor) == (7 if kind == "numeric" else 4),
                    "complete original descriptor arity")
            label, entry, old, replacement = descriptor[:4]
            require(row["kind"] == kind and row["label"] == label and row["entry"] == entry and
                    row["old"] == old and row["new"] == replacement and
                    type(label) is str and label and (kind, label) not in mutation_labels and
                    (entry in export_names if kind == "numeric" else entry is None or entry in export_names),
                    "unique original label, function and exact replacement")
            mutation_labels.add((kind, label))
            require(type(old) is str and old and type(replacement) is str and old != replacement and
                    (replacement or kind == "numeric" and (label, entry, old) in allowed_empty_deletions),
                    "nonempty old region; only eight exact named store deletions may have empty replacement")
            if not replacement:
                observed_empty_deletions.add((label, entry, old))
            region = hia if entry is None else function_regions[entry]
            require(region.count(old) == 1, "one complete original function-scoped occurrence")
            candidate = hia.replace(region, region.replace(old, replacement, 1), 1)
            require(identity(candidate.encode("ascii"), 0o644) == row["mutated_source"] and candidate != hia,
                    "complete independently reconstructed mutant source bytes")
            if kind == "numeric":
                initial_hex, raw_count, captured_hex = descriptor[4:]
                require(type(initial_hex) is str and type(captured_hex) is str and
                        type(raw_count) is int and 0 <= raw_count < (1 << 64) and
                        row["initial_hex"] == initial_hex and row["captured_hex"] == captured_hex and
                        row["raw_nbits_decimal"] == str(raw_count),
                        "full original mutation witness views and exact decimal-u64 carrier")
                capture, initial = bytes.fromhex(captured_hex), bytes.fromhex(initial_hex)
                require(capture.hex() == captured_hex and initial.hex() == initial_hex and
                        len(capture) <= 4097 and len(initial) <= 4097,
                        "complete canonical bounded mutation witness captures")
                profile_index = export_names.index(entry)
                width = 32 if profile_index < 2 else 64
                direction = "from" if profile_index % 2 == 0 else "to"
                correct_return, source_extent, extent, output_bytes = arr64_mathematics(
                    capture, initial, raw_count, width, direction)
                require(row["correct_result_decimal"] == str(correct_return) and
                        row["correct_required_bytes"] == extent and
                        row["correct_input_required_bytes"] == source_extent and
                        row["correct_output_sha256"] == hashlib.sha256(output_bytes).hexdigest() and
                        type(row["predicted_mutant_result_decimal"]) is str and
                        re.fullmatch(r"0|[1-9][0-9]*", row["predicted_mutant_result_decimal"]) and
                        0 <= int(row["predicted_mutant_result_decimal"]) < (1 << 64) and
                        re.fullmatch(r"[0-9a-f]{64}", row["predicted_mutant_output_sha256"]) and
                        (row["correct_result_decimal"], row["correct_output_sha256"]) !=
                        (row["predicted_mutant_result_decimal"], row["predicted_mutant_output_sha256"]),
                        "original independent expected full buffer and reviewed distinct mutant prediction")
            mutation_checks.append({"kind": kind, "label": label, "function": entry,
                                    "mutated_source": row["mutated_source"], "original_occurrences": 1,
                                    "project_builder_called": False, "parser_or_vm_executed": False})
    require(observed_empty_deletions == allowed_empty_deletions and len(observed_empty_deletions) == 8,
            "all and only eight original function-specific store deletions are retained")
    controlled = selection["controlled_mutation_plan"]
    require(type(controlled) is list and len(controlled) == 8 and
            [(item["kind"], item["entry"]) for item in controlled] ==
            [(kind, entry) for entry in export_names for kind in ("block-fuel", "checked-shift")],
            "four block-fuel and four checked-shift source identities")
    for item in controlled:
        expected_region = (('in_one:usize = const() {"value":1}', 'in_one:usize = const() {"value":0}')
                           if item["kind"] == "block-fuel" else
                           ('ex_log_arr:u64 = const() {"value":6}', 'ex_log_arr:u64 = const() {"value":64}'))
        require(set(item) == {"kind", "entry", "old", "new", "mutated_source"} and
                (item["old"], item["new"]) == expected_region,
                "exact deliberate interruption source substitution")
        region = function_regions[item["entry"]]
        require(region.count(item["old"]) == 1, "one function-scoped fuel/shift source region")
        changed = hia.replace(region, region.replace(item["old"], item["new"], 1), 1)
        require(identity(changed.encode("ascii"), 0o644) == item["mutated_source"],
                "complete interrupted mutant identity without interpreter execution")
    require(selection["planned_observation_counts"] == {
                "corpus": 2784, "goldens": 1024, "properties": 9068, "mutants": 96,
                "parser-refusals": 48, "python-observer-pin-refusals": 244} and
            selection["planned_counter_subset"] == {
                "parses": 153, "calls": 12992, "returns": 12980, "internal_calls": 0} and
            selection["planned_admitted_refusals"] == {
                "instruction_fuel": 4, "block_fuel": 4, "checked_shift": 4, "total": 12},
            "planned source census retained as expectations, never as execution")
    # This stage examines inert AST, exact text, and independent literal arithmetic only.
    # It never imports or calls a project function, oracle, source test, parser or VM.
    staged_after = inventory(root)
    review_after = {str(path): stable(path)[1] for path in review_paths}
    require(staged_after == staged_before == expected, "staged complete bytes/modes unchanged")
    require(review_after == review_before, "all original review inputs unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "no project imports")
    inputs = {"schema": "heptakernel.linux-bitmap-arr64-v1-source-inputs.v1",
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
        "schema": "heptakernel.linux-bitmap-arr64-v1-source-preparation.v1", "status": "PREPARED",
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
        "block_parameter_bounds": {"typed": 16, "physical_words_conservative": 16},
        "compiler_parameter_bound_static_source_git": "23502affa36632f440ba2b7fa624c87863a9b0b6",
        "canonical_internal_calls": {name: [] for name in export_names},
        "canonical_call_depths": {name: 1 for name in export_names},
        "typed_interpreter_full_forward": True, "typed_interpreter_full_inverse": True,
        "author_full_forward": True, "author_full_inverse": True,
        "controls_full_forward": True, "controls_full_inverse": True,
        "hia_full_forward": True, "hia_full_inverse": True,
        "reference_full_forward": True, "reference_full_inverse": True,
        "cases_full_forward": True, "cases_full_inverse": True,
        "abi_full_forward": True, "abi_full_inverse": True,
        "lock_full_forward": True, "lock_full_inverse": True,
        "documentation_full_forward": True, "documentation_full_inverse": True,
        "complete_derivation_edits": derivation_edits,
        "complete_original_parents": parent_rows, "whole_function_comparison": helper_comparison,
        "literal_rows": len(facts), "literal_entries": fact_entries,
        "literal_alignment_offsets_planned_only": list(range(8)),
        "semantic_mutants": 96, "numeric_mutants": 96,
        "planned_checked_shift_refusals": 4, "parser_mutants": 48,
        "mutation_descriptors": mutation_checks,
        "planned_observation_counts": selection["planned_observation_counts"],
        "planned_counter_subset_not_execution": selection["planned_counter_subset"],
        "planned_admitted_refusals_not_execution": selection["planned_admitted_refusals"],
        "metadata_bytes_expected_only": 32 + 4 * 320,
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

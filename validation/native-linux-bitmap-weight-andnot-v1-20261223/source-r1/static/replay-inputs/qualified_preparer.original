#!/usr/bin/env python3
"""Prepare fixed readonly bitmap predicates using exact bytes, AST/text and independent literal data only."""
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
SELECTION_SHA256 = "863d398f80209ff4864acdb3a882658563c003d422d176b52f43620c4abdb65f"
BUNDLE_SHA256 = "74ca833aa08adfe29ecb5c606b8f83cf1cea3ee369b713728c265a0540feaa1a"
AUDITOR_SHA256 = "440fcfc1dbf3b00d3ae4990164cb3e59a597238ff88bce5d92b7fd086cb082dd"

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
    require(len(rows) == len(expected) == 57, "exact57 source paths")
    require(bundle["schema"] == "heptakernel.predicates-arity16-source57-complete-text-bundle.v1",
            "reviewed complete original source bundle schema")
    bundled = {row["path"]: row for row in bundle["files"]}
    require(len(bundle["files"]) == len(bundled) == 57 and set(bundled) == set(expected),
            "all and only57 immutable Git text inputs")
    require(selection["expected_counts"] == {
  "ast_modules": 5,
  "author_derivation_edits": 3,
  "author_pins": 43,
  "controls_derivation_edits": 1,
  "hia_derivation_edits": 1,
  "reference_derivation_edits": 2,
  "hia_blocks": 154,
  "hia_functions": 12,
  "hia_instructions": 844,
  "linux_files": 36,
  "linux_definitions": 34,
  "literal_facts": 192,
  "literal_offsets": 8,
  "parser_refusals": 36,
  "numeric_mutants": 78,
  "checked_shift_mutants": 12,
  "semantic_mutants": 90,
  "source_files": 57,
  "source_file_bytes": 1590185,
  "test_methods": 20,
  "typed_interpreter_edits": 6
},
            "reviewed readonly source counts, not actual source execution")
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
    require(sum(map(len, source_data.values())) == 1590185, "fixed complete57 source bytes")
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
    start = "tests/test_linux_bitmap_predicates_v1.py"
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
    require(methods == selection["test_methods"] and len(methods) == 20, "complete20 current bounded readonly bitmap methods")
    author_path = "tools/author_linux_bitmap_predicates_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == 43 and
            len({row["path"] for row in pins}) == 43, "all43 complete original author data pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author data identity")
    names = {name: static_assignment(author, name) for name in ("SOURCE", "ABI", "LINUX_LOCK")}
    core_nodes = [node.value for node in author.body if isinstance(node, ast.Assign) and
                  len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                  node.targets[0].id == "CORE_PATHS"]
    require(len(core_nodes) == 1 and isinstance(core_nodes[0], ast.Tuple), "one core-path tuple")
    core_paths = [names[node.id] if isinstance(node, ast.Name) and node.id in names
                  else ast.literal_eval(node) for node in core_nodes[0].elts]
    require(len(core_paths) == len(set(core_paths)) == 14 and
            set(core_paths).isdisjoint({row["path"] for row in pins}) and
            set(core_paths) | {row["path"] for row in pins} == set(expected),
            "fourteen core paths plus43 data paths equal all57 declared files")
    abi_raw, lock_raw = source_data[names["ABI"]], source_data[names["LINUX_LOCK"]]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require(type(abi) is dict and type(lock) is dict and
            static_assignment(author, "ABI_BYTES").encode("ascii") == abi_raw and
            static_assignment(author, "LINUX_LOCK_BYTES").encode("ascii") == lock_raw,
            "complete original ABI/lock text equals both whole author literals")
    fixed_commit = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    require(set(lock) == {"schema", "repository", "commit", "scope", "files", "definitions",
                          "selected_functions", "numeric_profiles", "exact_source_notes"} and
            lock["schema"] == "heptakernel.linux-bitmap-predicates-v1-source-lock.v1" and
            lock["repository"] == "gregkh/linux" and lock["commit"] == fixed_commit and
            lock["numeric_profiles"] == [
                {"unsigned_int_bits": 32, "unsigned_long_bits": 32, "byte_order": "little"},
                {"unsigned_int_bits": 32, "unsigned_long_bits": 64, "byte_order": "little"}],
            "actual flat Linux lock schema, fixed identity and two value profiles")
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    prefix = "tests/linux_reference/bitmap_predicates_locked/"
    require(len(linux) == len(lock["files"]) == 36 and
            set(linux) == {row["path"] for row in pins if row["path"].startswith(prefix)},
            "all36 original Linux files; no assumed additional closure")
    for row in lock["files"]:
        require(set(row) == {"bytes", "git_blob", "local_path", "mode", "sha256", "upstream_path",
                             "repository", "commit"} and
                row["repository"] == lock["repository"] and row["commit"] == fixed_commit and
                row["local_path"] == prefix + row["upstream_path"] and
                identity_fields(row) == expected[row["local_path"]], "complete actual Linux row binding")
    require(lock["selected_functions"] ==
            ["bitmap_empty", "bitmap_full", "bitmap_equal", "bitmap_intersects", "bitmap_subset", "bitmap_weight"],
            "six exact public Linux families, no complement")
    require(type(lock["definitions"]) is list and len(lock["definitions"]) == 34,
            "all34 complete Linux implementation, wrapper and macro regions")
    c_definitions = []
    for definition in lock["definitions"]:
        require(set(definition) == {"name", "upstream_path", "start_line", "end_line", "kind",
                                   "bytes", "sha256", "git_blob", "text"},
                "actual definition schema has line interval and no invented mode")
        raw = source_data[prefix + definition["upstream_path"]]
        text, body = raw.decode("ascii"), definition["text"]
        require(type(body) is str and body and text.count(body) == 1 and
                type(definition["start_line"]) is int and type(definition["end_line"]) is int and
                text[:text.index(body)].count("\n") + 1 == definition["start_line"] and
                definition["end_line"] == definition["start_line"] + len(body.splitlines()) - 1 and
                all(identity(body.encode("ascii"), 0o644)[field] == definition[field]
                    for field in ("bytes", "sha256", "git_blob")),
                "whole original definition bytes and complete original line interval")
        c_definitions.append(definition)
    source_path = names["SOURCE"]
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE"), "entire authored HIA literal")
    export_names = ("native_linux_bitmap_empty32_v1", "native_linux_bitmap_full32_v1", "native_linux_bitmap_equal32_v1", "native_linux_bitmap_intersects32_v1", "native_linux_bitmap_subset32_v1", "native_linux_bitmap_weight32_v1", "native_linux_bitmap_empty64_v1", "native_linux_bitmap_full64_v1", "native_linux_bitmap_equal64_v1", "native_linux_bitmap_intersects64_v1", "native_linux_bitmap_subset64_v1", "native_linux_bitmap_weight64_v1",)
    require(tuple(static_assignment(author, "EXPORTS")) == export_names ==
            tuple(selection["export_order"]), "fixed twelve-function order")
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
            "twelve complete contiguous function regions")
    shapes = selection["hia_shape_census"]
    require([row["entry"] for row in shapes] == list(export_names) and
            [row["blocks"] for row in shapes] == [11,11,14,14,14,13,11,11,14,14,14,13] and
            [row["instructions"] for row in shapes] == [54,57,72,71,73,95,54,57,72,71,73,95] and
            [row["unique_ssa"] for row in shapes] == [68,72,104,103,105,173,68,72,104,103,105,173],
            "independent fixed twelve-function census")
    ssa, shift_values, constant_values, measured_shapes = {}, {}, {}, {}
    scalar_limits = {"u64": (1 << 64) - 1, "usize": (1 << 64) - 1, "u8": 255, "bool": 1}
    for function_index, name in enumerate(export_names):
        text = function_regions[name]
        lines = text.splitlines()
        width = 32 if function_index < 6 else 64
        operation = ("empty", "full", "equal", "intersects", "subset", "weight")[function_index % 6]
        paired = operation in ("equal", "intersects", "subset")
        signature = [("data", "readbuf"), ("raw_nbits", "u64")] + (
            [("raw_right_offset", "u64")] if paired else [])
        header = ("fn " + name + "(" + ",".join(key + ":" + kind for key, kind in signature) +
                  ") -> (u64) effects(read,trap) entry(start)")
        require(lines[0] == header and lines[-1] == "end", "twelve exact readonly captured signatures")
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
                require(len(parameters) <= 16 and
                        sum(2 if kind in ("readbuf", "mutbuf") else 1 for _, kind in parameters) <= 16,
                        "fixed compiler typed-list16 and conservative physical-word16 admission")
                current = {"parameters": parameters, "lines": []}
                blocks[label] = current
            else:
                require(current is not None and line.startswith("  "), "fixed instruction indentation")
                current["lines"].append(line)
        shape = shapes[function_index]
        require(list(blocks) == [row["name"] for row in shape["block_costs"]] and
                1 <= len(blocks) <= 32 and blocks["start"]["parameters"] == signature,
                "complete ordered blocks and original entry binding")
        operation_name = operation
        definitions, constants, checked_shifts, edges = set(), {}, [], {}
        incoming_parameters = {}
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
                                label in (("work_low", "work_high") if operation_name == "weight"
                                          else ("work", "partial")),
                                "readonly complete admitted byte load sites")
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
                require(not line.startswith("  _ = buffer.store("), "no mutable view or store in readonly source")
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
                            label in (("return_zero", "finish", "invalid") if operation_name == "weight" else
                                      ("return_zero", "return_one", "invalid")), "exact readonly result sites")
                    successors = []
                edges[label] = []
                for target, arguments in successors:
                    operands = [] if not arguments else arguments.split(",")
                    require(len(operands) <= 16 and target in blocks and target != "start" and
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
                result_count == shape["ssa_results"] and
                load_sites == (4 if operation_name == "weight" or paired else 2) and store_sites == 0 and
                constants["no_mask"] == (1 << 32) - 1 and constants["st_cap"] == (8192 if paired else 4096) and
                constants["ex_padding"] == width - 1 and
                constants["ex_log_word"] == (5 if width == 32 else 6) and
                constants["ex_log_bytes"] == (2 if width == 32 else 3) and
                constants["iv_errno"] == (1 << 64) - 22 and
                (not paired or constants["bo_limit"] == 32768),
                "all fixed low32 masks, captured extents, readonly byte sites and complete reachable graph")
        resolved_shifts = []
        for site in checked_shifts:
            operand = site["count_operand"]
            if operation_name != "weight" and site["block"] == "partial" and operand == "pa_rem":
                require(site["operation"] == "int.shl.checked" and site["value_operand"] == "pa_one" and
                        constants["pa_one"] == 1 and constants["in_seven"] == 7 and
                        "  in_rem:u64 = bit.and(in_count,in_seven)\n" in text and
                        "  ta_partial:bool = compare.ne(ta_rem,ta_zero)\n" in text and
                        "  branch ta_partial partial(" in text and
                        incoming_parameters["pa_rem"] == ["ta_rem"],
                        "exact low-three-bit nonzero tail shift")
                resolved_shifts.append({**site, "minimum": 1, "maximum": 7,
                                        "proof": "masked remainder and nonzero tail edge"})
            elif operation_name == "weight" and site["block"] == "initialize" and operand == "in_last_bits":
                require(site["operation"] == "int.shl.checked" and site["value_operand"] == "in_one" and
                        constants["in_one"] == 1 and constants["in_bits_mask"] == 31 and
                        "  in_remainder:u64 = bit.and(in_last,in_bits_mask)\n" in text and
                        "  in_last_bits:u64 = int.add.wrap(in_remainder,in_one)\n" in text,
                        "exact low-five-bit remainder plus one shift")
                resolved_shifts.append({**site, "minimum": 1, "maximum": 32,
                                        "proof": "masked remainder plus one"})
            else:
                pending_origins, seen_origins, values = [operand], set(), set()
                while pending_origins:
                    origin = pending_origins.pop()
                    if origin in seen_origins:
                        continue
                    seen_origins.add(origin)
                    if origin in constants:
                        values.add(constants[origin])
                    else:
                        require(origin in incoming_parameters and incoming_parameters[origin],
                                "every constant shift path terminates at an original literal")
                        pending_origins.extend(incoming_parameters[origin])
                require(values and all(0 <= value < 64 for value in values), "all incoming shift constants in range")
                resolved_shifts.append({**site, "values": sorted(values), "provenance": sorted(seen_origins)})
        checked_shifts = resolved_shifts
        ssa[name], constant_values[name], shift_values[name] = definitions, constants, checked_shifts
        measured_shapes[name] = {"blocks": len(blocks), "instructions": total_instructions,
                                 "ssa_definitions": len(definitions), "typed_edges": edges,
                                 "load_sites": load_sites, "store_sites": store_sites,
                                 "internal_calls": [], "maximum_frames": 1}
    counts = {"functions": len(function_regions), "blocks": sum(row["blocks"] for row in measured_shapes.values()),
              "instructions": sum(row["instructions"] for row in measured_shapes.values())}
    require(counts == abi["source_counts"] == {"functions": 12, "blocks": 154, "instructions": 844} and
            {key: expected[source_path][key] for key in ("bytes", "sha256", "git_blob")} == abi["source_identity"],
            "entire twelve-function HIA bytes and ABI census")
    exports = []
    operations = ("empty", "full", "equal", "intersects", "subset", "weight")
    for index, name in enumerate(export_names):
        width, operation = (32 if index < 6 else 64), operations[index % 6]
        paired = operation in ("equal", "intersects", "subset")
        parameters = ["data:readbuf", "raw_nbits:u64"] + (["raw_right_offset:u64"] if paired else [])
        exports.append({"name": name, "unsigned_long_bits": width, "unsigned_int_bits": 32,
                        "operation": operation, "parameters": parameters,
                        "parameter_codes": [6, 1, 1] if paired else [6, 1],
                        "scalar_register_words": 4 if paired else 3,
                        "result": "u64", "result_code": 1,
                        "effects": ["read", "trap"], "effect_mask": 10, "metadata_contract": 1,
                        "zero_count_result": int(operation in ("empty", "full", "equal", "subset")),
                        "success_result": ("number of set logical bits in [0, normalized nbits], at most 32768"
                                           if operation == "weight" else "Boolean 0 or 1")})
    require(abi == selection["abi_expected"] and
            abi["schema"] == "heptakernel.native-linux-bitmap-predicates-v1-abi.v1" and
            abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["exports"] == exports and
            abi["export_count"] == 12 and abi["import_count"] == 0 and abi["imports"] == [] and
            abi["expected_metadata_bytes"] == 32 + 320 * 12 == 3872 and abi["metadata_contract"] == 1 and
            abi["linux_reference"] == {"commit": fixed_commit, "lock": names["LINUX_LOCK"]} and
            abi["source"] == source_path and
            abi["output"] == {"kind": "scalar_only", "mutable_roots": 0, "rootspan_bytes": 0,
                              "failure_return_u64": {"invalid": "18446744073709551594"},
                              "input_entire_root_unchanged_on_all_paths": True} and
            abi["input"]["unary_capture_max_bytes"] == 4096 and
            abi["input"]["pair_capture_max_bytes"] == 8192 and
            abi["input"]["logical_bitmap_max_bytes"] == 4096 and abi["input"]["max_nbits"] == 32768 and
            abi["input"]["left_offset"] == 0 and abi["input"]["right_source_slice_may_overlap_left"] is True and
            abi["source_interpreter_bounds"] == {
                "active_frames": 1, "block_fuel": 8192, "blocks_per_function": 32,
                "instruction_fuel": 65536, "instructions_per_block": 16,
                "max_source_bytes": 65536, "max_source_lines": 1024},
            "all exact original ABI fields, mixed readonly signatures and unchanged fuel")
    conservative = {"empty": (24614, 4103), "full": (28711, 4103),
                    "equal": (41008, 4106), "intersects": (41007, 4106),
                    "subset": (45103, 4106), "weight": (46126, 4103)}
    require(set(abi["static_bounds"]) == set(export_names) and all(
                (abi["static_bounds"][row["name"]]["instructions"], abi["static_bounds"][row["name"]]["blocks"]) ==
                conservative[row["operation"]] for row in exports) and
            all(instructions < 65536 and blocks < 8192 for instructions, blocks in conservative.values()),
            "fixed readonly byte/chunk static bounds fit the original VM budget")
    compiler = json.loads(source_data["compatibility/hia-link-disjoint-toolchain-lock.json"])
    require(compiler["profile"] == abi["profile"] and not compiler["alloc_allowed_in_link_profile"] and
            compiler["metadata_contract"] == 1 and compiler["public_exports"] >= 12 and
            all(counts[key] <= compiler["link_payload_limits"][key]
                for key in ("functions", "blocks", "instructions")), "unchanged ordinary Disjoint profile limits")
    require(selection["repair_admission"] == {
  "budgets_unchanged": {
    "blocks": 8192,
    "instructions": 65536
  },
  "candidate_physical_parameter_word_limit": 16,
  "compiler_edge_argument_list_limit": 16,
  "compiler_parameter_list_limit": 16,
  "fixed_compiler_source": "23502affa36632f440ba2b7fa624c87863a9b0b6",
  "new_qualification_required": [
    "SOURCE20",
    "adapter16",
    "ordinary-native"
  ],
  "old_source20_adapter16_pass_not_inherited": True,
  "ordinary_build_r1_failure_preserved": True,
  "ten_other_complete_hia_functions_unchanged": True,
  "weight_cost": "46 + 45 * ceil(n / 32)",
  "weight_maximum_blocks": 4103,
  "weight_maximum_instructions": 46126,
  "whole_hia_functions_changed": [
    "native_linux_bitmap_weight32_v1",
    "native_linux_bitmap_weight64_v1"
  ]
},
            "exact R2 arity16 repair scope and fresh qualification requirement")
    for name in export_names:
        if "weight" in name:
            constants = constant_values[name]
            require({key: constants[key] for key in ("wl_o1", "wh_o2", "wh_o3", "wh_s24", "ac_mf")} ==
                    {"wl_o1": 1, "wh_o2": 2, "wh_o3": 3, "wh_s24": 24, "ac_mf": 255} and
                    all(key not in constants for key in ("co_o1", "co_o2", "co_o3", "co_s24", "co_mf")),
                    "exact five local weight literals with old carried literal definitions removed")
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
    reference_parent, hia_parent = selection["parent_reference"], selection["parent_hia"]
    parent_rows = ((vm_parent, "83c3298df4c313bfda4f940f7abff7b4bd7ce8ed"),
                   (author_parent, "9a953426202de5dd42d70bc81c23d2c70e5470f2"),
                   (controls_parent, "7d1c77b05bf7abc67cab887f115eb78d33a169b5"),
                   (reference_parent, "552254532a1f8c33cda9d21915f7bed0baef0dff"),
                   (hia_parent, "c3db34ad33b255859bdc6a0b0d041a1c9001fab8"))
    for row, fixed_git in parent_rows:
        require(identity_fields(row) == expected[row["path"]] and row["git_blob"] == fixed_git,
                "complete immutable parent data and identity")
    lineage_specs = (
        ("vm", "vm_lineage", vm_parent, "tests/linux_bitmap_predicates_v1_text.py", 6),
        ("author", "author_lineage", author_parent, author_path, 3),
        ("controls", "controls_lineage", controls_parent, start, 1),
        ("reference", "reference_lineage", reference_parent, "tests/linux_bitmap_predicates_v1_reference.py", 2),
        ("hia", "hia_lineage", hia_parent, source_path, 1))
    derivation_edits, helper_comparison = {}, {}
    for label, key, parent, candidate_path, count in lineage_specs:
        declared = selection[key]
        require(identity_fields(declared) == expected[declared["path"]], "complete declared lineage fixture")
        derivation_edits[label] = whole_inverse(
            json.loads(source_data[declared["path"]]), source_data[parent["path"]],
            source_data[candidate_path], count, label)
        if label == "hia":
            continue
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
        "controls": ["identity", "snapshot", "replace_once", "scoped_replace", "require_case", "full_inverse"],
        "reference": ["raw_word", "byte_view"]},
        "all21 complete selected author/VM/control/reference helpers")
    literal_path = "tests/fixtures/linux_bitmap_predicates_v1/literal-goldens.py.txt"
    facts = static_assignment(ast.parse(source_data[literal_path].decode("ascii")), "GOLDENS")
    require(type(facts) is tuple and len(facts) == 192, "all192 literal seven-field facts")
    fact_labels, fact_entries = [], {name: 0 for name in export_names}
    for row in facts:
        require(type(row) is tuple and len(row) == 7 and
                all(type(row[index]) is str for index in (0, 1, 6)) and
                all(type(row[index]) is int and 0 <= row[index] < (1 << 64) for index in (2, 4)) and
                (row[5] is None or type(row[5]) is int and 0 <= row[5] <= 4096),
                "literal complete shape and exact full-width count/result")
        entry, capture_hex, raw_nbits, raw_right, result, declared_extent, label = row
        require(label and entry in export_names, "named literal with one exact export")
        index = export_names.index(entry)
        width, operation = (32 if index < 6 else 64), operations[index % 6]
        paired = operation in ("equal", "intersects", "subset")
        require((type(raw_right) is int and 0 <= raw_right < (1 << 64)) if paired else raw_right is None,
                "paired exact full-u64 right or absent unary right")
        capture = bytes.fromhex(capture_hex)
        require(capture.hex() == capture_hex and len(capture) <= (8193 if paired else 4097),
                "bounded complete canonical literal view")
        nbits = raw_nbits & ((1 << 32) - 1)
        computed_return, extent = (1 << 64) - 22, None
        if len(capture) <= (8192 if paired else 4096):
            if nbits == 0:
                computed_return, extent = int(operation in ("empty", "full", "equal", "subset")), 0
            elif nbits <= 32768:
                wanted_bytes = ((nbits + width - 1) // width) * (width // 8)
                admitted = wanted_bytes <= len(capture) and (not paired or
                    raw_right <= len(capture) and wanted_bytes <= len(capture) - raw_right)
                if admitted:
                    # Independent per-bit truth table; no project model, parser or VM is called.
                    ones = differences = intersections = missing = 0
                    for bit in range(nbits):
                        left_bit = (capture[bit // 8] >> (bit % 8)) & 1
                        right_bit = ((capture[raw_right + bit // 8] >> (bit % 8)) & 1) if paired else 0
                        ones += left_bit
                        differences += left_bit != right_bit
                        intersections += bool(left_bit and right_bit)
                        missing += bool(left_bit and not right_bit)
                    computed_return = {"empty": int(ones == 0), "full": int(ones == nbits),
                                       "equal": int(differences == 0), "intersects": int(intersections != 0),
                                       "subset": int(missing == 0), "weight": ones}[operation]
                    extent = wanted_bytes
        require(result == computed_return and declared_extent == extent,
                "complete independent literal scalar result and optional full-word extent")
        fact_labels.append(entry + "/" + label)
        fact_entries[entry] += 1
    require(len(set(fact_labels)) == 192 and set(fact_entries.values()) == {16},
            "all192 unique names and16 facts per export")
    defining_bodies = function_bodies(source_data[start])
    require(set(selection["descriptor_function_identities"]) == {"semantic_mutations", "parser_mutations"} and
            all(identity(defining_bodies[name], 0o644) == pin
                for name, pin in selection["descriptor_function_identities"].items()),
            "both complete original dynamic descriptor builders are immutable data, never called here")
    plans = selection["mutation_plan"] + selection["parser_plan"]
    require(len(selection["mutation_plan"]) == 90 and len(selection["parser_plan"]) == 36 and
            sum(row["kind"] == "numeric" for row in plans) == 78 and
            sum(row["kind"] == "checked-shift" for row in plans) == 12 and
            sum(row["kind"] == "parser" for row in plans) == 36,
            "all78 numeric,12 checked-shift and36 parser descriptors")
    mutation_checks, mutation_labels = [], set()
    for row in plans:
        kind, label, entry = row["kind"], row["label"], row["entry"]
        require(type(label) is str and label and (entry is None or entry in export_names) and
                (kind, label) not in mutation_labels, "unique named complete original descriptor")
        mutation_labels.add((kind, label))
        if "whole_source_transform" in row:
            transform = row["whole_source_transform"]
            require(kind == "parser" and entry is None and
                    (label, transform) in (
                        ("missing-lf", "remove_final_lf"), ("empty", "empty"),
                        ("over-source-budget", "append_65536_spaces")),
                    "only three exact original whole-source parser transformations")
            candidate = {"remove_final_lf": hia[:-1], "empty": "",
                         "append_65536_spaces": hia + " " * 65536}[transform]
            occurrences = 1
        else:
            old, new = row["old"], row["new"]
            require(type(old) is str and old and type(new) is str and old != new,
                    "exact nonempty original replacement region")
            region = hia if entry is None else function_regions[entry]
            require(region.count(old) == 1, "one complete original function-scoped occurrence")
            candidate = hia.replace(region, region.replace(old, new, 1), 1)
            occurrences = 1
            if kind == "numeric":
                require(entry in export_names and
                        all(type(row[key]) is str and re.fullmatch(r"0|[1-9][0-9]*", row[key]) and
                            0 <= int(row[key]) < (1 << 64)
                            for key in ("correct_result_decimal", "predicted_mutant_result_decimal")) and
                        row["correct_result_decimal"] != row["predicted_mutant_result_decimal"],
                        "exact decimal carriers for independently reviewed distinct numeric results")
            elif kind == "checked-shift":
                width = exports[export_names.index(entry)]["unsigned_long_bits"]
                require(label == entry + "/checked-shift" and
                        old == 'ex_log_word:u64 = const() {"value":%d}' % (5 if width == 32 else 6) and
                        new == 'ex_log_word:u64 = const() {"value":64}',
                        "only twelve original in-range-typed but rejected-runtime shift descriptors")
        require(identity(candidate.encode("ascii"), 0o644) == row["mutated_source"] and candidate != hia,
                "complete independently reconstructed mutant source bytes")
        mutation_checks.append({"kind": kind, "label": label, "function": entry,
                                "mutated_source": row["mutated_source"], "original_occurrences": occurrences,
                                "project_builder_called": False, "parser_or_vm_executed": False})
    # This stage examines inert AST, exact text, and independent literal arithmetic only.
    # It never imports or calls a project function, oracle, source test, parser or VM.
    staged_after = inventory(root)
    review_after = {str(path): stable(path)[1] for path in review_paths}
    require(staged_after == staged_before == expected, "staged complete bytes/modes unchanged")
    require(review_after == review_before, "all original review inputs unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "no project imports")
    inputs = {"schema": "heptakernel.linux-bitmap-predicates-v1-source-inputs.v1",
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
        "schema": "heptakernel.linux-bitmap-predicates-v1-source-preparation.v1", "status": "PREPARED",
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
        "hia_full_forward": True, "hia_full_inverse": True,
        "reference_full_forward": True, "reference_full_inverse": True,
        "complete_derivation_edits": derivation_edits,
        "typed_interpreter_parent": vm_parent, "author_parent": author_parent,
        "controls_parent": controls_parent, "whole_function_comparison": helper_comparison,
        "literal_rows": len(facts), "literal_entries": fact_entries,
        "literal_alignment_offsets_planned_only": list(range(8)),
        "semantic_mutants": 90, "numeric_mutants": 78, "checked_shift_mutants": 12, "parser_mutants": 36,
        "mutation_descriptors": mutation_checks,
        "planned_observation_counts": selection["planned_observation_counts"],
        "planned_counter_subset_not_execution": selection["planned_counter_subset"],
        "planned_admitted_refusals_not_execution": selection["planned_admitted_refusals"],
        "metadata_bytes_expected_only": 32 + 12 * 320,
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

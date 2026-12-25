#!/usr/bin/env python3
"""Prepare two bounded single-arena bitmap-replace profiles using exact bytes, AST/text and independent literal data only."""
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
SELECTION_SHA256 = "cd8510824baeeede2f44e78dda68d63cb32b6c4060e1d121e509179eae4ae4c0"
BUNDLE_SHA256 = "fb59735b8259c79d8c24de264596912baa5319ebc6728456b4a0d1ae2789195b"
AUDITOR_SHA256 = "052a9b69a8da4de74f723d6e5a154a7ae2427ecc0f1b6e4d420d6a147b78e674"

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

def replace_mathematics(original, packed_dst_old, packed_new_mask, raw_nbits, width):
    """Independent current-word bit selection over the complete captured arena."""
    low32 = (1 << 32) - 1
    count, unit = raw_nbits & low32, width // 8
    offsets = (packed_dst_old & low32, packed_dst_old >> 32,
               packed_new_mask & low32, packed_new_mask >> 32)
    needed = ((count + width - 1) // width) * unit
    facts = {"word_bits": width, "word_bytes": unit, "captured_length": len(original),
             "nbits": count, "required_bytes": needed,
             **{name + "_offset": value for name, value in
                zip(("destination", "old", "new", "mask"), offsets)}}
    reason = "arena-cap" if len(original) > 16384 else None
    if reason is None and count:
        if count > 32768:
            reason = "nbits-cap"
        else:
            for name, offset in zip(("destination", "old", "new", "mask"), offsets):
                if offset > len(original):
                    reason = name + "-offset"
                    break
                if needed > len(original) - offset:
                    reason = name + "-prefix"
                    break
    facts.update({"admitted": reason is None, "reason": reason})
    if reason is not None:
        return (1 << 64) - 22, original, facts
    require(count == 0 or needed <= 4096, "four bounded complete logical prefixes")
    result = bytearray(original)
    destination, old, new, mask = offsets
    for relative in range(0, needed, unit):
        bits = []
        for bit in range(width):
            selected = (result[mask + relative + bit // 8] >> (bit % 8)) & 1
            source = new if selected else old
            bits.append((result[source + relative + bit // 8] >> (bit % 8)) & 1)
        # The complete word's RHS is captured before its first store.
        for byte in range(unit):
            result[destination + relative + byte] = sum(bits[8 * byte + bit] << bit for bit in range(8))
    return 0, bytes(result), facts

def replace_static_shape(source):
    """Inert text/SSA/type census; never evaluates an instruction or candidate function."""
    regions = list(re.finditer(
        r"^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^()\n]*)\) -> \(u64\) effects\(read,write,trap\) entry\(start\)\n(.*?)^end\n",
        source, re.MULTILINE | re.DOTALL))
    names = ["native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1"]
    require([item[1] for item in regions] == names and
            source == "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" +
                      ",".join(names) + ")\n" + "".join(item[0] for item in regions),
            "two complete contiguous original HIA functions")
    shapes = []
    for match in regions:
        blocks, current = [], None
        signature = [item.split(":") for item in match[2].split(",")]
        require(signature == [["start_a", "mutbuf"], ["start_dst_old", "u64"],
                              ["start_new_mask", "u64"], ["start_nbits", "u64"]],
                "single arena and three raw words; five public physical words")
        for line in match[3].splitlines():
            heading = re.fullmatch(r"block ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)", line)
            if heading:
                parameters = [] if not heading[2] else [item.split(":") for item in heading[2].split(",")]
                require(all(len(item) == 2 and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", item[0]) and
                            item[1] in ("u64", "usize", "u8", "bool", "readbuf", "mutbuf")
                            for item in parameters), "exact block parameter grammar")
                current = {"name": heading[1], "parameters": parameters, "lines": []}
                blocks.append(current)
            else:
                require(current is not None and line.startswith("  "), "exact instruction indentation")
                current["lines"].append(line)
        by_name = {item["name"]: item for item in blocks}
        require(len(blocks) == len(by_name) == (21 if match[1] == names[0] else 26) and len(blocks) <= 40 and
                blocks[0]["name"] == "start" and blocks[0]["parameters"] == signature,
                "original parser40 and compiler16 remain unchanged; actual21/26 blocks")
        definitions, constants, shifts, edges, loads, stores = set(), {}, [], [], [], []
        instruction_count = parameter_count = result_count = max_typed = max_physical = max_ir = 0
        for block in blocks:
            scope = dict(block["parameters"])
            physical = sum(2 if kind in ("readbuf", "mutbuf") else 1 for _, kind in block["parameters"])
            require(len(scope) == len(block["parameters"]) <= 16 and physical <= 16 and
                    definitions.isdisjoint(scope), "unchanged compiler16 and unique function-wide SSA")
            definitions.update(scope)
            parameter_count += len(scope)
            max_typed, max_physical = max(max_typed, len(scope)), max(max_physical, physical)
            max_ir = max(max_ir, len(block["lines"]))
            require(1 <= len(block["lines"]) <= 16, "unchanged instruction count per block")
            for index, line in enumerate(block["lines"]):
                instruction_count += 1
                last = index == len(block["lines"]) - 1
                assigned = re.fullmatch(
                    r"  ([A-Za-z_][A-Za-z_0-9]*):(u64|usize|u8|bool) = ([a-z.]+)\(([^()]*)\)(?: (\{.*\}))?", line)
                if assigned:
                    name, kind, operation, arguments, annotation = assigned.groups()
                    operands = [] if not arguments else arguments.split(",")
                    types = [scope.get(operand) for operand in operands]
                    require(not last and name not in definitions and all(types), "unique local typed assignment")
                    if operation == "const":
                        require(not operands and annotation is not None and
                                re.fullmatch(r'\{"value":[0-9]+\}', annotation), "canonical unsigned constant")
                        value = json.loads(annotation)["value"]
                        limit = 255 if kind == "u8" else 1 if kind == "bool" else (1 << 64) - 1
                        require(type(value) is int and 0 <= value <= limit, "exact constant range")
                        constants[name] = str(value)
                    elif operation == "bit.not":
                        require(annotation is None and kind in ("u8", "u64", "usize") and types == [kind],
                                "existing same-width unsigned bitwise complement")
                    elif operation in ("bit.and", "bit.or"):
                        require(annotation is None and kind in ("u8", "u64", "usize") and types == [kind, kind],
                                "existing same-width unsigned bitwise operation")
                    elif operation in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap",
                                       "int.shl.checked", "int.shr.checked"):
                        require(annotation is None and kind in ("u64", "usize") and types == [kind, kind],
                                "exact unsigned scalar operation")
                        if operation.endswith(".checked"):
                            shifts.append({"block": block["name"], "result": name, "operation": operation,
                                           "value_operand": operands[0], "count_operand": operands[1]})
                    elif operation in ("compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"):
                        require(annotation is None and kind == "bool" and len(types) == 2 and
                                types[0] == types[1] and types[0] in ("u64", "usize"), "exact typed comparison")
                    elif operation == "int.cast":
                        require(annotation == '{"mode":"wrap"}' and len(types) == 1 and
                                types[0] in ("u64", "usize", "u8") and kind in ("u64", "usize", "u8"),
                                "explicit unsigned wrapping cast")
                    elif operation == "buffer.len":
                        require(annotation is None and kind == "usize" and types == ["mutbuf"],
                                "resident single arena length")
                    elif operation == "buffer.load":
                        require(annotation is None and kind == "u8" and types == ["mutbuf", "usize"],
                                "byte load through the same mutable arena")
                        loads.append({"block": block["name"], "operands": operands})
                    else:
                        raise ValueError("operation outside fixed replace component: " + operation)
                    definitions.add(name)
                    scope[name] = kind
                    result_count += 1
                    continue
                stored = re.fullmatch(r"  _ = buffer.store\(([^()]*)\)", line)
                if stored:
                    operands = stored[1].split(",")
                    require(not last and [scope.get(item) for item in operands] == ["mutbuf", "usize", "u8"],
                            "exact bounded byte store shape")
                    stores.append({"block": block["name"], "operands": operands})
                    continue
                require(last, "one final terminal instruction")
                branch = re.fullmatch(
                    r"  branch ([A-Za-z_][A-Za-z_0-9]*) ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\) ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)", line)
                jump = re.fullmatch(r"  jump ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)", line)
                returned = re.fullmatch(r"  ret\(([A-Za-z_][A-Za-z_0-9]*)\)", line)
                if branch:
                    require(scope.get(branch[1]) == "bool", "strict branch type")
                    successors = [(branch[2], branch[3]), (branch[4], branch[5])]
                elif jump:
                    successors = [(jump[1], jump[2])]
                else:
                    require(returned is not None and scope.get(returned[1]) == "u64" and
                            block["name"] in ("success", "invalid"), "replace status result only")
                    successors = []
                for target, arguments in successors:
                    operands = [] if not arguments else arguments.split(",")
                    types = [scope.get(item) for item in operands]
                    require(target in by_name and target != "start" and len(operands) <= 16 and
                            sum(2 if kind in ("readbuf", "mutbuf") else 1 for kind in types) <= 16 and
                            types == [kind for _, kind in by_name[target]["parameters"]],
                            "unchanged typed16 and physical16 complete jump/branch argument caps")
                    edges.append({"from": block["name"], "to": target, "arguments": operands})
        pending, reachable = ["start"], set()
        while pending:
            name = pending.pop()
            if name not in reachable:
                reachable.add(name)
                pending.extend(item["to"] for item in edges if item["from"] == name)
        require(reachable == set(by_name), "every frozen block is reachable")
        shapes.append({"entry": match[1], "signature": signature, "blocks": len(blocks),
                       "instructions": instruction_count, "ssa_parameters": parameter_count,
                       "ssa_results": result_count, "unique_ssa": len(definitions),
                       "maximum_typed": max_typed, "maximum_physical": max_physical,
                       "maximum_block_instructions": max_ir,
                       "block_costs": [{"name": item["name"], "parameters": item["parameters"],
                                        "instructions": len(item["lines"])} for item in blocks],
                       "edges": edges, "constants": constants, "checked_shifts": shifts,
                       "load_sites": loads, "store_sites": stores})
    return shapes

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
    review_before = {str(path): stable(path)[1] for path in review_paths}
    selection_raw, selection_id = stable(args.selection)
    bundle_raw, bundle_id = stable(args.bundle)
    audit_raw, auditor_id = stable(args.source_audit)
    require(selection_id["sha256"] == SELECTION_SHA256, "exact selection")
    require(bundle_id["sha256"] == BUNDLE_SHA256, "exact original external bundle")
    require(auditor_id["sha256"] == AUDITOR_SHA256, "exact future source-only auditor")
    selection, bundle = json.loads(selection_raw), json.loads(bundle_raw)
    root, base, output = Path(selection["root"]), Path(selection["base"]), args.output
    for path in (root, base, output):
        require(path.is_absolute() and path.resolve() == path, "absolute canonical path")
    require(base.is_dir() and not root.exists() and not output.exists(), "fresh source and preparation output")
    require(root.parent == output.parent == base and root not in output.parents and output not in root.parents,
            "separate sibling root and output")
    require(selection["schema"] == "heptakernel.bitmap-replace-source-selection.v1", "replace selection schema")
    rows = selection["files"]
    expected = {row["path"]: identity_fields(row) for row in rows}
    require(type(rows) is list and len(rows) == len(expected) == 53, "all53 exact original source paths")
    require(set(bundle) == {"schema", "status", "source_count", "inputs"} and
            bundle["schema"] == "heptakernel.bitmap-replace.v1-complete-source-bundle.v1" and
            bundle["status"] == "UNEXECUTED" and type(bundle["source_count"]) is int and
            bundle["source_count"] == 53 and type(bundle["inputs"]) is list and len(bundle["inputs"]) == 53,
            "actual53 source bundle uses its exact six-field input-array schema")
    supplied_by_path = {row["path"]: row for row in bundle["inputs"]}
    require(len(supplied_by_path) == 53 and set(supplied_by_path) == set(expected) and
            [row["path"] for row in bundle["inputs"]] == sorted(expected),
            "all original source paths, uniqueness and fixed sorted order")
    source_data = {}
    for row in rows:
        relative = Path(row["path"])
        require(set(row) == {"path", "bytes", "sha256", "git_blob", "mode", "origin"} and
                not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == row["path"] and row["origin"] == "immutable_git_bundle",
                "exact relative immutable input row")
        supplied = supplied_by_path[row["path"]]
        require(set(supplied) == {"path", "bytes", "sha256", "git_blob", "mode", "text"} and
                supplied["path"] == row["path"] and type(supplied["text"]) is str,
                "actual original six-field replace source row")
        raw = supplied["text"].encode("utf-8")
        require(identity(raw, row["mode"]) == identity_fields(supplied) == expected[row["path"]],
                "complete unchanged source bytes and mode: " + row["path"])
        source_data[row["path"]] = raw
    require(sum(map(len, source_data.values())) == 2306294, "complete53 source bytes")
    require(selection["expected_counts"] == {
        "source_files": 53, "source_file_bytes": 2306294, "ast_modules": 5,
        "author_pins": 42, "core_paths": 11, "linux_files": 23, "linux_definitions": 12,
        "hia_functions": 2, "hia_blocks": 47, "hia_instructions": 279, "test_methods": 20,
        "literal_facts": 128, "literal_offsets": 8, "semantic_mutants": 50,
        "checked_shift_mutants": 2, "parser_refusals": 32, "lineage_files": 4,
        "lineage_edits": 20, "whole_preserved_core_helpers": 23},
        "fixed source census; no execution qualification")
    root.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    for relative, raw in source_data.items():
        write_exact(root / relative, raw, expected[relative]["mode"])
    staged_before = inventory(root)
    require(staged_before == expected, "complete newly staged source tree")
    py_trees = {relative: ast.parse(raw.decode("utf-8"), filename=str(root / relative))
                for relative, raw in source_data.items() if relative.endswith(".py")}
    lookup = {Path(relative).stem: relative for relative in py_trees}
    require(len(lookup) == len(py_trees) == 5, "five project AST modules only")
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
    start = "tests/test_linux_bitmap_replace_v1.py"
    pending, closure = [start], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(imports[path])
    require(closure == set(py_trees) and sorted(lookup) == sorted(selection["expected_project_modules"]),
            "complete AST and literal-dynamic five-module closure")
    test_class = [node for node in py_trees[start].body if isinstance(node, ast.ClassDef) and node.name == "Controls"]
    require(len(test_class) == 1, "one original control class")
    methods = [node.name for node in test_class[0].body
               if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    require(methods == selection["test_methods"] and len(methods) == 20, "all20 complete original method names")
    author_path = "tools/author_linux_bitmap_replace_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == len({row["path"] for row in pins}) == 42,
            "all42 complete original author data pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author data identity")
    names = {name: static_assignment(author, name) for name in ("SOURCE", "ABI", "LINUX_LOCK")}
    core_paths = static_assignment(author, "CORE_PATHS")
    require(type(core_paths) is tuple and len(core_paths) == len(set(core_paths)) == 11 and
            set(core_paths).isdisjoint({row["path"] for row in pins}) and
            set(core_paths) | {row["path"] for row in pins} == set(expected),
            "eleven original core paths plus42 data pins equal all53")
    abi_raw, lock_raw = source_data[names["ABI"]], source_data[names["LINUX_LOCK"]]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require(static_assignment(author, "ABI_BYTES").encode("ascii") == abi_raw and
            static_assignment(author, "LINUX_LOCK_BYTES").encode("ascii") == lock_raw,
            "whole original author ABI and Linux-lock literals")
    fixed_commit = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    require(set(lock) == {"schema", "repository", "commit", "scope", "files", "definitions",
                          "selected_functions", "exact_source_notes"} and
            lock["schema"] == "heptakernel.native-linux-bitmap-replace-v1-linux-source-lock.v1" and
            lock["repository"] == "gregkh/linux" and lock["commit"] == fixed_commit and
            lock["selected_functions"] == ["lib/bitmap.c:__bitmap_replace", "include/linux/bitmap.h:bitmap_replace"],
            "actual flat eight-key replace Linux lock and exact repository spelling")
    prefix = "tests/linux_reference/bitmap_replace_locked/"
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    require(len(linux) == len(lock["files"]) == 23 and
            set(linux) == {row["path"] for row in pins if row["path"].startswith(prefix)},
            "all23 fixed original Linux files")
    for row in lock["files"]:
        require(set(row) == {"bytes", "git_blob", "local_path", "mode", "sha256", "upstream_path"} and
                row["local_path"] == prefix + row["upstream_path"] and
                identity_fields(row) == expected[row["local_path"]] and row["mode"] == 0o644,
                "actual six-field Linux file row")
    require(type(lock["definitions"]) is list and len(lock["definitions"]) == 12,
            "all12 full original Linux definition regions")
    for definition in lock["definitions"]:
        require(set(definition) == {"upstream_path", "first_line", "text", "bytes", "sha256", "git_blob", "mode"},
                "exact original definition schema")
        body = definition["text"]
        original = source_data[prefix + definition["upstream_path"]].decode("ascii")
        require(type(body) is str and body and original.count(body) == 1 and
                type(definition["first_line"]) is int and definition["first_line"] > 0 and
                original[:original.index(body)].count("\n") + 1 == definition["first_line"] and
                identity(body.encode("ascii"), 0o644) == identity_fields(definition),
                "full original definition bytes and physical line")
    source_path = names["SOURCE"]
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE") and len(hia.encode("ascii")) == 24574 and
            len(hia.splitlines()) == 332 <= 1024 and len(hia) <= 65536 and
            hia.endswith("end\n") and "\r" not in hia and "\n\n" not in hia,
            "whole unchanged authored HIA bytes and original text limits")
    export_names = ("native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1")
    require(tuple(static_assignment(author, "EXPORTS")) == export_names == tuple(selection["export_order"]),
            "two exact ordered replace exports")
    shapes = replace_static_shape(hia)
    require(shapes == selection["hia_shape_census"] and
            [(row["blocks"], row["instructions"], row["unique_ssa"], row["ssa_parameters"],
              row["ssa_results"], len(row["edges"]), row["maximum_typed"], row["maximum_physical"],
              row["maximum_block_instructions"]) for row in shapes] ==
            [(21, 113, 222, 134, 88, 31, 11, 12, 11), (26, 166, 331, 199, 132, 36, 15, 16, 11)],
            "complete independently measured typed graph and all67 edges")
    counts = {"functions": 2, "blocks": 47, "instructions": 279}
    require(abi == selection["abi_expected"] and abi["source_counts"] == counts and
            abi["source_identity"] == {key: expected[source_path][key] for key in ("bytes", "sha256", "git_blob")} and
            abi["schema"] == "heptakernel.native-linux-bitmap-replace-v1-abi.v1" and
            abi["profile"] == "hepta.hia.program.disjoint.v1" and
            abi["source"] == source_path and abi["linux_source_lock"] == names["LINUX_LOCK"] and
            abi["linux_reference"] == {"repository": "gregkh/linux", "commit": fixed_commit,
                "lock": names["LINUX_LOCK"], "generic": "lib/bitmap.c:__bitmap_replace",
                "inline": "include/linux/bitmap.h:bitmap_replace"} and
            abi["import_count"] == 0 and abi["imports"] == [] and abi["export_count"] == 2 and
            abi["expected_metadata_bytes"] == 32 + 2 * 320 == 672 and abi["metadata_contract"] == 1,
            "all original ABI bytes and exact captured five-word signature")
    for row, entry, width in zip(abi["exports"], export_names, (32, 64)):
        require(row["name"] == entry and row["operation"] == "bitmap_replace" and
                row["unsigned_long_bits"] == width and row["unsigned_int_bits"] == 32 and
                row["parameters"] == ["arena:mutbuf", "packed_dst_old:u64", "packed_new_mask:u64", "raw_nbits:u64"] and
                row["parameter_codes"] == [7, 1, 1, 1] and row["scalar_register_words"] == 5 and
                row["result"] == "u64" and row["result_code"] == 1 and row["metadata_contract"] == 1 and
                row["effects"] == ["read", "write", "trap"] and row["effect_mask"] == 14 and
                row["output_argument_index"] == 0, "each complete explicit one-arena ABI profile")
    require(abi["source_interpreter_bounds"] == {
        "active_frames": 1, "instruction_fuel": 65536, "block_fuel": 8192,
        "max_source_bytes": 65536, "max_source_lines": 1024, "blocks_per_function": 40,
        "instructions_per_block": 16, "typed_parameters_per_block": 16,
        "physical_parameters_per_block": 16, "actual_max_typed_parameters": 15,
        "actual_max_physical_parameters": 16}, "original parser, execution and compiler caps unchanged")
    require(abi["input_domain"] == {"arena_bytes_max": 16384, "logical_prefix_bytes_max": 4096,
                "nbits_low32_max": 32768, "roots": 1, "full_capture": True} and
            abi["exact_cost"]["maximum_32"] == {"instructions": 55353, "blocks": 5135, "loads": 12288, "stores": 4096} and
            abi["exact_cost"]["maximum_64"] == {"instructions": 54841, "blocks": 5135, "loads": 12288, "stores": 4096} and
            55353 < 65536 and 5135 < 8192 and abi["output"]["in_place"] is True and
            abi["output"]["roots"] == 1 and abi["output"]["success_status"] == 0 and
            abi["output"]["failure_errno"] == {"invalid": -22} and
            abi["output"]["failure_return_u64"] == {"invalid": "18446744073709551594"} and
            abi["failure_preserves_entire_output_root"] is True,
            "four complete4096 prefixes inside one16384 arena; static maxima are not actual counters")
    compiler = json.loads(source_data["compatibility/hia-link-disjoint-toolchain-lock.json"])
    require(compiler["profile"] == abi["profile"] and not compiler["alloc_allowed_in_link_profile"] and
            compiler["metadata_contract"] == 1 and compiler["public_exports"] >= 2 and
            all(counts[key] <= compiler["link_payload_limits"][key]
                for key in ("functions", "blocks", "instructions")), "unchanged ordinary Disjoint profile")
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
        "hia": ("b69a61da93cf3d7e438ecd3a87c8aca5ef0236b1", 1),
        "typed": ("998cacf64d6a908de2e87c04b81bcb6ddb0801c5", 11),
        "author": ("b5e57b8aeb024b1a4195cb6d982bc09143fa449f", 4),
        "controls": ("03d67d63931f5a05797d4d4c9420723a5ff4fcb1", 4)}
    proof_schemas = {
        "hia": "heptakernel.bitmap-replace.complete-hia-inverse.v1",
        "typed": "heptakernel.bitmap-replace.typed-whole-inverse.v1",
        "author": "heptakernel.bitmap-replace.author-whole-inverse.v1",
        "controls": "heptakernel.bitmap-replace.controls-whole-inverse.v1"}
    require(type(selection["lineages"]) is list and len(selection["lineages"]) == 4 and
            {row["role"] for row in selection["lineages"]} == set(fixed_parents),
            "four complete parent/candidate pairs")
    derivation_edits, helper_comparison, parent_rows = {}, {}, {}
    for lineage in selection["lineages"]:
        role = lineage["role"]
        parent, candidate, proof_row = (lineage[key] for key in ("parent", "candidate", "proof"))
        require(all(identity_fields(row) == expected[row["path"]]
                    for row in (parent, candidate, proof_row)) and
                (parent["git_blob"], lineage["edits"]) == fixed_parents[role],
                "complete fixed parent, candidate and inverse bytes")
        proof = json.loads(source_data[proof_row["path"]])
        require(sorted(proof) == lineage["proof_keys"] and proof["schema"] == proof_schemas[role] and
                {key: value for key, value in proof.items() if key != "edits"} == lineage["proof_metadata"] and
                proof["parent_identity"] == identity_fields(parent) and
                proof["candidate_identity"] == identity_fields(candidate) and
                type(proof["edits"]) is list and len(proof["edits"]) == lineage["edits"],
                "exact actual proof schema and all original metadata, without invented fields")
        if role == "hia":
            require(proof["status"] == "UNEXECUTED_SOURCE_CANDIDATE" and
                    proof["parent_path"] == "src/linux_bitmap_cut_v1.hepta" and
                    proof["candidate_path"] == source_path, "original complete HIA lineage metadata")
        edit_keys = (["count", "label", "new", "old", "position"] if role in ("hia", "typed") else
                     ["label", "new", "old", "position"])
        require(lineage["edit_keys"] == edit_keys, "exact five-field HIA/typed and four-field author/control edits")
        for edit in proof["edits"]:
            require(type(edit) is dict and sorted(edit) == edit_keys and
                    type(edit["label"]) is str and edit["label"] and
                    ("count" not in edit or type(edit["count"]) is int and edit["count"] == 1),
                    "preserve exact count field and reject boolean/float aliases")
        normalized = {"parent": proof["parent_identity"], "candidate": proof["candidate_identity"],
                      "edits": proof["edits"]}
        derivation_edits[role] = whole_inverse(normalized, source_data[parent["path"]],
                                               source_data[candidate["path"]], lineage["edits"], role)
        parent_rows[role] = parent
        if role in selection["whole_unchanged_functions"]:
            old_bodies = function_bodies(source_data[parent["path"]])
            new_bodies = function_bodies(source_data[candidate["path"]])
            helper_comparison[role] = {}
            for name in selection["whole_unchanged_functions"][role]:
                require(name in old_bodies and name in new_bodies and old_bodies[name] == new_bodies[name],
                        "whole preserved source helper: " + role + "." + name)
                helper_comparison[role][name] = {
                    "parent": identity(old_bodies[name], 0o644),
                    "candidate": identity(new_bodies[name], 0o644), "whole_text_equal": True}
    require(selection["whole_unchanged_functions"] == {
        "typed": ["require", "annotation", "parameters", "arguments", "checked_value"],
        "author": ["require", "identity", "verify_pin", "read_pin", "source_paths", "derive_source",
                   "abi_contract", "annotation", "parameters", "arguments", "main"],
        "controls": ["identity", "snapshot", "replace_once", "scoped_replace", "require_case",
                     "full_inverse", "streamed_identity"]} and
        sum(map(len, derivation_edits.values())) == 20 and
        sum(map(len, helper_comparison.values())) == 23,
        "20 full edits and23 whole core helpers; no inherited execution qualification")
    vm_raw = source_data["tests/linux_bitmap_replace_v1_text.py"].decode("ascii")
    require(selection["vm_change_boundary"] == {
        "complete_parent_and_candidate_inverse": "typed", "unchanged_instruction_fuel": 65536,
        "unchanged_block_fuel": 8192, "compiler_typed_cap": 16, "compiler_physical_cap": 16,
        "explicit_changes": ["component bindings/signature", "existing same-width u8 bit operators",
                             "chronological complete memory_events evidence"],
        "engine_suffix_claimed_unchanged": False} and
        'INSTRUCTION_FUEL = {name: 65536 for name in EXPORTS}' in vm_raw and
        'BLOCK_FUEL = {name: 8192 for name in EXPORTS}' in vm_raw and
        'require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-replace blocks")' in vm_raw,
        "explicit full VM inverse includes new same-width operators/events; original limits remain")
    literal_path = "tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt"
    literal_rows = static_assignment(ast.parse(source_data[literal_path].decode("ascii")), "GOLDENS")
    require(type(literal_rows) is tuple and len(literal_rows) == 128,
            "one original128-row nine-field GOLDENS literal")
    fact_entries = {entry: 0 for entry in export_names}
    literal_refusals, literal_results, literal_keys = 0, [], set()
    for index, row in enumerate(literal_rows):
        require(type(row) is tuple and len(row) == 9 and
                all(type(row[at]) is str for at in (0, 1, 2, 8)) and
                all(type(row[at]) is int and 0 <= row[at] < (1 << 64) for at in (3, 4, 5, 6)) and
                row[0] in export_names and row[1] and
                (row[7] is None or type(row[7]) is int and 0 <= row[7] <= 4096),
                "all nine literal fields retain exact raw-u64 and optional extent types")
        entry, label, before_hex, packed_do, packed_nm, nbits, declared_result, extent, after_hex = row
        require((entry, label) not in literal_keys, "unique original entry/label literal pair")
        literal_keys.add((entry, label))
        original, declared_after = bytes.fromhex(before_hex), bytes.fromhex(after_hex)
        require(original.hex() == before_hex and declared_after.hex() == after_hex and
                len(original) == len(declared_after) <= 16385, "whole canonical literal arena")
        width = 32 if entry == export_names[0] else 64
        result, after, facts = replace_mathematics(original, packed_do, packed_nm, nbits, width)
        require(result == declared_result and after == declared_after and
                extent == (facts["required_bytes"] if facts["admitted"] else None),
                "independent full-word selection/feedback, complete padding and refusal metadata")
        fact_entries[entry] += 1
        literal_refusals += result != 0
        literal_results.append({"index": index, "entry": entry, "label": label, "admitted": facts["admitted"],
                                "refusal_reason": facts["reason"], "result_decimal": str(result),
                                "extent": extent, "whole_arena_sha256": hashlib.sha256(after).hexdigest()})
    require(set(fact_entries.values()) == {64} and literal_refusals == 20,
            "64 complete facts per width including20 ordinary admission refusals")
    regions = {}
    for entry in export_names:
        position = hia.index("fn " + entry + "(")
        end = hia.index("\nend\n", position) + len("\nend\n")
        regions[entry] = hia[position:end]
    mutation_checks, mutation_labels = [], set()
    semantic = json.loads(source_data["tests/fixtures/linux_bitmap_replace_v1/semantic-mutants.json"])
    parser_mutants = json.loads(source_data["tests/fixtures/linux_bitmap_replace_v1/parser-refusals.json"])
    require(set(semantic) == {"schema", "scope", "normal_return_mismatches", "checked_shift_nonreturns", "observations"} and
            semantic["schema"] == "heptakernel.bitmap-replace.v1.semantic-mutations.static" and
            semantic["normal_return_mismatches"] == 48 and semantic["checked_shift_nonreturns"] == 2 and
            set(parser_mutants) == {"schema", "scope", "rows"} and
            parser_mutants["schema"] == "heptakernel.bitmap-replace.v1.parser-refusals.static",
            "actual distinct semantic/parser fixture schemas")
    for kind, descriptors, plans, count in (
            ("semantic", semantic["observations"], selection["mutation_plan"], 50),
            ("parser", parser_mutants["rows"], selection["parser_plan"], 32)):
        require(type(descriptors) is list and len(descriptors) == len(plans) == count,
                "complete original mutation descriptor count")
        for descriptor, plan in zip(descriptors, plans):
            common = {"entry", "label", "old", "new"}
            if kind == "semantic":
                common |= {"expected_exception", "initial_hex", "packed_dst_old", "packed_new_mask", "raw_nbits"}
                keys = common | ({"expected_message", "expected_no_loads_or_stores"} if descriptor["expected_exception"]
                                 else {"original_status", "original_after_hex", "mutant_status",
                                       "mutant_after_hex", "static_prediction"})
            else:
                keys = common | {"expected_message"}
            require(type(descriptor) is dict and set(descriptor) == keys and descriptor == plan["descriptor"] and
                    descriptor["entry"] in export_names and type(descriptor["label"]) is str and descriptor["label"] and
                    (kind, descriptor["entry"], descriptor["label"]) not in mutation_labels,
                    "exact original semantic/parser descriptors and entry-qualified labels")
            mutation_labels.add((kind, descriptor["entry"], descriptor["label"]))
            old, new, entry = descriptor["old"], descriptor["new"], descriptor["entry"]
            require(type(old) is str and old and type(new) is str and old != new and
                    regions[entry].count(old) == 1, "one complete function-scoped mutation region")
            changed = hia.replace(regions[entry], regions[entry].replace(old, new, 1), 1)
            require(identity(changed.encode("ascii"), 0o644) == plan["mutated_source"] and changed != hia,
                    "whole independently rebuilt mutant identity without a project parser or VM")
            if kind == "semantic":
                require(type(descriptor["expected_exception"]) is bool and type(descriptor["initial_hex"]) is str,
                        "exact declared exception flag and whole arena")
                original = bytes.fromhex(descriptor["initial_hex"])
                require(original.hex() == descriptor["initial_hex"] and len(original) <= 16385,
                        "canonical full mutation witness arena")
                words = []
                for name in ("packed_dst_old", "packed_new_mask", "raw_nbits"):
                    value = descriptor[name]
                    require(type(value) is str and re.fullmatch(r"0|[1-9][0-9]*", value) and
                            0 <= int(value) < (1 << 64), "original decimal-u64 mutation carrier")
                    words.append(int(value))
                result, after, facts = replace_mathematics(original, *words, 32 if entry == export_names[0] else 64)
                require(plan["original_expectation"] == {
                    "result_decimal": str(result), "whole_arena_sha256": hashlib.sha256(after).hexdigest(),
                    "layout": facts}, "independent full original witness expectation")
                if descriptor["expected_exception"]:
                    require(descriptor["expected_message"] == "checked shift range" and
                            descriptor["expected_no_loads_or_stores"] is True,
                            "two fixed checked-shift witnesses remain planned nonreturns")
                else:
                    require(descriptor["original_status"] == str(result) and descriptor["original_after_hex"] == after.hex() and
                            type(descriptor["mutant_status"]) is str and
                            re.fullmatch(r"0|[1-9][0-9]*", descriptor["mutant_status"]) and
                            0 <= int(descriptor["mutant_status"]) < (1 << 64) and
                            type(descriptor["mutant_after_hex"]) is str and
                            bytes.fromhex(descriptor["mutant_after_hex"]).hex() == descriptor["mutant_after_hex"] and
                            len(descriptor["mutant_after_hex"]) == len(original) * 2 and
                            (descriptor["mutant_status"], descriptor["mutant_after_hex"]) != (str(result), after.hex()),
                            "declared complete differing mutant outcome is planned only, not executed")
            else:
                require(type(descriptor["expected_message"]) is str and descriptor["expected_message"],
                        "original parser refusal message")
            mutation_checks.append({"kind": kind, "label": descriptor["label"], "entry": entry,
                                    "mutated_source": plan["mutated_source"], "original_occurrences": 1,
                                    "project_builder_called": False, "parser_or_vm_executed": False})
    require(sum(row["expected_exception"] for row in semantic["observations"]) == 2 and
            all(sum(row["entry"] == entry for row in semantic["observations"]) == 25 and
                sum(row["entry"] == entry for row in parser_mutants["rows"]) == 16 for entry in export_names),
            "48 value mutations,2 checked shifts and32 parser rejections planned")
    require(selection["planned_observation_counts"] == {
                "corpus": 3328, "goldens": 1024, "properties": 1698, "mutants": 50,
                "parser-refusals": 32, "python-observer-pin-refusals": 312} and
            selection["planned_corpus_per_export"] == {entry: 1664 for entry in export_names} and
            selection["planned_counter_subset"] == {"parses": 83, "calls": 6104, "returns": 6098, "internal_calls": 0} and
            selection["planned_refusal_counts"] == {
                "typed-carrier-refusal": 42, "typed-root-refusal": 8, "actual-fuel-exception": 4,
                "observer-refusal": 70, "observer-event-refusal": 12, "observer-container-refusal": 8, "pin-refusal": 168} and
            selection["planned_admitted_nonreturns"] == {
                "instruction_fuel": 2, "block_fuel": 2, "checked_shift_mutants": 2, "total": 6},
            "complete planned six-list census without source execution credit")
    staged_after = inventory(root)
    review_after = {str(path): stable(path)[1] for path in review_paths}
    require(staged_after == staged_before == expected and review_after == review_before,
            "all complete original review and staged source bytes/modes unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "zero project imports")
    inputs = {"schema": "heptakernel.linux-bitmap-replace-v1-source-inputs.v1",
              "root": str(root), "files": expected}
    inputs_id = dump(output / "inputs.json", inputs)
    source_request = {
        "host": "desktop", "executable": "/usr/bin/python3", "cwd": str(base),
        "env": {"LC_ALL": "C.UTF-8", "TZ": "UTC"}, "memory_max_bytes": 1073741824, "nice": 10,
        "args": ["-I", "-S", "-B", str(args.source_audit), "--selection", str(args.selection),
                 "--inputs", str(output / "inputs.json"), "--inputs-sha256", inputs_id["sha256"],
                 "--output", str(base / "source-controls-r1")],
        "timeout_seconds": 1200, "idempotency_key": selection["future_source_key"]}
    future_id = dump(output / "future-source-request.json", source_request)
    report = {
        "schema": "heptakernel.linux-bitmap-replace-v1-source-preparation.v1", "status": "PREPARED",
        "root": str(root), "source_count": len(expected), "source_bytes": sum(map(len, source_data.values())),
        "source_inputs_before": staged_before, "source_inputs_after": staged_after,
        "review_inputs_before": review_before, "review_inputs_after": review_after,
        "input_origin": "Complete immutable Git byte bundle; external parts preserve every original byte.",
        "input_manifest": inputs_id, "future_source_request": source_request,
        "future_source_request_file": future_id,
        "ast_modules": sorted(closure), "ast_module_count": len(closure), "ast_import_edges": imports,
        "stdlib_import_names": sorted(external), "test_methods": methods,
        "author_pins": pins, "linux_input_count": len(linux), "linux_definitions": lock["definitions"],
        "hia_source_counts": counts, "measured_static_function_shapes": shapes,
        "whole_hia_literal_equal": True, "function_wide_ssa_unique": True,
        "abi_effect_masks": {row["name"]: row["effect_mask"] for row in abi["exports"]},
        "canonical_internal_calls": {entry: [] for entry in export_names},
        "canonical_call_depths": {entry: 1 for entry in export_names},
        "component_block_limit": {"parent": 40, "candidate": 40, "actual_per_function": [21, 26]},
        "unchanged_internal_parameter_limits": {"typed": 16, "physical": 16},
        "unchanged_execution_limits": {"instructions": 65536, "blocks": 8192, "frames": 1},
        "compiler_parameter_bound_static_source_git": "c4c6ca0c9db815cc862d824915489c51cb4e3570",
        "complete_derivation_edits": derivation_edits, "complete_original_parents": parent_rows,
        "whole_function_comparison": helper_comparison, "whole_vm_engine_suffix_equal": False,
        "vm_change_boundary": selection["vm_change_boundary"],
        "actual_proof_schemas": [{"role": row["role"], "keys": row["proof_keys"], "edit_keys": row["edit_keys"]}
                                  for row in selection["lineages"]],
        "literal_rows": len(literal_rows), "literal_entries": fact_entries,
        "literal_admission_refusals": literal_refusals, "independent_literal_results": literal_results,
        "literal_alignment_offsets_planned_only": list(range(8)),
        "semantic_mutants": 50, "numeric_mutants": 48, "planned_checked_shift_refusals": 2,
        "parser_mutants": 32, "mutation_descriptors": mutation_checks,
        "planned_observation_counts": selection["planned_observation_counts"],
        "planned_counter_subset_not_execution": selection["planned_counter_subset"],
        "planned_refusal_counts": selection["planned_refusal_counts"],
        "planned_admitted_nonreturns_not_execution": selection["planned_admitted_nonreturns"],
        "metadata_bytes_expected_only": 672, "static_maxima_not_actual_counters": {key: abi["exact_cost"][key] for key in ("maximum_32", "maximum_64")},
        "loaded_new_standard_library_modules": new_modules,
        "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0, "compiler": 0,
                      "decoder": 0, "gate": 0, "native_load": 0, "native_calls": 0, "guest": 0},
        "source20": "Prepared only; execution requires the separately reviewed exact request.",
        "qualification_limit": "Bounded captured single-arena replace leaf only; no native, guest, adoption, C pointer ABI or complete bitmap subsystem qualification."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

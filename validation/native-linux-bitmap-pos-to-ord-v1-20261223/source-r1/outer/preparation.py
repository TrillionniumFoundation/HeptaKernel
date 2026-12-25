#!/usr/bin/env python3
"""Prepare two bounded readonly bitmap-pos-to-ord profiles using exact bytes, AST/text and independent literal data only."""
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
SELECTION_SHA256 = "ea94fa017d2bceb098a432f2e84222c87b46025954444ed4f487e0fb891b3e29"
BUNDLE_SHA256 = "684fc190cc17f28cdb8fde1e074e800a7bb51167f3fd94a968831417a74b6c9d"
AUDITOR_SHA256 = "1d47c277416f902d2939a4367cf6e9a1e500f8134f4368cca49da9f0bb3645c9"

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

def pos_to_ord_mathematics(original, raw_pos, raw_nbits, width):
    """Independent whole-integer strict-prefix rank; preserve every captured byte."""
    pos, nbits, unit = raw_pos & ((1 << 32) - 1), raw_nbits & ((1 << 32) - 1), width // 8
    first = (pos // width) * unit
    required = first + unit
    facts = {"word_bits": width, "word_bytes": unit, "captured_length": len(original),
             "pos": pos, "nbits": nbits, "target_word_begin": first, "target_word_end": required}
    reason = "capture-cap" if len(original) > 4096 else "nbits-cap" if nbits > 32768 else None
    if reason is not None:
        facts.update({"admitted": False, "reason": reason, "path": "refusal", "required_bytes": 0})
        return (1 << 64) - 22, original, facts
    if pos >= nbits:
        facts.update({"admitted": True, "reason": None, "path": "pos-outside", "required_bytes": 0})
        return (1 << 64) - 1, original, facts
    if required > len(original):
        facts.update({"admitted": False, "reason": "target-word-extent",
                      "path": "refusal", "required_bytes": required})
        return (1 << 64) - 22, original, facts
    facts.update({"admitted": True, "reason": None, "path": "target-word", "required_bytes": required})
    integer = int.from_bytes(original, "little")
    result = ((integer & ((1 << pos) - 1)).bit_count() if (integer >> pos) & 1 else (1 << 64) - 1)
    return result, original, facts

def pos_to_ord_static_shape(source):
    """Inert text/SSA/type census; never evaluates an instruction or candidate function."""
    regions = list(re.finditer(
        r"^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^()\n]*)\) -> \(u64\) effects\(read,trap\) entry\(start\)\n(.*?)^end\n",
        source, re.MULTILINE | re.DOTALL))
    names = ["native_linux_bitmap_pos_to_ord32_v1", "native_linux_bitmap_pos_to_ord64_v1"]
    require([item[1] for item in regions] == names and
            source == "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" +
                      ",".join(names) + ")\n" + "".join(item[0] for item in regions),
            "two complete contiguous original HIA functions")
    shapes = []
    for match in regions:
        blocks, current = [], None
        signature = [item.split(":") for item in match[2].split(",")]
        require(signature == [["data", "readbuf"], ["raw_pos", "u64"], ["raw_nbits", "u64"]],
                "one readonly capture and two raw words; four public physical words")
        for line in match[3].splitlines():
            heading = re.fullmatch(r"block ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)", line)
            if heading:
                parameters = [] if not heading[2] else [item.split(":") for item in heading[2].split(",")]
                require(all(len(item) == 2 and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", item[0]) and
                            item[1] in ("u64", "usize", "u8", "bool", "readbuf")
                            for item in parameters), "exact block parameter grammar")
                current = {"name": heading[1], "parameters": parameters, "lines": []}
                blocks.append(current)
            else:
                require(current is not None and line.startswith("  "), "exact instruction indentation")
                current["lines"].append(line)
        by_name = {item["name"]: item for item in blocks}
        require(len(blocks) == len(by_name) == 19 and len(blocks) <= 40 and
                blocks[0]["name"] == "start" and blocks[0]["parameters"] == signature,
                "original parser40 and compiler16 remain unchanged; actual19/19 blocks")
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
                        require(annotation is None and kind == "usize" and types == ["readbuf"],
                                "resident readonly capture length")
                    elif operation == "buffer.load":
                        require(annotation is None and kind == "u8" and types == ["readbuf", "usize"],
                                "byte load through the same readonly capture")
                        loads.append({"block": block["name"], "operands": operands})
                    else:
                        raise ValueError("operation outside fixed pos-to-ord component: " + operation)
                    definitions.add(name)
                    scope[name] = kind
                    result_count += 1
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
                            block["name"] in ("finish", "return_zero", "invalid", "return_not_set"), "complete bounded rank, sign-extended -1 or separate EINVAL")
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
    require(selection["schema"] == "heptakernel.bitmap-pos-to-ord-source-selection.v1", "exact selection schema")
    rows = selection["files"]
    expected = {row["path"]: identity_fields(row) for row in rows}
    require(type(rows) is list and len(rows) == len(expected) == 61, "all61 exact original source paths")
    require(set(bundle) == {"schema", "state", "source_count", "files"} and
            bundle["schema"] == "heptakernel.bitmap-pos-to-ord-complete-source-bundle.v1" and
            bundle["state"] == "UNEXECUTED" and type(bundle["source_count"]) is int and
            bundle["source_count"] == 61 and type(bundle["files"]) is dict and len(bundle["files"]) == 61,
            "actual complete61 bundle uses its exact immutable path-map schema")
    supplied_by_path = bundle["files"]
    require(set(supplied_by_path) == set(expected) and list(supplied_by_path) == sorted(expected) and
            [row["path"] for row in rows] == sorted(expected), "unique sorted original source path maps")
    source_data = {}
    for row in rows:
        relative = Path(row["path"])
        require(set(row) == {"path", "bytes", "sha256", "git_blob", "mode", "origin"} and
                not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == row["path"] and row["origin"] == "immutable_git_bundle",
                "exact relative immutable input row")
        supplied = supplied_by_path[row["path"]]
        require(set(supplied) == {"bytes", "sha256", "git_blob", "mode", "content"} and
                type(supplied["content"]) is str, "actual five-field original content row")
        raw = supplied["content"].encode("utf-8")
        require(identity(raw, row["mode"]) == identity_fields(supplied) == expected[row["path"]],
                "complete unchanged source bytes and mode: " + row["path"])
        source_data[row["path"]] = raw
    require(sum(map(len, source_data.values())) == 1386853, "all61 complete source bytes")
    require(selection["expected_counts"] == {
        "source_files": 61, "source_file_bytes": 1386853, "ast_modules": 5,
        "author_pins": 50, "core_paths": 11, "linux_files": 31, "linux_definitions": 29,
        "hia_functions": 2, "hia_blocks": 38, "hia_instructions": 250, "test_methods": 20,
        "literal_facts": 128, "literal_offsets": 8, "semantic_mutants": 34,
        "checked_shift_mutants": 2, "parser_refusals": 32, "lineage_files": 6,
        "lineage_edits": 18, "whole_preserved_core_helpers": 22},
        "fixed complete source census without execution qualification")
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
    start = "tests/test_linux_bitmap_pos_to_ord_v1.py"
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
    author_path = "tools/author_linux_bitmap_pos_to_ord_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == len({row["path"] for row in pins}) == 50,
            "all50 complete original author data pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author data identity")
    names = {name: static_assignment(author, name) for name in ("SOURCE", "ABI", "LINUX_LOCK")}
    core_paths = static_assignment(author, "CORE_PATHS")
    require(type(core_paths) is tuple and len(core_paths) == len(set(core_paths)) == 11 and
            set(core_paths).isdisjoint({row["path"] for row in pins}) and
            set(core_paths) | {row["path"] for row in pins} == set(expected),
            "eleven exact core paths plus50 original data pins equal all61")
    abi_raw, lock_raw = source_data[names["ABI"]], source_data[names["LINUX_LOCK"]]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require(static_assignment(author, "ABI_BYTES").encode("ascii") == abi_raw and
            static_assignment(author, "LINUX_LOCK_BYTES").encode("ascii") == lock_raw,
            "complete original author ABI and Linux-lock literals")
    fixed_commit = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    require(set(lock) == {"schema", "repository", "commit", "scope", "files", "definitions",
                          "selected_functions", "exact_source_notes"} and
            lock["schema"] == "heptakernel.native-linux-bitmap-pos-to-ord-v1-linux-source-lock.v1" and
            lock["repository"] == "gregkh/linux" and lock["commit"] == fixed_commit and
            lock["selected_functions"] == ["bitmap_pos_to_ord"],
            "actual flat eight-key source lock, exact repository and selected static helper")
    prefix = "tests/linux_reference/bitmap_pos_to_ord_locked/"
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    require(len(linux) == len(lock["files"]) == 31 and
            set(linux) == {row["path"] for row in pins if row["path"].startswith(prefix)},
            "all31 complete pinned Linux data files")
    for row in lock["files"]:
        require(set(row) == {"bytes", "git_blob", "local_path", "mode", "sha256", "upstream_path"} and
                row["local_path"] == prefix + row["upstream_path"] and
                identity_fields(row) == expected[row["local_path"]] and row["mode"] == 0o644,
                "actual six-field Linux file row")
    require(type(lock["definitions"]) is list and len(lock["definitions"]) == 29,
            "all29 complete named Linux regions")
    for definition in lock["definitions"]:
        require(set(definition) == {"name", "upstream_path", "first_line", "text", "bytes", "sha256", "git_blob", "mode"} and
                type(definition["name"]) is str and definition["name"], "actual eight-field named definition schema")
        body = definition["text"]
        original = source_data[prefix + definition["upstream_path"]].decode("ascii")
        require(type(body) is str and body and original.count(body) == 1 and
                type(definition["first_line"]) is int and definition["first_line"] > 0 and
                original[:original.index(body)].count("\n") + 1 == definition["first_line"] and
                identity(body.encode("ascii"), 0o644) == identity_fields(definition),
                "full original definition bytes and physical first line")
    selected = [row["text"] for row in lock["definitions"] if row["name"] == "bitmap_pos_to_ord"]
    require(len(selected) == 1 and
            identity(selected[0].encode("ascii"), 0o644)["git_blob"] == "e6e1be1e5898586d311b8082625493be5bbd3e2a" and
            "if (pos >= nbits || !test_bit(pos, buf))" in selected[0] and
            "return -1;" in selected[0] and "return bitmap_weight(buf, pos);" in selected[0],
            "complete pinned static signature and both short-circuit returns")
    source_path = names["SOURCE"]
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE") and len(hia.encode("ascii")) == 16505 and
            len(hia.splitlines()) == 294 <= 1024 and len(hia) <= 65536 and
            hia.endswith("end\n") and "\r" not in hia and "\n\n" not in hia,
            "whole authored HIA bytes and unchanged text limits")
    export_names = ("native_linux_bitmap_pos_to_ord32_v1", "native_linux_bitmap_pos_to_ord64_v1")
    require(tuple(static_assignment(author, "EXPORTS")) == export_names == tuple(selection["export_order"]),
            "two exact ordered readonly exports")
    shapes = pos_to_ord_static_shape(hia)
    require(shapes == selection["hia_shape_census"] and
            [(row["blocks"], row["instructions"], row["unique_ssa"], row["ssa_parameters"],
              row["ssa_results"], len(row["edges"]), row["maximum_typed"], row["maximum_physical"],
              row["maximum_block_instructions"]) for row in shapes] ==
            [(19, 125, 220, 114, 106, 24, 15, 16, 16)] * 2 and
            all(row["store_sites"] == [] for row in shapes),
            "complete independently measured readonly graphs and all48 typed edges")
    counts = {"functions": 2, "blocks": 38, "instructions": 250}
    require(abi == selection["abi_expected"] and abi["source_counts"] == counts and
            abi["source_identity"] == {key: expected[source_path][key] for key in ("bytes", "sha256", "git_blob")} and
            abi["schema"] == "heptakernel.native-linux-bitmap-pos-to-ord-v1-abi.v1" and
            abi["profile"] == "hepta.hia.program.disjoint.v1" and
            abi["source"] == source_path and abi["linux_source_lock"] == names["LINUX_LOCK"] and
            abi["linux_reference"] == {"repository": "gregkh/linux", "commit": fixed_commit,
                "lock": names["LINUX_LOCK"], "function": "lib/bitmap.c:bitmap_pos_to_ord",
                "upstream_linkage": "static internal helper"} and
            abi["import_count"] == 0 and abi["imports"] == [] and abi["export_count"] == 2 and
            abi["expected_metadata_bytes"] == 32 + 2 * 320 == 672 and abi["metadata_contract"] == 1,
            "exact original ABI and bounded four-physical-word signature")
    for row, entry, width in zip(abi["exports"], export_names, (32, 64)):
        require(row["name"] == entry and row["operation"] == "bitmap_pos_to_ord" and
                row["unsigned_long_bits"] == width and row["unsigned_int_bits"] == 32 and
                row["parameters"] == ["data:readbuf", "raw_pos:u64", "raw_nbits:u64"] and
                row["parameter_codes"] == [6, 1, 1] and row["scalar_register_words"] == 4 and
                row["result"] == "u64" and row["result_code"] == 1 and row["metadata_contract"] == 1 and
                row["effects"] == ["read", "trap"] and row["effect_mask"] == 10 and
                row["output_argument_index"] is None, "each complete readonly ABI profile")
    require(abi["source_interpreter_bounds"] == {
        "active_frames": 1, "instruction_fuel": 65536, "block_fuel": 8192,
        "max_source_bytes": 65536, "max_source_lines": 1024, "blocks_per_function": 40,
        "instructions_per_block": 16, "typed_parameters_per_block": 16,
        "physical_parameters_per_block": 16, "actual_max_typed_parameters": 15,
        "actual_max_physical_parameters": 16}, "original parser, execution and compiler caps")
    require(type(abi["exact_cost"]) is list and len(abi["exact_cost"]) == 2 and
            [row["entry"] for row in abi["exact_cost"]] == list(export_names) and
            [row["maximum"] for row in abi["exact_cost"]] == [
                {"instructions": 46184, "blocks": 4111, "loads": 4100, "stores": 0},
                {"instructions": 46224, "blocks": 4115, "loads": 4104, "stores": 0}] and
            abi["output"]["rank_min"] == 0 and abi["output"]["rank_max"] == 32767 and
            abi["output"]["not_set_signed_int"] == -1 and
            abi["output"]["not_set_return_u64"] == "18446744073709551615" and
            abi["output"]["domain_refusal_signed_errno"] == -22 and
            abi["output"]["domain_refusal_return_u64"] == "18446744073709551594" and
            abi["output"]["not_set_is_not_a_refusal"] is True and
            abi["output"]["mutable_roots"] == 0 and abi["output"]["readonly_roots"] == 1,
            "distinct Linux not-set and domain refusal, complete readonly roots and fixed maxima")
    for width, profile in zip((32, 64), abi["exact_cost"]):
        unit = width // 8
        require(profile["rank_nonzero"] == {
            "IR_base": 64 + 10 * unit, "IR_per_iteration": 45, "blocks_base": 11 + unit,
            "blocks_per_iteration": 4, "loads_base": unit, "loads_per_iteration": 4},
            "exact bounded strict-prefix loop costs")
        for pos in range(1, 32768):
            count = (pos + 31) // 32
            require(64 + 10 * unit + 45 * count <= profile["maximum"]["instructions"] < 65536 and
                    11 + unit + 4 * count <= profile["maximum"]["blocks"] < 8192,
                    "independent integer cost bound for every positive admitted position")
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
        "hia": ("a6865a7734443644124991d39e1cc297070de9eb", 1),
        "typed": ("998cacf64d6a908de2e87c04b81bcb6ddb0801c5", 7),
        "reference": ("e10359f720a8d044118bdcaca36612778d20838f", 1),
        "cases": ("d2eae33891c9255ee4179637a0d91c66464d0f64", 1),
        "author": ("b5e57b8aeb024b1a4195cb6d982bc09143fa449f", 7),
        "controls": ("03d67d63931f5a05797d4d4c9420723a5ff4fcb1", 1)}
    require(type(selection["lineages"]) is list and len(selection["lineages"]) == 6 and
            {row["role"] for row in selection["lineages"]} == set(fixed_parents),
            "six complete original parent/candidate pairs")
    derivation_edits, helper_comparison, parent_rows = {}, {}, {}
    for lineage in selection["lineages"]:
        role = lineage["role"]
        parent, candidate, proof_row = (lineage[key] for key in ("parent", "candidate", "proof"))
        require(all(identity_fields(row) == expected[row["path"]]
                    for row in (parent, candidate, proof_row)) and
                (parent["git_blob"], lineage["edits"]) == fixed_parents[role],
                "fixed whole parent, candidate and inverse bytes")
        proof = json.loads(source_data[proof_row["path"]])
        require(sorted(proof) == lineage["proof_keys"] and
                proof["schema"] == "heptakernel.bitmap-pos-to-ord.complete-positioned-source-inverse.v1" and
                {key: value for key, value in proof.items() if key != "edits"} == lineage["proof_metadata"] and
                proof["parent_identity"] == identity_fields(parent) and
                proof["candidate_identity"] == identity_fields(candidate) and proof["state"] == "UNEXECUTED" and
                proof["forward_whole_equal"] is True and proof["reverse_whole_equal"] is True and
                type(proof["edits"]) is list and len(proof["edits"]) == lineage["edits"],
                "exact original proof schema and metadata, without invented path or count fields")
        require(lineage["edit_keys"] == ["label", "new", "old", "position"],
                "all original four-field positioned edits")
        for edit in proof["edits"]:
            require(type(edit) is dict and sorted(edit) == lineage["edit_keys"] and
                    type(edit["label"]) is str and edit["label"], "complete original edit metadata")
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
        "controls": ["identity", "snapshot", "replace_once", "scoped_replace",
                     "full_inverse", "streamed_identity"]} and
        sum(map(len, derivation_edits.values())) == 18 and sum(map(len, helper_comparison.values())) == 22,
        "18 complete source edits and22 whole preserved core helpers")
    vm_raw = source_data["tests/linux_bitmap_pos_to_ord_v1_text.py"].decode("ascii")
    old_vm = source_data[parent_rows["typed"]["path"]].decode("ascii")
    anchor = "    limit = INSTRUCTION_FUEL[entry]"
    require(old_vm.count(anchor) == vm_raw.count(anchor) == 1 and
            old_vm.split(anchor, 1)[1] == vm_raw.split(anchor, 1)[1],
            "complete original execution body suffix unchanged after the explicit readonly argument gate")
    require(selection["vm_change_boundary"] == {
        "complete_parent_and_candidate_inverse": "typed", "unchanged_instruction_fuel": 65536,
        "unchanged_block_fuel": 8192, "compiler_typed_cap": 16, "compiler_physical_cap": 16,
        "explicit_changes": ["component bindings/signature", "readonly byte-load admission",
                             "complete runner argument gate"], "engine_suffix_claimed_unchanged": True} and
        'INSTRUCTION_FUEL = {name: 65536 for name in EXPORTS}' in vm_raw and
        'BLOCK_FUEL = {name: 8192 for name in EXPORTS}' in vm_raw and
        'require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-pos-to-ord blocks")' in vm_raw,
        "full explicit VM inverse and unchanged budgets")
    literal_path = "tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-goldens.py.txt"
    literal_rows = static_assignment(ast.parse(source_data[literal_path].decode("ascii")), "GOLDENS")
    require(type(literal_rows) is tuple and len(literal_rows) == 128,
            "one original128-row six-field literal tuple")
    fact_entries = {entry: 0 for entry in export_names}
    literal_refusals, literal_not_set, literal_rank, literal_results = 0, 0, 0, []
    for index, row in enumerate(literal_rows):
        require(type(row) is tuple and len(row) == 6 and
                all(type(row[at]) is str for at in (0, 1, 5)) and
                all(type(row[at]) is int and 0 <= row[at] < (1 << 64) for at in (2, 3, 4)) and
                row[0] in export_names, "all six fields preserve exact original raw-u64 carriers")
        entry, before_hex, raw_pos, raw_nbits, declared_result, after_hex = row
        original, declared_after = bytes.fromhex(before_hex), bytes.fromhex(after_hex)
        require(original.hex() == before_hex and declared_after.hex() == after_hex and
                original == declared_after and len(original) <= 4097, "whole canonical readonly literal capture")
        result, after, facts = pos_to_ord_mathematics(
            original, raw_pos, raw_nbits, 32 if entry == export_names[0] else 64)
        require(result == declared_result and after == declared_after,
                "independent complete integer prefix equation and exact short-circuit domain")
        fact_entries[entry] += 1
        literal_refusals += result == (1 << 64) - 22
        literal_not_set += result == (1 << 64) - 1
        literal_rank += result <= 32767
        literal_results.append({"index": index, "entry": entry, "admitted": facts["admitted"],
                                "path": facts["path"], "refusal_reason": facts["reason"],
                                "result_decimal": str(result), "whole_capture_sha256": hashlib.sha256(after).hexdigest()})
    require(set(fact_entries.values()) == {64} and
            (literal_rank, literal_not_set, literal_refusals) == (69, 44, 15),
            "64 complete facts per width; distinguish69 ranks/44 Linux -1/15 domain EINVAL")
    regions = {}
    for entry in export_names:
        position = hia.index("fn " + entry + "(")
        end = hia.index("\nend\n", position) + len("\nend\n")
        regions[entry] = hia[position:end]
    mutation_checks, mutation_labels = [], set()
    semantic = json.loads(source_data["tests/fixtures/linux_bitmap_pos_to_ord_v1/semantic-mutants.json"])
    parser_mutants = json.loads(source_data["tests/fixtures/linux_bitmap_pos_to_ord_v1/parser-refusals.json"])
    static_mutations = json.loads(source_data["tests/fixtures/linux_bitmap_pos_to_ord_v1/mutation-static-proof.json"])
    static_values = {row["label"]: row for row in static_mutations["semantic_witnesses"]}
    require(set(semantic) == {"schema", "state", "source_identity", "normal_mutants", "checked_shift_mutants", "mutants"} and
            semantic["schema"] == "heptakernel.bitmap-pos-to-ord-semantic-mutants.v1" and
            semantic["state"] == "UNEXECUTED" and semantic["normal_mutants"] == 32 and semantic["checked_shift_mutants"] == 2 and
            set(parser_mutants) == {"schema", "state", "source_identity", "mutants"} and
            parser_mutants["schema"] == "heptakernel.bitmap-pos-to-ord-parser-refusals.v1" and
            parser_mutants["state"] == "UNEXECUTED" and
            semantic["source_identity"] == parser_mutants["source_identity"] == expected[source_path] and
            len(static_values) == 32, "complete original semantic/parser fixture schemas")
    for kind, descriptors, plans, count in (
            ("semantic", semantic["mutants"], selection["mutation_plan"], 34),
            ("parser", parser_mutants["mutants"], selection["parser_plan"], 32)):
        require(type(descriptors) is list and len(descriptors) == len(plans) == count,
                "complete original mutation descriptor counts")
        for descriptor, plan in zip(descriptors, plans):
            keys = {"entry", "label", "old", "new"}
            if kind == "semantic":
                keys |= {"expected_checked_shift_exception", "initial_hex", "raw_pos", "raw_nbits"}
            require(type(descriptor) is dict and set(descriptor) == keys and descriptor == plan["descriptor"] and
                    descriptor["entry"] in export_names and type(descriptor["label"]) is str and descriptor["label"] and
                    (kind, descriptor["entry"], descriptor["label"]) not in mutation_labels,
                    "exact complete original descriptors and entry-qualified labels")
            mutation_labels.add((kind, descriptor["entry"], descriptor["label"]))
            old, new, entry = descriptor["old"], descriptor["new"], descriptor["entry"]
            require(type(old) is str and old and type(new) is str and old != new and
                    regions[entry].count(old) == 1, "one whole function-scoped source region")
            changed = hia.replace(regions[entry], regions[entry].replace(old, new, 1), 1)
            require(identity(changed.encode("ascii"), 0o644) == plan["mutated_source"] and changed != hia,
                    "whole rebuilt mutant identity without project parser or VM calls")
            if kind == "semantic":
                require(type(descriptor["expected_checked_shift_exception"]) is bool and
                        type(descriptor["initial_hex"]) is str, "exact exception flag and full capture")
                original = bytes.fromhex(descriptor["initial_hex"])
                require(original.hex() == descriptor["initial_hex"] and len(original) <= 4097,
                        "canonical full witness capture")
                words = []
                for name in ("raw_pos", "raw_nbits"):
                    value = descriptor[name]
                    require(type(value) is str and re.fullmatch(r"0|[1-9][0-9]*", value) and
                            0 <= int(value) < (1 << 64), "complete original decimal-u64 word")
                    words.append(int(value))
                result, after, facts = pos_to_ord_mathematics(original, *words, 32 if entry == export_names[0] else 64)
                require(plan["original_expectation"] == {"result_decimal": str(result), "facts": facts} and
                        after == original, "independent complete original witness equation")
                if descriptor["expected_checked_shift_exception"]:
                    require(descriptor["label"] == entry + "/checked-shift-64" and
                            plan["static_mutant_result_not_execution"] is None,
                            "two checked-shift witnesses stay explicit planned nonreturns")
                else:
                    value = static_values[descriptor["label"]]
                    require(value["ordinary_expected"] == str(result) and
                            value["candidate_identity"] == plan["mutated_source"] and value["difference"] is True and
                            type(value["mutant_expected"]) is str and
                            re.fullmatch(r"0|[1-9][0-9]*", value["mutant_expected"]) and
                            0 <= int(value["mutant_expected"]) < (1 << 64) and
                            value["mutant_expected"] != str(result) and
                            value["mutant_expected"] == plan["static_mutant_result_not_execution"],
                            "32 frozen differing predictions are data only; no mutant has executed here")
            mutation_checks.append({"kind": kind, "label": descriptor["label"], "entry": entry,
                                    "mutated_source": plan["mutated_source"], "original_occurrences": 1,
                                    "project_builder_called": False, "parser_or_vm_executed": False})
    require(sum(row["expected_checked_shift_exception"] for row in semantic["mutants"]) == 2 and
            all(sum(row["entry"] == entry for row in semantic["mutants"]) == 17 and
                sum(row["entry"] == entry for row in parser_mutants["mutants"]) == 16 for entry in export_names),
            "32 value mutations,2 checked shifts and32 parser rejections planned")
    require(selection["planned_observation_counts"] == {
                "corpus": 5316, "goldens": 1024, "properties": 508, "mutants": 34,
                "parser-refusals": 32, "python-observer-pin-refusals": 310} and
            selection["planned_corpus_per_export"] == {entry: 2658 for entry in export_names} and
            selection["planned_counter_subset"] == {
                "parses": 67, "calls": 6886, "returns": 6880, "internal_calls": 0, "stores": 0} and
            selection["planned_refusal_counts"] == {
                "raw-carrier": 24, "readonly-carrier": 10, "fuel-admission": 8,
                "actual-fuel-exception": 4, "strict-observer": 64, "pin-refusal": 200} and
            selection["planned_admitted_nonreturns"] == {
                "instruction_fuel": 2, "block_fuel": 2, "checked_shift_mutants": 2, "total": 6,
                "instructions": 32, "blocks": 12, "loads": 0, "stores": 0},
            "complete planned original six-list census without execution credit")
    staged_after = inventory(root)
    review_after = {str(path): stable(path)[1] for path in review_paths}
    require(staged_after == staged_before == expected and review_after == review_before,
            "all complete original review and staged source bytes/modes unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "zero project imports")
    inputs = {"schema": "heptakernel.linux-bitmap-pos-to-ord-v1-source-inputs.v1",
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
        "schema": "heptakernel.linux-bitmap-pos-to-ord-v1-source-preparation.v1", "status": "PREPARED",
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
        "component_block_limit": {"parent": 40, "candidate": 40, "actual_per_function": [19, 19]},
        "unchanged_internal_parameter_limits": {"typed": 16, "physical": 16},
        "unchanged_execution_limits": {"instructions": 65536, "blocks": 8192, "frames": 1},
        "compiler_parameter_bound_static_source_git": "c4c6ca0c9db815cc862d824915489c51cb4e3570",
        "complete_derivation_edits": derivation_edits, "complete_original_parents": parent_rows,
        "whole_function_comparison": helper_comparison, "whole_vm_engine_suffix_equal": True,
        "vm_change_boundary": selection["vm_change_boundary"],
        "actual_proof_schemas": [{"role": row["role"], "keys": row["proof_keys"], "edit_keys": row["edit_keys"]}
                                  for row in selection["lineages"]],
        "literal_rows": len(literal_rows), "literal_entries": fact_entries,
        "literal_admission_refusals": literal_refusals, "literal_not_set": literal_not_set,
        "literal_rank": literal_rank, "independent_literal_results": literal_results,
        "literal_alignment_offsets_planned_only": list(range(8)),
        "semantic_mutants": 34, "numeric_mutants": 32, "planned_checked_shift_refusals": 2,
        "parser_mutants": 32, "mutation_descriptors": mutation_checks,
        "planned_observation_counts": selection["planned_observation_counts"],
        "planned_counter_subset_not_execution": selection["planned_counter_subset"],
        "planned_refusal_counts": selection["planned_refusal_counts"],
        "planned_admitted_nonreturns_not_execution": selection["planned_admitted_nonreturns"],
        "metadata_bytes_expected_only": 672, "static_maxima_not_actual_counters": {row["entry"]: row["maximum"] for row in abi["exact_cost"]},
        "loaded_new_standard_library_modules": new_modules,
        "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0, "compiler": 0,
                      "decoder": 0, "gate": 0, "native_load": 0, "native_calls": 0, "guest": 0},
        "source20": "Prepared only; execution requires the separately reviewed exact request.",
        "qualification_limit": "Bounded readonly pos-to-ord leaf only; no native, guest, adoption, C pointer ABI or complete bitmap subsystem qualification."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

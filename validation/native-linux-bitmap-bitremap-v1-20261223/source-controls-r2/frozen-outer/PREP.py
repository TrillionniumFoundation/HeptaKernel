#!/usr/bin/env python3
"""Prepare two bounded readonly bitmap-bitremap profiles using exact bytes, AST/text and independent literal data only."""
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
SELECTION_SHA256 = "fcfe9af152f259eef4b1448b1263cb2ada311c3059a44122d106b62db6eaf503"
BUNDLE_SHA256 = "a4f8000953f239406ab6995baad77fcb04d6e351bc33933f51f09819f2def79a"
AUDITOR_SHA256 = "a56b891e8d27822fcd3ca98f3ee74cff9a5f350a950d4279fa25224e37f39833"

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

def bitremap_mathematics(old, new, raw_oldbit, raw_bits, width):
    """Private per-bit rank/selection over complete stable captured values; no project imports."""
    require(type(old) is bytes and type(new) is bytes and width in (32, 64), "two complete captured values")
    require(all(type(value) is int and 0 <= value < (1 << 64)
                for value in (raw_oldbit, raw_bits)), "two exact raw-u64 words")
    pos, count = raw_oldbit & ((1 << 32) - 1), raw_bits & ((1 << 32) - 1)
    signed_pos = pos if pos < (1 << 31) else pos - (1 << 32)
    signed_count = count if count < (1 << 31) else count - (1 << 32)
    identity_word, invalid = signed_pos & ((1 << 64) - 1), (1 << 64) - 22
    new_extent = ((count + width - 1) // width) * (width // 8)
    old_extent = ((pos // width) + 1) * (width // 8) if pos < count else 0
    facts = {"word_bits": width, "old_length": len(old), "new_length": len(new),
             "oldbit_low32": pos, "oldbit_signed32": signed_pos,
             "bits_low32": count, "bits_signed32": signed_count,
             "identity_u64": identity_word, "new_required_bytes": new_extent,
             "old_target_required_bytes": old_extent, "admitted": False,
             "reason": None, "weight_new": None, "rank_old": None,
             "selected_ordinal": None, "selected_bit": None}
    for refused, reason in ((len(old) > 4096, "old-capture-cap"),
                            (len(new) > 4096, "new-capture-cap"),
                            (not 0 <= signed_count <= 32768, "bits-domain"),
                            (new_extent > len(new), "new-extent")):
        if refused:
            facts["reason"] = reason
            return invalid, old, new, facts
    # Complete new weight is computed before inspecting any old data.
    positions = [bit for bit in range(count) if (new[bit // 8] >> (bit % 8)) & 1]
    weight = len(positions)
    facts["weight_new"] = weight
    if pos >= count:
        facts.update(admitted=True, rank_old=-1)
        return identity_word, old, new, facts
    if old_extent > len(old):
        facts["reason"] = "old-target-extent"
        return invalid, old, new, facts
    if not ((old[pos // 8] >> (pos % 8)) & 1):
        facts.update(admitted=True, rank_old=-1)
        return identity_word, old, new, facts
    # This prefix is required even when the already computed new weight is zero.
    rank = sum((old[bit // 8] >> (bit % 8)) & 1 for bit in range(pos))
    facts.update(admitted=True, rank_old=rank)
    if weight == 0:
        return identity_word, old, new, facts
    ordinal = rank % weight
    selected = positions[ordinal]
    facts.update(selected_ordinal=ordinal, selected_bit=selected)
    return selected, old, new, facts

EXPORTS = ("native_linux_bitmap_bitremap32_v1", "native_linux_bitmap_bitremap64_v1")
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
MASK = (1 << 64) - 1
LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
SIGNATURES = {
    EXPORTS[0]: (("readbuf", "readbuf", "u64", "u64"), ("read", "trap")),
    EXPORTS[1]: (("readbuf", "readbuf", "u64", "u64"), ("read", "trap")),
    "bitmap_bitremap_count": (("readbuf", "usize", "usize", "u64"), ("read", "trap")),
    "bitmap_bitremap_pack": (("readbuf", "usize", "u64"), ("read", "trap")),
    "bitmap_bitremap_rank": (("readbuf", "u64", "u64", "u64"), ("read", "trap")),
    "bitmap_bitremap_select": (("readbuf", "usize", "u64", "u64", "u64"), ("read", "trap")),
    "bitmap_bitremap_engine": (("readbuf", "readbuf", "u64", "u64", "u64"), ("read", "trap")),
}

def annotation(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate annotation key")
            result[key] = value
        return result
    return json.loads(text or "null", object_pairs_hook=unique)

def parameters(text):
    result = []
    for field in text.split(",") if text else ():
        match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool|readbuf|mutbuf)", field)
        require(match is not None, "typed scalar/view parameter")
        result.append(match.groups())
    require(len(result) == len({name for name, _ in result}), "unique parameters")
    return tuple(result)

def arguments(text):
    result = tuple(text.split(",")) if text else ()
    require(all(re.fullmatch(NAME, value) for value in result), "argument names")
    return result

def bitremap_static_shape(source_bytes):
    require(type(source_bytes) is bytes, "complete ASCII source bytes")
    source = source_bytes.decode("ascii")
    require(type(source) is str and 0 < len(source) <= 65536 and source.endswith("\n"), "complete bounded source")
    lines = source.splitlines()
    require(len(lines) <= 1024 and tuple(lines[:2]) == (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + ",".join(EXPORTS) + ")"), "exact public profile")
    functions = {}
    function = block = None
    for line in lines[2:]:
        match = re.fullmatch(r"fn (" + NAME + r")\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(start\)", line)
        if match:
            require(function is None, "no nested function")
            name, raw_parameters, raw_effects = match.groups()
            require(name in SIGNATURES and name not in functions, "exact unique functions")
            params = parameters(raw_parameters)
            effects = tuple(raw_effects.split(",")) if raw_effects else ()
            require((tuple(t for _, t in params), effects) == SIGNATURES[name], "signature/effects")
            function = {"name": name, "parameters": params, "effects": effects, "blocks": {}}
            functions[name] = function
            block = None
            continue
        if line == "end":
            require(function is not None and block is not None, "complete function")
            function = block = None
            continue
        require(function is not None, "outside function or blank line")
        match = re.fullmatch(r"block (" + NAME + r")\(([^)]*)\)", line)
        if match:
            name, raw_parameters = match.groups()
            require(name not in function["blocks"], "unique block")
            block = {"parameters": parameters(raw_parameters), "lines": []}
            function["blocks"][name] = block
            continue
        require(block is not None and line.startswith("  "), "instruction indentation")
        block["lines"].append(line[2:])
    require(function is None and tuple(functions) == tuple(SIGNATURES), "complete exact public/private functions")
    calls = {name: set() for name in functions}
    for function in functions.values():
        definitions = set()
        blocks = function["blocks"]
        require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-bitremap blocks")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        require(sum(2 if typ in ("readbuf", "mutbuf") else 1 for _, typ in function["parameters"]) <= 7, "bounded public/helper argument words")
        if function["name"] in EXPORTS:
            require(sum(2 if typ == "readbuf" else 1 for _, typ in function["parameters"]) == 6, "six flattened public words")
        for block in blocks.values():
            require(len(block["parameters"]) <= 16 and
                    sum(2 if typ in ("readbuf", "mutbuf") else 1
                        for _, typ in block["parameters"]) <= 16,
                    "qualified compiler typed and physical block parameter caps")
            scope = dict(block["parameters"])
            require(definitions.isdisjoint(scope), "function-wide SSA block parameters")
            definitions.update(scope)
            require(1 <= len(block["lines"]) <= 16, "bounded instructions")
            code = []
            def edge(target, raw_args):
                args = arguments(raw_args)
                require(target in blocks and target != "start", "known non-entry edge")
                require(all(x in scope for x in args), "edge SSA values")
                require(tuple(scope[x] for x in args) == tuple(t for _, t in blocks[target]["parameters"]), "all edge types")
                return target, args
            for index, line in enumerate(block["lines"]):
                last = index == len(block["lines"]) - 1
                match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if match:
                    require(not last, "assignment requires terminal")
                    name, typ, op, raw_args, raw_annotation = match.groups()
                    args = arguments(raw_args)
                    require(name not in scope and all(x in scope for x in args), "block-local SSA")
                    types = tuple(scope[x] for x in args)
                    literal = None
                    if op == "const":
                        literal_object = annotation(raw_annotation)
                        require(not args and type(literal_object) is dict and set(literal_object) == {"value"}, "constant annotation")
                        literal = literal_object["value"]
                        require(type(literal) is int and 0 <= literal <= LIMITS[typ], "typed constant range")
                    elif op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
                        require(raw_annotation is None and typ in ("u64", "usize") and types == (typ, typ), "wrapping arithmetic types")
                    elif op in ("int.shl.checked", "int.shr.checked", "int.rem.checked"):
                        require(raw_annotation is None and typ == "u64" and types == ("u64", "u64"), "checked integer types")
                        require("trap" in function["effects"], "checked integer effect")
                    elif op in ("bit.and", "bit.or"):
                        require(raw_annotation is None and typ == "u64" and types == ("u64", "u64"), "bit operation types")
                    elif op == "bit.not":
                        require(raw_annotation is None and typ == "u64" and types == ("u64",), "unary bit complement type")
                    elif op in ("compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"):
                        require(raw_annotation is None and typ == "bool" and len(types) == 2 and
                                types[0] == types[1] and types[0] in ("u64", "usize"), "unsigned comparison types")
                    elif op == "buffer.len":
                        require(raw_annotation is None and typ == "usize" and types in (("readbuf",), ("mutbuf",)), "view length types")
                    elif op == "buffer.load":
                        require(raw_annotation is None and typ == "u8" and types == ("readbuf", "usize"), "readonly byte load types")
                        require({"read", "trap"} <= set(function["effects"]), "byte load effects")
                    elif op == "int.cast":
                        require(typ in ("u64", "usize", "u8") and len(types) == 1 and types[0] in ("u64", "usize", "u8") and annotation(raw_annotation) == {"mode": "wrap"}, "unsigned wrapping cast")
                    elif op == "call":
                        call = annotation(raw_annotation)
                        require(type(call) is dict and set(call) == {"function"}, "exact named call annotation")
                        literal = call["function"]
                        require(type(literal) is str and literal in SIGNATURES and typ == "u64" and types == SIGNATURES[literal][0], "complete local call signature")
                        require(set(SIGNATURES[literal][1]) <= set(function["effects"]), "call effect inclusion")
                        calls[function["name"]].add(literal)
                    else:
                        raise ValueError("operation outside leaf grammar")
                    require(name not in definitions, "function-wide SSA instruction result")
                    definitions.add(name)
                    scope[name] = typ
                    code.append(("assign", name, typ, op, args, literal))
                    continue
                match = re.fullmatch(r"_ = buffer.store\(([^)]*)\)", line)
                if match:
                    require(not last and {"write", "trap"} <= set(function["effects"]), "store effects and terminal")
                    args = arguments(match.group(1))
                    require(all(x in scope for x in args) and tuple(scope[x] for x in args) == ("mutbuf", "usize", "u8"), "store types")
                    code.append(("store", args))
                    continue
                match = re.fullmatch("branch (" + NAME + ") (" + NAME + r")\(([^)]*)\) (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    condition, yes, yes_args, no, no_args = match.groups()
                    require(last and scope.get(condition) == "bool", "terminal canonical branch")
                    code.append(("branch", condition, (edge(yes, yes_args), edge(no, no_args))))
                    continue
                match = re.fullmatch("jump (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    require(last, "terminal jump")
                    code.append(("jump", edge(*match.groups())))
                    continue
                match = re.fullmatch(r"ret\((" + NAME + r")\)", line)
                if match:
                    require(last and scope.get(match.group(1)) == "u64", "full-word return")
                    code.append(("return", match.group(1)))
                    continue
                raise ValueError("unrecognized instruction or effect")
            require(code[-1][0] in ("branch", "jump", "return"), "terminal required")
            block["instructions"] = tuple(code)
        pending, reached = ["start"], set()
        while pending:
            label = pending.pop()
            if label in reached:
                continue
            reached.add(label)
            terminal = blocks[label]["instructions"][-1]
            if terminal[0] == "branch":
                pending.extend(target for target, _ in terminal[2])
            elif terminal[0] == "jump":
                pending.append(terminal[1][0])
        require(reached == set(blocks), "all blocks reachable")
    require(calls == {
        EXPORTS[0]: {"bitmap_bitremap_engine"}, EXPORTS[1]: {"bitmap_bitremap_engine"},
        "bitmap_bitremap_count": set(), "bitmap_bitremap_pack": {"bitmap_bitremap_count"},
        "bitmap_bitremap_rank": {"bitmap_bitremap_count"}, "bitmap_bitremap_select": set(),
        "bitmap_bitremap_engine": {"bitmap_bitremap_pack", "bitmap_bitremap_rank", "bitmap_bitremap_select"},
    }, "exact acyclic four-frame helper graph")
    require(all(len(line) <= 1024 for line in lines), "bounded source line length")
    counts = {"functions": len(functions),
              "blocks": sum(len(function["blocks"]) for function in functions.values()),
              "instructions": sum(len(block["lines"]) for function in functions.values()
                                  for block in function["blocks"].values())}
    all_blocks = [block for function in functions.values() for block in function["blocks"].values()]
    return {**counts,
            "maximum_typed_parameters": max(len(block["parameters"]) for block in all_blocks),
            "maximum_physical_parameters": max(sum(2 if typ in ("readbuf", "mutbuf") else 1
                                                   for _, typ in block["parameters"]) for block in all_blocks),
            "maximum_block_instructions": max(len(block["lines"]) for block in all_blocks),
            "maximum_blocks_per_function": max(len(function["blocks"]) for function in functions.values())}

def bitremap_function_census(hia):
    """Structural data only after the complete private static type/CFG check."""
    rows = []
    current = block = None
    for line in hia.splitlines()[2:]:
        match = re.fullmatch(r"fn (" + NAME + r")\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(start\)", line)
        if match:
            current = {"entry": match[1], "parameters": [list(pair) for pair in parameters(match[2])],
                       "blocks": 0, "instructions": 0, "block_costs": {}, "block_parameters": {}, "call_sites": {}}
            rows.append(current)
        elif line == "end":
            current = block = None
        elif line.startswith("block "):
            match = re.fullmatch(r"block (" + NAME + r")\(([^)]*)\)", line)
            require(match is not None and current is not None, "complete census block")
            block = match[1]
            current["blocks"] += 1
            current["block_costs"][block] = 0
            current["block_parameters"][block] = [list(pair) for pair in parameters(match[2])]
            current["call_sites"][block] = []
        else:
            require(current is not None and block is not None and line.startswith("  "), "complete census instruction")
            current["instructions"] += 1
            current["block_costs"][block] += 1
            call = re.search(r" = call\([^)]*\) (\{.*\})$", line)
            if call:
                current["call_sites"][block].append(annotation(call[1])["function"])
            require("buffer.store(" not in line, "readonly source has no store")
    return rows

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
    require(selection["schema"] == "heptakernel.bitmap-bitremap-source-selection.v1", "exact selection schema")
    rows = selection["files"]
    expected = {row["path"]: identity_fields(row) for row in rows}
    require(type(rows) is list and len(rows) == len(expected) == 65, "all65 exact original source paths")
    require(set(bundle) == {"schema", "state", "review_base", "files"} and
            bundle["schema"] == "heptakernel.linux-bitmap-bitremap-v1.full-source-bundle.v1" and
            bundle["state"] == "UNEXECUTED_SOURCE_CANDIDATE" and
            type(bundle["files"]) is list and len(bundle["files"]) == 65 and
            bundle["review_base"] == "cbed49a2176eca88a87257f3f378644accf32334",
            "actual complete65 immutable array bundle and exact ancestry")
    supplied_by_path = {row["path"]: row for row in bundle["files"]}
    require(len(supplied_by_path) == 65 and set(supplied_by_path) == set(expected) and
            list(supplied_by_path) == sorted(expected) and
            [row["path"] for row in rows] == sorted(expected), "unique sorted exact original paths")
    source_data = {}
    for row in rows:
        relative = Path(row["path"])
        require(set(row) == {"path", "bytes", "sha256", "git_blob", "mode", "origin"} and
                not relative.is_absolute() and ".." not in relative.parts and
                relative.as_posix() == row["path"] and row["origin"] == "immutable_git_bundle",
                "exact relative immutable input row")
        supplied = supplied_by_path[row["path"]]
        require(set(supplied) == {"path", "role", "text", "bytes", "sha256", "git_blob", "mode"} and
                supplied["path"] == row["path"] and type(supplied["role"]) is str and
                type(supplied["text"]) is str, "exact seven-field source text row")
        raw = supplied["text"].encode("utf-8")
        require(identity(raw, row["mode"]) == identity_fields(supplied) == expected[row["path"]],
                "complete original source bytes and physical mode: " + row["path"])
        source_data[row["path"]] = raw
    require(sum(map(len, source_data.values())) == 1788118, "all65 complete source bytes")
    require(selection["expected_counts"] == {
        "source_files": 65, "source_file_bytes": 1788118, "ast_modules": 5,
        "author_pins": 54, "core_paths": 11, "linux_files": 35, "linux_definitions": 43,
        "hia_functions": 7, "hia_blocks": 73, "hia_instructions": 456, "test_methods": 20,
        "literal_facts": 128, "literal_fields": 11, "literal_offsets": 8,
        "semantic_mutants": 36, "numeric_mutants": 32, "checked_shift_mutants": 2,
        "checked_remainder_mutants": 2, "parser_refusals": 32, "lineage_files": 8,
        "lineage_edits": 24, "whole_preserved_core_helpers": 21},
        "fixed source census without any execution qualification")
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
    start = "tests/test_linux_bitmap_bitremap_v1.py"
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
    author_path = "tools/author_linux_bitmap_bitremap_v1.py"
    author = py_trees[author_path]
    pins = static_assignment(author, "PINS")
    require(pins == selection["author_pins"] and len(pins) == len({row["path"] for row in pins}) == 54,
            "all54 complete original author data pins")
    for pin in pins:
        require(identity_fields(pin) == expected[pin["path"]], "complete author data identity")
    names = {name: static_assignment(author, name) for name in ("SOURCE", "ABI", "LINUX_LOCK")}
    core_paths = static_assignment(author, "CORE_PATHS")
    require(type(core_paths) is tuple and len(core_paths) == len(set(core_paths)) == 11 and
            set(core_paths).isdisjoint({row["path"] for row in pins}) and
            set(core_paths) | {row["path"] for row in pins} == set(expected),
            "eleven exact core paths plus54 original data pins equal all65")
    abi_raw, lock_raw = source_data[names["ABI"]], source_data[names["LINUX_LOCK"]]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require(static_assignment(author, "ABI_BYTES").encode("ascii") == abi_raw and
            static_assignment(author, "LINUX_LOCK_BYTES").encode("ascii") == lock_raw,
            "complete original author ABI and Linux-lock literals")
    fixed_commit = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    require(set(lock) == {"schema", "repository", "commit", "scope", "files", "definitions",
                          "selected_functions", "exact_source_notes"} and
            lock["schema"] == "heptakernel.native-linux-bitmap-bitremap-v1-linux-source-lock.v1" and
            lock["repository"] == "gregkh/linux" and lock["commit"] == fixed_commit and
            lock["selected_functions"] == ["bitmap_bitremap"],
            "actual flat eight-key source lock, exact repository and selected static helper")
    prefix = "tests/linux_reference/bitmap_bitremap_locked/"
    linux = {row["local_path"]: identity_fields(row) for row in lock["files"]}
    require(len(linux) == len(lock["files"]) == 35 and
            set(linux) == {row["path"] for row in pins if row["path"].startswith(prefix)},
            "all35 complete pinned Linux data files")
    for row in lock["files"]:
        require(set(row) == {"bytes", "git_blob", "local_path", "mode", "sha256", "upstream_path"} and
                row["local_path"] == prefix + row["upstream_path"] and
                identity_fields(row) == expected[row["local_path"]] and row["mode"] == 0o644,
                "actual six-field Linux file row")
    require(type(lock["definitions"]) is list and len(lock["definitions"]) == 43,
            "all43 complete named Linux regions")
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
    selected = [row["text"] for row in lock["definitions"] if row["name"] == "bitmap_bitremap"]
    require(len(selected) == 1 and
            identity(selected[0].encode("ascii"), 0o644)["git_blob"] == "456280d9c2809e590db2718f6145e4ff79417c33" and
            selected[0].index("int w = bitmap_weight(new, bits);") <
            selected[0].index("int n = bitmap_pos_to_ord(old, oldbit, bits);") <
            selected[0].index("if (n < 0 || w == 0)") and
            "return find_nth_bit(new, bits, n % w);" in selected[0],
            "complete pinned C int signature and weight-before-rank dependency order")
    require(not any("bitmap_ord_to_pos" in row["text"] for row in lock["definitions"]),
            "no invented absent ordinal helper")
    source_path = names["SOURCE"]
    hia = source_data[source_path].decode("ascii")
    require(hia == static_assignment(author, "PUBLIC_SOURCE") and len(hia.encode("ascii")) == 42603 and
            len(hia.splitlines()) == 545 <= 1024 and len(hia) <= 65536 and
            hia.endswith("end\n") and "\r" not in hia and "\n\n" not in hia,
            "whole authored HIA and unchanged source text limits")
    export_names = ("native_linux_bitmap_bitremap32_v1", "native_linux_bitmap_bitremap64_v1")
    require(tuple(static_assignment(author, "EXPORTS")) == export_names == tuple(selection["export_order"]),
            "two exact ordered public readonly exports")
    summary = bitremap_static_shape(source_data[source_path])
    shapes = bitremap_function_census(hia)
    require(summary == selection["hia_static_census"]["summary"] == {
        "functions": 7, "blocks": 73, "instructions": 456, "maximum_typed_parameters": 14,
        "maximum_physical_parameters": 16, "maximum_block_instructions": 16,
        "maximum_blocks_per_function": 28} and shapes == selection["hia_static_census"]["functions"] and
        [row["blocks"] for row in shapes] == [1, 1, 17, 2, 8, 16, 28] and
        [row["instructions"] for row in shapes] == [3, 3, 173, 20, 45, 74, 138],
        "complete private static type/CFG/call graph and every original block")
    counts = {"functions": 7, "blocks": 73, "instructions": 456}
    require(abi == selection["abi_expected"] and abi["source_counts"] == counts and
            abi["source_identity"] == {key: expected[source_path][key] for key in ("bytes", "sha256", "git_blob")} and
            abi["schema"] == "heptakernel.native-linux-bitmap-bitremap-v1-abi.v1" and
            abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["source"] == source_path and
            abi["linux_source_lock"] == names["LINUX_LOCK"] and
            abi["linux_reference"] == {"repository": "gregkh/linux", "commit": fixed_commit,
                "lock": names["LINUX_LOCK"], "function": "lib/bitmap.c:bitmap_bitremap",
                "upstream_linkage": "int return and EXPORT_SYMBOL(bitmap_bitremap)"} and
            abi["imports"] == [] and abi["import_count"] == 0 and abi["export_count"] == 2 and
            abi["expected_metadata_bytes"] == 672 and abi["metadata_contract"] == 1,
            "complete fixed ABI including signed C int return and two roots")
    for row, entry, width in zip(abi["exports"], export_names, (32, 64)):
        require(row["name"] == entry and row["operation"] == "bitmap_bitremap" and
                row["unsigned_long_bits"] == width and row["c_int_bits"] == 32 and
                row["parameters"] == ["old:readbuf", "new:readbuf", "raw_oldbit:u64", "raw_bits:u64"] and
                row["parameter_codes"] == [6, 6, 1, 1] and row["scalar_register_words"] == 6 and
                row["result"] == "u64" and row["result_code"] == 1 and row["metadata_contract"] == 1 and
                row["effects"] == ["read", "trap"] and row["effect_mask"] == 10 and
                row["output_argument_index"] is None, "each complete public six-word readonly profile")
    require(abi["source_interpreter_bounds"] == {
        "active_frames": 4, "instruction_fuel": 65536, "block_fuel": 8192,
        "max_source_bytes": 65536, "max_source_lines": 1024, "blocks_per_function": 40,
        "instructions_per_block": 16, "typed_parameters_per_block": 16,
        "physical_parameters_per_block": 16, "actual_max_typed_parameters": 14,
        "actual_max_physical_parameters": 16}, "unchanged shared fuels and compiler caps")
    cost_path = "tests/fixtures/linux_bitmap_bitremap_v1/static-cost-proof.json"
    cost_proof = json.loads(source_data[cost_path])
    require(abi["exact_static_cost"]["proof"] == expected[cost_path] and
            abi["output"]["readonly_roots"] == 2 and abi["output"]["mutable_roots"] == 0 and
            abi["output"]["domain_refusal_return_u64"] == "18446744073709551594" and
            abi["output"]["identity_minus22_is_admitted"] is True,
            "complete cost evidence and explicit errno/identity distinction")
    maxima = abi["exact_static_cost"]["independent_metric_upper_bounds"]
    require({width: {key: item["value"] for key, item in values.items()}
             for width, values in maxima.items()} == {
                 "32": {"instructions": 64878, "blocks": 4651, "loads": 8324},
                 "64": {"instructions": 64910, "blocks": 4655, "loads": 8328}} and
            all(values["instructions"]["value"] < 65536 and values["blocks"]["value"] < 8192
                for values in maxima.values()) and
            len(abi["exact_static_cost"]["attaining_metric_witnesses"]) == 6,
            "independent coordinate bounds with separate attaining witnesses; no budget increase")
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
    fixed_parents = json.loads(r'''{
  "abi": [
    "cf2d08e46285258b069f076312b386dae8c83610",
    1
  ],
  "author": [
    "1d7a7d7f9a94034c2f8769b9dffe43988b681155",
    5
  ],
  "cases": [
    "f189350daa5b3142bf278c106b6c6bd605d6a6e9",
    1
  ],
  "controls": [
    "e5fb211d873bb59956ceeded6eba4a275cd532d2",
    1
  ],
  "hia": [
    "22ec6f769fb7fde52af48134a8a2e99a0c2f2cd3",
    1
  ],
  "linux-lock": [
    "3c99a38b028218696a1d77d52c13df127049df43",
    1
  ],
  "reference": [
    "73dba7947b89a503ecf13abe3e5f41135d6afaa0",
    1
  ],
  "typed": [
    "3c1e63ab92f0d6337a95943014f613ebd1302ee8",
    13
  ]
}''')
    require(type(selection["lineages"]) is list and len(selection["lineages"]) == 8 and
            {row["role"] for row in selection["lineages"]} == set(fixed_parents),
            "eight complete original parent/candidate pairs")
    derivation_edits, helper_comparison, parent_rows = {}, {}, {}
    for lineage in selection["lineages"]:
        role = lineage["role"]
        parent, candidate, proof_row = (lineage[key] for key in ("parent", "candidate", "proof"))
        require(all(identity_fields(row) == expected[row["path"]]
                    for row in (parent, candidate, proof_row)) and
                [parent["git_blob"], lineage["edits"]] == fixed_parents[role],
                "fixed whole parent, candidate and inverse bytes")
        proof = json.loads(source_data[proof_row["path"]])
        require(sorted(proof) == lineage["proof_keys"] and
                {key: value for key, value in proof.items() if key != "edits"} == lineage["proof_metadata"] and
                lineage["identity_keys"] in (["parent", "child"], ["parent", "candidate"]) and
                proof[lineage["identity_keys"][0]] == identity_fields(parent) and
                proof[lineage["identity_keys"][1]] == identity_fields(candidate) and
                type(proof["edits"]) is list and len(proof["edits"]) == lineage["edits"],
                "exact actual per-file schema and complete metadata; no invented identity keys")
        require(lineage["edit_keys"] == ["label", "new", "old", "position"],
                "all actual four-field positioned source edits")
        for edit in proof["edits"]:
            require(type(edit) is dict and sorted(edit) == lineage["edit_keys"] and
                    type(edit["label"]) is str and edit["label"], "exact complete edit schema")
        normalized = {"parent": proof[lineage["identity_keys"][0]],
                      "candidate": proof[lineage["identity_keys"][1]], "edits": proof["edits"]}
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
        "controls": ["identity", "snapshot", "replace_once", "scoped_replace", "streamed_identity"]} and
        sum(map(len, derivation_edits.values())) == 24 and sum(map(len, helper_comparison.values())) == 21,
        "24 complete source edits and21 whole preserved helpers")
    vm_raw = source_data["tests/linux_bitmap_bitremap_v1_text.py"].decode("ascii")
    require(selection["vm_change_boundary"] == json.loads(r'''{
  "active_frames": 4,
  "compiler_physical_cap": 16,
  "compiler_typed_cap": 16,
  "complete_parent_and_candidate_inverse": "typed",
  "engine_suffix_claimed_unchanged": false,
  "explicit_changes": [
    "two readonly roots and original raw scalar carrier binding",
    "component signatures and checked remainder grammar",
    "local acyclic helpers with one shared transitive fuel budget",
    "complete root-indexed load events and optional typed block states"
  ],
  "shared_runtime_or_compiler_changed": false,
  "unchanged_block_fuel": 8192,
  "unchanged_instruction_fuel": 65536
}''') and
        'INSTRUCTION_FUEL = {name: 65536 for name in EXPORTS}' in vm_raw and
        'BLOCK_FUEL = {name: 8192 for name in EXPORTS}' in vm_raw and
        'require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-bitremap blocks")' in vm_raw,
        "explicit isolated transitive VM changes with original shared fuel/compiler limits")
    literal_path = "tests/fixtures/linux_bitmap_bitremap_v1/literal-goldens.py.txt"
    literal_rows = static_assignment(ast.parse(source_data[literal_path].decode("ascii")), "GOLDENS")
    require(type(literal_rows) is tuple and len(literal_rows) == 128, "one original128-row eleven-field tuple")
    fact_entries = {entry: 0 for entry in export_names}
    literal_refusals, literal_admitted, literal_identity_errno, literal_results = 0, 0, 0, []
    for index, row in enumerate(literal_rows):
        require(type(row) is tuple and len(row) == 11 and
                all(type(row[at]) is str for at in (0, 1, 2, 3)) and
                all(type(row[at]) is int and 0 <= row[at] < (1 << 64) for at in (4, 5, 6)) and
                type(row[7]) is bool and (row[8] is None or type(row[8]) is str) and
                all(type(row[at]) is int and row[at] >= 0 for at in (9, 10)) and row[0] in export_names,
                "all eleven literal fields and both original u64 carriers")
        entry, label, old_hex, new_hex, raw_oldbit, raw_bits, declared, admitted, reason, new_extent, old_extent = row
        old, new = bytes.fromhex(old_hex), bytes.fromhex(new_hex)
        require(old.hex() == old_hex and new.hex() == new_hex and
                len(old) <= 4097 and len(new) <= 4097, "both complete canonical literal captures")
        result, old_after, new_after, facts = bitremap_mathematics(
            old, new, raw_oldbit, raw_bits, 32 if entry == export_names[0] else 64)
        require((result, facts["admitted"], facts["reason"], facts["new_required_bytes"],
                 facts["old_target_required_bytes"]) == (declared, admitted, reason, new_extent, old_extent) and
                old_after == old and new_after == new, "independent per-bit rank/select, exact extent and admission")
        fact_entries[entry] += 1
        literal_refusals += not facts["admitted"]
        literal_admitted += facts["admitted"]
        literal_identity_errno += facts["admitted"] and result == (1 << 64) - 22
        literal_results.append({"index": index, "entry": entry, "label": label,
                                "admitted": facts["admitted"], "refusal_reason": facts["reason"],
                                "result_decimal": str(result), "new_required_bytes": new_extent,
                                "old_target_required_bytes": old_extent,
                                "complete_old_identity": identity(old, 0o644),
                                "complete_new_identity": identity(new, 0o644)})
    require(set(fact_entries.values()) == {64} and
            (literal_admitted, literal_refusals, literal_identity_errno) == (100, 28, 4),
            "64 complete facts per profile;100 admitted/28 refusals including four admitted identity-minus22")
    regions = {}
    for entry in SIGNATURES:
        position = hia.index("fn " + entry + "(")
        end = hia.index("\nend\n", position) + len("\nend\n")
        regions[entry] = hia[position:end]
    mutation_checks, mutation_labels = [], set()
    semantic = json.loads(source_data["tests/fixtures/linux_bitmap_bitremap_v1/semantic-mutants.json"])
    parser_mutants = json.loads(source_data["tests/fixtures/linux_bitmap_bitremap_v1/parser-refusals.json"])
    require(semantic["schema"] == "heptakernel.bitmap-bitremap.semantic-mutants.v1" and
            parser_mutants["schema"] == "heptakernel.bitmap-bitremap.parser-refusals.v1" and
            semantic["source"] == parser_mutants["source"] == expected[source_path] and
            (semantic["numeric_mutants"], semantic["checked_shift_mutants"],
             semantic["checked_remainder_mutants"]) == (32, 2, 2),
            "actual complete semantic/parser fixture fields")
    for kind, descriptors, plans, count in (
            ("semantic", semantic["mutants"], selection["mutation_plan"], 36),
            ("parser", parser_mutants["refusals"], selection["parser_plan"], 32)):
        require(type(descriptors) is list and len(descriptors) == len(plans) == count,
                "complete original descriptor counts")
        for descriptor, plan in zip(descriptors, plans):
            require(type(descriptor) is dict and descriptor == plan["descriptor"] and
                    descriptor["entry"] in export_names and descriptor["scope"] in regions and
                    type(descriptor["label"]) is str and descriptor["label"] and
                    (kind, descriptor["label"]) not in mutation_labels, "complete original mutation descriptor")
            mutation_labels.add((kind, descriptor["label"]))
            old, new, scope = descriptor["old"], descriptor["new"], descriptor["scope"]
            require(type(old) is str and old and type(new) is str and old != new and
                    regions[scope].count(old) == 1, "one unique full function-scoped source change")
            changed = hia.replace(regions[scope], regions[scope].replace(old, new, 1), 1)
            require(identity(changed.encode("ascii"), 0o644) == descriptor["mutated_source"] ==
                    plan["mutated_source"] and changed != hia,
                    "whole mutated original source identity without project calls")
            if kind == "semantic":
                require(bitremap_static_shape(changed.encode("ascii")) == summary,
                        "all semantic descriptors remain valid complete typed CFGs")
                old_capture, new_capture = (bytes.fromhex(descriptor[key]) for key in ("old_hex", "new_hex"))
                require(old_capture.hex() == descriptor["old_hex"] and new_capture.hex() == descriptor["new_hex"],
                        "two canonical complete witness captures")
                words = []
                for name in ("raw_oldbit", "raw_bits"):
                    value = descriptor[name]
                    require(type(value) is str and re.fullmatch(r"0|[1-9][0-9]*", value) and
                            0 <= int(value) < (1 << 64), "complete original decimal-u64 carrier")
                    words.append(int(value))
                result, old_after, new_after, facts = bitremap_mathematics(
                    old_capture, new_capture, *words, 32 if descriptor["entry"] == export_names[0] else 64)
                require(str(result) == descriptor["expected_return_u64"] and
                        old_after == old_capture and new_after == new_capture,
                        "independent full original witness equation")
                exception = descriptor["expected_exception"]
                if exception is None:
                    predicted = descriptor["expected_mutated_return_u64"]
                    require(type(predicted) is str and re.fullmatch(r"0|[1-9][0-9]*", predicted) and
                            0 <= int(predicted) < (1 << 64) and int(predicted) != result and
                            descriptor["expected_counter_delta"] is None,
                            "32 differing static predictions; actual mutated execution still pending")
                else:
                    require(exception in ("checked shift range", "checked remainder divisor") and
                            descriptor["expected_mutated_return_u64"] is None and
                            descriptor["expected_counter_delta"] == {
                                "calls": 1, "returns": 0,
                                "instructions": 21 if exception == "checked shift range" else 624,
                                "blocks": 6 if exception == "checked shift range" else 126,
                                "loads": 0 if exception == "checked shift range" else 1, "stores": 0},
                            "two checked-shift and two checked-remainder static prefixes")
            else:
                rejected = False
                try:
                    bitremap_static_shape(changed.encode("ascii"))
                except (TypeError, ValueError):
                    rejected = True
                require(rejected, "private static grammar rejects every malformed-source witness")
            mutation_checks.append({"kind": kind, "label": descriptor["label"], "entry": descriptor["entry"],
                                    "scope": descriptor["scope"], "mutated_source": plan["mutated_source"],
                                    "project_builder_called": False, "project_parser_or_vm_executed": False})
    require(selection["planned_observation_counts"] == {
                "corpus": 4554, "goldens": 1024, "properties": 1396, "mutants": 36,
                "parser-refusals": 32, "python-observer-pin-refusals": 441} and
            selection["planned_corpus_per_export"] == {entry: 2277 for entry in export_names} and
            selection["planned_counter_subset"] == {"parses": 69, "calls": 7014, "returns": 7006, "stores": 0} and
            selection["planned_refusal_counts"] == {
                "raw-carrier": 24, "readonly-carrier": 20, "fuel-admission": 8, "trace-admission": 6,
                "argument-count": 10, "entry-admission": 3, "actual-fuel-exception": 4,
                "strict-observer": 150, "pin-refusal": 216} and
            selection["planned_admitted_nonreturns"] == {
                "instruction_fuel": 2, "block_fuel": 2, "checked_shift_mutants": 2,
                "checked_remainder_mutants": 2, "total": 8,
                "instructions": 1294, "blocks": 268, "loads": 2, "stores": 0, "internal_calls": 84},
            "complete six-list and interrupted-counter plan; no execution credit")
    staged_after = inventory(root)
    review_after = {str(path): stable(path)[1] for path in review_paths}
    require(staged_after == staged_before == expected and review_after == review_before,
            "all complete original review and staged source bytes/modes unchanged")
    new_modules = sorted(set(sys.modules) - original_modules)
    require(not any(str(getattr(sys.modules[name], "__file__", "") or "").startswith(str(root))
                    for name in new_modules), "zero project imports")
    inputs = {"schema": "heptakernel.linux-bitmap-bitremap-v1-source-inputs.v1",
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
        "schema": "heptakernel.linux-bitmap-bitremap-v1-source-preparation.v1", "status": "PREPARED",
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
        "canonical_internal_calls": {row["entry"]: sorted(set(target for calls in row["call_sites"].values() for target in calls)) for row in shapes},
        "canonical_call_depths": {entry: 4 for entry in export_names},
        "component_block_limit": {"parent": 40, "candidate": 40, "actual_per_function": [row["blocks"] for row in shapes]},
        "unchanged_internal_parameter_limits": {"typed": 16, "physical": 16},
        "unchanged_execution_limits": {"instructions": 65536, "blocks": 8192, "frames": 4},
        "compiler_parameter_bound_static_source_git": "c4c6ca0c9db815cc862d824915489c51cb4e3570",
        "complete_derivation_edits": derivation_edits, "complete_original_parents": parent_rows,
        "whole_function_comparison": helper_comparison, "whole_vm_engine_suffix_equal": False,
        "vm_change_boundary": selection["vm_change_boundary"],
        "actual_proof_schemas": [{"role": row["role"], "keys": row["proof_keys"], "edit_keys": row["edit_keys"]}
                                  for row in selection["lineages"]],
        "literal_rows": len(literal_rows), "literal_entries": fact_entries,
        "literal_admission_refusals": literal_refusals, "literal_admitted": literal_admitted,
        "literal_admitted_identity_errno": literal_identity_errno, "independent_literal_results": literal_results,
        "literal_alignment_offsets_planned_only": list(range(8)),
        "semantic_mutants": 36, "numeric_mutants": 32, "planned_checked_shift_refusals": 2,
        "planned_checked_remainder_refusals": 2,
        "parser_mutants": 32, "mutation_descriptors": mutation_checks,
        "planned_observation_counts": selection["planned_observation_counts"],
        "planned_counter_subset_not_execution": selection["planned_counter_subset"],
        "planned_refusal_counts": selection["planned_refusal_counts"],
        "planned_admitted_nonreturns_not_execution": selection["planned_admitted_nonreturns"],
        "metadata_bytes_expected_only": 672, "static_maxima_not_actual_counters": abi["exact_static_cost"]["independent_metric_upper_bounds"],
        "loaded_new_standard_library_modules": new_modules,
        "execution": {"project_imports": 0, "project_calls": 0, "source_tests": 0, "compiler": 0,
                      "decoder": 0, "gate": 0, "native_load": 0, "native_calls": 0, "guest": 0},
        "source20": "Prepared only; execution requires the separately reviewed exact request.",
        "qualification_limit": "Bounded two-root readonly bitremap leaf only; private static parsing and independent literal arithmetic do not execute project code or qualify native, guest, adoption, C pointer ABI or the complete bitmap subsystem."}
    report_id = dump(output / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(expected), "ast_modules": len(closure),
                      "source_tests": 0, "machine": 0, "inputs_sha256": inputs_id["sha256"],
                      "report": str(output / "report.json"), "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

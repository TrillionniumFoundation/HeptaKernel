#!/usr/bin/env python3
"""Prepare the fixed bitmap-cut adapter with stdlib I/O and AST only."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

FIELDS = ("bytes", "sha256", "git_blob", "mode")

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw, mode):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}

def stable(path):
    before = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "canonical regular file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    keys = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in keys), "changed file: " + str(path))
    return raw, identity(raw, stat.S_IMODE(before.st_mode))

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode), "symlink")
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode), "special file")
        result[path.relative_to(root).as_posix()] = stable(path)[1]
    return result

def write(path, raw, mode=0o644):
    require(not path.exists() and not path.is_symlink(), "fresh file")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    require(stable(path)[1] == identity(raw, mode), "full file readback")
    return identity(raw, mode)

def emit(path, value):
    return write(path, (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())

def literal(tree, name):
    nodes = [n.value for n in tree.body if isinstance(n, ast.Assign) and
             len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    require(len(nodes) == 1, "unique literal " + name)
    value = nodes[0]
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "tuple":
        require(len(value.args) == 1 and not value.keywords, "tuple literal wrapper")
        value = value.args[0]
    if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and
            isinstance(value.func.value, ast.Name) and value.func.value.id == "json" and
            value.func.attr == "loads"):
        require(len(value.args) == 1 and not value.keywords, "json literal wrapper")
        return json.loads(ast.literal_eval(value.args[0]))
    return ast.literal_eval(value)

def apply_inverse(parent, current, proof):
    parent_pin = proof["parent_identity"]
    current_pin = proof.get("current_identity", proof.get("candidate_identity"))
    for text, pin in ((parent, parent_pin), (current, current_pin)):
        measured = identity(text.encode(), 0o644)
        require(pin is not None and measured["bytes"] == pin["bytes"] and
                measured["sha256"] == pin["sha256"] and
                measured["git_blob"] == pin["git_blob"], "whole proof identity")
    forward = parent
    positions = []
    for edit in proof["edits"]:
        position, old, new = edit["position"], edit["old"], edit["new"]
        require(type(position) is int and type(edit["count"]) is int and
                edit["count"] == 1 and 0 <= position <= len(forward) and
                forward[position:position + len(old)] == old, "exact sequential span")
        if old:
            require(forward.count(old) == 1 and forward.index(old) == position,
                    "unique sequential old span")
        positions.append(position)
        forward = forward[:position] + new + forward[position + len(old):]
    require(forward == current, "whole forward")
    restored = current
    for edit in reversed(proof["edits"]):
        position, old, new = edit["position"], edit["old"], edit["new"]
        require(restored[position:position + len(new)] == new, "exact inverse span")
        restored = restored[:position] + old + restored[position + len(new):]
    require(restored == parent, "whole inverse")
    return positions

def no_machine(event, args):
    if (event.startswith(("subprocess.", "ctypes.", "socket.", "os.exec", "os.spawn")) or
            event in ("os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp", "pty.spawn")):
        raise PermissionError("pure preparation refuses " + event)

def core_inverse(parent, current, proof, kind):
    """Check each pinned core proof's exact record schema and whole inverse."""
    require(type(kind) is str and kind in ("adapter", "controls", "private"),
            "explicit core proof kind")
    parent_pin = proof["parent_identity"]
    current_pin = proof.get("current_identity", proof.get("candidate_identity"))
    require(type(parent_pin) is dict and type(current_pin) is dict and
            set(parent_pin) == set(current_pin) == {"bytes", "sha256", "git_blob_sha"},
            "exact core proof identity schema")
    normalized = {"parent_identity": {"bytes": parent_pin["bytes"],
                    "sha256": parent_pin["sha256"], "git_blob": parent_pin["git_blob_sha"]},
                  "current_identity": {"bytes": current_pin["bytes"],
                    "sha256": current_pin["sha256"], "git_blob": current_pin["git_blob_sha"]},
                  "edits": []}
    expected_fields = {"label", "position", "old", "new"}
    if kind == "adapter":
        expected_fields.add("count")
    require(type(proof["edits"]) is list and proof["edits"], "complete core edit list")
    state = parent
    for edit in proof["edits"]:
        require(type(edit) is dict and set(edit) == expected_fields and
                type(edit["label"]) is str and type(edit["old"]) is str and
                type(edit["new"]) is str, "exact role-specific core edit schema")
        position, old, new = edit["position"], edit["old"], edit["new"]
        require(type(position) is int and 0 <= position <= len(state)
                and state[position:position + len(old)] == old, "exact sequential core span")
        require(old and state.count(old) == 1 and state.index(old) == position,
                "complete unique sequential core occurrence")
        if kind == "adapter":
            require(type(edit["count"]) is int and edit["count"] == 1
                    and state.count(old) == edit["count"], "exact adapter occurrence count")
            normalized["edits"].append(dict(edit))
        else:
            normalized["edits"].append({**edit, "count": 1})
        state = state[:position] + new + state[position + len(old):]
    require(state == current, "complete core post-edit bytes")
    return apply_inverse(parent, current, normalized)


def external_source_bundle(payload, base, expected_original):
    """Read three exact original byte slices, with full identities and no reserialization."""
    specs = (
        {"offset":0,"bytes":900000,"sha256":"e4b26423531571cb60a0ea597ce5cc3fa4080e74abc7442c4fd1978e20ff9685","git_blob":"00e7710fb7855baf253ffd8bbe92169131b958f8","mode":384},
        {"offset":900000,"bytes":900000,"sha256":"b294b9b9809a02ad6fd274f623f2d283199f76317a496259d21def98318191af","git_blob":"986a399c09439ddc103c2b7649a8430ac2d25f5d","mode":384},
        {"offset":1800000,"bytes":575793,"sha256":"3a5b9d3dba461f91714509bec1fddbae8b084410bf2d22ddc90ac33f1972dce3","git_blob":"35c79ccfc37d40c22ee93a7d62664519d4565f7b","mode":384},
    )
    whole = {"bytes":2375793,"sha256":"c4cb95790e037381d42e5636c1a869f0a20c250eb168c23367f791c1726428d6","git_blob":"237d86b3cf0221f539bc0eefae4fcc77ce2b3421","mode":420}
    source = payload["external_source_bundle"]
    require(type(source) is dict and set(source) == {"parts", "whole_identity"}
            and source["whole_identity"] == whole and type(source["parts"]) is list
            and len(source["parts"]) == 3, "complete fixed three-part original bundle")
    chunks, before = [], {}
    for index, (row, spec) in enumerate(zip(source["parts"], specs)):
        filename = (base.name + "-source-bundle-r1.part-" + str(index).zfill(3)
                    + "-" + spec["git_blob"] + ".original")
        path = base.parent / filename
        require(type(row) is dict and set(row) == {"path", "offset", *FIELDS}
                and row == {"path": str(path), **spec}
                and path.is_absolute() and path.resolve(strict=True) == path
                and path.parent == base.parent and path.lstat().st_size == spec["bytes"],
                "exact content-addressed external path, offset and bounded size")
        raw, actual = stable(path)
        require(actual == {key: spec[key] for key in FIELDS}, "complete external part bytes/mode")
        chunks.append(raw)
        before[str(path)] = actual
    raw = b"".join(chunks)
    require(identity(raw, 0o644) == whole, "complete original bundle identity after byte concatenation")
    bundle = json.loads(raw)
    require(type(bundle) is dict and set(bundle) == {
                "schema", "status", "files", "source_parent_bundle_git",
                "source_parent_published_commit", "original_source_qualification",
                "project_or_machine_executions"}
            and bundle["schema"] == "heptakernel.bitmap-cut-native-adapter-complete-source-bundle.v1"
            and bundle["status"] == "FROZEN_UNEXECUTED_ADAPTER_CANDIDATE"
            and bundle["source_parent_bundle_git"] == "77e5711f0b6ccdccde668fef710ef5ee64e465a6"
            and bundle["source_parent_published_commit"] == "26e0f960be34571c513b5a7ff60deaa295ddf4e3"
            and bundle["original_source_qualification"] == {
                "checkpoint": 203, "files": 47, "tests": 20,
                "root_result": "36f8894a702f8deb25a75a974331f2470ef5a89d",
                "root_final": "7de9514c2a5d6f3c641f5a2b4a6904761a3ecdc4"}
            and type(bundle["project_or_machine_executions"]) is int
            and bundle["project_or_machine_executions"] == 0
            and type(bundle["files"]) is list and len(bundle["files"]) == 58,
            "exact original complete58 source bundle and actual source47 qualification")
    all_rows, new_rows = {}, []
    for row in bundle["files"]:
        require(type(row) is dict and set(row) == {"path", *FIELDS, "actual_git", "text"}
                and type(row["text"]) is str and row["actual_git"] == row["git_blob"],
                "complete actual immutable source row")
        relative = Path(row["path"])
        require(not relative.is_absolute() and relative.as_posix() == row["path"]
                and relative.parts and all(part not in ("", ".", "..") for part in relative.parts)
                and row["path"] not in all_rows, "unique normalized source path")
        measured = identity(row["text"].encode(), row["mode"])
        require(measured == {key: row[key] for key in FIELDS}, "whole58 literal bytes and exact Git")
        all_rows[row["path"]] = measured
        if row["path"] in expected_original:
            require(measured == expected_original[row["path"]], "complete unchanged original47 row")
        else:
            new_rows.append({"path": row["path"], **measured, "text": row["text"]})
    require(set(expected_original) <= set(all_rows) and len(expected_original) == 47
            and len(new_rows) == 11 and len(all_rows) == 58, "original47 plus exact11 new paths")
    return raw, before, all_rows, new_rows


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and not sys.flags.optimize, "isolated source preparation")
    sys.addaudithook(no_machine)
    stdin = sys.stdin.buffer.read((1 << 20) + 1)
    require(0 < len(stdin) <= 1 << 20, "bounded exact preparation stdin")
    payload = json.loads(stdin)
    base, original = Path(payload["base"]), Path(payload["original_root"])
    require(base.is_absolute() and base.resolve() == base and not base.exists()
            and base.name == "linux-bitmap-cut-native-adapter-source-r1", "fresh canonical fixed base")
    require(original.is_absolute() and original.resolve(strict=True) == original, "canonical original root")
    require(base not in original.parents and original not in base.parents, "disjoint original and candidate")
    expected_original = {row["path"]: {k: row[k] for k in FIELDS} for row in payload["original_files"]}
    require(len(expected_original) == len(payload["original_files"]) == 47, "exact47 unique original rows")
    require("new_files" not in payload, "new files come only from the exact original external bundle")
    bundle_raw, external_before, bundle_rows, new_files = external_source_bundle(payload, base, expected_original)
    payload["new_files"] = new_files
    before = inventory(original)
    require(before == expected_original, "complete original source tree")
    replacements = {row["path"]: row for row in payload["new_files"] if row["path"] in before}
    require(not replacements, "all47 core files are unchanged; no replacement is admitted")
    for relative, row in replacements.items():
        require(row["expected_old"] == before[relative], "complete replacement preimage")
    require(len({row["path"] for row in payload["new_files"]}) == len(payload["new_files"]) == 11,
            "exact11 new candidate paths; no original source replacements")
    require(len({row["path"] for row in payload["review_files"]}) == len(payload["review_files"]) == 10,
            "exact10 unique review rows")
    for row in payload["new_files"] + payload["review_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and relative.as_posix() == row["path"] and
                relative.parts and all(part not in ("", ".", "..") for part in relative.parts),
                "normalized relative payload path")
        require(identity(row["text"].encode(), row["mode"]) ==
                {key: row[key] for key in FIELDS}, "full payload bytes SHA Git and mode")
    base.mkdir(mode=0o700)
    root, review, out = base / "HeptaKernel", base / "review", base / "preparation-r1"
    root.mkdir(); review.mkdir(); out.mkdir()
    write(review / "preparation-input.json", stdin)
    write(review / "source-bundle.original.json", bundle_raw)
    write(review / "prepare.py", payload["driver"].encode())
    for relative, pin in before.items():
        raw, actual = stable(original / relative)
        require(actual == pin, "original changed")
        if relative not in replacements:
            write(root / relative, raw, pin["mode"])
    new_rows = []
    for row in payload["new_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts, "new relative path")
        raw = row["text"].encode()
        require(identity(raw, row["mode"]) == {key: row[key] for key in FIELDS},
                "new whole bytes SHA Git and mode")
        pin = write(root / relative, raw, row["mode"])
        new_rows.append({"path": row["path"], **pin})
    review_rows = []
    for row in payload["review_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts, "review relative path")
        raw = row["text"].encode()
        require(identity(raw, row["mode"]) == {key: row[key] for key in FIELDS},
                "review whole bytes SHA Git and mode")
        pin = write(review / relative, raw, row["mode"])
        review_rows.append({"path": row["path"], **pin})
    staged = inventory(root)
    require(len(staged) == 58 and staged == bundle_rows
            and set(staged) == set(before) | {row["path"] for row in new_rows}, "exact58 staged tree")
    require(all(staged[p] == pin for p, pin in before.items()),
            "all47 original bytes and modes retained")
    require(not replacements, "zero fresh-target replacements")
    trees = {p: ast.parse(stable(root / p)[0], filename=str(root / p))
             for p in staged if p.endswith(".py")}
    for row in review_rows:
        if row["path"].endswith((".py", ".py.txt")):
            ast.parse(stable(review / row["path"])[0], filename=str(review / row["path"]))
    lookup = {Path(p).stem: p for p in trees}
    require(len(lookup) == len(trees), "unique source module names")
    edges, stdlib = {}, set()
    for p, tree in trees.items():
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom):
                require(node.level == 0, "explicit import")
                names = [node.module]
            else:
                continue
            for name in names:
                if name in lookup:
                    found.add(lookup[name])
                else:
                    require(name is not None and name.split(".")[0] in sys.stdlib_module_names, "stdlib import only")
                    stdlib.add(name)
        edges[p] = sorted(found)
    test_path = "tests/test_linux_bitmap_cut_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_bitmap_cut_native_cases",
            "linux_bitmap_cut_native_cases", "linux_bitmap_cut_v1_cases",
            "linux_bitmap_cut_v1_reference"}, "exact four functional modules")
    require(len(trees) == 7, "exact seven source ASTs; only four functional modules")
    cls = [node for node in trees[test_path].body
           if isinstance(node, ast.ClassDef) and node.name == "AdapterControls"]
    require(len(cls) == 1, "one control class")
    methods = [node.name for node in cls[0].body
               if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    require(len(methods) == len(set(methods)) == 16, "sixteen distinct adapter data/ABI controls")
    frozen = literal(trees[test_path], "FROZEN_INPUTS")
    fixture = "tests/fixtures/linux_bitmap_cut_native_adapter/"
    require(literal(trees[test_path], "FIXTURES") == fixture
            and literal(trees[test_path], "DOC") == "docs/native-linux-bitmap-cut-native-adapter.md",
            "exact existing fixture and documentation paths")
    require(type(frozen) is list and len(frozen) == 55
            and len({row["path"] for row in frozen}) == 55, "exact55 complete frozen input rows")
    frozen_map = {row["path"]: {key: row[key] for key in FIELDS} for row in frozen}
    require(set(before) <= set(frozen_map) and all(staged[path] == pin
            for path, pin in frozen_map.items()), "complete original47 plus eight nonself input identities")
    declared_nodes = [node for node in trees[test_path].body
                      if isinstance(node, ast.Assign) and len(node.targets) == 1
                      and isinstance(node.targets[0], ast.Name)
                      and node.targets[0].id == "ALL_INPUT_PATHS"]
    expected_declaration = ast.parse('ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + ["tests/linux_bitmap_cut_native_cases.py", "tests/test_linux_bitmap_cut_native_cases.py", FIXTURES + "controls-whole-inverse.json"]))').body[0]
    require(len(declared_nodes) == 1 and ast.dump(declared_nodes[0], include_attributes=False) ==
            ast.dump(expected_declaration, include_attributes=False),
            "exact unevaluated complete58 input construction")
    declared = sorted(list(frozen_map) + ["tests/linux_bitmap_cut_native_cases.py", test_path,
                                         fixture + "controls-whole-inverse.json"])
    require(len(declared) == len(set(declared)) == 58 and set(declared) == set(staged),
            "exact58 source-control declaration")
    functional = set(declared)
    author_path = "tools/author_linux_bitmap_cut_v1.py"
    adapter_path = "tests/linux_bitmap_cut_native_cases.py"
    pins = literal(trees[author_path], "PINS")
    adapter_pins = literal(trees[adapter_path], "AUTHOR_DATA_PINS")
    require(len(pins) == len({row["path"] for row in pins}) == 36 and adapter_pins == pins,
            "complete identical36 author/adapter data pins in original order")
    for row in pins:
        require(staged[row["path"]] == {key: row[key] for key in FIELDS}, "complete author pin")
    source_path = "src/linux_bitmap_cut_v1.hepta"
    abi_path = "compatibility/native-linux-bitmap-cut-v1-abi.json"
    lock_path = "compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json"
    source_raw = stable(root / source_path)[0]
    abi_raw = stable(root / abi_path)[0]
    lock_raw = stable(root / lock_path)[0]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require(literal(trees[author_path], "PUBLIC_SOURCE").encode() == source_raw
            and literal(trees[author_path], "ABI_BYTES").encode() == abi_raw
            and literal(trees[author_path], "LINUX_LOCK_BYTES").encode() == lock_raw,
            "all three complete original author literals bind actual staged bytes")
    require(set(lock) == {"commit", "definitions", "exact_source_notes", "files",
                          "repository", "schema", "scope", "selected_functions"}
            and lock["commit"] == abi["linux_reference"]["commit"] ==
            "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
            and lock["repository"] == "gregkh/linux", "complete fixed original Linux lock schema")
    require(abi["linux_reference"]["lock"] == lock_path, "exact Linux discovery lock")
    require(type(lock["files"]) is list and len(lock["files"]) == 23,
            "twenty-three explicit Linux source-lock rows")
    author_by_path = {row["path"]: row for row in pins}
    linux_paths = []
    for row in lock["files"]:
        require(type(row) is dict and set(row) == {"local_path", "upstream_path", *FIELDS}
                and type(row["local_path"]) is str and type(row["upstream_path"]) is str
                and row["local_path"] == "tests/linux_reference/bitmap_cut_locked/" + row["upstream_path"],
                "exact local/upstream paths; repository and commit are top-level lock fields")
        require({key: row[key] for key in FIELDS} ==
                {key: author_by_path[row["local_path"]][key] for key in FIELDS},
                "full Linux row equals original author pin")
        linux_paths.append(row["local_path"])
    require(len(set(linux_paths)) == 23, "unique23 locked Linux paths")
    require(type(lock["definitions"]) is list and len(lock["definitions"]) == 12,
            "twelve complete original Linux definition spans")
    upstream_to_local = {row["upstream_path"]: row["local_path"] for row in lock["files"]}
    for definition in lock["definitions"]:
        require(type(definition) is dict and
                set(definition) == {"text", "upstream_path", "first_line", *FIELDS}
                and type(definition["text"]) is str and type(definition["first_line"]) is int
                and definition["first_line"] > 0 and definition["upstream_path"] in upstream_to_local,
                "exact complete definition schema and fixed source")
        require(identity(definition["text"].encode(), definition["mode"]) ==
                {key: definition[key] for key in FIELDS}, "complete definition bytes")
        full_text = stable(root / upstream_to_local[definition["upstream_path"]])[0].decode()
        first = definition["first_line"] - 1
        suffix = "".join(full_text.splitlines(keepends=True)[first:])
        require(suffix.startswith(definition["text"]),
                "complete definition at exact original upstream first line; retain original final-LF choice")

    require({key: identity(source_raw, 0o644)[key] for key in ("bytes", "sha256", "git_blob")} ==
            abi["source_identity"], "complete immutable source/ABI identity")
    names = ["native_linux_bitmap_cut32_v1", "native_linux_bitmap_cut64_v1"]
    require(abi["schema"] == "heptakernel.native-linux-bitmap-cut-v1-abi.v1"
            and abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["imports"] == []
            and abi["import_count"] == 0, "original Disjoint/no-import contract")
    require([row["name"] for row in abi["exports"]] == names and abi["export_count"] == 2
            and abi["expected_metadata_bytes"] == 32 + 320 * 2 == 672
            and abi["metadata_contract"] == 1
            and abi["output"]["dynamic_bytes"] is True and abi["output"]["in_place"] is True
            and abi["output"]["roots"] == 1 and abi["output"]["success_status"] == 0
            and abi["output"]["failure_return_u64"] == {"invalid": str((1 << 64) - 22)},
            "two original six-word records and single complete mutable-arena output")
    for index, row in enumerate(abi["exports"]):
        require(row["parameter_codes"] == [7, 1, 1, 1, 1] and row["result"] == "u64"
                and row["result_code"] == row["metadata_contract"] == 1
                and row["scalar_register_words"] == 6 and row["effect_mask"] == 14
                and row["unsigned_long_bits"] == (32 if index == 0 else 64)
                and row["unsigned_int_bits"] == 32 and row["output_argument_index"] == 0
                and row["operation"] == "bitmap_cut"
                and row["parameters"] == ["arena:mutbuf", "packed_offsets:u64",
                                         "raw_first:u64", "raw_cut:u64", "raw_nbits:u64"]
                and row["normalization"] == (
                    "first, cut and nbits each retain the complete raw-u64 carrier and use its "
                    "unsigned-int low32 value; offsets are two distinct packed unsigned-32 byte offsets."),
                "single mutable allocation preserves packed offsets and three complete raw carriers")
    require(abi["failure_preserves_entire_output_root"] is True
            and abi["offset_contract"]["encoding"] ==
                "packed_offsets = source_byte_offset | (destination_byte_offset << 32)"
            and abi["offset_contract"]["decoding"] ==
                {"source": "packed_offsets & 0xffffffff", "destination": "packed_offsets >> 32"}
            and abi["offset_contract"]["total_physical_words"] == 6
            and abi["preconditions"][1] ==
                "Both bitmap regions refer to this same captured allocation, so actual partial/complete aliasing is represented without violating the compiler's mutable-view disjointness contract."
            and len(abi["admission_order"]) == 9
            and abi["output"]["zero_nbits"] ==
                "No prefix copy or shift; still performs the original conditional source keep and unconditional destination first-word read/merge/write.",
            "original overlap, zero-count extra-word access, and complete-arena preservation contract")
    bounds = abi["source_interpreter_bounds"]
    require(abi["source_counts"] == {"functions": 2, "blocks": 74, "instructions": 456}
            and bounds["instruction_fuel"] == 65536 and bounds["block_fuel"] == 8192
            and bounds["blocks_per_function"] == 40
            and bounds["typed_parameters_per_block"] == bounds["physical_parameters_per_block"] == 16
            and bounds["actual_max_typed_parameters"] == 11
            and bounds["actual_max_physical_parameters"] == 12
            and abi["exact_cost"]["maxima"] ==
                {"instructions": 64503, "blocks": 5509, "loads": 8208, "stores": 8200}
            and len(source_raw) <= bounds["max_source_bytes"] == 65536
            and len(source_raw.splitlines()) <= bounds["max_source_lines"] == 1024,
            "original component parser cap40/actual37; fixed compiler16 and VM65536/8192 limits")
    hia_text = source_raw.decode()
    block_parameters, edge_arguments, edge_words, function_blocks = [], [], [], []
    for function_text in re.split(r"(?=^fn )", hia_text, flags=re.M)[1:]:
        value_types = dict(re.findall(r"\b([A-Za-z_][A-Za-z_0-9]*):(readbuf|mutbuf|u64|u8|usize|bool)\b",
                                     function_text))
        block_count = 0
        for match in re.finditer(r"^block [^(]+\(([^)]*)\)$", function_text, re.M):
            parameters = match.group(1).split(",") if match.group(1) else []
            block_count += 1
            block_parameters.append((len(parameters),
                sum(2 if parameter.rsplit(":", 1)[1] in ("readbuf", "mutbuf") else 1
                    for parameter in parameters)))
        function_blocks.append(block_count)
        for line in function_text.splitlines():
            if not line.lstrip().startswith(("branch ", "jump ")):
                continue
            for arguments in re.findall(r"\b\w+\(([^()]*)\)", line):
                values = arguments.split(",") if arguments else []
                require(all(value in value_types for value in values), "every edge argument has an exact declared type")
                edge_arguments.append(arguments)
                edge_words.append(sum(2 if value_types[value] in ("readbuf", "mutbuf") else 1
                                      for value in values))
    require(function_blocks == [37, 37] and len(block_parameters) == 74 and len(edge_arguments) == 124
            and max(count for count, _ in block_parameters) == 11
            and max(words for _, words in block_parameters) == 12
            and max(len(arguments.split(",")) if arguments else 0
                    for arguments in edge_arguments) == 11
            and max(edge_words) == 12
            and all(count <= 16 and words <= 16 for count, words in block_parameters)
            and all(words <= 16 for words in edge_words),
            "complete block/jump typed and physical boundary; no compiler execution")
    require(literal(trees[adapter_path], "PLANNED_ALIGNMENTS") == (0, 1, 2, 3, 4, 5, 6, 7),
            "eight planned byte offsets; no machine execution in preparation")
    adapter_parent = stable(root / (fixture + "linux_bitmap_range_native_cases.py.txt"))[0].decode()
    adapter_text = stable(root / adapter_path)[0].decode()
    adapter_proof = json.loads(stable(root / (fixture + "adapter-whole-inverse.json"))[0])
    adapter_positions = core_inverse(adapter_parent, adapter_text, adapter_proof, "adapter")
    native_parent_path = fixture + "linux_time64_native.shared27.py.txt"
    native_parent = stable(root / native_parent_path)[0].decode()
    native_candidate = stable(root / (fixture + "linux_time64_native.private.py.txt"))[0].decode()
    native_proof = json.loads(stable(root / (fixture + "private-runner-proposal.json"))[0])
    native_positions = core_inverse(native_parent, native_candidate, native_proof, "private")
    require(identity(native_parent.encode(), 0o644)["git_blob"] ==
            "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
            and identity(native_candidate.encode(), 0o644)["git_blob"] ==
            "68c9fd969757a58eb657c40eae95c78b3522846b",
            "complete frozen shared27 parent and independent private candidate")
    static_raw = stable(root / (fixture + "linux_time64_native_static.py.txt"))[0]
    require(identity(static_raw, 0o644)["git_blob"] == "8ee2dcae191015a71a8301a4559e853da09a16a6",
            "whole unchanged ordinary static helper")
    controls_parent = stable(root / (fixture + "test_linux_bitmap_range_native_cases.py.txt"))[0].decode()
    controls_current = stable(root / test_path)[0].decode()
    controls_identity = identity(controls_current.encode(), 0o644)
    require(controls_identity["git_blob"] == "d75e5df7723da393fcb647588a8a2c34a38ac919",
            "complete reviewed adapter controls")
    controls_proof = json.loads(stable(root / (fixture + "controls-whole-inverse.json"))[0])
    controls_positions = core_inverse(controls_parent, controls_current, controls_proof, "controls")
    auditor_parent = stable(review / "adapter16-auditor.parent.py.txt")[0].decode()
    auditor = stable(review / "adapter-source-audit.py")[0].decode()
    auditor_proof = json.loads(stable(review / "auditor-whole-inverse.json")[0])
    auditor_positions = apply_inverse(auditor_parent, auditor, auditor_proof)
    def functions(text):
        lines = text.splitlines(keepends=True)
        result = {}
        for node in ast.parse(text).body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                result[node.name] = "".join(lines[start - 1:node.end_lineno])
        return result
    adapter_functions = functions(adapter_text)
    require(all(adapter_functions[name] == functions(adapter_parent)[name]
                for name in ("_checked_pin",)),
            "complete original checked-pin helper; five-carrier ownership is covered by the full adapter inverse")
    old_controls_helpers, controls_helpers = functions(controls_parent), functions(controls_current)
    unchanged_control_helpers = ("git_blob", "identity", "read_frozen", "assignment", "literal",
                                 "json_literal", "functions", "apply_edits", "typed_value", "guard",
                                 "pure_subset", "changed_at")
    require(all(old_controls_helpers[name] == controls_helpers[name]
                for name in unchanged_control_helpers), "twelve entire control helpers unchanged")
    unchanged_observation_helpers = ()
    adapted_observation_helpers = ("row", "synthetic_observation", "check_synthetic",
                                   "native_observation", "native_mutations", "synthetic_mutations")
    require(all(name in old_controls_helpers and name in controls_helpers
                and old_controls_helpers[name] != controls_helpers[name]
                for name in adapted_observation_helpers),
            "six complete single-arena/five-carrier observation adaptations covered by whole inverse")
    control_methods = []
    for text in (controls_parent, controls_current):
        lines = text.splitlines(keepends=True)
        classes = [node for node in ast.parse(text).body
                   if isinstance(node, ast.ClassDef) and node.name == "AdapterControls"]
        require(len(classes) == 1, "one complete parent/current control class")
        control_methods.append({node.name: "".join(lines[node.lineno - 1:node.end_lineno])
                                for node in classes[0].body if isinstance(node, ast.FunctionDef)})
    parent_method_names = [name for name in control_methods[0] if name.startswith("test_")]
    current_method_names = [name for name in control_methods[1] if name.startswith("test_")]
    require(len(parent_method_names) == len(current_method_names) == 16
            and current_method_names == methods, "complete ordered sixteen parent/current methods")
    adapted_method_pairs = []
    for index, (parent_name, current_name) in enumerate(zip(parent_method_names, current_method_names)):
        prefix = "test_" + str(index + 1).zfill(2) + "_"
        require(parent_name.startswith(prefix) and current_name.startswith(prefix),
                "explicit method-to-method derivation")
        same = control_methods[0][parent_name] == control_methods[1][current_name]
        expected_same = ()
        require(same == (index + 1 in expected_same),
                "sixteen explicit Cut adaptations, no parent method silently dropped")
        adapted_method_pairs.append({"parent": parent_name, "current": current_name,
                                     "whole_body_equal": same})
    recording_parent = stable(review / "original-recording-result.parent.py.txt")[0].decode()
    require(identity(recording_parent.encode(), 0o644)["git_blob"] ==
            "ff78223cfc394ff437ec32f152da45faf41e51cf", "whole qualified GCD RecordingResult donor")
    recording_classes = []
    for text in (recording_parent, auditor):
        lines = text.splitlines(keepends=True)
        classes = [node for node in ast.parse(text).body
                   if isinstance(node, ast.ClassDef) and node.name == "RecordingResult"]
        require(len(classes) == 1, "one complete original RecordingResult")
        recording_classes.append("".join(lines[classes[0].lineno - 1:classes[0].end_lineno]))
    require(recording_classes[0] == recording_classes[1], "complete original RecordingResult copied unchanged")
    native_functions_before, native_functions_after = functions(native_parent), functions(native_candidate)
    require(set(native_functions_before) == set(native_functions_after),
            "all existing native function names retained")
    native_changed = [name for name in native_functions_before
                      if native_functions_before[name] != native_functions_after[name]]
    require(native_changed == ["source_paths", "campaign_alignments"]
            and len(native_functions_before) == 38,
            "only source_paths/campaign_alignments change;36 entire function bodies retained")
    require(native_functions_after["validate_observation"] == native_functions_before["validate_observation"],
            "complete published strict observer retained unchanged")
    native_guards = []
    for text in (native_parent, native_candidate):
        lines = text.splitlines(keepends=True)
        nodes = [node for node in ast.parse(text).body
                 if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
        require(len(nodes) == 1, "one complete ordinary GuardedRoot")
        native_guards.append("".join(lines[nodes[0].lineno - 1:nodes[0].end_lineno]))
    require(native_guards[0] == native_guards[1], "complete unchanged GuardedRoot")
    control_tree = trees[test_path]
    literal_path = "tests/fixtures/linux_bitmap_cut_v1/literal-goldens.py.txt"
    literal_raw, literal_identity = stable(root / literal_path)
    literal_tree = ast.parse(literal_raw, filename=str(root / literal_path))
    literal_rows = literal(literal_tree, "GOLDENS")
    require(type(literal_rows) is tuple and len(literal_rows) == 128,
            "exact128 original complete-arena GOLDENS rows")
    literal_entry_counts = {name: 0 for name in names}
    literal_refusals = {name: 0 for name in names}
    literal_refusal_kinds = {}
    for ordinal, row in enumerate(literal_rows):
        require(type(row) is tuple and len(row) == 8, "eight-field original golden tuple")
        entry, initial_hex, packed, first, cut, nbits, status, expected_hex = row
        require(all(type(value) is str for value in (entry, initial_hex, expected_hex))
                and entry in literal_entry_counts, "exact entry and complete arena hex carriers")
        require(all(type(value) is int and 0 <= value < (1 << 64)
                    for value in (packed, first, cut, nbits, status))
                and status in (0, (1 << 64) - 22),
                "five exact raw-u64 carriers/status; no JSON bool or floating numeric substitution")
        initial, final = bytes.fromhex(initial_hex), bytes.fromhex(expected_hex)
        require(initial.hex() == initial_hex and final.hex() == expected_hex
                and len(initial) == len(final), "two canonical complete same-sized arena states")
        width = 32 if entry == names[0] else 64
        unit = width // 8
        source_offset, destination_offset = packed & ((1 << 32) - 1), packed >> 32
        normalized_first, normalized_cut, normalized_count = (
            first & ((1 << 32) - 1), cut & ((1 << 32) - 1), nbits & ((1 << 32) - 1))
        extent = ((normalized_count + width - 1) // width) * unit
        first_byte, remainder = (normalized_first // width) * unit, normalized_first % width
        gates = ((len(initial) <= 8192, "arena-cap"),
                 (normalized_count <= 32768, "nbits-cap"),
                 (source_offset <= len(initial), "source-offset"),
                 (destination_offset <= len(initial), "destination-offset"),
                 (extent <= len(initial) - source_offset, "source-prefix"),
                 (extent <= len(initial) - destination_offset, "destination-prefix"),
                 (first_byte + unit <= len(initial) - destination_offset, "destination-first-word"),
                 (remainder == 0 or first_byte + unit <= len(initial) - source_offset,
                  "source-keep-word"))
        refused = next((reason for admitted, reason in gates if not admitted), None)
        require((status == (1 << 64) - 22) == (refused is not None),
                "original exact cap/offset/full-prefix/extra-word refusal priority")
        if refused is not None:
            require(expected_hex == initial_hex, "complete original no-write refusal")
            literal_refusals[entry] += 1
            literal_refusal_kinds[refused] = literal_refusal_kinds.get(refused, 0) + 1
        else:
            require(extent <= 4096 and normalized_count <= 32768,
                    "successful original prefix bound; zero retains extra first-word access")
        literal_entry_counts[entry] += 1
    require(list(literal_entry_counts.values()) == [64, 64]
            and list(literal_refusals.values()) == [7, 7]
            and sum(literal_refusals.values()) == 14
            and literal_refusal_kinds == {"destination-first-word": 8, "source-keep-word": 2,
                                          "source-offset": 2, "nbits-cap": 2},
            "all128 original rows,114 successes and14 complete refusal dictionaries")
    golden_methods = [node for node in cls[0].body if isinstance(node, ast.FunctionDef)
                      and node.name == "test_05_all128_original_eight_field_complete_arena_literals"]
    require(len(golden_methods) == 1, "one complete golden control")
    literal_calls = [node for node in ast.walk(golden_methods[0])
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                     and node.func.id == "literal"]
    require(len(literal_calls) == 1 and len(literal_calls[0].args) == 2 and not literal_calls[0].keywords
            and isinstance(literal_calls[0].args[0], ast.Name) and literal_calls[0].args[0].id == "source"
            and isinstance(literal_calls[0].args[1], ast.Constant)
            and literal_calls[0].args[1].value == "GOLDENS",
            "actual golden control requests the exact original eight-field GOLDENS declaration")
    initializers = [node for node in cls[0].body
                    if isinstance(node, ast.FunctionDef) and node.name == "setUpClass"]
    require(len(initializers) == 1, "one complete control initializer")
    pure_calls = [node for node in ast.walk(initializers[0])
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id == "pure_subset"]
    require(len(pure_calls) == 2 and all(len(node.args) == 3 and not node.keywords for node in pure_calls),
            "two complete explicit pure-function subsets")
    pure_sets = [ast.literal_eval(node.args[1]) for node in pure_calls]
    pure_native_names = ("guard", "encoded_arguments", "validate_observation", "validate_cases",
                         "campaign_alignments", "expected_records")
    pure_static_names = ("expected_records", "composition")
    require(pure_sets.count(set(pure_native_names)) == 1 and pure_sets.count(set(pure_static_names)) == 1,
            "exact6 pure native and2 static function names")
    require(all(name in native_functions_before for name in pure_native_names)
            and all(native_functions_before[name] == native_functions_after[name]
                    for name in pure_native_names if name != "campaign_alignments"),
            "five whole validator functions unchanged; offset addition covered by full inverse")
    audit_classes = []
    for text in (auditor_parent, auditor):
        lines = text.splitlines(keepends=True)
        nodes = [node for node in ast.parse(text).body if isinstance(node, ast.ClassDef) and node.name == "Audit"]
        require(len(nodes) == 1, "one complete audit boundary")
        audit_classes.append("".join(lines[nodes[0].lineno - 1:nodes[0].end_lineno]))
    require(audit_classes[0] == audit_classes[1], "complete unchanged Audit class")
    auditor_old_functions, auditor_functions = functions(auditor_parent), functions(auditor)
    audit_helper_names = ("require", "identity", "stable", "inside", "inventory", "write_json")
    require(all(auditor_old_functions[name] == auditor_functions[name] for name in audit_helper_names),
            "six complete unchanged auditor I/O helpers")
    preparer_parent = stable(review / "adapter-preparer.parent.py.txt")[0].decode()
    preparer_current = stable(review / "prepare.py")[0].decode()
    preparer_proof = json.loads(stable(review / "preparer-whole-inverse.json")[0])
    preparer_positions = apply_inverse(preparer_parent, preparer_current, preparer_proof)
    preparer_old_functions, preparer_functions = functions(preparer_parent), functions(preparer_current)
    preparer_helper_names = ("require", "identity", "stable", "inventory", "write", "emit",
                             "literal", "apply_inverse", "no_machine")
    require(all(preparer_old_functions[name] == preparer_functions[name] for name in preparer_helper_names)
            and preparer_old_functions["core_inverse"] == preparer_functions["core_inverse"],
            "nine complete unchanged preparer helpers and repaired role-specific proof consumer")
    require(len(adapter_positions) == 8 and len(native_positions) == 4
            and len(controls_positions) == 3 and len(auditor_positions) == 2,
            "exact complete core/auditor derivation counts")
    qualification_raw, qualification_id = stable(review / "source20-public-qualification.json")
    require(qualification_id["git_blob"] == "36f8894a702f8deb25a75a974331f2470ef5a89d",
            "exact actual203 source47 root result; not an original operational report")
    qualification = json.loads(qualification_raw)
    actual_source = qualification["actual_source"]
    require(qualification["schema"] == "heptakernel.bitmap-cut-source47-root-publication-result.v1"
            and qualification["status"] == "SOURCE_QUALIFIED_NATIVE_PENDING"
            and qualification["checkpoint"] == 203
            and actual_source["tests"] == 20 and actual_source["failures"] == actual_source["errors"] == 0
            and actual_source["exit_code"] == 0
            and actual_source["job"] == "1a2abc86eae-d253-2398c"
            and actual_source["root_review"] == "3fd72770e5a565f20fea9b2395c32ce182f73022"
            and qualification["source"]["verified_files"] == 47
            and qualification["source"]["bytes"] == sum(pin["bytes"] for pin in before.values())
            and qualification["source"]["new_paths"] == 46
            and qualification["source"]["retained_paths"] == 1
            and qualification["new_native_compilations"] == qualification["new_native_calls"] ==
                qualification["new_guest_boots"] == 0
            and qualification["actual_preparation"]["exit_code"] == 0,
            "actual published SOURCE47 result, unchanged complete original bytes, no native credit")
    require(actual_source["VM_counters"] == {
                "blocks": 430350, "calls": 6418, "instructions": 3782646,
                "internal_calls": 0, "loads": 397104, "parses": 63,
                "returns": 6412, "stores": 432772}
            and actual_source["controlled_nonreturns"] == 6
            and actual_source["maximum_ordinary_path"] ==
                {"blocks": 5509, "instructions": 64503, "loads": 8208, "stores": 8200}
            and actual_source["instruction_fuel"] == 65536 and actual_source["block_fuel"] == 8192
            and actual_source["functional_checks"] == 125 and actual_source["process_checks"] == 26,
            "actual SOURCE20 counters and four fuel/two shift nonreturns; no rerun")
    root_review_raw, root_review_id = stable(review / "source20-root-final-review.json")
    require(root_review_id["git_blob"] == "7de9514c2a5d6f3c641f5a2b4a6904761a3ecdc4",
            "exact actual203 source20 root final")
    root_review = json.loads(root_review_raw)
    require(root_review["schema"] == "heptakernel.bitmap-cut-source47-root-final.v1"
            and root_review["status"] == "SOURCE20_PASS" and root_review["checkpoint"] == 203
            and root_review["tests"] == actual_source["tests"] == 20
            and root_review["source_files"] == 47 and root_review["new_source_paths"] == 46
            and {key: root_review["root_result"][key] for key in FIELDS} == qualification_id
            and root_review["default_runtime_integrated"] is False
            and root_review["full_linux_acceptance"] is False,
            "actual original source final without inheriting adapter or native qualification")
    source_map_raw, source_map_id = stable(review / "source47-qualified-map.json")
    require(source_map_id["git_blob"] == "962f88da5b19fdb9c8bd92fe5d6bf22c2f704572",
            "exact derived qualified47 source map")
    source_map = json.loads(source_map_raw)
    require(source_map["schema"] == "heptakernel.bitmap-cut-source20-qualified47-map.v1"
            and source_map["status"] == "DERIVED_PUBLIC_SOURCE_BINDING_NOT_ORIGINAL_REPORT"
            and source_map["source_qualification"] == "SOURCE20_PASS"
            and source_map["source_files_unchanged"] is True and source_map["native_qualified"] is False
            and source_map["source_count"] == len(source_map["files"]) == 47
            and source_map["root_review_git"] == root_review_id["git_blob"]
            and source_map["source_summary_git"] == qualification_id["git_blob"]
            and source_map["root_original_review_git"] == actual_source["root_review"]
            and source_map["source_collector_final_git"] == "ee385782e6fdfde643659c1d3a5eaabdc0407fa1"
            and source_map["published_commit"] == payload["source_context_commit"] ==
                "26e0f960be34571c513b5a7ff60deaa295ddf4e3"
            and source_map["published_tree"] == "65d34cf1cabe0a1b4691c3fea44eb6e2d531dc65"
            and source_map["publication_rowmap_git"] == root_review["root_row_map"]["git_blob"] ==
                "37a17abed027b21c2c3edb26b8b397755c524747"
            and {row["path"]: {key: row[key] for key in FIELDS} for row in source_map["files"]} == before
            and source_map["original_inputs_identity"] == payload["source20_original_inputs_identity"] == {
                "bytes": 12421, "sha256": "65f0e3fc69fc7baa2e1f64733ab2674612d2db47ff6baf8c5fddf50a0cf5a569",
                "git_blob": "c1a594a71b6fb121d702bdf4f12d772fb67b1b71", "mode": 0o644}
            and source_map["original_report_identity"] == {
                "bytes": 54835, "sha256": "48ae8db0e032233c030a7de32685f691e88b149b792f71d84eb75d150272bbc7",
                "git_blob": "5c22b766d67fd4dee062a244c6f8b55193547cf6", "mode": 0o644}
            and source_map["complete_original_binding_four_identities_equal"] is True,
            "all47 original source bytes and exact actual publication/original measured identities")
    require(source_map["actual_source"] == {
                "job": "1a2abc86eae-d253-2398c",
                "digest": "ec98d4fce9c96629d1023de02d645025bc3bcd030b02dccca300ef782a750a5b",
                "nonce": "2ecff4b02bed77feb5db21640c90488d", "exit_code": 0,
                "tests": 20, "failures": 0, "errors": 0, "project_modules": 5, "source_files": 47,
                "vm_counters": actual_source["VM_counters"],
                "observations": {"corpus": 4544, "goldens": 1024, "mutants": 30,
                                 "parser-refusals": 32, "properties": 816,
                                 "python-observer-pin-refusals": 286},
                "controlled_nonreturns": 6},
            "complete original process and six stream row counts preserved as measured data")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    require(stdlib_files == payload["expected_stdlib_files"], "complete pinned cleanup stdlib identities")
    selection = {
        "schema": "heptakernel.bitmap-cut-adapter-source-selection.v1",
        "source_basis_commit": payload["source_context_commit"],
        "repository_context_at_review": payload["repository_context_at_review"],
        "adapter_core_packet": payload["adapter_core_packet"],
        "fixed_private_native_parent": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
        "base": str(base), "root": str(root),
        "source_context_commit": payload["source_context_commit"],
        "source_core_packet": payload["source_core_packet"],
        "source20_original_inputs_identity": payload["source20_original_inputs_identity"],
        "source20_public_qualification_git": qualification_id["git_blob"],
        "source20_qualification_is_public_record": True,
        "source20_root_final_review_git": root_review_id["git_blob"],
        "source47_qualified_map_identity": source_map_id,
        "original_source_root": str(original),
        "external_source_bundle_identity": identity(bundle_raw, 0o644),
        "files": [{"path": path, **pin} for path, pin in sorted(staged.items())],
        "functional_source_paths": sorted(functional),
        "expected_project_modules": modules, "test_methods": methods,
        "stdlib_files": stdlib_files,
        "new_project_imports": sorted(modules),
        "source20_reruns": 0, "new_machine_executions": 0,
        "shared_registration": "Independent adapter only; no shared source proposal is installed, imported or executed."
    }
    selection_id = emit(review / "selection.json", selection)
    require(selection_id == payload["expected_selection_identity"], "exact independently predicted selection")
    inputs_id = emit(out / "inputs.json", {
        "schema": "heptakernel.bitmap-cut-native-adapter-inputs.v1",
        "root": str(root), "files": staged})
    expected_inputs_raw, expected_inputs_id = stable(review / "independent-expected-inputs.json")
    require(inputs_id == expected_inputs_id == payload["expected_inputs_identity"]
            and stable(out / "inputs.json")[0] == expected_inputs_raw,
            "complete independent58 manifest bytes and identities")
    auditor_id = stable(review / "adapter-source-audit.py")[1]
    source_output = base / "source-controls-r1"
    request = {
        "host": "desktop", "executable": "/usr/bin/python3",
        "args": ["-I", "-S", "-B", str(review / "adapter-source-audit.py"),
                 "--selection", str(review / "selection.json"),
                 "--selection-sha256", selection_id["sha256"],
                 "--driver-sha256", auditor_id["sha256"],
                 "--inputs", str(out / "inputs.json"),
                 "--inputs-sha256", inputs_id["sha256"],
                 "--output", str(source_output)],
        "cwd": str(base), "stdin": "",
        "env": {"LC_ALL": "C.UTF-8", "TZ": "UTC",
                "TMPDIR": str(source_output / "temporary")},
        "timeout_seconds": 1200, "memory_max_bytes": 1073741824, "nice": 10,
        "idempotency_key": "hepta-bitmap-cut-native-adapter-16-source-controls-r1-20261223"
    }
    require(request == payload["expected_source_request"], "exact independently reviewed future request")
    request_id = emit(review / "exact-source-request.NOT-EXECUTED.json", request)
    after_original = inventory(original)
    after_candidate = inventory(root)
    external_after = {path: stable(Path(path))[1] for path in external_before}
    require(before == after_original == expected_original, "original source tree unchanged")
    require(staged == after_candidate, "new candidate unchanged")
    require(external_after == external_before
            and stable(review / "source-bundle.original.json")[0] == bundle_raw,
            "three original external byte slices and complete staged bundle unchanged")
    require(not any(getattr(module, "__file__", None) and
                    str(getattr(module, "__file__")).startswith(str(root))
                    for module in sys.modules.values()), "no project modules imported")
    report = {
        "schema": "heptakernel.bitmap-cut-native-adapter-preparation.v1",
        "source_basis_commit": payload["source_context_commit"],
        "repository_context_at_review": payload["repository_context_at_review"],
        "adapter_core_packet": payload["adapter_core_packet"],
        "fixed_private_native_parent": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
        "status": "PREPARED", "base": str(base), "root": str(root),
        "original_root": str(original), "original_before": before,
        "original_after": after_original, "original_source_file_count": len(before),
        "source_inputs_before": staged, "source_inputs_after": after_candidate,
        "physical_source_count": len(staged), "python_ast_count": len(trees),
        "functional_source_paths": sorted(functional), "functional_source_count": len(functional),
        "functional_ast_modules": modules, "functional_ast_count": len(modules),
        "ast_import_edges": edges, "stdlib_import_names": sorted(stdlib),
        "new_files": new_rows, "review_files": review_rows,
        "external_parts_before": external_before, "external_parts_after": external_after,
        "complete_external_bundle_identity": identity(bundle_raw, 0o644),
        "source_payload_bytes": sum(pin["bytes"] for pin in staged.values()),
        "source20_public_qualification": qualification_id,
        "source20_original_inputs_identity": payload["source20_original_inputs_identity"],
        "source20_qualification_is_public_record": True,
        "source20_root_final_review": root_review_id,
        "source47_qualified_map_identity": source_map_id,
        "source20_original_tree_unchanged": True, "source20_reruns": 0,
        "fresh_candidate_replacements": sorted(replacements),
        "test_methods": methods, "source_controls": 16,
        "static_compiler_parameter_shape": {"blocks": len(block_parameters), "edges": len(edge_arguments),
                                             "max_logical": 11, "max_flattened_words": 12,
                                              "max_jump_flattened_words": max(edge_words),
                                             "limit": 16, "compiler_execution": 0},
        "fixed_literal_admission": {"path": literal_path, **literal_identity,
                                    "declaration": "GOLDENS", "rows": len(literal_rows),
                                    "fields_per_row": 8, "entry_counts": literal_entry_counts,
                                    "refusals": sum(literal_refusals.values()),
                                    "refusals_per_export": literal_refusals,
                                    "refusal_kinds": literal_refusal_kinds,
                                    "helper_lookup_ast_equal": True, "project_calls": 0},
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_private_proposal_inverse_positions": native_positions,
        "complete_controls_inverse_positions": controls_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "complete_preparer_inverse_positions": preparer_positions,
        "independent_controls": controls_identity,
        "independent_controls_parentage": "Complete qualified Range adapter controls restored by3 whole spans; all16 Cut methods have explicit one-arena adaptations and12 original helpers remain whole. Original Cut SOURCE20 and typed interpreter remain data only.",
        "original_control_helper_names": sorted(old_controls_helpers),
        "new_control_helper_names": sorted(controls_helpers),
        "complete_control_helpers_unchanged": sorted(name for name in
            set(old_controls_helpers) & set(controls_helpers)
            if old_controls_helpers[name] == controls_helpers[name]),
        "parent_bitmap_range_source_or_adapter_suite_executions": 0,
        "complete_generic_control_methods_unchanged": [row["current"] for row in adapted_method_pairs
            if row["whole_body_equal"]],
        "explicit_adapted_control_methods": adapted_method_pairs,
        "complete_RecordingResult_unchanged": True,
        "RecordingResult_donor": identity(recording_parent.encode(), 0o644),
        "published_strict_observer_parent": {"path": native_parent_path, **staged[native_parent_path]},
        "new_candidate_path_count": 11, "retained_existing_donor_path_count": 0,
        "new_staged_insertion_count": len(new_rows),
        "complete_adapter_helpers_unchanged": ["_checked_pin"],
        "complete_native_functions_unchanged": sorted(set(native_functions_before) - set(native_changed)),
        "complete_GuardedRoot_unchanged": True,
        "pure_native_function_names": list(pure_native_names),
        "pure_static_function_names": list(pure_static_names),
        "complete_Audit_class_unchanged": True,
        "complete_auditor_helper_names": list(audit_helper_names),
        "complete_preparer_helper_names": list(preparer_helper_names),
        "complete_role_specific_core_inverse_unchanged": True,
        "complete_observation_helper_names_unchanged": list(unchanged_observation_helpers),
        "complete_observation_helper_names_adapted": list(adapted_observation_helpers),
        "complete_adapter_checked_pin_unchanged": True,
        "private_runner_installed_or_imported": False,
        "author_data_pins": pins, "linux_data_pin_count": len(linux_paths),
        "stdlib_files": stdlib_files,
        "selection": selection_id, "input_manifest": inputs_id,
        "auditor": auditor_id, "exact_source_request": request_id,
        "exact_source_request_state": "UNEXECUTED_PENDING_ROOT_REVIEW",
        "planned_source_list_rows": {"OBSERVATIONS": 36352, "GOLDEN_OBSERVATIONS": 1024,
                                     "REFUSAL_OBSERVATIONS": 80, "DOMAIN_OBSERVATIONS": 336},
        "execution": {"project_imports": 0, "model_calls": 0, "source_tests": 0,
                      "compiler": 0, "decoder": 0, "gate": 0,
                      "subject_load": 0, "subject_call": 0, "guest": 0}
    }
    report_id = emit(out / "report.json", report)
    print(json.dumps({"status": "PREPARED", "sources": len(staged),
                      "functional_reads": len(functional), "functional_modules": len(modules),
                      "python_asts": len(trees), "new_tests": 16,
                      "project_execution": 0, "report": str(out / "report.json"),
                      "report_sha256": report_id["sha256"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

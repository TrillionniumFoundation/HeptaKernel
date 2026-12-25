#!/usr/bin/env python3
"""Prepare the fixed bitmap-replace adapter with stdlib I/O and AST only."""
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
    """Read four exact original byte slices, with full identities and no reserialization."""
    specs = (
        {"offset":0,"bytes":900000,"sha256":"a6dd1b8e4f1962ea787ba4029a3a272a8fd5db07c7631e2180805f0c657d8149","git_blob":"c6309dd753b1da5cc34f090af918b32925471f18","mode":384},
        {"offset":900000,"bytes":900000,"sha256":"b83ddb2dc4ee48c99202feedb96bf6b90d0b7782b20be892656a429c2cc3a87e","git_blob":"e40d2a2fd486ed78a036819fcdaebc3e9d76b549","mode":384},
        {"offset":1800000,"bytes":900000,"sha256":"62d2795682d1904482a82420cca14a9f8fbb6cbd8a170007f0a7440862c86b92","git_blob":"624aa18851c35dafb901d49a0991e55e01672dcd","mode":384},
        {"offset":2700000,"bytes":319778,"sha256":"582b93ae4438c65660b80d212822b3c5dafd72cf1a1c122aa125309a1cab9d29","git_blob":"60efe445cfd1c644c1bd003878d1420e27d1d15b","mode":384},
    )
    whole = {"bytes":3019778,"sha256":"c34fd053a572df6f8a4e7ad038176ac6e2268e928a0589310d4fc71c1fbc1726","git_blob":"17f2f236c07f7924ad80db08e3af10ad1be403ea","mode":420}
    source = payload["external_source_bundle"]
    require(type(source) is dict and set(source) == {"parts", "whole_identity"}
            and source["whole_identity"] == whole and type(source["parts"]) is list
            and len(source["parts"]) == 4, "complete fixed four-part original bundle")
    chunks, before = [], {}
    for index, (row, spec) in enumerate(zip(source["parts"], specs)):
        filename = ("linux-bitmap-replace-native-adapter-source-r1-source-bundle-r1.part-" + str(index).zfill(3)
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
    expected_metadata = json.loads(r'''{"schema":"heptakernel.bitmap-replace-native-adapter-complete-inputs.v1","status":"STATIC_UNEXECUTED_ADAPTER64","source_parent_bundle_git":"08c45d45fbf636e29f2190e28257c4e1f7a8fcd9","source_parent_manifest_git":"9d6d8baaf536593518ededdd0c23130fa1138f46","original_source_qualification":{"source53_collector_final_git":"1f8c3a32b1e27607ec8b98d78b92aea59fde0f37","source53_root_final_git":"1c1a4e347d4005a9b6b82a9ea302e043664c227b","source53_observed_tests":20,"source53_errors":0,"source53_failures":0,"root_source20_state":"ACTUAL_SOURCE20_PASS_ROOT_VERIFIED","publication_binding":"This static core asserts no publication commit. Any future runnable outer must bind the root's exact published source53 tuple.","new_adapter_source16":"UNEXECUTED","ordinary_native":"UNEXECUTED"},"project_or_machine_executions":0}''')
    require(type(bundle) is dict and set(bundle) == {"files", *expected_metadata}
            and {key: bundle[key] for key in expected_metadata} == expected_metadata
            and type(bundle["project_or_machine_executions"]) is int
            and bundle["project_or_machine_executions"] == 0
            and type(bundle["files"]) is list and len(bundle["files"]) == 64,
            "exact complete64 frozen bundle; actual published qualification checked separately")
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
        require(measured == {key: row[key] for key in FIELDS}, "whole64 literal bytes and exact Git")
        all_rows[row["path"]] = measured
        if row["path"] in expected_original:
            require(measured == expected_original[row["path"]], "complete unchanged original53 row")
        else:
            new_rows.append({"path": row["path"], **measured, "text": row["text"]})
    require(set(expected_original) <= set(all_rows) and len(expected_original) == 53
            and len(new_rows) == 11 and len(all_rows) == 64, "original53 plus exact11 new paths")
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
            and base.name == "linux-bitmap-replace-native-adapter-source-r2", "fresh canonical fixed base")
    require(original.is_absolute() and original.resolve(strict=True) == original, "canonical original root")
    require(base not in original.parents and original not in base.parents, "disjoint original and candidate")
    expected_original = {row["path"]: {k: row[k] for k in FIELDS} for row in payload["original_files"]}
    require(len(expected_original) == len(payload["original_files"]) == 53, "exact53 unique original rows")
    require("new_files" not in payload, "new files come only from the exact original external bundle")
    bundle_raw, external_before, bundle_rows, new_files = external_source_bundle(payload, base, expected_original)
    payload["new_files"] = new_files
    before = inventory(original)
    require(before == expected_original, "complete original source tree")
    replacements = {row["path"]: row for row in payload["new_files"] if row["path"] in before}
    require(not replacements, "all53 core files are unchanged; no replacement is admitted")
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
    require(len(staged) == 64 and staged == bundle_rows
            and set(staged) == set(before) | {row["path"] for row in new_rows}, "exact64 staged tree")
    require(all(staged[p] == pin for p, pin in before.items()),
            "all53 original bytes and modes retained")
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
    test_path = "tests/test_linux_bitmap_replace_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_bitmap_replace_native_cases",
            "linux_bitmap_replace_native_cases", "linux_bitmap_replace_v1_cases",
            "linux_bitmap_replace_v1_reference"}, "exact four functional modules")
    require(len(trees) == 7, "exact seven source ASTs; only four functional modules")
    cls = [node for node in trees[test_path].body
           if isinstance(node, ast.ClassDef) and node.name == "AdapterControls"]
    require(len(cls) == 1, "one control class")
    methods = [node.name for node in cls[0].body
               if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    require(len(methods) == len(set(methods)) == 16, "sixteen distinct adapter data/ABI controls")
    frozen = literal(trees[test_path], "FROZEN_INPUTS")
    fixture = "tests/fixtures/linux_bitmap_replace_native_adapter/"
    require(literal(trees[test_path], "FIXTURES") == fixture
            and literal(trees[test_path], "DOC") == "docs/native-linux-bitmap-replace-native-adapter.md",
            "exact existing fixture and documentation paths")
    require(type(frozen) is list and len(frozen) == 61
            and len({row["path"] for row in frozen}) == 61, "exact61 complete frozen input rows")
    frozen_map = {row["path"]: {key: row[key] for key in FIELDS} for row in frozen}
    require(set(before) <= set(frozen_map) and all(staged[path] == pin
            for path, pin in frozen_map.items()), "complete original53 plus eight nonself input identities")
    declared_nodes = [node for node in trees[test_path].body
                      if isinstance(node, ast.Assign) and len(node.targets) == 1
                      and isinstance(node.targets[0], ast.Name)
                      and node.targets[0].id == "ALL_INPUT_PATHS"]
    expected_declaration = ast.parse('ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + ["tests/linux_bitmap_replace_native_cases.py", "tests/test_linux_bitmap_replace_native_cases.py", FIXTURES + "controls-whole-inverse.json"]))').body[0]
    require(len(declared_nodes) == 1 and ast.dump(declared_nodes[0], include_attributes=False) ==
            ast.dump(expected_declaration, include_attributes=False),
            "exact unevaluated complete64 input construction")
    declared = sorted(list(frozen_map) + ["tests/linux_bitmap_replace_native_cases.py", test_path,
                                         fixture + "controls-whole-inverse.json"])
    require(len(declared) == len(set(declared)) == 64 and set(declared) == set(staged),
            "exact64 source-control declaration")
    functional = set(declared)
    author_path = "tools/author_linux_bitmap_replace_v1.py"
    adapter_path = "tests/linux_bitmap_replace_native_cases.py"
    pins = literal(trees[author_path], "PINS")
    adapter_pins = literal(trees[adapter_path], "AUTHOR_DATA_PINS")
    require(len(pins) == len({row["path"] for row in pins}) == 42 and adapter_pins == pins,
            "complete identical42 author/adapter data pins in original order")
    for row in pins:
        require(staged[row["path"]] == {key: row[key] for key in FIELDS}, "complete author pin")
    source_path = "src/linux_bitmap_replace_v1.hepta"
    abi_path = "compatibility/native-linux-bitmap-replace-v1-abi.json"
    lock_path = "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"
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
                and row["local_path"] == "tests/linux_reference/bitmap_replace_locked/" + row["upstream_path"],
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
    names = ["native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1"]
    require(abi["schema"] == "heptakernel.native-linux-bitmap-replace-v1-abi.v1"
            and abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["imports"] == []
            and abi["import_count"] == 0, "original Disjoint/no-import contract")
    require([row["name"] for row in abi["exports"]] == names and abi["export_count"] == 2
            and abi["expected_metadata_bytes"] == 32 + 320 * 2 == 672
            and abi["metadata_contract"] == 1
            and abi["output"]["dynamic_bytes"] is True and abi["output"]["in_place"] is True
            and abi["output"]["roots"] == 1 and abi["output"]["success_status"] == 0
            and abi["output"]["failure_return_u64"] == {"invalid": str((1 << 64) - 22)},
            "two original five-word records and one complete mutable-arena output")
    for index, row in enumerate(abi["exports"]):
        require(row["parameter_codes"] == [7, 1, 1, 1] and row["result"] == "u64"
                and row["result_code"] == row["metadata_contract"] == 1
                and row["scalar_register_words"] == 5 and row["effect_mask"] == 14
                and row["unsigned_long_bits"] == (32 if index == 0 else 64)
                and row["unsigned_int_bits"] == 32 and row["output_argument_index"] == 0
                and row["operation"] == "bitmap_replace"
                and row["parameters"] == ["arena:mutbuf", "packed_dst_old:u64",
                                         "packed_new_mask:u64", "raw_nbits:u64"]
                and row["normalization"] == (
                    "raw_nbits retains its raw-u64 word and uses low32. Both halves of each packed "
                    "offset word are distinct actual u32 offsets; no offset half is discarded."),
                "one mutable allocation; two complete packed words and complete raw count")
    require(abi["failure_preserves_entire_output_root"] is True
            and abi["input_domain"] == {"arena_bytes_max": 16384,
                "logical_prefix_bytes_max": 4096, "nbits_low32_max": 32768,
                "roots": 1, "full_capture": True}
            and abi["offset_contract"] == {
                "packed_dst_old": "destination_offset | (old_offset << 32)",
                "packed_new_mask": "new_offset | (mask_offset << 32)",
                "each_offset": "unsigned32 byte offset into the same arena",
                "endianness": "little",
                "alignment": "Explicit unaligned-safe numeric extension; not a 32-bit C ABI or arbitrary C pointer claim."}
            and len(abi["admission_order"]) == 7
            and abi["admission_order"][5] ==
                "Iterate ascending words. Read three complete current input words and compute every output byte before the first store of that word. Store the complete destination word; proceed to the next word using the resulting arena."
            and abi["admission_order"][6] ==
                "Preserve all bytes outside the complete destination prefix. Do not clear the last word's logical tail."
            and abi["output"]["zero_nbits"] ==
                "No accesses and unchanged arena after the arena cap; offset words ignored for access.",
            "four complete-prefix preflight, whole-word RHS, overlap feedback and unmasked padding")
    bounds = abi["source_interpreter_bounds"]
    require(abi["source_counts"] == {"functions": 2, "blocks": 47, "instructions": 279}
            and bounds["instruction_fuel"] == 65536 and bounds["block_fuel"] == 8192
            and bounds["blocks_per_function"] == 40
            and bounds["typed_parameters_per_block"] == bounds["physical_parameters_per_block"] == 16
            and bounds["actual_max_typed_parameters"] == 15
            and bounds["actual_max_physical_parameters"] == 16
            and abi["exact_cost"]["maximum_32"] ==
                {"instructions": 55353, "blocks": 5135, "loads": 12288, "stores": 4096}
            and abi["exact_cost"]["maximum_64"] ==
                {"instructions": 54841, "blocks": 5135, "loads": 12288, "stores": 4096}
            and len(source_raw) <= bounds["max_source_bytes"] == 65536
            and len(source_raw.splitlines()) <= bounds["max_source_lines"] == 1024,
            "original parser40/actual21,26; compiler16 and VM65536/8192 unchanged")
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
    require(function_blocks == [21, 26] and len(block_parameters) == 47 and len(edge_arguments) == 67
            and max(count for count, _ in block_parameters) == 15
            and max(words for _, words in block_parameters) == 16
            and max(len(arguments.split(",")) if arguments else 0
                    for arguments in edge_arguments) == 15
            and max(edge_words) == 16
            and all(count <= 16 and words <= 16 for count, words in block_parameters)
            and all(words <= 16 for words in edge_words),
            "complete block/jump typed and physical boundary; no compiler execution")
    require(literal(trees[adapter_path], "PLANNED_ALIGNMENTS") == (0, 1, 2, 3, 4, 5, 6, 7),
            "eight planned byte offsets; no machine execution in preparation")
    adapter_parent = stable(root / (fixture + "linux_bitmap_cut_native_cases.py.txt"))[0].decode()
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
            "e133b46a981f991e7be644e0f950374f3d6d2eb8",
            "complete frozen shared27 parent and independent private candidate")
    native_donor = native_parent
    for edit in native_proof["donor_shared_parent_edits"]:
        position, old, new = edit["position"], edit["old"], edit["new"]
        require(type(position) is int and native_donor[position:position + len(old)] == old,
                "exact complete Cut private donor reconstruction span")
        native_donor = native_donor[:position] + new + native_donor[position + len(old):]
    donor_positions = core_inverse(native_parent, native_donor, {
        "parent_identity": native_proof["parent_identity"],
        "candidate_identity": native_proof["donor_identity"],
        "edits": native_proof["donor_shared_parent_edits"]}, "private")
    direct_native_positions = core_inverse(native_donor, native_candidate, {
        "parent_identity": native_proof["donor_identity"],
        "candidate_identity": native_proof["candidate_identity"],
        "edits": native_proof["donor_to_candidate_edits"]}, "private")
    require(identity(native_donor.encode(), 0o644)["git_blob"] ==
            native_proof["donor_git"] == "68c9fd969757a58eb657c40eae95c78b3522846b"
            and len(donor_positions) == len(direct_native_positions) == 4,
            "complete actual Cut private parent and direct four-span inverse retained")
    static_raw = stable(root / (fixture + "linux_time64_native_static.py.txt"))[0]
    require(identity(static_raw, 0o644)["git_blob"] == "8ee2dcae191015a71a8301a4559e853da09a16a6",
            "whole unchanged ordinary static helper")
    controls_parent = stable(root / (fixture + "test_linux_bitmap_cut_native_cases.py.txt"))[0].decode()
    controls_current = stable(root / test_path)[0].decode()
    controls_identity = identity(controls_current.encode(), 0o644)
    require(controls_identity["git_blob"] == "3c4fc9d248893f8e11aa463ac0adee41f34dbf93",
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
            "complete original checked-pin helper; four-carrier ownership is covered by the full adapter inverse")
    old_controls_helpers, controls_helpers = functions(controls_parent), functions(controls_current)
    unchanged_control_helpers = ("git_blob", "identity", "read_frozen", "assignment", "literal",
                                 "json_literal", "functions", "apply_edits", "typed_value", "guard",
                                 "pure_subset", "changed_at")
    require(all(old_controls_helpers[name] == controls_helpers[name]
                for name in unchanged_control_helpers), "twelve entire control helpers unchanged")
    unchanged_observation_helpers = ("native_observation",)
    require(all(name in old_controls_helpers and name in controls_helpers
                and old_controls_helpers[name] == controls_helpers[name]
                for name in unchanged_observation_helpers),
            "complete native_observation helper unchanged")
    adapted_observation_helpers = ("row", "synthetic_observation", "check_synthetic",
                                   "native_mutations", "synthetic_mutations")
    require(all(name in old_controls_helpers and name in controls_helpers
                and old_controls_helpers[name] != controls_helpers[name]
                for name in adapted_observation_helpers),
            "five complete single-arena/four-carrier observation adaptations covered by whole inverse")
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
                "sixteen explicit Replace adaptations, no parent method silently dropped")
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
    literal_path = "tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt"
    literal_raw, literal_identity = stable(root / literal_path)
    literal_tree = ast.parse(literal_raw, filename=str(root / literal_path))
    literal_rows = literal(literal_tree, "GOLDENS")
    require(type(literal_rows) is tuple and len(literal_rows) == 128,
            "exact128 original complete-arena GOLDENS rows")
    literal_entry_counts = {name: 0 for name in names}
    literal_refusals = {name: 0 for name in names}
    literal_refusal_kinds, literal_keys = {}, set()
    for ordinal, row in enumerate(literal_rows):
        require(type(row) is tuple and len(row) == 9, "nine-field original golden tuple")
        entry, label, initial_hex, packed_dst_old, packed_new_mask, nbits, status, saved_extent, expected_hex = row
        require(all(type(value) is str for value in (entry, label, initial_hex, expected_hex))
                and entry in literal_entry_counts and (entry, label) not in literal_keys,
                "exact unique entry/label and complete arena hex carriers")
        literal_keys.add((entry, label))
        require(all(type(value) is int and 0 <= value < (1 << 64)
                    for value in (packed_dst_old, packed_new_mask, nbits, status))
                and status in (0, (1 << 64) - 22)
                and (saved_extent is None or type(saved_extent) is int and saved_extent >= 0),
                "three exact raw-u64 carriers/status and optional exact integer extent")
        initial, final = bytes.fromhex(initial_hex), bytes.fromhex(expected_hex)
        require(initial.hex() == initial_hex and final.hex() == expected_hex
                and len(initial) == len(final), "two canonical complete same-sized arena states")
        width = 32 if entry == names[0] else 64
        unit, count = width // 8, nbits & ((1 << 32) - 1)
        extent = ((count + width - 1) // width) * unit
        refused = "arena-cap" if len(initial) > 16384 else (
            "nbits-cap" if count > 32768 else None)
        if refused is None and count != 0:
            offsets = (packed_dst_old & ((1 << 32) - 1), packed_dst_old >> 32,
                       packed_new_mask & ((1 << 32) - 1), packed_new_mask >> 32)
            for region, offset in zip(("destination", "old", "new", "mask"), offsets):
                if offset > len(initial):
                    refused = region + "-offset"
                    break
                if extent > len(initial) - offset:
                    refused = region + "-prefix"
                    break
        require((status == (1 << 64) - 22) == (refused is not None),
                "exact arena-cap then zero then count/four-complete-prefix refusal priority")
        require(saved_extent == (None if refused is not None else extent),
                "original optional required extent, including zero and short-buffer refusals")
        if refused is not None:
            require(expected_hex == initial_hex, "complete original no-write refusal")
            literal_refusals[entry] += 1
            literal_refusal_kinds[refused] = literal_refusal_kinds.get(refused, 0) + 1
        else:
            require(extent <= 4096 and count <= 32768,
                    "successful original complete-prefix bound; zero ignores packed offsets")
        literal_entry_counts[entry] += 1
    require(list(literal_entry_counts.values()) == [64, 64]
            and list(literal_refusals.values()) == [10, 10]
            and sum(literal_refusals.values()) == 20
            and literal_refusal_kinds == {"arena-cap":2,"nbits-cap":2,"destination-offset":2,"destination-prefix":2,"old-offset":2,"old-prefix":2,"new-offset":2,"new-prefix":2,"mask-offset":2,"mask-prefix":2},
            "all128 original rows,108 successes and20 complete refusal dictionaries")
    golden_methods = [node for node in cls[0].body if isinstance(node, ast.FunctionDef)
                      and node.name == "test_05_all128_original_nine_field_complete_arena_literals"]
    require(len(golden_methods) == 1, "one complete golden control")
    literal_calls = [node for node in ast.walk(golden_methods[0])
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                     and node.func.id == "literal"]
    require(len(literal_calls) == 1 and len(literal_calls[0].args) == 2 and not literal_calls[0].keywords
            and isinstance(literal_calls[0].args[0], ast.Name) and literal_calls[0].args[0].id == "source"
            and isinstance(literal_calls[0].args[1], ast.Constant)
            and literal_calls[0].args[1].value == "GOLDENS",
            "actual golden control requests the exact original nine-field GOLDENS declaration")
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
    require(qualification_id["git_blob"] == "4c65642f14a8d546c73250930a0d9128df36057e",
            "exact derived actual208 source53 qualification; not an original operational report")
    qualification = json.loads(qualification_raw)
    expected_qualification = json.loads(r'''{"schema":"heptakernel.bitmap-replace53-actual-source-qualification.v1","status":"DERIVED_FROM_ACTUAL_ROOT_VERIFIED_SOURCE20_NOT_A_NEW_RUN","checkpoint":208,"published_commit":"7d0392e05921d1c53fea37fcb180caf390d5b144","published_tree":"4efe8c5895014003105042b4c82836f7648582ce","root_original_review_identity":{"bytes":38922,"sha256":"d2f6cc47c90f27abcf4e428d0a00d6c3f6e4bb630a46887f0a2b016f365d66dc","git_blob":"1c1a4e347d4005a9b6b82a9ea302e043664c227b","mode":420},"source_collector_final_git":"1f8c3a32b1e27607ec8b98d78b92aea59fde0f37","source_count":53,"source_bytes":2306294,"actual_process":{"complete_eof":true,"exit_code":0,"id":"1a2ac58ec1d-d253-24c3b","launch_nonce":"f19e676dedf67acbb18a2c4ed88db40b","request_digest":"f479e7d6fb8875cf5cfd8aa496331004686d327735fdb05443a0bfb2b071f87c","state":"succeeded","stderr_bytes":0,"stdout_bytes":334},"actual_source":{"tests":20,"failures":0,"errors":0,"project_modules":5,"VM_counters":{"blocks":404028,"calls":6104,"instructions":3765303,"internal_calls":0,"loads":770136,"parses":83,"returns":6098,"stores":256712},"observations":{"corpus":3328,"goldens":1024,"mutants":50,"parser-refusals":32,"properties":1698,"python-observer-pin-refusals":312},"controlled_nonreturns":[{"entry":"native_linux_bitmap_replace32_v1","kind":"checked-shift","label":"checked-offset-shift64"},{"entry":"native_linux_bitmap_replace64_v1","kind":"checked-shift","label":"checked-offset-shift64"},{"entry":"native_linux_bitmap_replace32_v1","kind":"instructions-fuel"},{"entry":"native_linux_bitmap_replace32_v1","kind":"blocks-fuel"},{"entry":"native_linux_bitmap_replace64_v1","kind":"instructions-fuel"},{"entry":"native_linux_bitmap_replace64_v1","kind":"blocks-fuel"}],"nonreturn_work_already_in_totals":{"blocks":14,"instructions":44,"loads":0,"stores":0},"actual_worst_path":{"blocks":5135,"instructions":55353,"loads":12288,"stores":4096},"functional_checks":131,"process_checks":25},"original_report_identity":{"bytes":64898,"git_blob":"59faf23119910088923b3525e5c37f5f0d2f9488","mode":420,"sha256":"f238ae9887a1b66b7a6af4068e53e2a3844864645c4aff2322e1c8f582569ff4"},"original_inputs_identity":{"bytes":14218,"git_blob":"c06db38dc3e3ba336d232f044c5fac4c44a7c08a","mode":420,"sha256":"75bbe0ef634d31de450cb365c747ec0232b50f8eb25b556ff6b1d25f8b96d954"},"no_source20_rerun":true,"new_adapter_source16":"UNEXECUTED","native_qualification":false,"full_linux_acceptance":false,"default_runtime_changed":false,"raw_full_archive_complete":false}''')
    require(qualification == expected_qualification,
            "complete actual source53 process, counters, original identities and main208 publication")
    actual_source = qualification["actual_source"]
    root_review_raw, root_review_id = stable(review / "source20-root-final-review.json")
    require(root_review_id["git_blob"] == "1c1a4e347d4005a9b6b82a9ea302e043664c227b",
            "exact original SOURCE20 root verification")
    root_review = json.loads(root_review_raw)
    require(root_review["schema"] == "heptakernel.bitmap-replace53-source-root-original-review.v1"
            and root_review["status"] == "ACTUAL_SOURCE20_PASS_ROOT_VERIFIED"
            and root_review["actual_tests"] == 20 and root_review["actual_source_files"] == 53
            and root_review["actual_project_modules"] == 5
            and root_review["original_job"] == qualification["actual_process"]
            and root_review["actual_VM_counters"] == actual_source["VM_counters"]
            and root_review["actual_observation_counts"] == actual_source["observations"]
            and root_review["actual_controlled_nonreturns"] == actual_source["controlled_nonreturns"]
            and root_review["nonreturn_work_already_in_totals"] == actual_source["nonreturn_work_already_in_totals"]
            and root_review["actual_worst_path"] == actual_source["actual_worst_path"]
            and len(root_review["functional_checks"]) == actual_source["functional_checks"] == 131
            and len(root_review["process_checks"]) == actual_source["process_checks"] == 25
            and all(row["pass"] is True for row in root_review["functional_checks"] + root_review["process_checks"])
            and root_review["source_bytes_modes_unchanged"] is True
            and root_review["producer_reruns"] == 0 and root_review["native_qualification"] is False
            and root_review["default_runtime_changed"] is False and root_review["full_linux_acceptance"] is False,
            "actual original source final; no inherited adapter or native qualification")
    actual_originals = {row["role"]: row["identity"] for row in root_review["original_file_rows"]}
    require(actual_originals["report"] == qualification["original_report_identity"]
            and actual_originals["inputs"] == qualification["original_inputs_identity"],
            "root final exact original report/inputs four identities")
    source_map_raw, source_map_id = stable(review / "source53-qualified-map.json")
    require(source_map_id["git_blob"] == "2f07a34e7ca4df7b8f2b6be0419a501d88a7411b",
            "exact derived qualified53 source map")
    source_map = json.loads(source_map_raw)
    require(source_map["schema"] == "heptakernel.bitmap-replace-source20-qualified53-map.v1"
            and source_map["status"] == "DERIVED_PUBLIC_SOURCE_BINDING_NOT_ORIGINAL_REPORT"
            and source_map["source_qualification"] == "SOURCE20_PASS"
            and source_map["source_files_unchanged"] is True and source_map["native_qualified"] is False
            and source_map["source_count"] == len(source_map["files"]) == 53
            and source_map["source_bytes"] == sum(pin["bytes"] for pin in before.values()) == 2306294
            and source_map["root_review_git"] == root_review_id["git_blob"]
            and source_map["source_summary_git"] == qualification_id["git_blob"]
            and source_map["source_collector_final_git"] == qualification["source_collector_final_git"]
            and source_map["published_commit"] == payload["source_context_commit"] ==
                qualification["published_commit"] == "7d0392e05921d1c53fea37fcb180caf390d5b144"
            and source_map["published_tree"] == qualification["published_tree"] ==
                "4efe8c5895014003105042b4c82836f7648582ce"
            and {row["path"]: {key: row[key] for key in FIELDS} for row in source_map["files"]} == before
            and source_map["original_inputs_identity"] == payload["source20_original_inputs_identity"] ==
                qualification["original_inputs_identity"]
            and source_map["original_report_identity"] == qualification["original_report_identity"]
            and source_map["actual_source"] == actual_source
            and source_map["actual_process"] == qualification["actual_process"]
            and source_map["complete_original_binding_four_identities_equal"] is True,
            "all53 complete original bytes, actual process and main208 qualification without rerun")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    require(stdlib_files == payload["expected_stdlib_files"], "complete pinned cleanup stdlib identities")
    selection = {
        "schema": "heptakernel.bitmap-replace-adapter-source-selection.v1",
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
        "source53_qualified_map_identity": source_map_id,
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
        "schema": "heptakernel.bitmap-replace-native-adapter-inputs.v1",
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
        "idempotency_key": "hepta-bitmap-replace-native-adapter-16-source-controls-r2-20261223"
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
            "four original external byte slices and complete staged bundle unchanged")
    require(not any(getattr(module, "__file__", None) and
                    str(getattr(module, "__file__")).startswith(str(root))
                    for module in sys.modules.values()), "no project modules imported")
    report = {
        "schema": "heptakernel.bitmap-replace-native-adapter-preparation.v1",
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
        "source53_qualified_map_identity": source_map_id,
        "source20_original_tree_unchanged": True, "source20_reruns": 0,
        "fresh_candidate_replacements": sorted(replacements),
        "test_methods": methods, "source_controls": 16,
        "static_compiler_parameter_shape": {"blocks": len(block_parameters), "edges": len(edge_arguments),
                                             "max_logical": 15, "max_flattened_words": 16,
                                              "max_jump_flattened_words": max(edge_words),
                                             "limit": 16, "compiler_execution": 0},
        "fixed_literal_admission": {"path": literal_path, **literal_identity,
                                    "declaration": "GOLDENS", "rows": len(literal_rows),
                                    "fields_per_row": 9, "entry_counts": literal_entry_counts,
                                    "refusals": sum(literal_refusals.values()),
                                    "refusals_per_export": literal_refusals,
                                    "refusal_kinds": literal_refusal_kinds,
                                    "helper_lookup_ast_equal": True, "project_calls": 0},
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_private_proposal_inverse_positions": native_positions,
        "complete_private_donor_inverse_positions": donor_positions,
        "complete_private_direct_inverse_positions": direct_native_positions,
        "complete_controls_inverse_positions": controls_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "complete_preparer_inverse_positions": preparer_positions,
        "independent_controls": controls_identity,
        "independent_controls_parentage": "Complete qualified Cut adapter controls restored by3 whole spans; all16 Replace methods have explicit one-arena adaptations and12 original helpers remain whole. Original Replace SOURCE20 and typed interpreter remain data only.",
        "original_control_helper_names": sorted(old_controls_helpers),
        "new_control_helper_names": sorted(controls_helpers),
        "complete_control_helpers_unchanged": sorted(name for name in
            set(old_controls_helpers) & set(controls_helpers)
            if old_controls_helpers[name] == controls_helpers[name]),
        "parent_bitmap_cut_source_or_adapter_suite_executions": 0,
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
        "planned_source_list_rows": {"OBSERVATIONS": 26624, "GOLDEN_OBSERVATIONS": 1024,
                                     "REFUSAL_OBSERVATIONS": 75, "DOMAIN_OBSERVATIONS": 312},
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

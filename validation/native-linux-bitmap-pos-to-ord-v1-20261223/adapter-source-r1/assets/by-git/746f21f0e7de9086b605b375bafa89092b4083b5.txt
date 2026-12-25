#!/usr/bin/env python3
"""Prepare the fixed bitmap-bulk adapter with stdlib I/O and AST only."""
import ast
import hashlib
import json
import os
from pathlib import Path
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

def core_inverse(parent, current, proof, *, nested):
    """Read the two exact frozen bulk proof schemas, retaining whole-file checks."""
    if nested:
        require(type(proof.get("parent")) is dict and
                type(proof.get("candidate")) is dict and
                "parent_identity" not in proof and "candidate_identity" not in proof,
                "exact nested parent/candidate core proof")
        parent_pin = proof["parent"]["identity"]
        current_pin = proof["candidate"]["identity"]
    else:
        require("parent" not in proof and "candidate" not in proof and
                "parent_identity" in proof and "candidate_identity" in proof,
                "exact direct private-runner core proof")
        parent_pin = proof["parent_identity"]
        current_pin = proof["candidate_identity"]
    require(type(parent_pin) is dict and type(current_pin) is dict and
            set(parent_pin) == set(current_pin) == set(FIELDS) and
            parent_pin["mode"] == current_pin["mode"] == 0o644,
            "exact four-field frozen core identities")
    normalized = {"parent_identity": parent_pin, "current_identity": current_pin, "edits": []}
    require(type(proof["edits"]) is list and proof["edits"], "complete core edit list")
    for edit in proof["edits"]:
        require(set(edit) == {"label", "position", "old", "new"} and
                type(edit["label"]) is str and type(edit["old"]) is str and
                type(edit["new"]) is str, "exact positioned core edit schema")
        normalized["edits"].append({**edit, "count": 1})
    return apply_inverse(parent, current, normalized)


def external_source_bundle(payload, base, expected_original):
    """Concatenate only two pinned original byte slices, then verify the whole."""
    specs = (
        {"offset": 0, "bytes": 900000, "sha256": "9b99872e1550db3f6649da89c6b496bc295fe49d65bdcaac87b82791ff8876dd",
         "git_blob": "4c52e1a959f05d696126953b0a091e83f6526e22", "mode": 0o600},
        {"offset": 900000, "bytes": 482183, "sha256": "c860a6bedbeaca49f99e476d2680dca09b564600166ae3b83f2376e3e8dac530",
         "git_blob": "7330a2e954427dfb92c22f1bcf0b698f724a2e13", "mode": 0o600},
    )
    whole = {"bytes": 1382183,
             "sha256": "5ca058597b85c23c58f7b7791d78600ab82494173eb754273cdd0a8f27dbd200",
             "git_blob": "f6f3517fb10f3a9e7529cc0db19ae96213887760", "mode": 0o644}
    source = payload["external_source_bundle"]
    require(type(source) is dict and set(source) == {"parts", "whole_identity"}
            and source["whole_identity"] == whole and type(source["parts"]) is list
            and len(source["parts"]) == 2, "complete fixed two-part original bundle")
    chunks, before = [], {}
    for index, (row, spec) in enumerate(zip(source["parts"], specs)):
        path = base.parent / (base.name + "-source-bundle-r3.part" + str(index) + ".original")
        require(type(row) is dict and set(row) == {"path", "offset", *FIELDS}
                and row == {"path": str(path), **spec}
                and path.is_absolute() and path.resolve(strict=True) == path
                and path.parent == base.parent and path.lstat().st_size == spec["bytes"],
                "exact fixed external part path, offset and bounded size")
        raw, actual = stable(path)
        require(actual == {key: spec[key] for key in FIELDS}, "complete external part bytes/mode")
        chunks.append(raw)
        before[str(path)] = actual
    raw = b"".join(chunks)
    require(identity(raw, 0o644) == whole, "complete original bundle identity after byte concatenation")
    bundle = json.loads(raw)
    require(type(bundle) is dict and set(bundle) == {"schema", "status", "source_qualification", "files"}
            and bundle["schema"] == "heptakernel.bitmap-bulk-native-adapter-complete-text-bundle.v1"
            and bundle["status"] == "UNEXECUTED_CANDIDATE"
            and bundle["source_qualification"] == {"actual_source_packet":"3f9e8c910c005f039c2a2452bad4d4824fd019ad","complete_original_bindings":"81c72d20849c9df99c3f2ba444b56f70a1280d9d","publication":"a03e8985452f817d838140bf0c161ebb03fd3dfb","qualifies_this_adapter":False,"root_actual_review":"aed3a500c35df27a073ea64c3c259a2a71c583dc","schema":"heptakernel.bitmap-bulk-original-source20-qualification.v1","source_controls":20,"source_inputs":39,"status":"ACTUAL_SOURCE20_PASS","tree":"cd32b7148a3f04ef0a5e77fc436afcfd84b9eebe"} and type(bundle["files"]) is list
            and len(bundle["files"]) == 50, "exact fixed full50 source bundle")
    all_rows, new_rows = {}, []
    for row in bundle["files"]:
        require(type(row) is dict and set(row) == {"path", *FIELDS, "actual_git_blob", "lineage", "content"}
                and type(row["content"]) is str and type(row["lineage"]) is str, "complete source bundle row")
        relative = Path(row["path"])
        require(not relative.is_absolute() and relative.as_posix() == row["path"]
                and relative.parts and all(part not in ("", ".", "..") for part in relative.parts)
                and row["path"] not in all_rows, "unique normalized source path")
        measured = identity(row["content"].encode(), row["mode"])
        require(measured == {key: row[key] for key in FIELDS}
                and row["actual_git_blob"] == measured["git_blob"], "whole50 literal bytes and original Git")
        all_rows[row["path"]] = measured
        if row["path"] in expected_original:
            require(measured == expected_original[row["path"]], "complete unchanged original39 row")
        else:
            new_rows.append({"path": row["path"], **measured, "text": row["content"]})
    require(set(expected_original) <= set(all_rows) and len(expected_original) == 39
            and len(new_rows) == 11 and len(all_rows) == 50, "original39 plus exact11 new paths")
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
            and base.name == "linux-bitmap-bulk-native-adapter-source-r3", "fresh canonical fixed base")
    require(original.is_absolute() and original.resolve(strict=True) == original, "canonical original root")
    require(base not in original.parents and original not in base.parents, "disjoint original and candidate")
    expected_original = {row["path"]: {k: row[k] for k in FIELDS} for row in payload["original_files"]}
    require(len(expected_original) == len(payload["original_files"]) == 39, "exact39 unique original rows")
    require("new_files" not in payload, "new files come only from the exact original external bundle")
    bundle_raw, external_before, bundle_rows, new_files = external_source_bundle(payload, base, expected_original)
    payload["new_files"] = new_files
    before = inventory(original)
    require(before == expected_original, "complete original source tree")
    original_inputs_raw = (json.dumps({"schema": "heptakernel.linux-bitmap-bulk-v1-source-inputs.v1",
        "root": str(original), "files": before}, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    require(identity(original_inputs_raw, 0o644) == payload["source20_original_inputs_identity"],
            "complete exact actual SOURCE20 original input-manifest identity")
    replacements = {row["path"]: row for row in payload["new_files"] if row["path"] in before}
    require(not replacements, "all39 core files are unchanged; no replacement is admitted")
    for relative, row in replacements.items():
        require(row["expected_old"] == before[relative], "complete replacement preimage")
    require(len({row["path"] for row in payload["new_files"]}) == len(payload["new_files"]) == 11,
            "exact11 new candidate paths; no original source replacements")
    require(len({row["path"] for row in payload["review_files"]}) == len(payload["review_files"]) == 8,
            "exact8 unique review rows")
    for row in payload["new_files"] + payload["review_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and relative.as_posix() == row["path"] and
                relative.parts and all(part not in ("", ".", "..") for part in relative.parts),
                "normalized relative payload path")
        require(identity(row["text"].encode(), row["mode"]) ==
                {key: row[key] for key in FIELDS}, "full payload bytes SHA Git and mode")
    base.mkdir(mode=0o700)
    root, review, out = base / "HeptaKernel", base / "review", base / "preparation-r3"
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
    require(len(staged) == 50 and staged == bundle_rows
            and set(staged) == set(before) | {row["path"] for row in new_rows}, "exact50 staged tree")
    require(all(staged[p] == pin for p, pin in before.items()),
            "all39 original bytes and modes retained")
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
    test_path = "tests/test_linux_bitmap_bulk_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_bitmap_bulk_native_cases",
            "linux_bitmap_bulk_native_cases", "linux_bitmap_bulk_v1_cases",
            "linux_bitmap_bulk_v1_reference"}, "exact four functional modules")
    require(len(trees) == 7, "exact seven source ASTs; only four functional modules")
    cls = [node for node in trees[test_path].body
           if isinstance(node, ast.ClassDef) and node.name == "AdapterControls"]
    require(len(cls) == 1, "one control class")
    methods = [node.name for node in cls[0].body
               if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    require(len(methods) == len(set(methods)) == 16, "sixteen distinct adapter data/ABI controls")
    frozen = literal(trees[test_path], "FROZEN_INPUTS")
    fixture = "tests/fixtures/linux_bitmap_bulk_native_adapter/"
    require(literal(trees[test_path], "FIXTURES") == fixture
            and literal(trees[test_path], "DOC") == "docs/native-linux-bitmap-bulk-native-adapter.md",
            "exact existing fixture and documentation paths")
    require(type(frozen) is list and len(frozen) == 47
            and len({row["path"] for row in frozen}) == 47, "exact47 complete frozen input rows")
    frozen_map = {row["path"]: {key: row[key] for key in FIELDS} for row in frozen}
    require(set(before) <= set(frozen_map) and all(staged[path] == pin
            for path, pin in frozen_map.items()), "complete original39 plus eight nonself input identities")
    declared_nodes = [node for node in trees[test_path].body
                      if isinstance(node, ast.Assign) and len(node.targets) == 1
                      and isinstance(node.targets[0], ast.Name)
                      and node.targets[0].id == "ALL_INPUT_PATHS"]
    expected_declaration = ast.parse('ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + ["tests/linux_bitmap_bulk_native_cases.py", "tests/test_linux_bitmap_bulk_native_cases.py", FIXTURES + "controls-whole-inverse.json"]))').body[0]
    require(len(declared_nodes) == 1 and ast.dump(declared_nodes[0], include_attributes=False) ==
            ast.dump(expected_declaration, include_attributes=False),
            "exact unevaluated complete50 input construction")
    declared = sorted(list(frozen_map) + ["tests/linux_bitmap_bulk_native_cases.py", test_path,
                                         fixture + "controls-whole-inverse.json"])
    require(len(declared) == len(set(declared)) == 50 and set(declared) == set(staged),
            "exact50 source-control declaration")
    functional = set(declared)
    author_path = "tools/author_linux_bitmap_bulk_v1.py"
    adapter_path = "tests/linux_bitmap_bulk_native_cases.py"
    pins = literal(trees[author_path], "PINS")
    adapter_pins = literal(trees[adapter_path], "AUTHOR_DATA_PINS")
    require(len(pins) == len({row["path"] for row in pins}) == 28 and adapter_pins == pins,
            "complete identical28 author/adapter data pins in original order")
    for row in pins:
        require(staged[row["path"]] == {key: row[key] for key in FIELDS}, "complete author pin")
    source_path = "src/linux_bitmap_bulk_v1.hepta"
    abi_path = "compatibility/native-linux-bitmap-bulk-v1-abi.json"
    lock_path = "compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json"
    source_raw = stable(root / source_path)[0]
    abi_raw = stable(root / abi_path)[0]
    lock_raw = stable(root / lock_path)[0]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require(literal(trees[author_path], "PUBLIC_SOURCE").encode() == source_raw
            and literal(trees[author_path], "ABI_BYTES").encode() == abi_raw
            and literal(trees[author_path], "LINUX_LOCK_BYTES").encode() == lock_raw,
            "all three complete original author literals bind actual staged bytes")
    require(type(lock) is dict and set(lock) == {"schema", "repository", "commit", "scope",
            "selected_functions", "exact_source_notes", "definitions", "files"}
            and lock["schema"] == "heptakernel.native-linux-bitmap-bulk-source-lock.v1"
            and lock["commit"] == abi["linux_reference"]["commit"] ==
                "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
            and lock["repository"] == "gregkh/linux", "fixed original flat Linux lock and repository")
    require(abi["linux_reference"]["lock"] == abi["linux_source_lock"] == lock_path,
            "exact Linux discovery lock")
    require(type(lock["files"]) is list and len(lock["files"]) == 22,
            "twenty-two explicit Linux source-lock rows")
    author_by_path = {row["path"]: row for row in pins}
    linux_paths = []
    for row in lock["files"]:
        require(type(row) is dict and set(row) == {"local_path", "upstream_path", *FIELDS}
                and type(row["local_path"]) is str and type(row["upstream_path"]) is str
                and row["upstream_path"] and row["local_path"] ==
                    "tests/linux_reference/bitmap_bulk_locked/" + row["upstream_path"],
                "exact flat Linux rows inherit the verified whole-lock repository and commit")
        require({key: row[key] for key in FIELDS} ==
                {key: author_by_path[row["local_path"]][key] for key in FIELDS},
                "full Linux row equals original author pin")
        linux_paths.append(row["local_path"])
    require(len(set(linux_paths)) == 22, "unique22 locked Linux paths")
    require({key: identity(source_raw, 0o644)[key] for key in ("bytes", "sha256", "git_blob")} ==
            abi["source_identity"], "complete immutable source/ABI identity")
    names = ["native_linux_bitmap_zero32_v1", "native_linux_bitmap_fill32_v1",
             "native_linux_bitmap_copy32_v1", "native_linux_bitmap_zero64_v1",
             "native_linux_bitmap_fill64_v1", "native_linux_bitmap_copy64_v1"]
    require(abi["profile"] == "hepta.hia.program.disjoint.v1" and abi["imports"] == []
            and abi["import_count"] == 0, "original Disjoint/no-import contract")
    require([row["name"] for row in abi["exports"]] == names and abi["export_count"] == 6
            and abi["expected_metadata_bytes"] == 32 + 320 * 6 == 1952
            and abi["output"]["dynamic_bytes"] is True and abi["output"]["in_place"] is True
            and abi["metadata_contract"] == 1, "six exact mixed-signature records and whole variable output")
    for index, row in enumerate(abi["exports"]):
        operation = ("zero", "fill", "copy")[index % 3]
        is_copy = operation == "copy"
        require(row["operation"] == operation and row["result"] == "u64"
                and row["result_code"] == row["metadata_contract"] == 1
                and row["parameter_codes"] == ([6, 7, 1] if is_copy else [7, 1])
                and row["scalar_register_words"] == (5 if is_copy else 3)
                and row["effect_mask"] == (14 if is_copy else 12)
                and row["output_argument_index"] == (1 if is_copy else 0)
                and row["unsigned_long_bits"] == (32 if index < 3 else 64)
                and row["unsigned_int_bits"] == 32,
                "six exact operations, view ownership, raw-u64 carrier and low32 count profiles")
    require(abi["failure_preserves_entire_output_root"] is True
            and abi["output"]["success_status"] == 0
            and abi["output"]["failure_return_u64"] == {"invalid": "18446744073709551594"},
            "complete original allocation preservation on refusal")
    require(literal(trees[adapter_path], "PLANNED_ALIGNMENTS") == (0, 1, 2, 3, 4, 5, 6, 7),
            "eight planned byte offsets; no machine execution in preparation")
    adapter_parent = stable(root / (fixture + "linux_find_bit_native_cases.py.txt"))[0].decode()
    adapter_text = stable(root / adapter_path)[0].decode()
    adapter_proof = json.loads(stable(root / (fixture + "adapter-whole-inverse.json"))[0])
    adapter_positions = core_inverse(adapter_parent, adapter_text, adapter_proof, nested=True)
    native_parent_path = fixture + "linux_time64_native.shared27.py.txt"
    native_parent = stable(root / native_parent_path)[0].decode()
    native_candidate = stable(root / (fixture + "linux_time64_native.private.py.txt"))[0].decode()
    native_proof = json.loads(stable(root / (fixture + "private-runner-proposal.json"))[0])
    native_positions = core_inverse(native_parent, native_candidate, native_proof, nested=False)
    require(identity(native_parent.encode(), 0o644)["git_blob"] ==
            "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
            and identity(native_candidate.encode(), 0o644)["git_blob"] ==
            "2fca877a4ad116e574bb93e6120821f303c62d88",
            "complete frozen shared27 parent and independent private candidate")
    static_raw = stable(root / (fixture + "linux_time64_native_static.py.txt"))[0]
    require(identity(static_raw, 0o644)["git_blob"] == "8ee2dcae191015a71a8301a4559e853da09a16a6",
            "whole unchanged ordinary static helper")
    controls_parent = stable(root / (fixture + "test_linux_find_bit_native_cases.py.txt"))[0].decode()
    controls_current = stable(root / test_path)[0].decode()
    controls_identity = identity(controls_current.encode(), 0o644)
    require(controls_identity["git_blob"] == "e88afb77db9555fa3c50895426fd5895f77fcdd3",
            "complete reviewed adapter controls")
    controls_proof = json.loads(stable(root / (fixture + "controls-whole-inverse.json"))[0])
    controls_positions = core_inverse(controls_parent, controls_current, controls_proof, nested=True)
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
    require(adapter_functions["_checked_pin"] == functions(adapter_parent)["_checked_pin"],
            "complete original checked-pin helper")
    old_controls_helpers, controls_helpers = functions(controls_parent), functions(controls_current)
    unchanged_control_helpers = ("git_blob", "identity", "read_frozen", "assignment", "literal",
                                 "json_literal", "functions", "apply_edits", "typed_value", "guard",
                                 "pure_subset", "changed_at")
    require(all(old_controls_helpers[name] == controls_helpers[name]
                for name in unchanged_control_helpers), "twelve entire control helpers unchanged")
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
        require(not same, "all sixteen methods have explicit bitmap-bulk adaptations")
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
    literal_path = "tests/fixtures/linux_bitmap_bulk_v1/literal-goldens.py.txt"
    literal_raw, literal_identity = stable(root / literal_path)
    literal_tree = ast.parse(literal_raw, filename=str(root / literal_path))
    literal_rows = literal(literal_tree, "LITERALS")
    require(type(literal_rows) is tuple and len(literal_rows) == 144, "exact144 fixed LITERALS rows")
    literal_entry_counts = {name: 0 for name in names}
    literal_labels = set()
    by_entry = {row["name"]: row for row in abi["exports"]}
    for row in literal_rows:
        require(type(row) is tuple and len(row) == 8, "eight-field original literal tuple")
        label, entry, captured_hex, initial_hex, raw_nbits, status, expected_hex, required = row
        require(all(type(value) is str for value in (label, entry, initial_hex, expected_hex))
                and label and label not in literal_labels and entry in literal_entry_counts,
                "exact literal labels, export and complete output hex carriers")
        is_copy = by_entry[entry]["operation"] == "copy"
        require((is_copy and type(captured_hex) is str) or
                (not is_copy and captured_hex is None), "copy-only complete readonly captured root")
        require(type(raw_nbits) is int and 0 <= raw_nbits < (1 << 64)
                and type(status) is int and status in (0, (1 << 64) - 22),
                "full raw-u64 count and raw status; bool is not an integer carrier")
        for value in (initial_hex, expected_hex) + ((captured_hex,) if is_copy else ()):
            require(bytes.fromhex(value).hex() == value, "complete canonical hex literal")
        require(len(bytes.fromhex(expected_hex)) == len(bytes.fromhex(initial_hex)),
                "complete original variable-sized allocation")
        if status == 0:
            require(type(required) is int and 0 <= required <= len(bytes.fromhex(initial_hex)),
                    "successful exact whole-word extent")
            if is_copy:
                require(required <= len(bytes.fromhex(captured_hex)), "complete captured extent")
        else:
            require(required is None and expected_hex == initial_hex,
                    "refusal preserves the complete output and original missing-extent marker")
        literal_labels.add(label)
        literal_entry_counts[entry] += 1
    require(all(count == 24 for count in literal_entry_counts.values()),
            "six complete24-row literal export groups")
    golden_methods = [node for node in cls[0].body if isinstance(node, ast.FunctionDef)
                      and node.name == "test_05_all_original_144_literals_at_every_alignment"]
    require(len(golden_methods) == 1, "one complete golden control")
    literal_calls = [node for node in ast.walk(golden_methods[0])
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                     and node.func.id == "literal"]
    expected_literal_source = ast.parse(
        'self.raw["tests/fixtures/linux_bitmap_bulk_v1/literal-goldens.py.txt"].decode()',
        mode="eval").body
    require(len(literal_calls) == 1 and len(literal_calls[0].args) == 2 and not literal_calls[0].keywords
            and ast.dump(literal_calls[0].args[0], include_attributes=False) ==
                ast.dump(expected_literal_source, include_attributes=False)
            and isinstance(literal_calls[0].args[1], ast.Constant)
            and literal_calls[0].args[1].value == "LITERALS",
            "actual golden method requests the exact original LITERALS declaration")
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
    require(all(preparer_old_functions[name] == preparer_functions[name] for name in preparer_helper_names),
            "nine complete unchanged preparer helpers")
    require(len(adapter_positions) == 8 and len(native_positions) == 4
            and len(controls_positions) == 3 and len(auditor_positions) == 4,
            "exact complete core/auditor derivation counts")
    qualification_raw, qualification_id = stable(review / "source20-public-qualification.json")
    require(qualification_id["git_blob"] == "3f9e8c910c005f039c2a2452bad4d4824fd019ad",
            "exact published SOURCE20 collection summary; not an original private process report")
    qualification = json.loads(qualification_raw)
    require(qualification["schema"] == "heptakernel.bitmap-bulk-source20-r2.public-collection-summary.v1"
            and qualification["status"] == "ACTUAL_SOURCE20_PASS_ORIGINAL_COLLECTION_COMPLETE_RAW6_METADATA_ONLY",
            "fixed labelled public SOURCE20 summary")
    qualified = qualification["source_qualification"]
    process = qualification["actual_process"]
    require(qualified["tests"] == 20 and qualified["failures"] == qualified["errors"] == 0
            and qualified["fatal"] is None and qualified["source_inputs"] == 39
            and qualified["source_bytes_modes_unchanged"] is True
            and qualified["loaded_project_modules"] == 5
            and qualified["all_20_unique_inner_outcomes"] == "OK"
            and process["state"] == "succeeded" and process["exit_code"] == 0
            and process["job_id"] == "1a2a9506a69-d253-1f2e3"
            and process["output_complete"] is True and process["output_durable"] is True
            and process["stdout_eof"] is True and process["stderr_eof"] is True
            and not process["cancelled"] and not process["timed_out"],
            "actual prior20 result with original counters and process scope retained")
    qualified_rows = qualification["frozen_source_bindings"]
    require(len(qualified_rows) == 39 and len({row["path"] for row in qualified_rows}) == 39
            and {row["path"]: {key: row[key] for key in FIELDS} for row in qualified_rows} ==
                expected_original
            and qualification["original_collection"]["inputs_original_identity"] ==
                payload["source20_original_inputs_identity"],
            "all39 original tested inputs and exact original manifest identity")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    require(stdlib_files == payload["expected_stdlib_files"], "complete pinned cleanup stdlib identities")
    selection = {
        "schema": "heptakernel.bitmap-bulk-adapter-source-selection.v1",
        "source_basis_commit": payload["source_context_commit"],
        "repository_context_at_review": payload["repository_context_at_review"],
        "adapter_core_packet": payload["adapter_core_packet"],
        "fixed_private_native_parent": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
        "base": str(base), "root": str(root),
        "source_context_commit": payload["source_context_commit"],
        "source_core_packet": payload["source_core_packet"],
        "source20_original_inputs_identity": payload["source20_original_inputs_identity"],
        "source20_public_qualification_git": qualification_id["git_blob"],
        "source20_qualification_is_labelled_projection": True,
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
        "schema": "heptakernel.bitmap-bulk-native-adapter-inputs.v1",
        "root": str(root), "files": staged})
    expected_inputs_raw, expected_inputs_id = stable(review / "independent-expected-inputs.json")
    require(inputs_id == expected_inputs_id == payload["expected_inputs_identity"]
            and stable(out / "inputs.json")[0] == expected_inputs_raw,
            "complete independent50 manifest bytes and identities")
    auditor_id = stable(review / "adapter-source-audit.py")[1]
    source_output = base / "source-controls-r3"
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
        "idempotency_key": "hepta-bitmap-bulk-native-adapter-16-source-controls-r3-20261223"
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
            "two original external byte slices and complete staged bundle unchanged")
    require(not any(getattr(module, "__file__", None) and
                    str(getattr(module, "__file__")).startswith(str(root))
                    for module in sys.modules.values()), "no project modules imported")
    report = {
        "schema": "heptakernel.bitmap-bulk-native-adapter-preparation.v1",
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
        "source20_qualification_is_labelled_projection": True,
        "source20_original_tree_unchanged": True, "source20_reruns": 0,
        "fresh_candidate_replacements": sorted(replacements),
        "test_methods": methods, "source_controls": 16,
        "fixed_literal_admission": {"path": literal_path, **literal_identity,
                                    "declaration": "LITERALS", "rows": len(literal_rows),
                                    "fields_per_row": 8, "entry_counts": literal_entry_counts,
                                    "helper_lookup_ast_equal": True, "project_calls": 0},
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_private_proposal_inverse_positions": native_positions,
        "complete_controls_inverse_positions": controls_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "complete_preparer_inverse_positions": preparer_positions,
        "independent_controls": controls_identity,
        "independent_controls_parentage": "Complete actual find-bit adapter controls restored by3 whole spans; all16 methods are explicit bitmap-bulk adaptations. Original bitmap-bulk source20 and typed interpreter remain data only.",
        "original_control_helper_names": sorted(old_controls_helpers),
        "new_control_helper_names": sorted(controls_helpers),
        "complete_control_helpers_unchanged": sorted(name for name in
            set(old_controls_helpers) & set(controls_helpers)
            if old_controls_helpers[name] == controls_helpers[name]),
        "old_find_bit_source_or_adapter_suite_executions": 0,
        "complete_generic_control_methods_unchanged": [],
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
        "complete_adapter_checked_pin_unchanged": True,
        "private_runner_installed_or_imported": False,
        "author_data_pins": pins, "linux_data_pin_count": len(linux_paths),
        "stdlib_files": stdlib_files,
        "selection": selection_id, "input_manifest": inputs_id,
        "auditor": auditor_id, "exact_source_request": request_id,
        "exact_source_request_state": "UNEXECUTED_PENDING_ROOT_REVIEW",
        "planned_source_list_rows": {"OBSERVATIONS": 24048, "GOLDEN_OBSERVATIONS": 1152,
                                     "REFUSAL_OBSERVATIONS": 432, "DOMAIN_OBSERVATIONS": 976},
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

#!/usr/bin/env python3
"""Prepare the fixed readonly bitmap-predicates adapter with stdlib I/O and AST only."""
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

def core_inverse(parent, current, proof, *, private):
    """Normalize only the three exact frozen predicates proof schemas."""
    current_key = "candidate_identity" if private else "current_identity"
    require(current_key in proof and
            ("current_identity" not in proof if private else "candidate_identity" not in proof),
            "exact frozen current-identity key")
    parent_pin, current_pin = proof["parent_identity"], proof[current_key]
    measured = []
    for text, pin in ((parent, parent_pin), (current, current_pin)):
        require(type(pin) is dict and set(pin) == {"bytes", "sha256", "git_blob_sha"},
                "exact three-field source transform identity")
        actual = identity(text.encode(), 0o644)
        require({"bytes": actual["bytes"], "sha256": actual["sha256"],
                 "git_blob_sha": actual["git_blob"]} == pin, "complete core transform identity")
        measured.append(actual)
    require(type(proof["edits"]) is list and proof["edits"], "complete core edit list")
    normalized = {"parent_identity": measured[0], "current_identity": measured[1], "edits": []}
    state = parent
    for edit in proof["edits"]:
        require(type(edit) is dict and
                set(edit) == {"label", "position", "count", "old", "new", "state_before"} and
                type(edit["label"]) is str and type(edit["old"]) is str and
                type(edit["new"]) is str and type(edit["position"]) is int and
                type(edit["count"]) is int and edit["count"] == 1,
                "exact positioned core edit schema")
        require(edit["state_before"] == identity(state.encode(), 0o644),
                "complete sequential state identity")
        position = edit["position"]
        require(0 <= position <= len(state) and
                state[position:position + len(edit["old"])] == edit["old"],
                "complete sequential source span")
        state = state[:position] + edit["new"] + state[position + len(edit["old"]):]
        normalized["edits"].append({key: edit[key] for key in
                                   ("label", "position", "count", "old", "new")})
    require(state == current, "complete core sequential candidate")
    return apply_inverse(parent, current, normalized)

def external_source_bundle(payload, base, expected_original):
    """Concatenate only three pinned original byte slices, then verify the whole."""
    specs = (
        {"offset":0,"bytes":900000,"sha256":"6028295b3033ce7699ba9039ec52684872deb0e875c61b2698bf3052a57dc623","git_blob":"fe208547f96b2f389cabb92154bb81323129faa5","mode":384},
        {"offset":900000,"bytes":900000,"sha256":"72a9e5275edbed143ccf809fa74adb80202a5fb783b050376bed77aa583c9619","git_blob":"a587a5e31f26b6dfe670c75b3afe1010fd098866","mode":384},
        {"offset":1800000,"bytes":506035,"sha256":"40dffe78e297384788b81a8f1378dcb7dafcb054f4b24689447dccd1d462ff0f","git_blob":"ecd2adb4273f4b901c9804bd90df11c6890188cb","mode":384},
    )
    whole = {"bytes":2306035,"sha256":"124ba3c178b1c158a545676e78e99d8110cc9fe101d6b0efd7edfd9f06bffcb8","git_blob":"dbec3e02294c024c829125a29589e917ca58e8ac","mode":420}
    source = payload["external_source_bundle"]
    require(type(source) is dict and set(source) == {"parts", "whole_identity"}
            and source["whole_identity"] == whole and type(source["parts"]) is list
            and len(source["parts"]) == 3, "complete fixed three-part original bundle")
    chunks, before = [], {}
    for index, (row, spec) in enumerate(zip(source["parts"], specs)):
        path = base.parent / (base.name + "-source-bundle-r2.part" + str(index) + ".original")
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
    require(type(bundle) is dict and set(bundle) == {"schema", "status", "files"}
            and bundle["schema"] == "heptakernel.bitmap-predicates-native-adapter-source-bundle.v1"
            and bundle["status"] == "FROZEN_CANDIDATE_NOT_EXECUTED"
            and type(bundle["files"]) is list and len(bundle["files"]) == 68,
            "exact fixed full68 source bundle; qualification is bound separately")
    all_rows, new_rows = {}, []
    for row in bundle["files"]:
        require(type(row) is dict and set(row) == {"path", *FIELDS, "actual_git", "content"}
                and type(row["content"]) is str, "complete source bundle row")
        relative = Path(row["path"])
        require(not relative.is_absolute() and relative.as_posix() == row["path"]
                and relative.parts and all(part not in ("", ".", "..") for part in relative.parts)
                and row["path"] not in all_rows, "unique normalized source path")
        measured = identity(row["content"].encode(), row["mode"])
        require(measured == {key: row[key] for key in FIELDS}
                and row["actual_git"] == measured["git_blob"], "whole68 literal bytes and original Git")
        all_rows[row["path"]] = measured
        if row["path"] in expected_original:
            require(measured == expected_original[row["path"]], "complete unchanged original57 row")
        else:
            new_rows.append({"path": row["path"], **measured, "text": row["content"]})
    require(set(expected_original) <= set(all_rows) and len(expected_original) == 57
            and len(new_rows) == 11 and len(all_rows) == 68, "original57 plus exact11 new paths")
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
            and base.name == "linux-bitmap-predicates-native-adapter-source-r2", "fresh canonical fixed base")
    require(original.is_absolute() and original.resolve(strict=True) == original, "canonical original root")
    require(base not in original.parents and original not in base.parents, "disjoint original and candidate")
    publication = payload["source20_publication"]
    require(publication == {"commit":"463146e765d44cac4dda46f4ff9d1de55f34f03b","tree":"a2528fbfbd920d17079925444bad537103e78fdd","root_final":"e038561ed61b3e5ed6c117d1c05913eb3d98a7f1","rowmap":"bd8a8629de1d0e4af96ae08a405c010279370e31"} and
            publication["commit"] == payload["source_context_commit"],
            "exact published repaired SOURCE57 R2 binding")
    require(payload["source20_original_inputs_identity"] ==
            {"bytes":15574,"sha256":"8f3c31b8871ca8660727dbd83b6a8339a67b684ee9462918b46622e1f969ca03","git_blob":"c71e987d5f0a8a2d2846769d641fa0edf6b9498a","mode":420},
            "fixed actual repaired57 input-manifest identity")
    expected_original = {row["path"]: {k: row[k] for k in FIELDS} for row in payload["original_files"]}
    require(len(expected_original) == len(payload["original_files"]) == 57, "exact57 unique original rows")
    require("new_files" not in payload, "new files come only from the exact original external bundle")
    bundle_raw, external_before, bundle_rows, new_files = external_source_bundle(payload, base, expected_original)
    payload["new_files"] = new_files
    before = inventory(original)
    require(before == expected_original, "complete original source tree")
    original_inputs_raw = (json.dumps({"schema": "heptakernel.linux-bitmap-predicates-v1-source-inputs.v1",
        "root": str(original), "files": before}, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    require(identity(original_inputs_raw, 0o644) == payload["source20_original_inputs_identity"],
            "complete exact actual SOURCE20 original input-manifest identity")
    replacements = {row["path"]: row for row in payload["new_files"] if row["path"] in before}
    require(not replacements, "all57 core files are unchanged; no replacement is admitted")
    for relative, row in replacements.items():
        require(row["expected_old"] == before[relative], "complete replacement preimage")
    require(len({row["path"] for row in payload["new_files"]}) == len(payload["new_files"]) == 11,
            "exact11 new candidate paths; no original source replacements")
    require(len({row["path"] for row in payload["review_files"]}) == len(payload["review_files"]) == 10,
            "exact10 unique review rows including the complete R2 root result")
    for row in payload["new_files"] + payload["review_files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and relative.as_posix() == row["path"] and
                relative.parts and all(part not in ("", ".", "..") for part in relative.parts),
                "normalized relative payload path")
        require(identity(row["text"].encode(), row["mode"]) ==
                {key: row[key] for key in FIELDS}, "full payload bytes SHA Git and mode")
    base.mkdir(mode=0o700)
    root, review, out = base / "HeptaKernel", base / "review", base / "preparation-r2"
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
    require(len(staged) == 68 and staged == bundle_rows
            and set(staged) == set(before) | {row["path"] for row in new_rows}, "exact68 staged tree")
    require(all(staged[p] == pin for p, pin in before.items()),
            "all57 original bytes and modes retained")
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
    test_path = "tests/test_linux_bitmap_predicates_native_cases.py"
    pending, closure = [test_path], set()
    while pending:
        path = pending.pop()
        if path not in closure:
            closure.add(path)
            pending.extend(edges[path])
    modules = {Path(p).stem: p for p in sorted(closure)}
    require(set(modules) == {"test_linux_bitmap_predicates_native_cases",
            "linux_bitmap_predicates_native_cases", "linux_bitmap_predicates_v1_cases",
            "linux_bitmap_predicates_v1_reference"}, "exact four functional modules")
    require(len(trees) == 7, "exact seven source ASTs; only four functional modules")
    cls = [node for node in trees[test_path].body
           if isinstance(node, ast.ClassDef) and node.name == "AdapterControls"]
    require(len(cls) == 1, "one control class")
    methods = [node.name for node in cls[0].body
               if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    require(len(methods) == len(set(methods)) == 16, "sixteen distinct adapter data/ABI controls")
    frozen = literal(trees[test_path], "FROZEN_INPUTS")
    fixture = "tests/fixtures/linux_bitmap_predicates_native_adapter/"
    require(literal(trees[test_path], "FIXTURES") == fixture
            and literal(trees[test_path], "DOC") == "docs/native-linux-bitmap-predicates-native-adapter.md",
            "exact existing fixture and documentation paths")
    require(type(frozen) is list and len(frozen) == 65
            and len({row["path"] for row in frozen}) == 65, "exact65 complete frozen input rows")
    frozen_map = {row["path"]: {key: row[key] for key in FIELDS} for row in frozen}
    require(set(before) <= set(frozen_map) and all(staged[path] == pin
            for path, pin in frozen_map.items()), "complete original57 plus eight nonself input identities")
    declared_nodes = [node for node in trees[test_path].body
                      if isinstance(node, ast.Assign) and len(node.targets) == 1
                      and isinstance(node.targets[0], ast.Name)
                      and node.targets[0].id == "ALL_INPUT_PATHS"]
    expected_declaration = ast.parse('ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + ["tests/linux_bitmap_predicates_native_cases.py", "tests/test_linux_bitmap_predicates_native_cases.py", FIXTURES + "controls-whole-inverse.json"]))').body[0]
    require(len(declared_nodes) == 1 and ast.dump(declared_nodes[0], include_attributes=False) ==
            ast.dump(expected_declaration, include_attributes=False),
            "exact unevaluated complete68 input construction")
    declared = sorted(list(frozen_map) + ["tests/linux_bitmap_predicates_native_cases.py", test_path,
                                         fixture + "controls-whole-inverse.json"])
    require(len(declared) == len(set(declared)) == 68 and set(declared) == set(staged),
            "exact68 source-control declaration")
    functional = set(declared)
    author_path = "tools/author_linux_bitmap_predicates_v1.py"
    adapter_path = "tests/linux_bitmap_predicates_native_cases.py"
    pins = literal(trees[author_path], "PINS")
    adapter_pins = literal(trees[adapter_path], "AUTHOR_DATA_PINS")
    require(len(pins) == len({row["path"] for row in pins}) == 43 and adapter_pins == pins,
            "complete identical43 author/adapter data pins in original order")
    for row in pins:
        require(staged[row["path"]] == {key: row[key] for key in FIELDS}, "complete author pin")
    source_path = "src/linux_bitmap_predicates_v1.hepta"
    abi_path = "compatibility/native-linux-bitmap-predicates-v1-abi.json"
    lock_path = "compatibility/native-linux-bitmap-predicates-v1-linux-source-lock.json"
    source_raw = stable(root / source_path)[0]
    abi_raw = stable(root / abi_path)[0]
    lock_raw = stable(root / lock_path)[0]
    abi, lock = json.loads(abi_raw), json.loads(lock_raw)
    require(literal(trees[author_path], "PUBLIC_SOURCE").encode() == source_raw
            and literal(trees[author_path], "ABI_BYTES").encode() == abi_raw
            and literal(trees[author_path], "LINUX_LOCK_BYTES").encode() == lock_raw,
            "all three complete original author literals bind actual staged bytes")
    require(type(lock) is dict and set(lock) == {"schema", "repository", "commit", "scope",
            "selected_functions", "files", "definitions", "numeric_profiles", "exact_source_notes"}
            and lock["schema"] == "heptakernel.linux-bitmap-predicates-v1-source-lock.v1"
            and lock["commit"] == abi["linux_reference"]["commit"] ==
                "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
            and lock["repository"] == "gregkh/linux"
            and abi["linux_reference"]["lock"] == lock_path,
            "complete original flat nine-field Linux lock and exact ABI binding")
    operations = ("empty", "full", "equal", "intersects", "subset", "weight")
    require(lock["selected_functions"] == ["bitmap_" + name for name in operations]
            and lock["numeric_profiles"] ==
                [{"unsigned_int_bits": 32, "unsigned_long_bits": width, "byte_order": "little"}
                 for width in (32, 64)], "exact selected functions and two numeric profiles")
    require(type(lock["files"]) is list and len(lock["files"]) == 36,
            "thirty-six explicit Linux source-lock rows")
    author_by_path = {row["path"]: row for row in pins}
    linux_paths, linux_by_upstream = [], {}
    for row in lock["files"]:
        require(type(row) is dict and set(row) == {"local_path", "upstream_path", "repository",
                "commit", *FIELDS} and type(row["local_path"]) is str
                and type(row["upstream_path"]) is str and row["upstream_path"]
                and row["repository"] == lock["repository"] and row["commit"] == lock["commit"]
                and row["local_path"] == "tests/linux_reference/bitmap_predicates_locked/" + row["upstream_path"]
                and row["upstream_path"] not in linux_by_upstream,
                "exact eight-field locked source row and common repository/commit")
        require({key: row[key] for key in FIELDS} ==
                {key: author_by_path[row["local_path"]][key] for key in FIELDS},
                "complete Linux row equals original author pin")
        linux_paths.append(row["local_path"])
        linux_by_upstream[row["upstream_path"]] = row["local_path"]
    require(len(set(linux_paths)) == 36, "unique36 locked Linux paths")
    require(type(lock["definitions"]) is list and len(lock["definitions"]) == 34,
            "thirty-four complete locked source definitions")
    definition_keys = set()
    for row in lock["definitions"]:
        require(type(row) is dict and set(row) ==
                {"name", "upstream_path", "start_line", "end_line", "kind",
                 "bytes", "sha256", "git_blob", "text"} and
                type(row["name"]) is str and type(row["kind"]) is str and
                row["upstream_path"] in linux_by_upstream and type(row["text"]) is str
                and type(row["start_line"]) is type(row["end_line"]) is int
                and 1 <= row["start_line"] <= row["end_line"],
                "exact nine-field complete definition")
        complete_lines = stable(root / linux_by_upstream[row["upstream_path"]])[0].decode().splitlines()
        require(row["end_line"] <= len(complete_lines) and
                "\n".join(complete_lines[row["start_line"] - 1:row["end_line"]]) == row["text"],
                "complete original definition and exact inclusive source line interval")
        measured = identity(row["text"].encode(), 0o644)
        require({key: measured[key] for key in ("bytes", "sha256", "git_blob")} ==
                {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                "whole locked definition identity")
        definition_key = (row["upstream_path"], row["name"], row["start_line"], row["end_line"])
        require(definition_key not in definition_keys, "unique locked definition")
        definition_keys.add(definition_key)
    require({key: identity(source_raw, 0o644)[key] for key in ("bytes", "sha256", "git_blob")} ==
            abi["source_identity"], "complete immutable source/ABI identity")
    names = ["native_linux_bitmap_" + operation + str(width) + "_v1"
             for width in (32, 64) for operation in operations]
    require(abi["schema"] == "heptakernel.native-linux-bitmap-predicates-v1-abi.v1"
            and abi["profile"] == "hepta.hia.program.disjoint.v1"
            and abi["imports"] == [] and abi["import_count"] == 0,
            "original readonly Disjoint/no-import contract")
    require([row["name"] for row in abi["exports"]] == names and abi["export_count"] == 12
            and abi["expected_metadata_bytes"] == 32 + 320 * 12 == 3872
            and abi["metadata_contract"] == 1 and abi["output"]["kind"] == "scalar_only"
            and abi["output"]["mutable_roots"] == abi["output"]["rootspan_bytes"] == 0
            and abi["output"]["input_entire_root_unchanged_on_all_paths"] is True
            and abi["output"]["failure_return_u64"] == {"invalid": "18446744073709551594"},
            "twelve exact mixed readonly signatures; zero mutable output roots")
    for index, row in enumerate(abi["exports"]):
        operation = operations[index % 6]
        paired = operation in ("equal", "intersects", "subset")
        require(row["operation"] == operation and row["result"] == "u64"
                and row["result_code"] == row["metadata_contract"] == 1
                and row["parameter_codes"] == ([6, 1, 1] if paired else [6, 1])
                and row["scalar_register_words"] == (4 if paired else 3)
                and row["effect_mask"] == 10 and row["effects"] == ["read", "trap"]
                and row["unsigned_long_bits"] == (32 if index < 6 else 64)
                and row["unsigned_int_bits"] == 32 and
                row["zero_count_result"] == (0 if operation in ("intersects", "weight") else 1),
                "exact operation, readonly ABI, word profile, effect and zero identity")
    require(abi["input"]["unary_capture_max_bytes"] == abi["input"]["logical_bitmap_max_bytes"] == 4096
            and abi["input"]["pair_capture_max_bytes"] == 8192
            and abi["input"]["max_nbits"] == 32768
            and abi["input"]["left_offset"] == 0
            and abi["input"]["right_source_slice_may_overlap_left"] is True,
            "original per-bitmap cap, two-slice carrier cap and readonly alias contract")
    require(abi["source_interpreter_bounds"]["instruction_fuel"] == 65536
            and abi["source_interpreter_bounds"]["block_fuel"] == 8192
            and abi["source_interpreter_bounds"]["active_frames"] == 1
            and max(row["instructions"] for row in abi["static_bounds"].values()) == 46126
            and max(row["blocks"] for row in abi["static_bounds"].values()) == 4106,
            "original VM budgets and repaired exact cost bounds; no VM invocation")
    for width in (32, 64):
        weight = abi["static_bounds"]["native_linux_bitmap_weight%d_v1" % width]
        require(weight["instructions"] == 46126 and weight["blocks"] == 4103
                and weight["instruction_formula"] == "46 + 45 * ceil(n / 32)",
                "exact repaired weight path bound")
    block_typed, block_physical, edge_arguments = [], [], []
    for line in source_raw.decode("ascii").splitlines():
        if line.startswith("block "):
            require(line.count("(") == line.count(")") == 1 and line.endswith(")"),
                    "complete fixed block declaration")
            arguments = line.split("(", 1)[1][:-1]
            parameters = [] if not arguments else [item.split(":") for item in arguments.split(",")]
            require(all(len(item) == 2 and item[1] in ("readbuf", "u64", "usize")
                        for item in parameters), "exact R2 internal block types")
            block_typed.append(len(parameters))
            block_physical.append(sum(2 if kind == "readbuf" else 1 for _, kind in parameters))
            require(block_typed[-1] <= 16 and block_physical[-1] <= 16,
                    "fixed compiler typed and physical parameter limits")
        elif line.startswith(("  jump ", "  branch ")):
            remaining, targets = line, []
            while "(" in remaining:
                _, remaining = remaining.split("(", 1)
                require(")" in remaining, "complete fixed edge argument list")
                arguments, remaining = remaining.split(")", 1)
                targets.append(0 if not arguments else len(arguments.split(",")))
            require(len(targets) == (2 if line.startswith("  branch ") else 1)
                    and all(count <= 16 for count in targets),
                    "fixed compiler edge limit; no compiler execution")
            edge_arguments.extend(targets)
    require(len(block_typed) == 154 and len(edge_arguments) == 216
            and max(block_typed) == 15 and max(block_physical) == 16,
            "complete actual repaired block/edge counts and fixed16 admission")
    require(literal(trees[adapter_path], "PLANNED_ALIGNMENTS") == (0, 1, 2, 3, 4, 5, 6, 7),
            "eight planned byte offsets; no machine execution in preparation")
    adapter_parent = stable(root / (fixture + "linux_bitmap_binary_native_cases.py.txt"))[0].decode()
    adapter_text = stable(root / adapter_path)[0].decode()
    adapter_proof = json.loads(stable(root / (fixture + "adapter-whole-inverse.json"))[0])
    adapter_positions = core_inverse(adapter_parent, adapter_text, adapter_proof, private=False)
    native_parent_path = fixture + "linux_time64_native.shared27.py.txt"
    native_parent = stable(root / native_parent_path)[0].decode()
    native_candidate = stable(root / (fixture + "linux_time64_native.private.py.txt"))[0].decode()
    native_proof = json.loads(stable(root / (fixture + "private-runner-proposal.json"))[0])
    native_positions = core_inverse(native_parent, native_candidate, native_proof, private=True)
    require(identity(native_parent.encode(), 0o644)["git_blob"] ==
            "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
            and identity(native_candidate.encode(), 0o644)["git_blob"] ==
            "6073c697fa5b8ef906c631c9c759b65eb8dfceca",
            "complete frozen shared27 parent and independent private candidate")
    static_raw = stable(root / (fixture + "linux_time64_native_static.py.txt"))[0]
    require(identity(static_raw, 0o644)["git_blob"] == "8ee2dcae191015a71a8301a4559e853da09a16a6",
            "whole unchanged ordinary static helper")
    controls_parent = stable(root / (fixture + "test_linux_bitmap_binary_native_cases.py.txt"))[0].decode()
    controls_current = stable(root / test_path)[0].decode()
    controls_identity = identity(controls_current.encode(), 0o644)
    require(controls_identity["git_blob"] == "1d2bc094960e0edbd61a84583222b059268b32c6",
            "complete reviewed adapter controls")
    controls_proof = json.loads(stable(root / (fixture + "controls-whole-inverse.json"))[0])
    controls_positions = core_inverse(controls_parent, controls_current, controls_proof, private=False)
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
        require(not same, "all sixteen methods have explicit bitmap-predicates adaptations")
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
    literal_path = "tests/fixtures/linux_bitmap_predicates_v1/literal-goldens.py.txt"
    literal_raw, literal_identity = stable(root / literal_path)
    literal_tree = ast.parse(literal_raw, filename=str(root / literal_path))
    literal_rows = literal(literal_tree, "GOLDENS")
    require(type(literal_rows) is tuple and len(literal_rows) == 192, "exact192 fixed GOLDENS rows")
    literal_entry_counts = {name: 0 for name in names}
    literal_labels = set()
    by_entry = {row["name"]: row for row in abi["exports"]}
    for row in literal_rows:
        require(type(row) is tuple and len(row) == 7, "seven-field original literal tuple")
        entry, captured_hex, raw_nbits, right, status, required, label = row
        require(all(type(value) is str for value in (label, entry, captured_hex))
                and label and (entry, label) not in literal_labels and entry in literal_entry_counts,
                "exact export/label and complete readonly capture")
        operation = by_entry[entry]["operation"]
        paired = operation in ("equal", "intersects", "subset")
        require((paired and type(right) is int and 0 <= right < (1 << 64)) or
                (not paired and right is None), "complete paired right carrier or unary absence")
        require(type(raw_nbits) is int and 0 <= raw_nbits < (1 << 64)
                and type(status) is int and 0 <= status < (1 << 64),
                "exact full-u64 count and result; no bool/float aliases")
        captured = bytes.fromhex(captured_hex)
        require(captured.hex() == captured_hex, "canonical complete hex capture")
        if status == (1 << 64) - 22:
            require(required is None, "original refusal has no admitted extent")
        else:
            nbits = raw_nbits & 0xffffffff
            require(type(required) is int and 0 <= required <= 4096 and required <= len(captured),
                    "exact successful complete-word extent")
            require((operation == "weight" and status <= nbits) or
                    (operation != "weight" and status in (0, 1)),
                    "original scalar predicate/weight result domain")
            if nbits == 0:
                require(required == 0 and status == by_entry[entry]["zero_count_result"],
                        "exact zero-count no-load identity")
            else:
                width = by_entry[entry]["unsigned_long_bits"]
                require(nbits <= 32768 and required == ((nbits + width - 1) // width) * (width // 8),
                        "original full-word residency for nonzero count")
                if paired:
                    require(right <= len(captured) and required <= len(captured) - right,
                            "full-u64 right and subtraction-checked paired extent")
        literal_labels.add((entry, label))
        literal_entry_counts[entry] += 1
    require(all(count == 16 for count in literal_entry_counts.values()),
            "twelve complete16-row literal export groups")
    golden_methods = [node for node in cls[0].body if isinstance(node, ast.FunctionDef)
                      and node.name == "test_05_all_original_seven_field_goldens"]
    require(len(golden_methods) == 1, "one complete golden control")
    literal_calls = [node for node in ast.walk(golden_methods[0])
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                     and node.func.id == "literal"]
    source_nodes = [node for node in golden_methods[0].body if isinstance(node, ast.Assign)
                    and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                    and node.targets[0].id == "source"]
    expected_literal_source = ast.parse(
        'self.raw["tests/fixtures/linux_bitmap_predicates_v1/literal-goldens.py.txt"].decode()',
        mode="eval").body
    require(len(source_nodes) == 1 and
            ast.dump(source_nodes[0].value, include_attributes=False) ==
                ast.dump(expected_literal_source, include_attributes=False)
            and len(literal_calls) == 1 and len(literal_calls[0].args) == 2
            and not literal_calls[0].keywords and isinstance(literal_calls[0].args[0], ast.Name)
            and literal_calls[0].args[0].id == "source"
            and isinstance(literal_calls[0].args[1], ast.Constant)
            and literal_calls[0].args[1].value == "GOLDENS",
            "actual golden method reads the exact original GOLDENS declaration")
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
    require(len(adapter_positions) == 7 and len(native_positions) == 4
            and len(controls_positions) == 5 and len(auditor_positions) == 4,
            "exact complete core/auditor derivation counts")
    qualification_raw, qualification_id = stable(review / "source20-public-qualification.json")
    require(qualification_id["git_blob"] == "32685ae35546050f74c6bf92e621172661d39351",
            "exact labelled public R2 SOURCE20 report; not its private original")
    qualification = json.loads(qualification_raw)
    annotation = qualification["_public_evidence_projection"]
    original_report_identity = {"bytes": 66811,
        "sha256": "3f21f597741397213f2401ff87a65480a04107cfdaa57b64bb1e4d469b9549df",
        "git_blob": "f6310d5089c9bf89cfdbecf79d54b8133209b51c", "mode": 0o644}
    require(annotation["kind"] == "labelled_public_projection"
            and annotation["original_identity"] ==
                {"bytes": original_report_identity["bytes"],
                 "sha256": original_report_identity["sha256"],
                 "computed_git_blob": original_report_identity["git_blob"], "mode": 0o644}
            and annotation["original_storage"] ==
                "Private original; this projection has a different identity."
            and annotation["private_string_occurrences"] == 10
            and annotation["retained_numeric_token_count"] == 319
            and annotation["retained_numeric_tokens_sha256"] ==
                "f4e511c3e43281adefc5a6f7a5a1887060e27999e39b06392df7aafc92b8d861"
            and annotation["withheld_operational_nodes"] == []
            and annotation["whole_reverse_to_original_verified"] is True,
            "actual R2 projection schema and fixed private original report identity")
    require(qualification["status"] == "PASS" and qualification["tests"] == 20
            and qualification["failures"] == qualification["errors"] == 0
            and qualification["fatal"] is None and qualification["suite_returncode"] == 0
            and qualification["source_input_count"] == 57
            and qualification["source_bytes_modes_unchanged"] is True
            and qualification["loaded_project_module_count"] == 5
            and qualification["forbidden_attempts"] == [],
            "actual original20 outcome and source-only scope")
    require(qualification["source_inputs_before"] == qualification["source_inputs_after"] ==
                expected_original
            and qualification["inputs_manifest"] == payload["source20_original_inputs_identity"],
            "all57 original tested four-field identities and exact original manifest")
    original_controls = [node for node in trees["tests/test_linux_bitmap_predicates_v1.py"].body
                         if isinstance(node, ast.ClassDef) and node.name == "Controls"]
    require(len(original_controls) == 1, "one original source20 control class read as AST")
    original_methods = [node.name for node in original_controls[0].body
                        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    require(len(original_methods) == len(set(original_methods)) == 20 and
            original_methods == qualification["observed_original_methods"],
            "actual original20 method names equal the complete frozen control AST")
    original_module_names = {
        "author_linux_bitmap_predicates_v1", "linux_bitmap_predicates_v1_cases",
        "linux_bitmap_predicates_v1_reference", "linux_bitmap_predicates_v1_text",
        "test_linux_bitmap_predicates_v1"}
    require(set(qualification["loaded_project_modules"]) == original_module_names,
            "exact original five-module report closure; not imported here")
    for module, row in qualification["loaded_project_modules"].items():
        require(row["path"] in expected_original and
                {key: row[key] for key in FIELDS} == expected_original[row["path"]],
                "complete actual source20 module identity")
    require(qualification["vm_counters"] ==
            {"blocks": 1425205, "calls": 37482, "instructions": 11916609,
             "internal_calls": 0, "loads": 1677540, "parses": 127, "returns": 37446, "stores": 0}
            and qualification["vm_calls_minus_returns"] == 36
            and qualification["actual_fuel_refusal_counts"] == {"block": 12, "instruction": 12}
            and qualification["checked_shift_mutant_entries"] == names
            and qualification["actual_observation_counts"] ==
                {"corpus": 11316, "goldens": 1536, "mutants": 90, "parser-refusals": 36,
                 "properties": 24492, "python-observer-pin-refusals": 784},
            "retain actual source20 counters, six lists and 24 fuel plus12 shift interruptions")
    require(all(qualification["execution"][key] == 0 for key in
                ("compiler", "decoder", "gate", "guest", "subject_calls", "subject_loads")),
            "original source20 report makes no machine execution claim")
    process = payload["source20_actual_process_binding"]
    require(process == {"job_id": "1a2aac5f336-d253-21f4f",
            "request_digest": "e8c27d07cfeb6d271187ce304d8207c98a92089f8081f818e2936464e12aa04a",
            "nonce": "6b2e033917d6dd43d232c8ad88d456d1", "state": "succeeded", "exit_code": 0},
            "root-supplied actual R2 SOURCE20 process binding; no process is restarted")
    root_final_raw, root_final_identity = stable(review / "source20-root-final.json")
    require(root_final_identity["git_blob"] == publication["root_final"],
            "complete actual R2 root source57 final report")
    root_final = json.loads(root_final_raw)
    root_result_raw, root_result_identity = stable(review / "source20-root-result.json")
    require(root_result_identity == root_final["result"]
            and root_result_identity["git_blob"] == "639e070da83f2f4df78b58cdf974bfa97e34313e",
            "complete original published R2 root result identity")
    root_result = json.loads(root_result_raw)
    actual_source, actual_prep = root_result["actual_source"], root_result["actual_prep"]
    require(root_final["schema"] == "heptakernel.root-predicates-source57-r2-publication-final.v1"
            and root_final["status"] == "SOURCE_REPAIR_AND_ACTUAL_SOURCE20_READY_FOR_EXACT_MAIN_PUBLICATION"
            and root_final["source_input_count"] == 57 and root_final["source_bytes"] == 1590185
            and root_final["source_replacement_count"] == 8
            and root_final["source_only_commit"] is True and root_final["old_failure_preserved"] is True
            and root_final["producer_retries"] == 0
            and root_final["root_prep_gate_checks"] == 74
            and root_final["root_prep_process_checks"] == 24
            and root_final["root_source_checks"] == 76
            and root_final["root_static_review"]["git_blob"] == "045a04feb5d7422f58da82dbd12978cc1b561c62"
            and root_final["row_map"]["git_blob"] == publication["rowmap"]
            and root_final["native_qualification"] == "PENDING_NEW_ADAPTER16_AND_ORDINARY_NATIVE"
            and root_final["archive_status"] == "PENDING_COMPLETE_SOURCE_DURABLE_AND_SIX_JSONL_ARCHIVES",
            "published R2 source qualification and original pending archive/native boundaries")
    require(root_result["schema"] == "heptakernel.root-predicates-source57-r2-result.v1"
            and root_result["status"] == "SOURCE20_PASS_NATIVE_ADAPTER_AND_COMPLETE_PROCESS_ARCHIVE_PENDING"
            and root_result["qualification"]["source20"] == "PASS"
            and root_result["qualification"]["new_adapter16"] == "PENDING"
            and root_result["qualification"]["new_ordinary_native"] == "NOT_STARTED"
            and root_result["historical_native_r1"]["observed_compile_returncode"] == 2
            and root_result["historical_native_r1"]["original_failure_preserved"] is True
            and root_result["historical_native_r1"]["HOST_started"] is False
            and root_result["historical_native_r1"]["SAVED_started"] is False,
            "original R1 compile failure preserved; no adapter/native qualification transfer")
    require(actual_source["tests"] == 20 and actual_source["errors"] == actual_source["failures"] == 0
            and actual_source["outer_report"] == original_report_identity
            and actual_source["source_inputs"] == expected_original
            and actual_source["vm_counters"] == qualification["vm_counters"]
            and actual_source["observations"] == qualification["actual_observation_counts"]
            and actual_source["project_modules"] == qualification["loaded_project_modules"]
            and actual_source["observed_original_methods"] == original_methods
            and actual_source["execution"] == qualification["execution"]
            and actual_source["controlled_nonreturns"] == 36
            and actual_source["controlled_nonreturn_breakdown"] ==
                {"block_fuel": 12, "checked_shift": 12, "instruction_fuel": 12}
            and actual_source["job"] == process["job_id"],
            "root independent actual source result equals all original report facts")
    terminal = actual_source["terminal"]
    require(terminal["job_id"] == process["job_id"] and terminal["launch_nonce"] == process["nonce"]
            and terminal["state"] == "succeeded" and terminal["exit_code"] == 0
            and terminal["output_complete"] is True and terminal["output_durable"] is True
            and terminal["cancelled"] is False and terminal["timed_out"] is False
            and terminal["log_bytes"] == {"stderr": {"seen": 0, "stored": 0},
                                         "stdout": {"seen": 338, "stored": 338}},
            "original successful SOURCE20 terminal and full streams retained")
    for rows, count in ((actual_prep["process_checks"], 24), (actual_prep["gate_checks"], 74),
                        (actual_source["root_result_checks"], 76)):
        require(type(rows) is list and len(rows) == count
                and all(type(row) is dict and row["pass"] is True for row in rows),
                "complete root process, preparation and actual result checks")
    require(actual_prep["complete_original_durables"] == 13
            and root_result["source_change"]["compiler_caps_unchanged"] == 16
            and root_result["source_change"]["typed_parameters_max"] == max(block_typed)
            and root_result["source_change"]["physical_words_max"] == max(block_physical)
            and root_result["source_change"]["weight_max_instructions"] == 46126
            and root_result["source_change"]["weight_max_blocks"] == 4103,
            "actual repaired-source cost and fixed compiler admission bound")
    stdlib_files = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                    for module in (shutil, tempfile)}
    require(stdlib_files == payload["expected_stdlib_files"], "complete pinned cleanup stdlib identities")
    selection = {
        "schema": "heptakernel.bitmap-predicates-adapter-source-selection.v1",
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
        "source20_publication": publication,
        "source20_actual_process_binding": process,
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
        "schema": "heptakernel.bitmap-predicates-native-adapter-inputs.v1",
        "root": str(root), "files": staged})
    expected_inputs_raw, expected_inputs_id = stable(review / "independent-expected-inputs.json")
    require(inputs_id == expected_inputs_id == payload["expected_inputs_identity"]
            and stable(out / "inputs.json")[0] == expected_inputs_raw,
            "complete independent68 manifest bytes and identities")
    auditor_id = stable(review / "adapter-source-audit.py")[1]
    source_output = base / "source-controls-r2"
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
        "idempotency_key": "hepta-bitmap-predicates-native-adapter-16-source-controls-r2-20261223"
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
        "schema": "heptakernel.bitmap-predicates-native-adapter-preparation.v1",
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
        "source20_publication": publication,
        "source20_actual_process_binding": process,
        "source20_original_tree_unchanged": True, "source20_reruns": 0,
        "source20_root_result": root_result_identity,
        "fixed_compiler_admission": {"blocks": len(block_typed), "edges": len(edge_arguments),
            "typed_max": max(block_typed), "physical_max": max(block_physical),
            "edge_max": max(edge_arguments), "limit_unchanged": 16},
        "fresh_candidate_replacements": sorted(replacements),
        "test_methods": methods, "source_controls": 16,
        "fixed_literal_admission": {"path": literal_path, **literal_identity,
                                    "declaration": "GOLDENS", "rows": len(literal_rows),
                                    "fields_per_row": 7, "entry_counts": literal_entry_counts,
                                    "helper_lookup_ast_equal": True, "project_calls": 0},
        "complete_adapter_inverse_positions": adapter_positions,
        "complete_private_proposal_inverse_positions": native_positions,
        "complete_controls_inverse_positions": controls_positions,
        "complete_auditor_inverse_positions": auditor_positions,
        "complete_preparer_inverse_positions": preparer_positions,
        "independent_controls": controls_identity,
        "independent_controls_parentage": "Complete actual binary51 adapter controls restored by5 whole spans; all16 methods are explicit predicates adaptations. Original predicates source20 and typed interpreter remain data only.",
        "original_control_helper_names": sorted(old_controls_helpers),
        "new_control_helper_names": sorted(controls_helpers),
        "complete_control_helpers_unchanged": sorted(name for name in
            set(old_controls_helpers) & set(controls_helpers)
            if old_controls_helpers[name] == controls_helpers[name]),
        "old_source_or_adapter_suite_executions": 0,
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
        "planned_source_list_rows": {"OBSERVATIONS": 90528, "GOLDEN_OBSERVATIONS": 1536,
                                     "REFUSAL_OBSERVATIONS": 104, "DOMAIN_OBSERVATIONS": 1368},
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

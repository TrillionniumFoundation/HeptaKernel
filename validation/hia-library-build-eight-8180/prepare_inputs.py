#!/usr/bin/env python3
"""Read/hash/AST source preparation only; never import or run candidate modules."""
from pathlib import Path
import ast
import hashlib
import json
import os
import stat
import sys

ROOT = Path("/tmp/heptakernel-hia-library-build-eight-8180-01")
MAX_INPUT = 16 * 1024 ** 2

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and
         0 <= before.st_size <= MAX_INPUT, "Regular bounded input")
    fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size,
                        s.st_mtime_ns, s.st_ctime_ns)
    with path.open("rb") as stream:
        need(fields(os.fstat(stream.fileno())) == fields(before), "Input replaced on open")
        raw = stream.read(MAX_INPUT + 1)
        after_fd = os.fstat(stream.fileno())
    after = path.lstat()
    need(len(raw) <= MAX_INPUT and fields(before) == fields(after_fd) == fields(after),
         "Input changed while reading")
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode),
                 **identity(raw), "allocated_bytes": before.st_blocks * 512}

def main():
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64")
    need(ROOT.resolve(strict=True) == ROOT and ROOT.is_dir(), "Isolated task root")
    target = ROOT / "execution-inputs.json"
    need(not target.exists() and not target.is_symlink(), "Catalog must be fresh")
    config_raw, config_row = read(ROOT / "prepared-source-inputs.json")
    config = json.loads(config_raw)
    need(config["root"] == str(ROOT) and
         config["schema"] == "heptakernel.hia-library-eight-source-preparation-pins.v1",
         "Preparation pins")
    rows, raw_by_role = [], {}
    for item in config["files"]:
        path = ROOT / item["path"]
        need(path.resolve(strict=True) == path, "Source symlink")
        raw, actual = read(path)
        need(all(actual[k] == item[k] for k in ("bytes", "sha256", "git_blob", "mode")),
             "Fixed source identity/mode: " + item["role"])
        rows.append({"role": item["role"], "requested_path": str(path), **actual})
        raw_by_role[item["role"]] = raw
    for item in config["tools"]:
        requested = Path(item["requested_path"])
        path = requested.resolve(strict=True)
        need(str(path) == item["path"], "Tool target changed")
        raw, actual = read(path)
        need(all(actual[k] == item[k] for k in ("bytes", "sha256", "git_blob", "mode")),
             "Tool identity/mode: " + item["role"])
        rows.append({"role": item["role"], "requested_path": str(requested), **actual})
        raw_by_role[item["role"]] = raw
    rows.append({"role": "preparation_config", "requested_path": config_row["path"], **config_row})
    script = Path(__file__).resolve(strict=True)
    script_raw, script_row = read(script)
    rows.append({"role": "preparation_script", "requested_path": str(script), **script_row})

    builder_raw = raw_by_role["builder"].decode()
    original_raw = raw_by_role["support:original/build_hia_libraries.py"].decode()
    fixture_raw = raw_by_role["fixture"].decode()
    original_fixture_raw = raw_by_role["support:original/fixture_once.py"].decode()
    builder, original = ast.parse(builder_raw), ast.parse(original_raw)
    fixture, original_fixture = ast.parse(fixture_raw), ast.parse(original_fixture_raw)
    ast.parse(script_raw.decode())
    def function_text(tree, text, name):
        found = [x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == name]
        need(len(found) == 1, "Unique function " + name)
        return ast.get_source_segment(text, found[0])
    unchanged = []
    for name in ("canonical_object", "limits", "load_manifest", "run_compiler", "build",
                 "read_bounded", "write_new", "write_report"):
        old = function_text(original, original_raw, name)
        new = function_text(builder, builder_raw, name)
        need(old == new, "Complete preserved function: " + name)
        unchanged.append({"function": name, **identity(new.encode())})
    need(function_text(fixture, fixture_raw, "recorded_failure_cases") ==
         function_text(original_fixture, original_fixture_raw, "recorded_failure_cases"),
         "Original simulated failures changed")
    def imports(tree):
        return [ast.dump(n, include_attributes=False) for n in tree.body
                if isinstance(n, (ast.Import, ast.ImportFrom))]
    need(imports(builder) == imports(original), "Product imports changed")
    constants = {x.targets[0].id: ast.literal_eval(x.value) for x in builder.body
                 if isinstance(x, ast.Assign) and len(x.targets) == 1 and
                 isinstance(x.targets[0], ast.Name) and
                 x.targets[0].id in ("MAX_COMPONENTS", "MAX_MANIFEST_COMPONENTS")}
    need(constants == {"MAX_COMPONENTS": 8, "MAX_MANIFEST_COMPONENTS": 64},
         "Selection and inventory bounds")
    future = []
    for name in ("fixture-output-01", "ordinary-output-01"):
        path = ROOT / name
        need(not path.exists() and not path.is_symlink(), "Output must remain fresh")
        future.append({"path": str(path), "absent": True})

    inventory = []
    for path in sorted(ROOT.rglob("*")):
        need(not path.is_symlink(), "Task inventory symlink")
        if path.is_dir():
            continue
        _, record = read(path)
        inventory.append(record)
    union = {x["path"]: x for x in inventory}
    for row in rows:
        if row["path"] not in union:
            union[row["path"]] = {k: row[k] for k in
                ("path", "mode", "bytes", "sha256", "git_blob", "allocated_bytes")}
    logical = sum(x["bytes"] for x in union.values())
    allocated = sum(x["allocated_bytes"] for x in union.values())
    counted = max(logical, allocated)
    reserves = {"fourteen_in_process_fixture_files": 16 * 1024 ** 2,
                "real_build_streams_objects_inputs_reports": 48 * 1024 ** 2,
                "request_and_control_material": 2 * 1024 ** 2,
                "retention_allowance": 16 * 1024 ** 2}
    reserved = sum(reserves.values())
    limit = 128 * 1024 ** 2
    available = os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize
    need(counted + reserved <= limit and available >= counted + reserved, "Inventory budget")
    result = {
        "schema": "heptakernel.hia-library-build-execution-inputs.v1",
        "status": "PREPARATION_ONLY_NO_BUILDER_OR_COMPILER_EXECUTION",
        "root": str(ROOT), "files": rows,
        "complete_existing_task_inventory_before_this_catalog": inventory,
        "counted_union": {"files": len(union), "logical_bytes": logical,
                          "allocated_bytes": allocated, "conservatively_counted_bytes": counted},
        "budget": {"admission_ceiling_bytes": limit,
                   "existing_plus_reserved_bytes": counted + reserved,
                   "reserve_breakdown_bytes": reserves, "reserved_growth_bytes": reserved,
                   "tmp_free_bytes_at_preparation": available,
                   "scope": "Full actual file inventory plus conservative growth; not a realtime filesystem quota or hermetic runtime."},
        "future_outputs": future, "candidate_builder_and_fixture_AST_syntax": "PASS",
        "preserved_product_functions_AST_source_equal": unchanged,
        "original_four_simulated_branches_AST_source_equal": True,
        "product_imports_unchanged": True, "constant_source_values": constants,
        "platform": sys.platform, "machine": os.uname().machine,
        "limits": "Complete source/compiler and six executable identities are pinned. Dynamic loader, shared libraries and Python stdlib are not a closed host SDK.",
        "builder_executions": 0, "fixture_executions": 0,
        "HIA_compiler_calls": 0, "GCC_calls": 0, "native_entries": 0, "guest_entries": 0,
        "refs_moved": 0}
    raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    need(len(raw) <= 1024 ** 2, "Catalog size")
    with target.open("xb") as stream:
        stream.write(raw)
    target.chmod(0o600)
    need(target.read_bytes() == raw, "Catalog full readback")
    print(json.dumps({"status": result["status"], "catalog": {"path": str(target), **identity(raw)},
                      "input_files": len(rows), "inventory_files": len(inventory),
                      "counted_union": result["counted_union"], "budget": result["budget"],
                      "AST_syntax": "PASS", "subject_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()

from pathlib import Path
import hashlib
import json
import os
import stat
import sys

ROOT = Path("/tmp/heptakernel-lcm-8180-01")
REQUEST = {"bytes": 4311, "sha256": "42fbe6d4f2205341b9709bcf70bd7afcb5128f77f99351b71d2db6c5d6334d6b", "git_blob": "83efb39b47a44518cd433d4390309639ebfe6379"}

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()}

def fixed(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def read(path):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink() and before.st_nlink == 1
    assert before.st_size <= 64 * 1024 * 1024
    raw = path.read_bytes()
    after = path.lstat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode), **identity(raw)}

def inventory(root):
    assert root.resolve(strict=True) == root and root.is_dir() and not root.is_symlink()
    rows = {}
    for path in sorted(root.rglob("*")):
        status = path.lstat()
        assert not path.is_symlink()
        if stat.S_ISDIR(status.st_mode):
            continue
        assert len(rows) < 256
        raw, row = read(path)
        rows[str(path.relative_to(root))] = row
    return rows

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
    assert not sys.flags.optimize and __debug__
    assert ROOT.resolve(strict=True) == ROOT
    request_raw, request_row = read(ROOT / "compile-request.json")
    assert identity(request_raw) == REQUEST
    request = json.loads(request_raw)
    assert request["cwd"] == str(ROOT)
    assert request["argv"] == ["/usr/bin/python3", "-I", "-S", "-B", str(ROOT / "compile_once.py")]
    assert not (ROOT / "compile-01").exists() and not (ROOT / "compile-01").is_symlink()
    assert not (ROOT / "preflight.json").exists() and not (ROOT / "preflight.json").is_symlink()
    bindings = {}
    for role in ("source", "source_manifest", "method", "method_relation", "original_method", "original_inventory", "original_qualification", "compiler"):
        raw, row = read(Path(request[role]["path"]))
        assert fixed(row) == fixed(request[role]), role
        bindings[role] = row
    source_ready, _ = read(ROOT / "source-ready.json")
    assert identity(source_ready)["git_blob"] == request["source_ready"]
    source_rows = inventory(ROOT / "source")
    source_ready_data = json.loads(source_ready)
    assert len(source_rows) == len(source_ready_data["entries"]) == 24
    for entry in source_ready_data["entries"]:
        assert entry["path"] in source_rows
        assert fixed(source_rows[entry["path"]]) == fixed(entry)
    relation = json.loads(read(ROOT / "compile-method-relation.json")[0])
    parent = read(ROOT / "original/compile_once.py")[0].decode("utf-8")
    candidate = read(ROOT / "compile_once.py")[0].decode("utf-8")
    assert identity(parent.encode()) == relation["original"]
    assert identity(candidate.encode()) == relation["candidate"]
    forward = parent
    for context in relation["contexts"]:
        assert forward.count(context["original"]) == 1
        forward = forward.replace(context["original"], context["replacement"], 1)
    assert forward == candidate
    reverse = candidate
    for context in reversed(relation["contexts"]):
        assert reverse.count(context["replacement"]) == 1
        reverse = reverse.replace(context["replacement"], context["original"], 1)
    assert reverse == parent and len(relation["contexts"]) == 4
    original = json.loads(read(ROOT / "original49-reference.json")[0])
    original_root = Path(request["charged_roots"]["original_qualification"])
    assert str(original_root) == original["root"]
    original_rows = inventory(original_root)
    assert len(original_rows) == original["count"] == 49
    for row in original["files"]:
        actual = original_rows[row["path"]]
        assert fixed(actual) == fixed(row) and actual["mode"] == row["mode"]
    assert sum(row["bytes"] for row in original_rows.values()) == original["bytes"] == 9995714
    qualification = json.loads(read(Path(request["original_qualification"]["path"]))[0])
    assert qualification["status"] == "PASS"
    python_path = Path("/usr/bin/python3").resolve(strict=True)
    assert str(python_path) == request["python"]["path"]
    _, python = read(python_path)
    assert fixed(python) == fixed(request["python"]) and python["mode"] == request["python"]["mode"]
    assert request["maximum_compiler_invocations"] == 2 and request["per_compiler_timeout_seconds"] == 120
    assert request["child_limits"] == {"CPU_seconds": 120, "AS_bytes": 2147483648, "FSIZE_bytes": 1048576, "CORE_bytes": 0}
    assert request["child_environment"] == {"PATH": "", "LC_ALL": "C"}
    task_rows = inventory(ROOT)
    all_rows = {row["path"]: row for row in [*task_rows.values(), *original_rows.values(), python]}
    assert len(all_rows) == len(task_rows) + len(original_rows) + 1
    physical = sum(row["bytes"] for row in all_rows.values())
    reserve = request["reserved_output_bytes"]
    control = request["receipt_and_control_allowance_bytes"]
    maximum = request["whole_physical_budget_bytes"]
    assert reserve == 10 * 1024 * 1024 and control == 1024 * 1024 and maximum == 128 * 1024 * 1024
    assert physical + reserve + control < maximum
    assert len(all_rows) + 16 < request["maximum_regular_files"] == 256
    free = os.statvfs(ROOT)
    available = free.f_bavail * free.f_frsize
    assert available > reserve + control
    result = {
        "schema": "heptakernel.linux-lcm-compile-preflight.v1",
        "status": "READONLY_PREFLIGHT_PASS_COMPILER_NOT_STARTED",
        "request": request_row, "bindings": bindings,
        "source_files": len(source_rows), "source_ready": identity(source_ready),
        "complete_original49_inventory": original_rows,
        "original49_files": len(original_rows), "original49_bytes": original["bytes"],
        "original_qualification_status": qualification["status"],
        "whole_wrapper_forward_inverse": True, "wrapper_literal_contexts": 4,
        "python": python, "task_inventory_before_receipt": task_rows,
        "physical_files_before_receipt": len(all_rows), "physical_bytes_before_receipt": physical,
        "reserved_output_bytes": reserve, "receipt_and_control_allowance_bytes": control,
        "total_admission_bytes": physical + reserve + control, "maximum_bytes": maximum,
        "tmp_available_bytes_at_check": available, "compile_output_absent": True,
        "scope": "Only ordinary file reads, hashes, JSON and literal relation checks. No candidate Python module, HIA, compiler, assembler or native image was executed.",
        "budget_scope": "Inventory admission plus planned allowances; not a live filesystem quota.",
        "supervision_scope": request["supervision_scope"],
        "compiler_calls": 0, "GCC_calls": 0, "native_calls": 0, "guest_calls": 0
    }
    raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    assert len(raw) < control
    with (ROOT / "preflight.json").open("xb") as handle:
        assert handle.write(raw) == len(raw)
    (ROOT / "preflight.json").chmod(0o600)
    assert read(ROOT / "preflight.json")[0] == raw
    assert not (ROOT / "compile-01").exists()
    print(json.dumps({"status": result["status"], "report": identity(raw),
        "physical_bytes_with_receipt": physical + len(raw),
        "physical_with_receipt_and_output_allowance": physical + len(raw) + reserve,
        "physical_files_with_receipt": len(all_rows) + 1,
        "maximum_bytes": maximum, "compiler_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()

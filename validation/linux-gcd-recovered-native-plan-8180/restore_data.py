from pathlib import Path
import base64
import hashlib
import json
import os
import stat
import sys

ROOT = Path("/tmp/heptakernel-gcd-8180-recovered-01")
INPUTS = {"bytes":282935,"sha256":"52681d52983340d4e1d8e87aa85c06387a1610d61ee80cd33805ac694d48db16","git_blob":"444e99da9aee01bd0b6124b2994f431f7fe630b0"}
MAX_FILE = 64 * 1024 * 1024
MAX_ALL = 128 * 1024 * 1024

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def need(value, message):
    if not value:
        raise ValueError(message)

def read(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and before.st_nlink == 1, "ordinary input: " + str(path))
    need(before.st_size <= MAX_FILE, "member cap")
    raw = path.read_bytes()
    after = path.lstat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "changed input")
    return raw, {**identity(raw), "mode": stat.S_IMODE(before.st_mode), "path": str(path)}

def fixed(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def inventory(root):
    need(root.resolve(strict=True) == root and root.is_dir() and not root.is_symlink(), "canonical directory")
    rows = {}
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        need(not path.is_symlink(), "inventory symlink")
        if stat.S_ISDIR(st.st_mode):
            continue
        _, row = read(path)
        rows[str(path)] = row
    return rows

def target(relative):
    p = Path(relative)
    need(not p.is_absolute() and str(p) == relative and relative and all(part not in ("", ".", "..") for part in p.parts), "relative data path")
    return ROOT / p

def write(path, raw, mode=0o600):
    need(len(raw) <= MAX_FILE and not path.exists() and not path.is_symlink(), "new bounded file")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    need(path.parent.resolve(strict=True) == path.parent, "canonical parent")
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    path.chmod(mode)
    actual, row = read(path)
    need(actual == raw and row["mode"] == mode, "complete output readback")
    return row

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode, "isolated Python")
    need(len(sys.argv) == 2 and len(sys.argv[1]) == 40, "expected source identity argument")
    own, own_row = read(Path(__file__))
    need(identity(own)["git_blob"] == sys.argv[1], "frozen restoration method")
    initial = inventory(ROOT)
    need(set(initial) == {str(ROOT / "restore_data.py"), str(ROOT / "restore-data-inputs.json")}, "fresh root contains only frozen restoration source and payload")
    need(not Path("/tmp/heptakernel-gcd-8180-01").exists() and not Path("/tmp/heptakernel-gcd-seal-8180-01").exists(), "old task roots must remain absent")
    input_raw, input_row = read(ROOT / "restore-data-inputs.json")
    need(identity(input_raw) == INPUTS, "complete frozen restoration payload")
    plan = json.loads(input_raw)
    need(plan["root"] == str(ROOT) and plan["whole_physical_budget_bytes"] == MAX_ALL and plan["maximum_file_bytes"] == MAX_FILE, "fixed root and caps")
    prepared = {}
    expected_modes = {}
    for row in plan["files"]:
        path = target(row["path"])
        need(str(path) not in prepared and row["mode"] == 0o600, "unique data target")
        raw = row["text"].encode("utf-8")
        need(identity(raw) == fixed(row), "whole frozen source bytes")
        prepared[str(path)] = raw
        expected_modes[str(path)] = row["mode"]
    for row in plan["derived_files"]:
        path = target(row["path"])
        need(str(path) not in prepared and row["mode"] == 0o600, "unique recovered binary target")
        if row.get("empty") is True:
            raw = b""
        else:
            encoded = prepared[str(target(row["from_base64"]))]
            need(encoded.endswith(b"\n") and encoded.count(b"\n") == 1, "canonical base64 LF")
            raw = base64.b64decode(encoded[:-1], validate=True)
            need(base64.b64encode(raw) + b"\n" == encoded, "complete canonical base64")
        need(identity(raw) == fixed(row), "decoded original stream identity")
        prepared[str(path)] = raw
        expected_modes[str(path)] = row["mode"]
    need(len(prepared) == 35, "30 text copies and five exact derived binary/empty copies")
    obj = prepared[str(ROOT / "compile-01/gcd.o")]
    report = json.loads(prepared[str(ROOT / "compile-01/report.json")])
    need(identity(obj) == plan["original_object"] == report["object"], "original object identity")
    need(report["status"] == "DOUBLE_COMPILE_IDENTICAL" and len(report["commands"]) == 2, "saved original compilation result")
    for index, command in enumerate(report["commands"], 1):
        out = prepared[str(ROOT / ("compile-01/compile-" + str(index) + ".stdout"))]
        err = prepared[str(ROOT / ("compile-01/compile-" + str(index) + ".stderr"))]
        need(command["exit_code"] == 0 and out == obj and err == b"", "saved two complete streams")
        need(identity(out) == command["stdout"] and identity(err) == command["stderr"], "saved stream identities")
    qualification = plan["qualification"]
    qroot = Path(qualification["qualification_root"])
    qrows = inventory(qroot)
    projected = {str(Path(path).relative_to(qroot)): {**fixed(row), "mode": row["mode"]} for path, row in qrows.items()}
    need(projected == qualification["files"] and len(projected) == 49, "all original qualification byte/mode identities")
    tools = {}
    for expected in plan["host_executables_and_helpers"]:
        path = Path(expected["requested"]).resolve(strict=True)
        need(str(path) == expected["path"], "fixed host canonical path")
        _, row = read(path)
        need(fixed(row) == fixed(expected) and row["mode"] == expected["mode"], "fixed tool/helper bytes and mode")
        tools[str(path)] = row
    need(len(tools) == 8, "six host executables and two source helpers")
    known = {**qrows, **tools, **initial}
    need(len(known) == len(qrows) + len(tools) + len(initial), "disjoint actual physical paths")
    projected_bytes = sum(row["bytes"] for row in known.values()) + sum(len(raw) for raw in prepared.values())
    reserve = plan["restoration_receipt_reserve_bytes"]
    need(reserve == 1024 * 1024 and projected_bytes + reserve <= MAX_ALL, "whole data recovery budget")
    written = {}
    for path, raw in prepared.items():
        written[path] = write(Path(path), raw, expected_modes[path])
    actual = inventory(ROOT)
    need(set(actual) == set(initial) | set(written), "complete restored data set")
    for path, row in written.items():
        need(actual[path] == row, "whole restored data inventory")
    need(read(Path(__file__))[0] == own and read(ROOT / "restore-data-inputs.json")[0] == input_raw, "restoration inputs unchanged")
    need(inventory(qroot) == qrows, "shared qualification unchanged")
    for path, row in tools.items():
        need(read(Path(path))[1] == row, "host tool/helper unchanged")
    physical = sum(row["bytes"] for row in actual.values()) + sum(row["bytes"] for row in qrows.values()) + sum(row["bytes"] for row in tools.values())
    need(physical == projected_bytes, "whole measured recovery total")
    result = {"schema": "heptakernel.gcd-recovered-data-receipt.v1", "status": "RESTORED_DATA_IDENTITIES_PASS_NO_SUBJECT",
        "root": str(ROOT), "method": own_row, "inputs": input_row, "restored_files": written,
        "restored_data_file_count": len(written), "restored_data_bytes": sum(row["bytes"] for row in written.values()),
        "whole_task_before_receipt": actual, "original_qualification_inventory": qrows, "host_executables_and_helpers": tools,
        "original_object": plan["original_object"], "original_compile_report": plan["original_compile_report"],
        "all_original_stream_bytes_recovered": True, "qualification49_unchanged": True,
        "current_physical_bytes_before_receipt": physical, "receipt_reserve_bytes": reserve, "maximum": MAX_ALL,
        "copy_provenance": "New verified data recovery from frozen Git text and canonical Base64. It is not the original physical scene or the uncompleted original 37-member archive.",
        "historical_original_archive_status": "NOT_COMPLETED", "new_HIA_compiler_calls": 0, "new_GCC_calls": 0,
        "new_native_entries": 0, "new_guest_entries": 0, "native_execution_admitted": False}
    raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    need(len(raw) < reserve, "restoration receipt cap")
    receipt = write(ROOT / "data-restoration.json", raw)
    need(physical + receipt["bytes"] <= MAX_ALL, "receipt charged")
    print(json.dumps({"status": result["status"], "report": fixed(receipt), "restored_data_files": len(written),
        "task_files_after_receipt": len(actual) + 1, "physical_after_receipt": physical + receipt["bytes"],
        "object": plan["original_object"], "subject_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()

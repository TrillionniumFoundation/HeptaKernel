from pathlib import Path
import ast
import hashlib
import json
import os
import stat
import struct
import sys

ROOT = Path(__file__).resolve().parent
MANIFEST_GIT = "aa5a348315972af310c9dd60bf8144f1d273885e"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}

def read_regular(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "nonregular input " + str(path))
    data = path.read_bytes()
    after = path.lstat()
    keys = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    need(all(getattr(before, k) == getattr(after, k) for k in keys), "changed while read " + str(path))
    return data, after

def inventory_row(path, data, st, role):
    return {"path": str(path), "role": role, **identity(data), "mode": format(stat.S_IMODE(st.st_mode), "04o"),
            "device": str(st.st_dev), "inode": str(st.st_ino), "allocated_bytes": st.st_blocks * 512}

def main():
    need(str(ROOT) == "/tmp/heptakernel-ether-crc-8180-01", "unexpected task root")
    need(stat.S_IMODE(ROOT.lstat().st_mode) == 0o700 and not ROOT.is_symlink(), "unsafe task root")
    need(sys.executable == "/usr/bin/python3.13", "unexpected Python executable")
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode, "unexpected Python flags")
    need(not (ROOT / "compile-01").exists() and not (ROOT / "compile-01").is_symlink(), "compile output already exists")
    need(not (ROOT / "native-01").exists() and not (ROOT / "native-01").is_symlink(), "native output already exists")
    need(not (ROOT / "preflight.json").exists(), "preflight receipt already exists")
    manifest_data, _ = read_regular(ROOT / "compile-plan/expected-inputs.json")
    need(identity(manifest_data)["git_blob"] == MANIFEST_GIT, "manifest changed")
    manifest = json.loads(manifest_data)
    expected = {row["path"]: row for row in manifest["entries"]}
    need(len(expected) == len(manifest["entries"]), "duplicate manifest paths")
    fixed = set(expected) | {"compile-plan/expected-inputs.json", "preflight.py"}
    files, directories = [], []
    for current, names, filenames in os.walk(ROOT, followlinks=False):
        directory = Path(current)
        st = directory.lstat()
        need(stat.S_ISDIR(st.st_mode) and not directory.is_symlink(), "nonregular directory")
        directories.append({"path": str(directory), "device": str(st.st_dev), "inode": str(st.st_ino),
                            "mode": format(stat.S_IMODE(st.st_mode), "04o"), "allocated_bytes": st.st_blocks * 512})
        for name in names:
            p = directory / name
            need(not p.is_symlink() and stat.S_ISDIR(p.lstat().st_mode), "symlink/non-directory")
        for name in filenames:
            p = directory / name
            data, st = read_regular(p)
            relative = p.relative_to(ROOT).as_posix()
            need(relative in fixed, "unexpected task file " + relative)
            need(stat.S_IMODE(st.st_mode) == 0o600, "unexpected staged mode " + relative)
            if relative in expected:
                wanted = expected[relative]
                need(identity(data) == {k: wanted[k] for k in ("bytes", "sha256", "git_blob")}, "input identity " + relative)
            files.append(inventory_row(p, data, st, "task_input"))
    need({str(Path(row["path"]).relative_to(ROOT)) for row in files} == fixed, "missing input")
    plan = json.loads(read_regular(ROOT / "compile-plan/bound-plan.json")[0])
    relation = json.loads(read_regular(ROOT / "compile-plan/method-relation.json")[0])
    candidate = read_regular(ROOT / "compile_once.py")[0]
    parent = read_regular(ROOT / "original/crc16-double-compile.py")[0]
    ancestor = read_regular(ROOT / "original/and-double-compile.py")[0]
    need(identity(candidate) == plan["method"] == relation["candidate"], "method identity")
    need(identity(parent) == plan["parent_method"] == relation["parent"], "parent identity")
    need(identity(ancestor) == plan["ancestor_method"] == relation["ancestor"], "ancestor identity")
    forward = parent.decode("utf-8")
    for patch in relation["patches"]:
        need(forward.count(patch["before"]) == 1, "ambiguous forward context")
        forward = forward.replace(patch["before"], patch["after"], 1)
    need(forward.encode("utf-8") == candidate, "forward reconstruction")
    inverse = candidate.decode("utf-8")
    for patch in reversed(relation["patches"]):
        need(inverse.count(patch["after"]) == 1, "ambiguous inverse context")
        inverse = inverse.replace(patch["after"], patch["before"], 1)
    need(inverse.encode("utf-8") == parent, "inverse reconstruction")
    need(len(relation["patches"]) == 4, "unexpected patch count")
    ast.parse(candidate, filename="compile_once.py")
    ast.parse(parent, filename="original/crc16-double-compile.py")
    ast.parse(ancestor, filename="original/and-double-compile.py")
    tools = []
    compiler_info = None
    for wanted in plan["expected_tools"]:
        p = Path(wanted["path"])
        data, st = read_regular(p)
        need(identity(data) == {k: wanted[k] for k in ("bytes", "sha256", "git_blob")}, "tool identity " + wanted["role"])
        row = inventory_row(p, data, st, wanted["role"])
        tools.append(row)
        if wanted["role"] == "qualified_compiler":
            need(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01", "compiler ELF64LE")
            need(struct.unpack_from("<HH", data, 16) == (2, 62), "compiler ET_EXEC x86_64")
            phoff = struct.unpack_from("<Q", data, 32)[0]
            phentsize, phnum = struct.unpack_from("<HH", data, 54)
            need(phentsize == 56 and phoff + phentsize * phnum <= len(data), "compiler program table bounds")
            types = [struct.unpack_from("<I", data, phoff + i * phentsize)[0] for i in range(phnum)]
            need(3 not in types, "compiler PT_INTERP")
            compiler_info = {"ELF64_little_endian": True, "ET_EXEC": True, "machine": 62,
                             "program_header_count": phnum, "program_header_types": types, "PT_INTERP_present": False}
    unique = {}
    for row in files + tools:
        key = (row["device"], row["inode"])
        if key in unique:
            need(unique[key]["bytes"] == row["bytes"] and unique[key]["sha256"] == row["sha256"], "aliased inode mismatch")
        else:
            unique[key] = row
    logical = sum(row["bytes"] for row in unique.values())
    allocated = sum(row["allocated_bytes"] for row in unique.values())
    unique_dirs = {(row["device"], row["inode"]): row for row in directories}
    directory_allocated = sum(row["allocated_bytes"] for row in unique_dirs.values())
    reserve = plan["budget"]["reserve_bytes"]
    receipt_allowance = plan["budget"]["preflight_receipt_allowance_bytes"]
    cap = plan["budget"]["physical_cap_bytes"]
    need(logical + reserve + receipt_allowance < cap, "logical budget")
    need(allocated + directory_allocated + reserve + receipt_allowance < cap, "allocated budget")
    fs = os.statvfs(ROOT)
    free = fs.f_bavail * fs.f_frsize
    need(free > reserve + receipt_allowance, "insufficient task filesystem reserve")
    report = {"schema": "heptakernel.ether-crc-double-compile-preflight.v1", "status": "PREFLIGHT_PASS_SUBJECT_NOT_STARTED",
              "root": str(ROOT), "request": plan["request"],
              "python_flags": {"executable": sys.executable, "isolated": sys.flags.isolated,
                               "no_site": sys.flags.no_site, "dont_write_bytecode": sys.dont_write_bytecode},
              "manifest": identity(manifest_data), "method": identity(candidate), "parent": identity(parent),
              "forward_full_match": True, "inverse_full_match": True, "patch_contexts": 4,
              "fresh_outputs": {"compile-01": True, "native-01": True},
              "source_ready": plan["source_ready"], "source": plan["candidate_source"],
              "files": sorted(files, key=lambda r: r["path"]), "tools": tools,
              "directories": sorted(directories, key=lambda r: r["path"]),
              "compiler_ELF": compiler_info,
              "physical_budget": {"task_file_paths": len(files), "tool_paths": len(tools),
                                  "unique_physical_files": len(unique), "logical_bytes": logical,
                                  "allocated_file_bytes": allocated, "allocated_directory_bytes": directory_allocated,
                                  "reserve_bytes": reserve, "receipt_allowance_bytes": receipt_allowance,
                                  "logical_plus_reserve_and_receipt": logical + reserve + receipt_allowance,
                                  "allocated_plus_directories_reserve_receipt": allocated + directory_allocated + reserve + receipt_allowance,
                                  "cap_bytes": cap, "task_filesystem_available_bytes": free},
              "HIA_compiler_calls": 0, "GCC_builds": 0, "native_calls": 0, "guest_entries": 0,
              "scope": "Full input/tool bytes and physical file inventory; AST parse and exact four-context method reconstruction only. No compiler/C/ELF subject executed. Shared-library/SDK custody is not claimed."}
    raw = (json.dumps(report, indent=2) + "\n").encode()
    need(len(raw) <= receipt_allowance, "receipt exceeds reserved allowance")
    with (ROOT / "preflight.json").open("xb") as stream:
        stream.write(raw)
    (ROOT / "preflight.json").chmod(0o600)
    print(json.dumps({"status": report["status"], "receipt": identity(raw), "physical_budget": report["physical_budget"]}, sort_keys=True))

if __name__ == "__main__":
    main()

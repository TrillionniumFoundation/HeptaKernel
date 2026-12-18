from pathlib import Path
import ast
import hashlib
import json
import os
import stat
import struct
import sys
import gzip
import io
import tarfile

ROOT = Path(__file__).resolve().parent
MANIFEST_GIT = "ec22372c03e217693294130efb4aecb5c5337df9"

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
    need(str(ROOT) == "/tmp/heptakernel-ether-crc-8180-01", "task root")
    need(sys.executable == "/usr/bin/python3.13" and sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode, "Python flags")
    need(not (ROOT / "native-01").exists() and not (ROOT / "native-01").is_symlink(), "fresh native output")
    need(not (ROOT / "native-plan/preflight.json").exists(), "fresh preflight receipt")
    manifest_raw, _ = read_regular(ROOT / "native-plan/expected-inputs.json")
    need(identity(manifest_raw)["git_blob"] == MANIFEST_GIT, "frozen native inputs")
    expected = {r["path"]: r for r in json.loads(manifest_raw)["entries"]}
    fixed = set(expected) | {"native-plan/expected-inputs.json", "native-preflight.py"}
    files, directories = [], []
    for current, names, filenames in os.walk(ROOT, followlinks=False):
        directory = Path(current); ds = directory.lstat()
        need(stat.S_ISDIR(ds.st_mode) and not directory.is_symlink(), "ordinary directory")
        directories.append({"path": str(directory), "device": str(ds.st_dev), "inode": str(ds.st_ino), "allocated_bytes": ds.st_blocks * 512})
        for name in names:
            p = directory / name
            need(stat.S_ISDIR(p.lstat().st_mode) and not p.is_symlink(), "ordinary descendant directory")
        for name in filenames:
            p = directory / name; raw, st = read_regular(p); rel = p.relative_to(ROOT).as_posix()
            need(rel in fixed, "unexpected native input")
            row = inventory_row(p, raw, st, "task_input")
            if rel in expected:
                need(all(row[k] == expected[rel][k] for k in ("bytes", "sha256", "git_blob", "mode")), "frozen input " + rel)
            else:
                need(row["mode"] == "0600", "new preflight mode")
            files.append(row)
    need({Path(r["path"]).relative_to(ROOT).as_posix() for r in files} == fixed, "complete native input set")
    plan = json.loads(read_regular(ROOT / "native-plan/bound-plan.json")[0])
    method = read_regular(ROOT / "native_once.py")[0]
    parent = read_regular(ROOT / "original/crc16-native.py")[0]
    relation = json.loads(read_regular(ROOT / "native-plan/method-relation.json")[0])
    need(identity(method) == plan["method"] == relation["candidate"], "native method identity")
    need(identity(parent) == plan["direct_parent"] == relation["direct_parent"], "native parent identity")
    forward = parent.decode()
    for context in relation["contexts"]:
        need(forward.count(context["before"]) == 1, "unique native forward")
        forward = forward.replace(context["before"], context["after"], 1)
    need(forward.encode() == method, "complete native forward")
    inverse = method.decode()
    for context in reversed(relation["contexts"]):
        need(inverse.count(context["after"]) == 1, "unique native inverse")
        inverse = inverse.replace(context["after"], context["before"], 1)
    need(inverse.encode() == parent and len(relation["contexts"]) == 14, "complete native inverse")
    ast.parse(method); ast.parse(parent)
    base = read_regular(ROOT / "source-review/three-object-review-original.js")[0]
    repaired = read_regular(ROOT / "native-plan/linked-byte-review.js")[0]
    repair = json.loads(read_regular(ROOT / "native-plan/linked-byte-method-relation.json")[0])
    need(identity(base) == repair["base"] and identity(repaired) == repair["candidate"] == plan["repaired_linked_helper"], "linked helper identities")
    check = base.decode()
    for context in repair["contexts"]:
        need(check.count(context["before"]) == 1, "unique linked forward")
        check = check.replace(context["before"], context["after"], 1)
    need(check.encode() == repaired, "complete linked forward")
    for context in reversed(repair["contexts"]):
        need(check.count(context["after"]) == 1, "unique linked inverse")
        check = check.replace(context["after"], context["before"], 1)
    need(check.encode() == base and len(repair["contexts"]) == 2, "complete linked inverse")
    need(Path("/usr/bin/gcc").resolve(strict=True) == Path("/usr/bin/x86_64-linux-gnu-gcc-14"), "actual GCC resolution")
    tools = []
    for wanted in plan["expected_host_tools"]:
        raw, st = read_regular(Path(wanted["path"]))
        need(identity(raw) == {k: wanted[k] for k in ("bytes", "sha256", "git_blob")}, "host tool " + wanted["role"])
        need(raw[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", raw, 18)[0] == 62, "host ELF64LE x86-64")
        tools.append(inventory_row(Path(wanted["path"]), raw, st, wanted["role"]))
    old_preflight = json.loads(read_regular(ROOT / "preflight.json")[0])
    preserved = []
    for old in old_preflight["files"] + old_preflight["tools"]:
        raw, st = read_regular(Path(old["path"])); row = inventory_row(Path(old["path"]), raw, st, old["role"])
        need(all(row[k] == old[k] for k in ("bytes", "sha256", "git_blob", "mode")), "original compile inventory changed")
        preserved.append(row)
    originals = []
    for wanted in plan["object_inputs"]:
        raw, st = read_regular(Path(wanted["original_path"]))
        need(identity(raw) == {k: wanted[k] for k in ("bytes", "sha256", "git_blob")}, "original object identity")
        copied, _ = read_regular(ROOT / wanted["local_path"])
        need(copied == raw, "provider or wrapper copy differs")
        originals.append(inventory_row(Path(wanted["original_path"]), raw, st, wanted["role"]))
    archive_manifest_raw, _ = read_regular(ROOT / "compile-evidence/manifest.json")
    archive_manifest = json.loads(archive_manifest_raw)
    compressed, _ = read_regular(ROOT / "compile-evidence/originals.tar.gz")
    encoded, _ = read_regular(ROOT / "compile-evidence/originals.tar.gz.base64")
    need(identity(compressed) == archive_manifest["archive"] and identity(encoded) == archive_manifest["archive_base64"], "original archive identities")
    members_preserved = []
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(compressed)), mode="r:") as archive:
        members = archive.getmembers()
        need([m.name for m in members] == [r["path"] for r in archive_manifest["members"]], "all archive names")
        need(len(members) == archive_manifest["member_count"] == 56, "archive member count")
        for member, expected_member in zip(members, archive_manifest["members"]):
            path = Path(member.name)
            need(not path.is_absolute() and ".." not in path.parts and member.isfile(), "ordinary archive member")
            raw, st = read_regular(ROOT / path)
            need(archive.extractfile(member).read() == raw, "archive full original bytes")
            need(identity(raw) == {k: expected_member[k] for k in ("bytes", "sha256", "git_blob")}, "archive original identity")
            need(format(member.mode, "04o") == format(stat.S_IMODE(st.st_mode), "04o") == expected_member["mode"], "archive original mode")
            members_preserved.append({"path": member.name, "mode": expected_member["mode"], **identity(raw)})
    unique = {}
    for row in files + tools + preserved + originals:
        key = (row["device"], row["inode"])
        if key in unique:
            need(all(row[k] == unique[key][k] for k in ("bytes", "sha256", "git_blob")), "physical alias mismatch")
        else:
            unique[key] = row
    logical = sum(row["bytes"] for row in unique.values())
    allocated = sum(row["allocated_bytes"] for row in unique.values())
    directory_allocated = sum(r["allocated_bytes"] for r in {(d["device"], d["inode"]): d for d in directories}.values())
    reserve = plan["budget"]["reserve_bytes"]
    allowance = plan["budget"]["preflight_receipt_allowance_bytes"]
    cap = plan["budget"]["physical_cap_bytes"]
    need(max(logical, allocated + directory_allocated) + reserve + allowance < cap, "complete native physical budget")
    fs = os.statvfs(ROOT); available = fs.f_bavail * fs.f_frsize
    need(available > reserve + allowance, "native physical reserve")
    report = {"schema": "heptakernel.ether-crc-three-object-native-preflight.v1",
              "status": "ALL_INPUTS_AND_TOOLS_PASS_NO_NATIVE_STARTED",
              "root": str(ROOT), "request": plan["request"], "manifest": identity(manifest_raw),
              "method": identity(method), "parent": identity(parent), "native_contexts": 14,
              "method_forward_and_inverse_full_equal": True, "linked_helper": identity(repaired),
              "linked_repair_contexts": 2, "linked_forward_and_inverse_full_equal": True,
              "fresh_native_output": True, "python_flags": {"executable": sys.executable,
                  "isolated": sys.flags.isolated, "no_site": sys.flags.no_site, "dont_write_bytecode": sys.dont_write_bytecode},
              "all_task_files": sorted(files, key=lambda r: r["path"]), "host_tools": tools,
              "preserved_compile_preflight": preserved, "preserved_compile_archive_members": members_preserved,
              "archive_manifest": identity(archive_manifest_raw), "archive": identity(compressed),
              "original_object_paths": originals, "directory_inventory": sorted(directories, key=lambda r:r["path"]),
              "physical_budget": {"task_file_paths": len(files), "native_tools": len(tools),
                   "original_compile_inventory_paths": len(preserved), "original_object_paths": len(originals),
                   "unique_physical_files": len(unique), "logical_bytes": logical, "allocated_file_bytes": allocated,
                   "allocated_directory_bytes": directory_allocated, "reserve_bytes": reserve,
                   "receipt_allowance_bytes": allowance, "logical_plus_reserve_and_receipt": logical+reserve+allowance,
                   "allocated_plus_directories_reserve_receipt": allocated+directory_allocated+reserve+allowance,
                   "cap_bytes": cap, "task_filesystem_available_bytes": available},
              "provider_native_qualification_gate": plan["provider_qualification"],
              "actual_new_HIA_compiler_calls": 0, "actual_GCC_builds": 0, "actual_native_runs": 0, "guest_entries": 0,
              "scope": "Full file reads, exact method reconstruction, AST parsing and archive data checks only. No GCC, subject or original helper module main is executed."}
    raw = (json.dumps(report, indent=2) + "\n").encode()
    need(len(raw) <= allowance, "preflight receipt allowance")
    with (ROOT / "native-plan/preflight.json").open("xb") as stream:
        stream.write(raw)
    (ROOT / "native-plan/preflight.json").chmod(0o600)
    print(json.dumps({"status": report["status"], "receipt": identity(raw), "physical_budget": report["physical_budget"]}, sort_keys=True))

if __name__ == "__main__":
    main()

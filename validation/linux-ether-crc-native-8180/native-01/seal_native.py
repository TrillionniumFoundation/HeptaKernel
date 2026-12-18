from pathlib import Path
import ast
import hashlib
import json
import os
import stat
import struct
import sys
import base64
import gzip
import io
import tarfile

ROOT = Path(__file__).resolve().parent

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

EVIDENCE = ROOT / "native-evidence"
need(not EVIDENCE.exists() and not EVIDENCE.is_symlink(), "fresh native evidence")
cache = {}
def get(path):
    path = Path(path); key = str(path)
    if key not in cache:
        raw, st = read_regular(path)
        cache[key] = (raw, st)
    return cache[key]
def write_new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(path.read_bytes() == raw, "evidence complete readback")
preflight = json.loads(get(ROOT / "native-plan/preflight.json")[0])
plan = json.loads(get(ROOT / "native-plan/bound-plan.json")[0])
post = []
for old in preflight["all_task_files"] + preflight["host_tools"] + preflight["preserved_compile_preflight"] + preflight["original_object_paths"]:
    raw, st = get(old["path"])
    row = inventory_row(Path(old["path"]), raw, st, old["role"])
    need(all(row[k] == old[k] for k in ("bytes", "sha256", "git_blob", "mode")), "frozen input/tool changed: " + old["path"])
    post.append(row)
report_raw = get(ROOT / "native-01/report.json")[0]; report = json.loads(report_raw)
need(report["status"] == "NATIVE_BYTE_SEMANTICS_PASS" and len(report["commands"]) == 2, "single successful native campaign")
initial = json.loads(get(ROOT / "native-exec-initial.json")[0])
terminal = json.loads(get(ROOT / "native-exec-terminal.json")[0])
need(initial["chunk_id"] == "c51b31" and initial["session_id"] == 77438 and initial["output"] == "", "real initial session")
need(terminal["chunk_id"] == "5541ee" and terminal["exit_code"] == 0 and "session_id" not in terminal, "real terminal")
need(json.loads(terminal["output"]) == report and get(ROOT / "native-exec-output.txt")[0].decode() == initial["output"] + terminal["output"], "complete original tool output")
for command in report["commands"]:
    need(command["exit_code"] == 0 and command["cleanup"]["closed"] and not command["cleanup"]["signals"] and not command["cleanup"]["reaped"], "owned command closure")
    for suffix in ("stdout", "stderr"):
        raw = get(ROOT / "native-01" / (command["label"] + "." + suffix))[0]
        need(identity(raw) == command[suffix], "original complete stream identity")
        if suffix == "stderr" or command["label"] == "gcc-build":
            need(raw == b"", "empty GCC or stderr stream")
need(report["final_cleanup"]["closed"] and not report["final_cleanup"]["signals"] and not report["final_cleanup"]["reaped"], "final owned closure")
stdout = get(ROOT / "native-01/native.stdout")[0]
need(json.loads(stdout) == report["result"] and len(stdout) == 419, "exact native stdout")
native = get(ROOT / "native-01/ether-crc-native")[0]
need(identity(native) == report["native"], "saved image identity")
linked_raw = get(ROOT / "native-linked-byte-review.json")[0]; linked = json.loads(linked_raw)
need(linked["status"] == "COMPLETE_THREE_OBJECT_LINKED_TEXT_METADATA_AND_RELOCATIONS_PASS" and linked["native"] == report["native"], "complete repaired linked review")
need(sum(r["bytes"] for r in linked["linked_HIA_text"]) == 7780 and linked["complete_metadata"]["bytes"] == 3296 and len(linked["resolved_external_calls"]) == 3, "full linked extents")
need(linked["native_relocation_write_extents_checked"] == len(linked["native_relocation_write_extents"]) == 14, "all native relocation write ranges")
need(get(ROOT / "native-01/ether-crc-native.base64")[0] == base64.b64encode(native) + b"\n", "canonical saved image base64")
old_manifest_raw = get(ROOT / "compile-evidence/manifest.json")[0]
old_manifest = json.loads(old_manifest_raw)
old_gzip = get(ROOT / "compile-evidence/originals.tar.gz")[0]
need(identity(old_gzip) == old_manifest["archive"], "old archive unchanged")
with tarfile.open(fileobj=io.BytesIO(gzip.decompress(old_gzip)), mode="r:") as archive:
    members = archive.getmembers()
    need([m.name for m in members] == [r["path"] for r in old_manifest["members"]] and len(members) == 56, "all old archive members")
    for member, expected in zip(members, old_manifest["members"]):
        raw, st = get(ROOT / member.name)
        need(member.isfile() and archive.extractfile(member).read() == raw, "old archive complete original bytes")
        need(format(member.mode, "04o") == expected["mode"] == format(stat.S_IMODE(st.st_mode), "04o"), "old archive mode")
        need(identity(raw) == {k: expected[k] for k in ("bytes", "sha256", "git_blob")}, "old archive identity")
native_initial_names = {"native_once.py", "original/crc16-native.py", "native-plan/method-relation.json",
    "native-plan/linked-byte-review.js", "native-plan/linked-byte-method-relation.json",
    "native-plan/linked-byte-independent-review.json", "native-plan/bound-plan.json"}
frozen_entries = json.loads(get(ROOT / "native-plan/expected-inputs.json")[0])["entries"]
baseline = [r for r in frozen_entries if r["path"] not in native_initial_names]
need(len(frozen_entries) == 71 and len(baseline) == 64, "complete pre-native compile baseline")
baseline_names = {r["path"] for r in baseline}
current, directories = [], []
for path in sorted(ROOT.rglob("*")):
    need(not path.is_symlink(), "no task symlink")
    if path.is_dir():
        st = path.lstat(); directories.append((st.st_dev, st.st_ino, st.st_blocks * 512))
    elif path.is_file():
        raw, st = get(path); current.append((path.relative_to(ROOT).as_posix(), raw, st))
for expected in baseline:
    raw, st = get(ROOT / expected["path"])
    need(identity(raw) == {k: expected[k] for k in ("bytes", "sha256", "git_blob")} and format(stat.S_IMODE(st.st_mode), "04o") == expected["mode"], "baseline changed")
delta = [r for r in current if r[0] not in baseline_names]
physical = {}
for raw, st in cache.values():
    key = (st.st_dev, st.st_ino)
    value = (len(raw), st.st_blocks * 512)
    need(key not in physical or physical[key] == value, "physical alias dimensions")
    physical[key] = value
logical = sum(v[0] for v in physical.values()); allocated = sum(v[1] for v in physical.values())
directory_allocated = sum({(d,i):n for d,i,n in directories}.values())
reserve, allowance, cap = 60 * 1024**2, 262144, 128 * 1024**2
need(max(logical, allocated + directory_allocated) + reserve + allowance < cap, "complete physical inventory plus reserve")
fs = os.statvfs(ROOT); available = fs.f_bavail * fs.f_frsize
need(available > reserve + allowance, "delta evidence physical reserve")
def entries(rows):
    return [{"path": name, "mode": format(stat.S_IMODE(st.st_mode), "04o"), **identity(raw)} for name,raw,st in rows]
budget = {"unique_physical_files_before_custody_and_evidence": len(physical), "logical_bytes": logical,
    "allocated_file_bytes": allocated, "allocated_directory_bytes": directory_allocated, "reserve_bytes": reserve,
    "receipt_allowance_bytes": allowance, "logical_plus_reserve_and_receipt": logical+reserve+allowance,
    "allocated_plus_directories_reserve_receipt": allocated+directory_allocated+reserve+allowance,
    "cap_bytes": cap, "task_filesystem_available_bytes": available}

custody = {"schema": "heptakernel.ether-crc-native-post-custody.v1",
    "status": "ALL_FROZEN_INPUTS_TOOLS_PROVIDERS_AND_ARCHIVED_ORIGINALS_UNCHANGED",
    "actual_subject_counts_this_phase": {"GCC_builds": 1, "native_runs": 1, "HIA_compiler_calls": 0, "guest_entries": 0},
    "exact_native_method": identity(get(ROOT / "native_once.py")[0]),
    "native_preflight": identity(get(ROOT / "native-plan/preflight.json")[0]),
    "actual_initial": initial, "actual_terminal": terminal,
    "original_native_report": identity(report_raw), "native_stdout": identity(stdout),
    "native_image": identity(native), "complete_linked_review": identity(linked_raw),
    "linked_helper": identity(get(ROOT / "native-plan/linked-byte-review.js")[0]),
    "post_rows": post, "post_row_count": len(post),
    "frozen_task_input_count": len(preflight["all_task_files"]),
    "host_tool_count": len(preflight["host_tools"]),
    "preserved_compile_preflight_count": len(preflight["preserved_compile_preflight"]),
    "original_provider_and_subject_paths": preflight["original_object_paths"],
    "preserved_old_archive": identity(old_gzip), "preserved_old_manifest": identity(old_manifest_raw),
    "old_archive_member_count": len(members), "all_old_member_bytes_and_modes_equal_current": True,
    "immutable_baseline_count": len(baseline), "immutable_baseline": baseline,
    "current_task_files_before_custody_and_archive": entries(current),
    "delta_members_before_custody": entries(delta), "physical_budget": budget,
    "actual_result": report["result"],
    "scope": "Complete saved native result and original bytes; no new subject is launched by this sealing method. Existing provider objects are reused. This is finite pure-library native evidence, not whole-Linux acceptance."}
custody_raw = (json.dumps(custody, indent=2) + "\n").encode()
write_new(ROOT / "post-native-custody.json", custody_raw)
delta.append(("post-native-custody.json", custody_raw, (ROOT / "post-native-custody.json").lstat()))
delta.sort(key=lambda row: row[0])
EVIDENCE.mkdir(mode=0o700)
tar_buffer = io.BytesIO()
with tarfile.open(fileobj=tar_buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
    for name, raw, st in delta:
        member = tarfile.TarInfo(name)
        member.size = len(raw); member.mode = stat.S_IMODE(st.st_mode)
        member.uid = member.gid = 0; member.uname = member.gname = ""; member.mtime = 0
        archive.addfile(member, io.BytesIO(raw))
tar_bytes = tar_buffer.getvalue()
gzip_bytes = gzip.compress(tar_bytes, compresslevel=9, mtime=0)
base64_bytes = base64.b64encode(gzip_bytes) + b"\n"
write_new(EVIDENCE / "delta-originals.tar.gz", gzip_bytes)
write_new(EVIDENCE / "delta-originals.tar.gz.base64", base64_bytes)
with tarfile.open(fileobj=io.BytesIO(gzip.decompress(gzip_bytes)), mode="r:") as check:
    archived = check.getmembers()
    need(len(archived) == len(delta), "all delta members retained")
    for member, (name, raw, st) in zip(archived, delta):
        need(member.isfile() and member.name == name and member.mode == stat.S_IMODE(st.st_mode), "delta archive member path/mode")
        need(check.extractfile(member).read() == raw == (ROOT / name).read_bytes(), "delta complete raw bytes")
manifest = {"schema": "heptakernel.ether-crc-native-delta-archive.v1",
    "status": "ALL_DELTA_MEMBER_BYTES_AND_MODES_VERIFIED",
    "member_count": len(delta), "member_bytes": sum(len(raw) for _,raw,_ in delta),
    "members": entries(delta), "archive": identity(gzip_bytes), "archive_base64": identity(base64_bytes),
    "preserved_compile_archive": identity(old_gzip), "preserved_compile_manifest": identity(old_manifest_raw),
    "old_archive_member_count": 56, "immutable_baseline_count": 64, "immutable_baseline": baseline,
    "post_custody": identity(custody_raw),
    "all_member_bytes_and_modes_verified": True,
    "actual_HIA_compiler_calls_this_phase": 0, "actual_GCC_builds": 1, "actual_native_runs": 1, "actual_guest_entries": 0,
    "scope": "Native-phase delta over the existing immutable 64-file compile baseline. All original 56 compile archive members and all preflight inputs/providers/tools are retained unchanged."}
manifest_raw = (json.dumps(manifest, indent=2) + "\n").encode()
write_new(EVIDENCE / "manifest.json", manifest_raw)
print(json.dumps({"status": manifest["status"], "member_count": len(delta), "member_bytes": manifest["member_bytes"],
    "archive": identity(gzip_bytes), "archive_base64": identity(base64_bytes), "manifest": identity(manifest_raw),
    "post_custody": identity(custody_raw), "physical_budget": budget,
    "actual_HIA_compiler_calls_this_phase": 0, "actual_GCC_builds": 1, "actual_native_runs": 1, "new_subject_calls_by_sealer": 0}, indent=2))

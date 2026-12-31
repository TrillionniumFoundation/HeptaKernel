#!/usr/bin/env python3
"""Copy only the pinned ppoll native inputs; never import or execute a candidate."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import traceback

ROOT = Path("/tmp/heptakernel-0095-ppoll0-desktop-native-r1")
PAYLOAD = Path("/tmp/heptakernel-0095-ppoll0-desktop-native-r1-input-payload.json")
RECEIPT = Path("/tmp/heptakernel-0095-ppoll0-desktop-native-r1-materialization.json")
COPY_ROOTS = (
    Path("/tmp/heptakernel-0095-poll0-desktop-native-r2/worktree"),
    Path("/tmp/heptakernel-0095-ppoll0-desktop-source-r1/worktree"),
)
EXPECTED_PAYLOAD_SHA256 = "888219a70a79269c486c75b6b4e408f396a9d5ce048b78ed8ef6a40fbeadb2d1"

def need(value, message):
    if not value:
        raise ValueError(message)

def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def stat_key(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def identities(data, mode):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(),
            "mode": mode}

def regular(path):
    path = Path(path)
    need(path.is_absolute(), "absolute file required")
    for parent in reversed(path.parents):
        need(stat.S_ISDIR(parent.lstat().st_mode), "non-directory or symlink parent: " + str(parent))
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "regular single-link file required: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stat_key(opened) == stat_key(before), "file changed before read")
        pieces = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            pieces.append(chunk)
        data = b"".join(pieces)
        closed = os.fstat(fd)
    finally:
        os.close(fd)
    after = path.lstat()
    need(stat_key(before) == stat_key(closed) == stat_key(after), "file changed during read")
    need(len(data) == before.st_size, "short read")
    return data, identities(data, stat.S_IMODE(before.st_mode))

def check(row, actual):
    need(all(actual[key] == row[key] for key in ("bytes", "sha256", "git_blob", "mode")), "identity mismatch: " + row["path"])

def relative(name):
    p = Path(name)
    need(type(name) is str and not p.is_absolute() and str(p) == name and
         name and all(part not in ("", ".", "..") and not part.startswith(".hepta-") for part in p.parts),
         "invalid relative path")
    return p

def write(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    actual_data, actual = regular(path)
    need(actual_data == data and actual["mode"] == mode, "written identity mismatch")
    return {"path": str(path), **actual}

report = {"schema": "heptakernel.ppoll0.native-input-materialization.v1",
          "status": "RUNNING", "root": str(ROOT), "copied": [], "created": [],
          "candidate_imports": 0, "compiler_processes": 0, "subject_calls": 0,
          "source_VM_calls": 0, "tests": 0, "decoder_processes": 0, "guest_boots": 0}
failure = None
try:
    need(not ROOT.exists() and not ROOT.is_symlink(), "destination must be absent")
    need(not RECEIPT.exists() and not RECEIPT.is_symlink(), "receipt must be absent")
    data, payload_id = regular(PAYLOAD)
    need(payload_id["sha256"] == EXPECTED_PAYLOAD_SHA256, "payload pin")
    payload = json.loads(data, object_pairs_hook=pairs)
    need(set(payload) == {"schema", "root", "input_manifest_raw", "native_manifest_raw",
                         "provider_preflight_raw", "provider_input_manifest_raw",
                         "preflight_raw", "preflight_delta_raw", "copies", "new_files"}, "payload shape")
    need(payload["schema"] == "heptakernel.ppoll0.native-materialization-payload.v1" and
         payload["root"] == str(ROOT), "payload scope")
    input_raw = payload["input_manifest_raw"].encode()
    manifest = json.loads(input_raw, object_pairs_hook=pairs)
    wanted = {row["path"]: row for row in manifest["source_files"]}
    need(len(wanted) == len(manifest["source_files"]) == 93 and
         sum(row["bytes"] for row in wanted.values()) == 1604202, "source inventory")
    need(len(manifest["qualified_files"]) == 43 and len(manifest["external_tools"]) == 3, "tool inventory")
    need(manifest["root"] == str(ROOT) and manifest["worktree"] == str(ROOT / "worktree"), "manifest roots")
    need(len(payload["copies"]) == 88 and len(payload["new_files"]) == 5, "copy/new inventory")
    supplied = payload["copies"] + payload["new_files"]
    need(len({row["path"] for row in supplied}) == 93 and set(row["path"] for row in supplied) == set(wanted),
         "complete unique source mapping")
    retained = []
    for row in payload["copies"]:
        rel = relative(row["path"])
        source = Path(row["source_path"])
        need(source in tuple(base / rel for base in COPY_ROOTS), "copy not from exact authorized roots")
        raw, actual = regular(source)
        check(wanted[row["path"]], actual)
        check(row, actual)
        retained.append((row, raw, actual))
    new = []
    for row in payload["new_files"]:
        relative(row["path"])
        raw = row["content"].encode()
        actual = identities(raw, row["mode"])
        check(wanted[row["path"]], actual)
        check(row, actual)
        new.append((row, raw))
    before_tools = []
    for row in manifest["qualified_files"] + manifest["external_tools"]:
        raw, actual = regular(row["path"])
        check(row, actual)
        before_tools.append({"path": row["path"], **actual})
    ROOT.mkdir(mode=0o700)
    (ROOT / "worktree").mkdir(mode=0o700)
    for row, raw, _ in retained:
        actual = write(ROOT / "worktree" / row["path"], raw, row["mode"])
        report["copied"].append({"source_path": row["source_path"], **actual})
    for row, raw in new:
        report["created"].append(write(ROOT / "worktree" / row["path"], raw, row["mode"]))
    auxiliary = {
        "input-manifest.json": payload["input_manifest_raw"],
        "native-source-manifest.json": payload["native_manifest_raw"],
        "preflight.py": payload["preflight_raw"],
        "preparation/provider-preflight.py": payload["provider_preflight_raw"],
        "preparation/provider-input-manifest.json": payload["provider_input_manifest_raw"],
        "preparation/preflight-delta.json": payload["preflight_delta_raw"],
    }
    report["preparation_files"] = [write(ROOT / name, raw.encode(), 0o644) for name, raw in auxiliary.items()]
    for row, raw, original in retained:
        current_data, current = regular(row["source_path"])
        need(current_data == raw and current == original, "source changed after copy")
    after_tools = []
    for row in manifest["qualified_files"] + manifest["external_tools"]:
        _, actual = regular(row["path"])
        check(row, actual)
        after_tools.append({"path": row["path"], **actual})
    need(before_tools == after_tools, "tool identities changed")
    written = []
    for name, row in wanted.items():
        _, actual = regular(ROOT / "worktree" / name)
        check(row, actual)
        written.append({"path": name, **actual})
    report.update(status="FILE_ONLY_MATERIALIZED", source_files=written,
                  source_count=93, source_bytes=1604202, qualified_count=43,
                  external_count=3, tools=after_tools, payload={"path": str(PAYLOAD), **payload_id},
                  source_roots_unchanged=True, copied_count=88, new_count=5,
                  prerequisite_dispatcher="0995ecdad841107b4f1ab7f003ea6b360c37a9ac",
                  prerequisite_builder="cca3b93588a95dae78a3adcd703f7a8b3b5d15db",
                  production_patch_applied=False)
except BaseException as error:
    failure = error
    report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
finally:
    encoded = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    if not RECEIPT.exists() and not RECEIPT.is_symlink():
        write(RECEIPT, encoded, 0o600)
    print(json.dumps({key: report[key] for key in ("status", "source_count", "source_bytes", "error") if key in report},
                     sort_keys=True))
if failure is not None:
    raise failure

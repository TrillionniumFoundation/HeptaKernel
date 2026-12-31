#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the pinned CAS32 r2 evidence as data and call its original pure gate.

API: restore(archive, index, output); validate_restored(output).
No HIA/C/native process, CDLL, executable mapping or memfd is permitted.
"""
from __future__ import annotations
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("CAS32 data restore requires unoptimized Python")
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile

ARCHIVE_BYTES = 1222560
ARCHIVE_SHA256 = "2130039eb9d0876d1e79fb5f41ddf7e50df97365c6dc3c30813b22839c805630"
INDEX_BYTES = 502585
INDEX_SHA256 = "93ce2b75ba8e72a2974fa0441735ac064452358c183d074edb195eb8f5912124"
VALIDATOR_SHA256 = "329e819606aae92354b3d179e79b813a7a50f0050f18219c190d893dda0f4a79"
QUALIFICATION_SHA256 = "28c591f7e81a72615fb629f32099f9376557676a047623236411fd3fb0deaad7"
EVIDENCE_SHA256 = "95f7dd75eb770fe5f8e3534757b530d252f99702ae4fee602f1421a419ef8214"
COMPILER_SHA256 = "cf241525bbb6aee70e9ed0bd51efaed133abae8df6c412a2418b23ad1ff27c05"
MAX_TAR_BYTES = 64 << 20
EXPECTED_FILES = 1852
EXPECTED_DIRS = 90
EXPECTED_PAYLOAD_BYTES = 34877794
NATIVE_RETURNS = {"correct": 8528, "missing-zero-extension": 6, "missing-alignment-guard": 337}
_GUARD = None
_AUDIT_INSTALLED = False

class RestoreError(ValueError):
    pass

class ExecutionForbidden(RuntimeError):
    pass

def require(condition, message):
    if not condition:
        raise RestoreError(message)

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def regular_bytes(path):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "regular input required: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        require((opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino), "input changed before open")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read()
        after = os.fstat(fd)
    finally:
        os.close(fd)
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields), "input changed during read")
    require(len(raw) == before.st_size, "short input read")
    return raw

def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result

def json_data(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(RestoreError("nonfinite JSON")))

def relative(name):
    require(type(name) is str and bool(name) and
            re.fullmatch(r"[A-Za-z0-9_./-]+", name) is not None, "invalid member name")
    parts = name.split("/")
    require(not name.startswith("/") and all(p not in ("", ".", "..") for p in parts),
            "absolute or traversal member name")
    require(PurePosixPath(name).as_posix() == name, "noncanonical member name")
    return name

def pin(raw, size, sha, label):
    require(len(raw) == size and hashlib.sha256(raw).hexdigest() == sha, label + " release identity mismatch")

def index_shape(index):
    require(type(index) is dict and set(index) == {"schema", "source", "files", "directories", "archive"},
            "archive index fields")
    require(index["schema"] == "heptakernel.cas32-local-qualified-attempt-archive.v1", "archive index schema")
    files, directories = index["files"], index["directories"]
    require(type(files) is dict and type(directories) is dict, "archive inventory mappings")
    require(not set(files).intersection(directories), "file/directory name conflict")
    for name, mode in directories.items():
        relative(name)
        require(type(mode) is int and 0 <= mode <= 0o777 and mode & 0o500 == 0o500, "directory mode")
    for name, row in files.items():
        relative(name)
        require(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob_sha1", "mode"}, "file identity fields")
        require(type(row["bytes"]) is int and 0 <= row["bytes"] <= (2 << 20), "file size bound")
        require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777 and row["mode"] & 0o400, "file mode")
        require(re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) and
                re.fullmatch(r"[0-9a-f]{40}", row["git_blob_sha1"]), "file digest syntax")
    for name in set(files) | set(directories):
        for parent in PurePosixPath(name).parents:
            if str(parent) != ".":
                require(str(parent) in directories, "unlisted or file-valued parent")
    require(sum(row["bytes"] for row in files.values()) <= MAX_TAR_BYTES, "payload bound")
    return files, directories

def inspect_archive(compressed, index):
    """Pure bounded member verification, also used by malformed-input controls."""
    files, directories = index_shape(index)
    require(identity(compressed) == index["archive"], "archive/index identity differs")
    decoder = lzma.LZMADecompressor(memlimit=128 << 20)
    raw = decoder.decompress(compressed, max_length=MAX_TAR_BYTES + 1)
    require(len(raw) <= MAX_TAR_BYTES and decoder.eof and not decoder.unused_data, "compressed extent bound")
    require(len(raw) % 512 == 0, "tar block alignment")
    seen_files, seen_dirs, payloads = {}, {}, {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            name = relative(member.name)
            require(not member.pax_headers and not member.linkname and
                    member.devmajor == member.devminor == 0, "extended/link/device header")
            require(name not in seen_files and name not in seen_dirs, "duplicate archive member")
            if member.type == tarfile.DIRTYPE:
                require(name in directories and member.size == 0 and member.mode == directories[name], "directory differs")
                seen_dirs[name] = member.mode
            elif member.type == tarfile.REGTYPE:
                require(name in files and member.size == files[name]["bytes"] and
                        member.mode == files[name]["mode"], "regular file metadata differs")
                stream = archive.extractfile(member)
                require(stream is not None, "missing member data")
                data = stream.read(member.size + 1)
                actual = dict(identity(data), mode=member.mode)
                require(actual == files[name], "member bytes or identity differ: " + name)
                seen_files[name] = actual
                payloads[name] = data
            else:
                raise RestoreError("symlink, hardlink or special member rejected")
        require(not any(raw[archive.offset:]), "nonzero trailing tar data")
    require(seen_files == files and seen_dirs == directories, "complete archive inventory differs")
    return payloads

def pinned_index(raw):
    pin(raw, INDEX_BYTES, INDEX_SHA256, "index")
    index = json_data(raw)
    files, directories = index_shape(index)
    require(len(files) == EXPECTED_FILES and len(directories) == EXPECTED_DIRS and
            sum(row["bytes"] for row in files.values()) == EXPECTED_PAYLOAD_BYTES, "release inventory counts")
    return index

def inventory(root, index):
    files, directories = index_shape(index)
    actual_files, actual_dirs = {}, {}
    require(root.is_dir() and not root.is_symlink(), "restored tree root")
    for parent, names, leafs in os.walk(root, followlinks=False):
        for name in names:
            path = Path(parent) / name
            value = path.lstat()
            require(stat.S_ISDIR(value.st_mode) and not path.is_symlink(), "restored directory link/type")
            actual_dirs[path.relative_to(root).as_posix()] = stat.S_IMODE(value.st_mode)
        for name in leafs:
            path = Path(parent) / name
            value = path.lstat()
            require(stat.S_ISREG(value.st_mode) and value.st_nlink == 1, "restored file link/type")
            actual_files[path.relative_to(root).as_posix()] = dict(identity(regular_bytes(path)),
                                                                  mode=stat.S_IMODE(value.st_mode))
    require(actual_files == files and actual_dirs == directories, "restored bytes/modes/namespace differ")
    return dict(files=len(actual_files), directories=len(actual_dirs), all_bytes_and_modes_equal=True)

def _blocked(name):
    if _GUARD is not None:
        _GUARD["blocked_events"].append(name)
    raise ExecutionForbidden("data-only operation forbids " + name)

def _audit(event, args):
    if _GUARD is None:
        return
    forbidden = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork",
                 "os.forkpty", "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function", "mmap.__new__"}
    if event in forbidden:
        _blocked(event)
    if event == "open":
        path, mode, flags = args
        if _GUARD["read_only"] and ((isinstance(flags, int) and
                flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)) or
                (isinstance(mode, str) and any(c in mode for c in "wax+"))):
            _blocked("write-open")
        if isinstance(path, (str, bytes, os.PathLike)):
            absolute = os.path.abspath(os.fsdecode(path))
            for root in _GUARD["forbidden_read_roots"]:
                if absolute == root or absolute.startswith(root + os.sep):
                    _blocked("historical-source-read")
    if _GUARD["read_only"] and event in {"os.mkdir", "os.remove", "os.rmdir", "os.rename",
            "os.chmod", "os.chown", "os.link", "os.symlink", "os.truncate", "os.chdir"}:
        _blocked(event)

@contextlib.contextmanager
def data_only(read_only=False, forbidden_read_roots=()):
    global _GUARD, _AUDIT_INSTALLED
    require(_GUARD is None, "nested data-only guard")
    if not _AUDIT_INSTALLED:
        sys.addaudithook(_audit)
        _AUDIT_INSTALLED = True
    state = dict(read_only=read_only, forbidden_read_roots=list(forbidden_read_roots), blocked_events=[])
    original = []
    for owner, names in ((subprocess, ("Popen", "run", "call", "check_call", "check_output")),
                         (os, ("memfd_create", "system", "popen", "fork", "forkpty", "posix_spawn",
                               "posix_spawnp", "execv", "execve", "execvp", "execvpe", "execl",
                               "execle", "execlp", "execlpe"))):
        for name in names:
            if hasattr(owner, name):
                old = getattr(owner, name)
                original.append((owner, name, old))
                setattr(owner, name, lambda *a, _name=name, **k: _blocked(_name))
    bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    _GUARD = state
    try:
        yield state
    finally:
        _GUARD = None
        sys.dont_write_bytecode = bytecode
        for owner, name, old in reversed(original):
            setattr(owner, name, old)

def original_admission(provider):
    validator_path = provider / "inputs/tools/qualify_hia_kernel_cas32_v1.py"
    raw = regular_bytes(validator_path)
    pin(raw, 73353, VALIDATOR_SHA256, "original validator")
    pin(regular_bytes(provider / "qualification.json"), 116876, QUALIFICATION_SHA256, "qualification")
    pin(regular_bytes(provider / "evidence-index.json"), 467389, EVIDENCE_SHA256, "provider evidence")
    pin(regular_bytes(provider / "compiler"), 875055, COMPILER_SHA256, "compiler")
    historical = json_data(regular_bytes(provider / "qualification.json"))
    roots = sorted({historical["source_root"], historical["upstream_root"], historical["commands"][0]["cwd"]})
    with data_only(read_only=True, forbidden_read_roots=roots) as guard:
        spec = importlib.util.spec_from_file_location("_restored_original_cas32_validator", validator_path)
        require(spec is not None and spec.loader is not None, "validator module specification")
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(validator_path), "exec", dont_inherit=True), module.__dict__)
        result = module.validate_compiler(provider)
        require(result["status"] == "PASS" and result["profile"] == "hepta.hia.program.kcas32.v1" and
                result["native_returns"] == NATIVE_RETURNS and
                result["new_compiler_invocations"] == result["new_native_subject_invocations"] ==
                result["guest_executions"] == 0, "original admission result")
    require(not guard["blocked_events"], "original validator attempted a forbidden operation")
    return result, dict(no_subprocess_cdll_memfd_or_mmap=True, admission_read_only=True,
                        historical_source_reads_forbidden=roots, blocked_events=guard["blocked_events"])

def validate_restored(output):
    output = Path(output).resolve(strict=True)
    require(not output.is_symlink(), "output symlink")
    index = pinned_index(regular_bytes(output / "capsule-index.json"))
    tree = inventory(output / "retained", index)
    result, guard = original_admission(output / "retained/provider")
    require(inventory(output / "retained", index) == tree, "admission changed restored tree")
    return dict(status="PASS", profile=result["profile"], restored_tree=tree,
                provider_path="retained/provider", compiler_path="retained/provider/compiler",
                original_validation=result, execution_guard=guard, new_compiler_invocations=0,
                new_native_subject_invocations=0, new_guest_executions=0)

def write_new(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fchmod(fd, mode)
    finally:
        os.close(fd)

def restore(archive, index_path, output):
    archive, index_path = Path(archive).absolute(), Path(index_path).absolute()
    index_raw, compressed = regular_bytes(index_path), regular_bytes(archive)
    pin(compressed, ARCHIVE_BYTES, ARCHIVE_SHA256, "archive")
    index = pinned_index(index_raw)
    payloads = inspect_archive(compressed, index)
    output = Path(output).absolute()
    parent = output.parent.resolve(strict=True)
    require(parent == output.parent and output.name not in ("", ".", ".."), "canonical output parent")
    require(not output.exists() and not output.is_symlink(), "fresh output required")
    require(not any(output == p or output in p.parents for p in (archive, index_path)), "output overlaps input")
    output.mkdir(mode=0o700, exist_ok=False)
    report = dict(schema="heptakernel.cas32-data-restore.v1", status="FAIL", phase="extract",
                  archive=identity(compressed), index=identity(index_raw),
                  new_compiler_invocations=0, new_native_subject_invocations=0, new_guest_executions=0)
    fds = {}
    try:
        write_new(output / "capsule-index.json", index_raw, 0o400)
        retained = output / "retained"
        retained.mkdir(mode=0o700)
        fds[""] = os.open(retained, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for name in sorted(index["directories"], key=lambda p:(p.count("/"), p)):
            parts = name.split("/")
            parent_name, leaf = "/".join(parts[:-1]), parts[-1]
            os.mkdir(leaf, 0o700, dir_fd=fds[parent_name])
            fds[name] = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[parent_name])
        for name, row in index["files"].items():
            parts = name.split("/")
            parent_name, leaf = "/".join(parts[:-1]), parts[-1]
            fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                         dir_fd=fds[parent_name])
            try:
                require(os.fstat(fd).st_nlink == 1, "new file hardlink")
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(payloads[name])
                    stream.flush()
                os.fchmod(fd, row["mode"])
            finally:
                os.close(fd)
        for name in sorted(index["directories"], key=lambda p:(-p.count("/"), p)):
            os.fchmod(fds[name], index["directories"][name])
        report["phase"] = "original-admission"
        report["admission"] = validate_restored(output)
        report.update(status="PASS", phase="complete")
        return report
    except BaseException as error:
        report["error"] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        for fd in reversed(list(fds.values())):
            os.close(fd)
        write_new(output / "restore-report.json",
                  (json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode(), 0o400)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    restore_parser = sub.add_parser("restore")
    restore_parser.add_argument("--archive", type=Path, required=True)
    restore_parser.add_argument("--index", type=Path, required=True)
    restore_parser.add_argument("--output", type=Path, required=True)
    validate_parser = sub.add_parser("validate")
    validate_parser.add_argument("--restored", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "restore":
        report = restore(args.archive, args.index, args.output)
    else:
        report = validate_restored(args.restored)
    print(json.dumps(report, sort_keys=True, allow_nan=False))

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copy an exact released source closure without changing the current checkout.

The caller supplies the fixed commit, the canonical path-to-SHA256 map digest,
and the separate release-lock digest. The lock must bind that same map. Every
file is read from its original Git blob and reread from the private source root.
No compiler, native subject or guest is executed by this operation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Released-source materialization requires assertions")

SCHEMA = "heptakernel.released-source-materialization.v1"
SCOPE = dict(compiler_invocations=0, native_subject_calls=0, guest_executions=0,
             new_release_qualification=False, runtime_qualified=False,
             full_linux_acceptance="HOLD")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON object key")
        value[key] = item
    return value


def read_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def relative_path(value):
    require(isinstance(value, str) and value, "empty source path")
    parsed = PurePosixPath(value)
    require(not parsed.is_absolute() and str(parsed) == value,
            "noncanonical source path")
    require(all(part not in ("", ".", "..", ".git") for part in parsed.parts),
            "unsafe source path")
    require("\0" not in value and "\\" not in value and ":" not in value,
            "unsupported source path")
    return value


def digest(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value),
            "invalid SHA256 identity")
    return value


def canonical_map_digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def git_bytes(git, checkout, *arguments):
    result = subprocess.run([str(git), "--no-replace-objects", "--no-optional-locks",
        "-C", str(checkout), *arguments], capture_output=True, timeout=120)
    require(result.returncode == 0,
            "Git read failed: " + result.stderr.decode(errors="replace").strip())
    require(not result.stderr.strip(), "Git read emitted diagnostics")
    return result.stdout


def context(release_checkout, release_commit, source_inputs,
            source_inputs_sha256, release_lock, release_lock_sha256):
    checkout = Path(release_checkout).resolve()
    manifest = Path(source_inputs).resolve()
    require(isinstance(release_commit, str)
            and re.fullmatch("[0-9a-f]{40}", release_commit), "invalid release commit")
    wanted_map = digest(source_inputs_sha256)
    lock_name = relative_path(release_lock)
    wanted_lock = digest(release_lock_sha256)
    manifest_raw = manifest.read_bytes()
    inputs = read_json(manifest_raw)
    require(isinstance(inputs, dict) and inputs, "source map is not a nonempty object")
    for name, expected in inputs.items():
        relative_path(name)
        digest(expected)
    require(canonical_map_digest(inputs) == wanted_map, "source map digest mismatch")
    require(lock_name not in inputs, "release lock is not a separate source input")
    git = Path(shutil.which("git") or "").resolve()
    require(git.is_file(), "Git executable is unavailable")
    git_identity = identity(git)
    def revision(*arguments):
        return git_bytes(git, checkout, *arguments)
    require(revision("rev-parse", "--verify", "HEAD").decode().strip() == release_commit,
            "release checkout is at another commit")
    require(revision("rev-parse", "--verify", release_commit + "^{commit}").decode().strip()
            == release_commit, "release commit is not an exact commit object")
    require(not revision("status", "--porcelain", "--untracked-files=normal", "-z"),
            "release checkout is dirty")
    tree = revision("rev-parse", release_commit + "^{tree}").decode().strip()
    require(re.fullmatch("[0-9a-f]{40}", tree), "invalid release tree identity")
    entries = {}
    for raw in revision("ls-tree", "-r", "-z", "--full-tree", release_commit).split(b"\0"):
        if not raw:
            continue
        meta, name = raw.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        name = name.decode()
        require(name not in entries, "duplicate Git tree path")
        entries[name] = dict(mode=mode, kind=kind, git_blob=oid)
    expected = dict(inputs)
    expected[lock_name] = wanted_lock
    rows, bodies = {}, {}
    for name in sorted(expected):
        require(name in entries, "source path is absent from release commit: " + name)
        entry = entries[name]
        require(entry["kind"] == "blob" and entry["mode"] in ("100644", "100755"),
                "source is not an ordinary Git file: " + name)
        raw = revision("cat-file", "blob", entry["git_blob"])
        require(blob(raw) == entry["git_blob"], "Git blob identity mismatch: " + name)
        require(sha(raw) == expected[name], "released source SHA256 mismatch: " + name)
        rows[name] = dict(bytes=len(raw), sha256=sha(raw),
                          git_blob=entry["git_blob"], mode=entry["mode"])
        bodies[name] = raw
    lock = read_json(bodies[lock_name])
    require(isinstance(lock, dict) and lock.get("source_inputs_sha256") == wanted_map,
            "release lock does not bind the supplied source map")
    require(revision("rev-parse", "HEAD").decode().strip() == release_commit,
            "release commit changed during readback")
    require(not revision("status", "--porcelain", "--untracked-files=normal", "-z"),
            "release checkout changed during readback")
    require(manifest.read_bytes() == manifest_raw, "source manifest changed during readback")
    require(identity(git) == git_identity, "Git executable changed during readback")
    record = dict(schema=SCHEMA, status="MATERIALIZED",
        release_checkout=str(checkout), release_commit=release_commit, release_tree=tree,
        source_manifest=identity(manifest), source_inputs_sha256=wanted_map,
        source_input_count=len(inputs), source_inputs={name: rows[name] for name in sorted(inputs)},
        release_lock=dict(path=lock_name, **rows[lock_name]),
        release_lock_byte_identical=True, released_source_bytes_unchanged=True,
        current_checkout_replaced=False, git=git_identity,
        materializer=identity(Path(__file__)), **SCOPE)
    return record, bodies


def check_saved(output, bodies, rows, *, has_report):
    output = Path(output).resolve()
    source = output / "source"
    wanted_files = {"source/" + name for name in bodies}
    if has_report:
        wanted_files.add("report.json")
    wanted_directories = {"source"}
    for name in wanted_files:
        for parent in PurePosixPath(name).parents:
            if str(parent) != ".":
                wanted_directories.add(str(parent))
    files, directories = set(), set()
    for path in output.rglob("*"):
        relative = str(path.relative_to(output))
        metadata = path.lstat()
        require(not stat.S_ISLNK(metadata.st_mode), "saved source contains a symlink")
        if stat.S_ISDIR(metadata.st_mode):
            directories.add(relative)
        else:
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1,
                    "saved output is not a private ordinary file")
            files.add(relative)
    require(files == wanted_files and directories == wanted_directories,
            "saved output inventory changed")
    for name, raw in bodies.items():
        path = source / name
        require(path.read_bytes() == raw, "saved source bytes changed: " + name)
        require(stat.S_IMODE(path.stat().st_mode) == int(rows[name]["mode"][-3:], 8),
                "saved source mode changed: " + name)


def verify(report_path, *, release_checkout, release_commit, source_inputs,
           source_inputs_sha256, release_lock, release_lock_sha256):
    path = Path(report_path).resolve()
    require(path.name == "report.json", "unexpected materialization report name")
    before = path.read_bytes()
    report = read_json(before)
    expected, bodies = context(release_checkout, release_commit, source_inputs,
                               source_inputs_sha256, release_lock, release_lock_sha256)
    expected["source_root"] = str(path.parent / "source")
    require(json.dumps(report, sort_keys=True, separators=(",", ":")) ==
            json.dumps(expected, sort_keys=True, separators=(",", ":")),
            "materialization report differs from pinned inputs")
    rows = dict(expected["source_inputs"])
    rows[release_lock] = expected["release_lock"]
    check_saved(path.parent, bodies, rows, has_report=True)
    require(path.read_bytes() == before, "materialization report changed during readback")
    return report


def materialize(output, **arguments):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    try:
        report, bodies = context(**arguments)
        rows = dict(report["source_inputs"])
        rows[arguments["release_lock"]] = report["release_lock"]
        for name, raw in bodies.items():
            target = output / "source" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(int(rows[name]["mode"][-3:], 8))
        check_saved(output, bodies, rows, has_report=False)
        report["source_root"] = str(output / "source")
        path = output / "report.json"
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        path.chmod(0o644)
        return verify(path, **arguments)
    except Exception as error:
        (output / "report.json").write_text(json.dumps(dict(schema=SCHEMA, status="FAIL",
            error=str(error), **SCOPE), indent=2, sort_keys=True) + "\n")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-checkout", type=Path, required=True)
    parser.add_argument("--release-commit", required=True)
    parser.add_argument("--source-inputs", type=Path, required=True)
    parser.add_argument("--source-inputs-sha256", required=True)
    parser.add_argument("--release-lock", required=True)
    parser.add_argument("--release-lock-sha256", required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output", type=Path)
    action.add_argument("--verify-report", type=Path)
    args = vars(parser.parse_args())
    output, report = args.pop("output"), args.pop("verify_report")
    result = materialize(output, **args) if output is not None else verify(report, **args)
    print(json.dumps({name: result[name] for name in ("status", "release_commit",
        "source_input_count", "source_inputs_sha256", "source_root",
        "compiler_invocations", "native_subject_calls", "guest_executions",
        "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()

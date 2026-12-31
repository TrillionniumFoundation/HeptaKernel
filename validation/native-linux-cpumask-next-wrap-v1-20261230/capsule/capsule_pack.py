#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain the completed cpumask campaign as files; never rerun qualification."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import signal
import sys
import tarfile

WORK = Path("/home/qian-qi/heptakernel-0095-work")
CAMPAIGN = WORK / "cpumask-next-wrap-v1-r1"
TRANSFER = WORK / "cpumask-next-wrap-v1-transfer-r1"
PART_BYTES = 8388480
SCHEMA = "heptakernel.cpumask-next-wrap-capsule.v1"
ZERO = dict(new_compilers=0, new_targets=0, new_decoders=0, new_guests=0)

def require(value, message):
    if not value:
        raise ValueError(message)

def same(actual, expected):
    if type(actual) is not type(expected):
        return False
    if type(actual) is dict:
        return actual.keys() == expected.keys() and all(same(actual[k], expected[k]) for k in actual)
    if type(actual) is list:
        return len(actual) == len(expected) and all(same(a, b) for a, b in zip(actual, expected))
    return actual == expected

def strict(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "Duplicate JSON key")
            result[key] = value
        return result
    def number(_value):
        raise ValueError("Noninteger JSON number")
    return json.loads(raw, object_pairs_hook=pairs, parse_float=number, parse_constant=number)


PINS = {
 "c_r1_failure": ("campaign/c-reference/report.json", 65259, "6e5c216febbc9fbfae0edd1ce756fd62fd4e389709a10f1a235460790f1f6751"),
 "c_r2_success": ("campaign/c-reference-r2/report.json", 101899, "ededc17add0f02d9ddf98a4792a97121397abe1b260581ddbe1edc5abd4bc23c"),
 "hia_build": ("campaign/hia-build-r1/report.json", 126437, "46afd2ce28bafefc31de3bb77d27c924bb8b9d0b42d534ce42201026b638054b"),
 "native_run": ("campaign/native-r1/report.json", 47696, "3794717ba711c2d1c3d13cc06a6cc85d5d017c376f8ef505ace20210f586424d"),
 "saved_replay": ("campaign/saved-replay-r1/report.json", 15440, "979c79d7cc0e5a17fdc2a25508ba6160da45a995abf47ce40bcd14e699ed4b39"),
 "operator_receipts": ("transfer/root-operator-receipts-r1.json", 155484, "efdd357688e3a9adc4a3a34c2a6385474d0ef9b3ca6d72ef1b6b696f0ad46ebb"),
}

def canonical(name):
    require(type(name) is str and name and "\0" not in name and "\\" not in name,
            "Invalid archive path")
    require(all(part not in ("", ".", "..") for part in name.split("/")), "Noncanonical archive path")
    require(str(PurePosixPath(name)) == name and not name.startswith("/"), "Absolute archive path")
    return name

def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns, value.st_nlink)

def opened(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "Linked source path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and not (before.st_mode & 0o7000), "Special source file")
        require(stamp(before) == stamp(path.lstat()), "Source changed during admission")
        return fd, before
    except BaseException:
        os.close(fd)
        raise


def identity(path, *, archive_path=None):
    fd, before = opened(path)
    try:
        count, sha = 0, hashlib.sha256()
        git = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
        while True:
            block = os.read(fd, 1048576)
            if not block:
                break
            count += len(block); sha.update(block); git.update(block)
        require(count == before.st_size and stamp(before) == stamp(os.fstat(fd)) ==
                stamp(Path(path).lstat()), "Source changed during complete read")
        return dict(path=str(path) if archive_path is None else archive_path, kind="file",
                    mode=stat.S_IMODE(before.st_mode), bytes=count,
                    sha256=sha.hexdigest(), git_blob=git.hexdigest())
    finally:
        os.close(fd)

def small_record(path, expected=None, *, archive_path=None):
    fd, before = opened(path)
    try:
        require(before.st_size <= 16777216, "Metadata exceeds fixed bound")
        blocks, count, sha = [], 0, hashlib.sha256()
        git = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
        while True:
            block = os.read(fd, min(1048576, 16777217 - count))
            if not block:
                break
            count += len(block); sha.update(block); git.update(block); blocks.append(block)
            require(count <= 16777216, "Metadata grew beyond fixed bound")
        require(count == before.st_size and stamp(before) == stamp(os.fstat(fd)) ==
                stamp(Path(path).lstat()), "Metadata changed during complete read")
        if expected is not None:
            require((count, sha.hexdigest()) == expected, "Pinned terminal report changed")
        row = dict(path=str(path) if archive_path is None else archive_path, kind="file",
            mode=stat.S_IMODE(before.st_mode), bytes=count,
            sha256=sha.hexdigest(), git_blob=git.hexdigest())
        return b"".join(blocks), row
    finally:
        os.close(fd)

def small_raw(path, expected=None):
    return small_record(path, expected)[0]

def output_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    with Path(path).open("xb") as stream:
        os.fchmod(stream.fileno(), 0o644)
        require(stream.write(raw) == len(raw), "Incomplete JSON write")
        stream.flush(); os.fsync(stream.fileno())
    row = identity(path, archive_path=Path(path).name)
    return {k: row[k] for k in ("path", "bytes", "sha256", "git_blob")}


def real_path(name):
    prefix, rest = canonical(name).split("/", 1)
    require(prefix in ("campaign", "transfer"), "Unknown declared source namespace")
    return {"campaign": CAMPAIGN, "transfer": TRANSFER}[prefix] / rest

def load_reports():
    reports, identities = {}, {}
    for role, (name, size, digest) in PINS.items():
        raw, identities[role] = small_record(real_path(name), (size, digest), archive_path=name)
        if role != "operator_receipts":
            reports[role] = strict(raw)
    run = reports["native_run"]
    for role in ("ordinary", "protected", "protected_process"):
        row = run["protected_process"] if role == "protected_process" else run["parts"][role]
        name = "campaign/native-r1/" + ("protected-process" if role == "protected_process" else role) + "/report.json"
        require(row["path"] == str(real_path(name)), "Part report path substituted")
        raw, identities[role] = small_record(real_path(name), (row["bytes"], row["sha256"]), archive_path=name)
        reports[role] = strict(raw)
    return reports, identities

def expected_subset(actual, expected):
    require(type(actual) is type(expected), "Report field type differs")
    if type(expected) is dict:
        require(expected.keys() <= actual.keys(), "Missing report fields")
        for key, value in expected.items():
            expected_subset(actual[key], value)
    elif type(expected) is list:
        require(same(actual, expected), "Report array differs")
    else:
        require(same(actual, expected), "Report field differs")


def contracts():
    c_common = dict(schema="heptakernel.linux-cpumask-next-wrap-reference.v1",
                    original_c_calls=0, hia_calls=0, library_loads=0, guest_executions=0,
                    full_linux_acceptance="HOLD")
    part = dict(schema="heptakernel.linux-cpumask-next-wrap-native.v1.part",
                status="PASS", terminal_counters=True, cleanup_errors=[],
                received_signals=[], new_C_compilations=0, new_HIA_compilations=0,
                guests=0, default_runtime_integrated=False, full_linux_acceptance="HOLD")
    return {
      "c_r1_failure": dict(c_common, status="FAIL", original_c_compiler_attempts=1,
                          original_c_compilations=0, compiler_driver_processes_started=6),
      "c_r2_success": dict(c_common, status="BUILT", original_c_compiler_attempts=2,
                          original_c_compilations=2, compiler_driver_processes_started=7),
      "hia_build": dict(schema="heptakernel.linux-cpumask-next-wrap-native.v1.build",
          status="COMPILED", hia_compiler_processes=18, attempted_compiler_processes=18,
          native_prelink_calls=6, subject_calls=0, original_c_compilations=0,
          guest_executions=0, full_linux_acceptance="HOLD", received_signals=[],
          prelink_attempts=dict(helper_attempts=6, completed_helper_returns=6, actual_calls=6,
                               count_status="COMPLETE", scope_completed=True, active=False),
          process_terminal=dict(status="PASS", signals_at_seal=[], pending_at_seal=[])),
      "native_run": dict(schema="heptakernel.linux-cpumask-next-wrap-native.v1",
          status="PASS", terminal_counters=True, hia_calls=2546, original_c_calls=2169,
          subject_library_transports=dict(hia=7, c=2), new_C_compilations=0,
          new_HIA_compilations=0, guest_executions=0, default_runtime_integrated=False,
          full_linux_acceptance="HOLD", received_signals=[],
          process_terminal=dict(status="PASS", signals_at_seal=[], pending_at_seal=[])),
      "ordinary": dict(part, protected=False, observations=2506, hia_calls=2506,
          original_c_calls=2147, counts=dict(hia_attempts=2506, hia_returns=2506,
          c_attempts=2147, c_returns=2147), library_transports_completed=dict(hia=6, c=1)),
      "protected": dict(part, protected=True, observations=40, hia_calls=40,
          original_c_calls=22, counts=dict(hia_attempts=40, hia_returns=40,
          c_attempts=22, c_returns=22), library_transports_completed=dict(hia=1, c=1)),

      "protected_process": dict(schema="heptakernel.linux-cpumask-next-wrap-native.v1.protected-process",
          status="PASS", timeout_seconds=300, attempted=True, exit_code=0,
          cleanup_completed=True, cleanup_error=None, error=None,
          timed_out=False, received_signals=[], pid=407326),
      "saved_replay": dict(schema="heptakernel.linux-cpumask-next-wrap-native.v1.saved-replay",
          status="PASS", new_C_compilations=0, new_HIA_compilations=0, new_target_calls=0,
          new_library_loads=0, new_guests=0, received_signals=[],
          process_terminal=dict(status="PASS", signals_at_seal=[], pending_at_seal=[]),
          execution_audit=dict(scope_completed=True, active=False,
              static_decoder_subprocess_attempts=6, rejected_attempts=0,
              new_subject_compiler_processes=0, new_ctypes_library_loads=0,
              new_subject_entry_calls=0),
          verification=dict(totals=dict(hia_calls=2546, original_c_calls=2169),
              parts=dict(ordinary=dict(saved_negative_controls=dict(controls=16)),
                         protected=dict(saved_negative_controls=dict(controls=16))),
              saved_terminal_negative_controls=dict(build=dict(controls=4),
                         run=dict(controls=4), protected=dict(controls=4)))),
    }

def choose_tools(reports):
    c1, c2 = reports["c_r1_failure"], reports["c_r2_success"]
    require(same(c1["compiler"], c2["compiler"]) and same(c1["toolchain"], c2["toolchain"]),
            "C attempt tool identities differ")
    require(set(c2["toolchain"]) == {"cc1", "collect2", "as", "ld"}, "C helper inventory differs")
    selected = {"c-compiler": c2["compiler"]}
    selected.update({"c-" + key: value for key, value in c2["toolchain"].items()})
    selected["python"] = reports["native_run"]["runtime"]["python"]
    selected["objdump"] = reports["saved_replay"]["execution_audit"]["decoder"]
    result = []
    for role, expected in sorted(selected.items()):
        require(type(expected) is dict and set(expected) == {"path", "bytes", "sha256"},
                "Tool identity shape differs")
        path = Path(expected["path"])
        require(path.is_relative_to("/usr") and path.resolve(strict=True) == path,
                "Unexpected external tool path")
        name = "tools/" + role
        row = identity(path, archive_path=name)
        require(same({k: row[k] for k in ("bytes", "sha256")},
                     {k: expected[k] for k in ("bytes", "sha256")}), "External tool bytes changed")
        result.append(dict(role=role, original_path=str(path), **row))
    for variant, row in reports["hia_build"]["builds"].items():
        link = strict(small_raw(Path(row["path"]).parent / "link.json"))
        require(same(link["tool"], c2["toolchain"]["ld"]), "HIA linker is not the retained original linker")
    return result


def collect(external):
    members, sources = {}, {}
    roots = [
      dict(name="campaign", archive_prefix="campaign", original_path=str(CAMPAIGN), kind="tree"),
      dict(name="transfer", archive_prefix="transfer", original_path=str(TRANSFER), kind="tree"),
      dict(name="tools", archive_prefix="tools", original_path="/usr", kind="files"),
    ]
    def add(row, source=None):
        canonical(row["path"])
        require(row["path"] not in members, "Duplicate archive member")
        require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777, "Special permission bits")
        members[row["path"]] = row
        if source is not None:
            sources[row["path"]] = source
    for root in roots[:2]:
        base = Path(root["original_path"])
        require(base.resolve(strict=True) == base and base.is_dir(), "Source root is not a direct directory")
        for parent, directories, files in os.walk(base, topdown=True, followlinks=False):
            directories.sort(); files.sort()
            parent = Path(parent)
            require(parent.resolve(strict=True) == parent, "Linked directory")
            relative = parent.relative_to(base).as_posix()
            name = root["archive_prefix"] + ("" if relative == "." else "/" + relative)
            state = parent.lstat()
            require(stat.S_ISDIR(state.st_mode), "Source directory replaced")
            add(dict(path=name, kind="directory", mode=stat.S_IMODE(state.st_mode),
                     bytes=0, sha256=None, git_blob=None))
            for entry in directories:
                require(stat.S_ISDIR((parent/entry).lstat().st_mode), "Linked or special source directory")
            for entry in files:
                path = parent / entry
                add(identity(path, archive_path=name + "/" + entry), path)
    add(dict(path="tools", kind="directory", mode=0o755, bytes=0, sha256=None, git_blob=None))
    for row in external:
        path = Path(row["original_path"])
        actual = identity(path, archive_path=row["path"])
        require(same(actual, {key: row[key] for key in actual}), "External tool changed")
        add(actual, path)
    rows = [members[name] for name in sorted(members)]
    require(len(rows) <= 20000 and sum(row["bytes"] for row in rows) <= 2147483648,
            "Dedicated campaign exceeds declared file retention bound")
    return roots, rows, sources

def binding(role, row):
    return dict(role=role, **{key: row[key] for key in ("path", "bytes", "sha256", "git_blob", "mode")})

def check_report_identity(row, member, path):
    require(type(row) is dict and set(row) <= {"path", "bytes", "sha256", "mode"},
            "Report file identity fields differ")
    require(row.get("path") == str(path), "Report absolute file path differs")
    for key in ("bytes", "sha256"):
        require(same(row[key], member[key]), "Report file bytes differ")
    if "mode" in row:
        require(same(row["mode"], member["mode"]), "Report file mode differs")


PREPARATION_REQUIRED = set([
  "source-author-r1/stdout",
  "source-author-r1/stderr",
  "source-author-r1/receipt.json",
  "reference-source-ast-r1.json",
  "reference-static-closure-r5.json",
  "reference-complete-source-r1.json",
  "reference-r2/correction-provenance.json",
  "reference-r2/source-closure.json",
  "reference-r2/receipt.json",
  "reviews/independent-author-c-reference-review-r1.json",
  "reviews/cases-source-preparation-r1.json",
  "reviews/memory-source-preparation-r1.json",
  "reviews/native-source-ast-r1.json",
  "reviews/native-source-ast-r2.json",
  "reviews/native-driver-source-r1.py",
  "reviews/native-driver-r1-to-r2.diff",
  "reviews/native-independent-review-r1.json",
  "reviews/native-independent-review-r2.json",
  "native-static-closure-r3.json",
  "native-full-source-r1.json",
  "native-overlay-r1.json",
  "native-overlay-r1-readback.json",
  "native-git-retention-r1.json",
  "reference-complete-source-r1.tar.gz",
  "reference-r2/complete-source.tar.gz",
  "native-overlay-r1.tar.gz",
  "original-C-r1-operator-history.json",
  "original-C-recovery-summary.json",
  "environment-preparation-record.json",
  "Linux-Makefile.warn",
  "capsule_pack.py",
  "capsule_readback.py",
  "capsule-packer-source-review.json",
  "capsule-reader-source-review.json"
])


def preparation(rows, expected_sha):
    name = "transfer/memory-preparation-r1/manifest.json"
    raw = small_raw(real_path(name))
    require(hashlib.sha256(raw).hexdigest() == expected_sha, "Preparation manifest differs")
    manifest = strict(raw)
    require(manifest["schema"] == "heptakernel.cpumask-preparation-transfer.v1", "Wrong preparation schema")
    files = manifest["files"]
    require(type(files) is list and len(files) == len(PREPARATION_REQUIRED), "Incomplete preparation inventory")
    require({row["path"] for row in files} == PREPARATION_REQUIRED, "Preparation file roles differ")
    result = [binding("preparation-manifest", rows[name])]
    for expected in files:
        path = "transfer/memory-preparation-r1/" + canonical(expected["path"])
        actual = rows[path]
        require(same({key: actual[key] for key in ("bytes", "sha256", "git_blob", "mode")},
                     {key: expected[key] for key in ("bytes", "sha256", "git_blob", "mode")}),
                "Preparation evidence changed")
        result.append(binding(expected["path"], actual))
    return result

def make_scope(roots, members, reports, terminal_ids, external, preparation_sha):
    rows = {row["path"]: row for row in members}
    expected = contracts()
    for role, row in terminal_ids.items():
        require(same(row, rows[row["path"]]), "Required terminal/opaque receipt changed: " + role)
    for role, contract in expected.items():
        expected_subset(reports[role], contract)
    required = [binding(role, rows[row["path"]]) for role, row in sorted(terminal_ids.items())]
    current = reports["hia_build"]["source_inputs"]
    require(type(current) is dict and len(current) == 119, "Frozen native source closure differs")
    sources = []
    for logical, expected_row in sorted(current.items()):
        name = "campaign/worktree-r2/" + canonical(logical)
        row = rows[name]
        check_report_identity(expected_row, row, CAMPAIGN / "worktree-r2" / logical)
        saved = rows["campaign/hia-build-r1/source-inputs/" + logical]
        require(same({k: row[k] for k in ("bytes", "sha256", "mode")},
                     {k: saved[k] for k in ("bytes", "sha256", "mode")}), "Native source snapshot differs")
        sources.append(dict(logical_path=logical, **{k: row[k] for k in
                       ("path", "bytes", "sha256", "git_blob", "mode")}))

    old = reports["c_r1_failure"]["source_inputs"]
    new = reports["c_r2_success"]["source_inputs"]
    require(type(old) is dict and type(new) is dict and len(old) == len(new) == 70
            and old.keys() == new.keys(), "C source closures differ")
    changed = "tests/linux_cpumask_next_wrap_v1_reference.py"
    for logical in sorted(old):
        canonical(logical)
        for source_root, report_dir, records in (
            ("worktree", "c-reference", old), ("worktree-r2", "c-reference-r2", new)):
            member = rows["campaign/" + source_root + "/" + logical]
            check_report_identity(records[logical], member, CAMPAIGN / source_root / logical)
            copied = rows["campaign/" + report_dir + "/inputs/" + logical]
            require(same({k: member[k] for k in ("bytes", "sha256", "mode")},
                         {k: copied[k] for k in ("bytes", "sha256", "mode")}), "C source snapshot differs")
        before, after = rows["campaign/worktree/" + logical], rows["campaign/worktree-r2/" + logical]
        require(before["mode"] == after["mode"], "Reference repair changed a source mode")
        if logical != changed:
            require(same({k: before[k] for k in ("bytes", "sha256", "git_blob")},
                         {k: after[k] for k in ("bytes", "sha256", "git_blob")}),
                    "Reference repair changed another input")
    before_path, after_path = "campaign/worktree/" + changed, "campaign/worktree-r2/" + changed
    before_raw, after_raw = small_raw(real_path(before_path)), small_raw(real_path(after_path))
    inserted = b' "-Wno-type-limits",'
    require(len(inserted) == 20 and after_raw.count(inserted) == 1
            and after_raw.replace(inserted, b"", 1) == before_raw, "Reference repair is not the sole recorded flag")
    qualified = [row for row in members if row["kind"] == "file"
                 and row["path"].startswith("campaign/qualified-tools/")]
    require(len(qualified) == 43, "Qualified tool file inventory differs")
    tool_rows = [dict(role=row["role"], original_path=row["original_path"],
                     **{k: rows[row["path"]][k] for k in ("path", "bytes", "sha256", "git_blob", "mode")})
                 for row in external]
    return dict(schema="heptakernel.cpumask-next-wrap-scope.v1", roots=roots,
        required_files=required, source_inputs=sources, tools=tool_rows,
        report_contracts=[dict(role=role, path=terminal_ids[role]["path"], expected=contract)
                          for role, contract in sorted(expected.items())],
        reference_fix=dict(before_path=before_path, after_path=after_path,
                           inserted_text=inserted.decode(), preserved_paths=sorted(old)),
        preparation_files=preparation(rows, preparation_sha), file_only=dict(ZERO))


class CheckedInput:
    def __init__(self, path, expected):
        self.path, self.expected = Path(path), expected
        self.fd, self.before = opened(path)
        self.count, self.sha = 0, hashlib.sha256()
        self.git = hashlib.sha1(b"blob " + str(expected["bytes"]).encode() + b"\0")
        try:
            require(self.before.st_size == expected["bytes"]
                    and stat.S_IMODE(self.before.st_mode) == expected["mode"], "Archive source shape changed")
        except BaseException:
            os.close(self.fd)
            self.fd = None
            raise

    def read(self, count):
        require(type(count) is int and count >= 0, "Invalid bounded read")
        chunks, remaining = [], count
        while remaining:
            raw = os.read(self.fd, min(remaining, 1048576))
            if not raw:
                break
            self.count += len(raw); self.sha.update(raw); self.git.update(raw)
            chunks.append(raw); remaining -= len(raw)
        return b"".join(chunks)

    def finish(self):
        try:
            require(os.read(self.fd, 1) == b"" and self.count == self.expected["bytes"],
                    "Archive source extent changed")
            require(self.sha.hexdigest() == self.expected["sha256"]
                    and self.git.hexdigest() == self.expected["git_blob"], "Archive source contents changed")
            require(stamp(self.before) == stamp(os.fstat(self.fd)) == stamp(self.path.lstat()),
                    "Archive source identity changed during emission")
        finally:
            os.close(self.fd)
            self.fd = None

    def abort(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class TarDigest:
    def __init__(self, stream):
        self.stream = stream
        self.count, self.sha = 0, hashlib.sha256()

    def write(self, raw):
        written = self.stream.write(raw)
        require(written == len(raw), "Incomplete compressed output write")
        self.count += len(raw); self.sha.update(raw)
        return written

    def tell(self):
        return self.count

    def flush(self):
        self.stream.flush()

def emit_archive(path, members, sources):
    with Path(path).open("xb") as raw:
        os.fchmod(raw.fileno(), 0o644)
        with gzip.GzipFile(filename="", mode="wb", compresslevel=6, fileobj=raw, mtime=0) as compressed:
            digest = TarDigest(compressed)
            with tarfile.open(fileobj=digest, mode="w|", format=tarfile.USTAR_FORMAT,
                              bufsize=65536) as archive:
                for row in members:
                    item = tarfile.TarInfo(row["path"])
                    item.uid = item.gid = item.mtime = 0
                    item.mode = row["mode"]
                    item.uname = item.gname = item.linkname = ""
                    if row["kind"] == "directory":
                        item.type = tarfile.DIRTYPE
                        item.size = 0
                        archive.addfile(item)
                    else:
                        item.type = tarfile.REGTYPE
                        item.size = row["bytes"]
                        checked = CheckedInput(sources[row["path"]], row)
                        try:
                            archive.addfile(item, checked)
                            checked.finish()
                        finally:
                            checked.abort()
            raw_tar = dict(tar_bytes=digest.count, tar_sha256=digest.sha.hexdigest())
        raw.flush(); os.fsync(raw.fileno())
    saved = identity(path)
    return dict(gzip_bytes=saved["bytes"], gzip_sha256=saved["sha256"],
                gzip_git_blob=saved["git_blob"], **raw_tar)

def split_archive(path, destination, expected):
    rows = []
    checked = CheckedInput(path, dict(bytes=expected["gzip_bytes"], mode=0o644,
        sha256=expected["gzip_sha256"], git_blob=expected["gzip_git_blob"]))
    try:
        while True:
            block = checked.read(PART_BYTES)
            if not block:
                break
            require(len(rows) < 1024, "Too many archive parts")
            name = "archive.part-" + format(len(rows), "04d")
            target = destination / name
            with target.open("xb") as out:
                os.fchmod(out.fileno(), 0o644)
                require(out.write(block) == len(block), "Incomplete part write")
                out.flush(); os.fsync(out.fileno())
            row = identity(target, archive_path=name)
            rows.append(dict(index=len(rows), **{key: row[key] for key in
                ("path", "bytes", "sha256", "git_blob", "mode")}))
        checked.finish()
    finally:
        checked.abort()
    require(rows and sum(row["bytes"] for row in rows) == expected["gzip_bytes"],
            "Split archive extent differs")
    return rows

def block_execution(attempts):
    def audit(event, args):
        forbidden = event.startswith(("subprocess.", "ctypes.", "os.exec", "os.spawn")) or event in {
            "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "pty.spawn"}
        if forbidden:
            attempts.append(dict(event=event))
            raise RuntimeError("File-only preservation forbids process/library execution: " + event)
    sys.addaudithook(audit)

def copy_small(source, destination, expected):
    raw, left = small_record(source)
    for key in ("bytes", "sha256", "git_blob", "mode"):
        require(same(left[key], expected[key]), "Retained source differs from archived source")
    with destination.open("xb") as stream:
        os.fchmod(stream.fileno(), expected["mode"])
        require(stream.write(raw) == len(raw), "Incomplete source copy")
        stream.flush(); os.fsync(stream.fileno())
    right = identity(destination)
    require(all(same(right[key], expected[key]) for key in ("bytes", "sha256", "git_blob", "mode")),
            "Source copy differs from archived identity")
    return right

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--preparation-sha256", required=True)
    args = parser.parse_args()
    out = Path(args.output)
    require(out.is_absolute() and out.parent == WORK
            and out.name == "cpumask-next-wrap-native-v1-delivery-r1",
            "Output must be the declared fresh sibling")
    require(WORK.resolve(strict=True) == WORK and WORK.is_dir(), "Output parent is indirect")
    require(len(args.preparation_sha256) == 64 and
            all(ch in "0123456789abcdef" for ch in args.preparation_sha256),
            "Invalid preparation identity")
    own = identity(Path(__file__).resolve(strict=True))
    retained = identity(TRANSFER / "memory-preparation-r1/capsule_pack.py")
    require(all(same(own[key], retained[key]) for key in ("bytes", "sha256", "git_blob", "mode")),
            "Packer is not the retained reviewed source")
    attempts = []
    block_execution(attempts)
    out.mkdir(mode=0o700)
    result = dict(schema="heptakernel.cpumask-next-wrap-preservation.v1",
        status="RUNNING", stage="source-preflight", file_only=dict(ZERO),
        forbidden_execution_attempts=attempts,
        campaign_path=str(CAMPAIGN), transfer_path=str(TRANSFER),
        preservation_path=str(out), preparation_sha256=args.preparation_sha256)
    def interrupted(signum, _frame):
        raise InterruptedError("Preservation interrupted by signal " + str(signum))
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupted)
    try:
        reports, terminal_ids = load_reports()
        external = choose_tools(reports)
        roots, members, sources = collect(external)
        scope = make_scope(roots, members, reports, terminal_ids, external, args.preparation_sha256)

        payload = out / "capsule"
        payload.mkdir(mode=0o755)
        scope_id = output_json(payload / "scope.json", scope)
        members_id = output_json(payload / "members.json",
            dict(schema="heptakernel.cpumask-next-wrap-members.v1", members=members))
        result["stage"] = "archive-emission"
        archive_path = out / "complete-native-campaign.tar.gz"
        archive = emit_archive(archive_path, members, sources)
        parts = split_archive(archive_path, payload, archive)
        result["stage"] = "source-postflight"
        after_roots, after_members, after_sources = collect(external)
        require(same(roots, after_roots) and same(members, after_members)
                and sources == after_sources, "Archived source tree changed during preservation")
        counts = dict(files=sum(row["kind"] == "file" for row in members),
                      directories=sum(row["kind"] == "directory" for row in members),
                      source_bytes=sum(row["bytes"] for row in members))
        capsule = dict(schema=SCHEMA, status="FILE_CAPSULE_COMPLETE",
            scope=scope_id, members=members_id, archive=archive, parts=parts,
            counts=counts, roots=roots, file_only=dict(ZERO))
        require(not attempts, "Forbidden execution was attempted")
        manifest_id = output_json(payload / "capsule.json", capsule)
        for source_name, destination_name in (("capsule_pack.py", "capsule_pack.py"),
                                               ("capsule_readback.py", "capsule_readback.py")):
            archived = next(row for row in members
                            if row["path"] == "transfer/memory-preparation-r1/" + source_name)
            copy_small(TRANSFER / "memory-preparation-r1" / source_name,
                       payload / destination_name, archived)
        result.update(status="PASS", stage="FILE_CAPSULE_COMPLETE", counts=counts,
            archive=archive, part_count=len(parts), capsule_manifest=manifest_id,
            source_preflight_postflight_equal=True, original_semantic_gates_reexecuted=False,
            independent_readback="PENDING")

    except BaseException as exc:
        result.update(status="FAIL", error_type=type(exc).__name__, error=str(exc))
        output_json(out / "preservation-report.json", result)
        raise
    output_json(out / "preservation-report.json", result)
    prefix = "validation/native-linux-cpumask-next-wrap-v1-20261230/"
    published = []
    for path in sorted((out / "capsule").iterdir()):
        row = identity(path)
        published.append(dict(source_path=str(path), destination=prefix + "capsule/" + path.name,
            **{key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")}))
    row = identity(out / "preservation-report.json")
    published.append(dict(source_path=str(out / "preservation-report.json"),
        destination=prefix + "capsule-preservation-report.json",
        **{key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")}))
    output_json(out / "publication-map.json",
        dict(schema="heptakernel.cpumask-next-wrap-publication-map.v1",
             status="PACKED_AWAITING_INDEPENDENT_READBACK", files=published,
             unchanged_primary_reports=True, git_ref_updates=0))
    print(json.dumps(dict(status="PASS", directory=str(out), counts=counts,
                          gzip_bytes=archive["gzip_bytes"], parts=len(parts),
                          capsule_sha256=manifest_id["sha256"]), sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

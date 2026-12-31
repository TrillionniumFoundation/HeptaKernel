#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ppoll literal-fixture contracts; no native execution.
Authored SOURCE ONLY. The operator owns the first isolated execution.
"""
from __future__ import annotations
import argparse
import contextlib
import copy
import struct
import hashlib
import importlib.util
import json
import os
import re
import signal
import stat
import sys
import sysconfig
import time
import traceback
import unittest
from pathlib import Path

SCHEMA = "heptakernel.ppoll-zero-dispatch-fixture-source-run.v1"
SIGNALS = (signal.SIGINT, signal.SIGTERM)
MAX_READ = 16 * 1024 * 1024

MANIFEST_SHA256 = "dda265efcde269cc024af929c1c98251958bfb157b14a87421cf5fbcbdf5c292"
EXPECTED = json.loads(r'''{
  "schema": "heptakernel.ppoll-zero-dispatch-fixture-source-inputs.v1",
  "source_root": "/tmp/heptakernel-0095-ppoll0-dispatch-source-r1/worktree",
  "source_commit": "4e9a23cb95f3b2333faecbb9a17dc0fe77d8ab58",
  "python": {
    "path": "/usr/bin/python3.12",
    "bytes": 8014048,
    "sha256": "665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a",
    "mode": 493
  },
  "files": [
    {
      "path": "docs/native-x86-vfs-ppoll-zero-dispatch-v1.md",
      "bytes": 7319,
      "sha256": "704c1a55e3834a45dec669dd48385ee1d686bae72d8dec5ddba10ac0d52f16ba",
      "git_blob": "969e7ce22e2a6cc49364df0c5b6516bfd8a47c7a",
      "mode": 420
    },
    {
      "path": "tests/test_x86_vfs_ppoll_zero_v1_dispatch_cases.py",
      "bytes": 13710,
      "sha256": "9036a817b7a4c5474180797674f9a4694a0b53d2ec07a8d92c74f8b5e45e26f4",
      "git_blob": "f5dea9284eab023a63442b7f45545f7006ecba4b",
      "mode": 420
    },
    {
      "path": "tests/x86_vfs_poll_zero_v1_dispatch_cases.py",
      "bytes": 14170,
      "sha256": "beedaba48fe4d50fd190be15dd0dbb87e21622c73b2fafb4383af171157f7b3e",
      "git_blob": "b2220fda5f0434cc0d444c54c5433d86861d8243",
      "mode": 420
    },
    {
      "path": "tests/x86_vfs_ppoll_zero_v1_dispatch_cases.py",
      "bytes": 18749,
      "sha256": "09ded252210a1fc73df9068e2f1d8d9b5f9295d39bc4a112fa67356458394c50",
      "git_blob": "eab06afc05368f3db4820b875dc3ea9fee66707a",
      "mode": 420
    }
  ],
  "expected_tests": [
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_01_complete_declared_plan",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_02_preserve_all_85_predecessor_cases",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_03_four_existing_arenas_for_every_new_recipe",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_04_complete_owner_before_and_after_bytes",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_05_normalization_precedes_supported_and_unknown_numbers",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_06_readonly_state_and_all_outer_padding",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_07_six_independent_full_revents_results",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_08_last_pollfd_and_last_timespec_are_separate_boundaries",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_09_low32_count_and_empty_ignored_fd_pointer",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_10_null_mask_ignores_both_size_extremes",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_11_timeout_address_fault_precedes_empty_and_mask",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_12_invalid_timespec_values_keep_full_unsigned_inputs",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_13_null_or_nonzero_timeouts_are_explicit_domain_refusals",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_14_nonnull_mask_is_not_dereferenced_even_for_empty_count",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_15_capacity_and_pollfd_span_have_distinct_outcomes",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_16_invalid_owner_precedes_pollfd_publication",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_17_readiness_mask_and_invalid_descriptors",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_18_both_adjacent_numbers_remain_unsupported",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_19_old_poll_router_has_one_distinguishing_ppoll_control",
    "test_x86_vfs_ppoll_zero_v1_dispatch_cases.PPollProductionFixtures.test_20_fresh_outputs_and_explicit_plan_control"
  ]
}
''')

ROOT = Path(EXPECTED["source_root"])
TEST_MODULE = "test_x86_vfs_ppoll_zero_v1_dispatch_cases"
PROJECT = {
    "x86_vfs_poll_zero_v1_dispatch_cases": ROOT / "tests/x86_vfs_poll_zero_v1_dispatch_cases.py",
    "x86_vfs_ppoll_zero_v1_dispatch_cases": ROOT / "tests/x86_vfs_ppoll_zero_v1_dispatch_cases.py",
    TEST_MODULE: ROOT / "tests/test_x86_vfs_ppoll_zero_v1_dispatch_cases.py",
}
SOURCE_PATHS = {str(ROOT / row["path"]) for row in EXPECTED["files"]}

def need(condition, message):
    if not condition:
        raise ValueError(message)

def exact(a, b):
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(exact(a[k], b[k]) for k in a)
    if type(a) in (list, tuple):
        return len(a) == len(b) and all(exact(x, y) for x, y in zip(a, b))
    return a == b

def strict_manifest(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            need(key not in value, "Duplicate JSON key")
            value[key] = item
        return value
    def reject(token):
        raise ValueError("Non-integer JSON number: " + token)
    value = json.loads(raw, object_pairs_hook=pairs, parse_float=reject, parse_constant=reject)
    def types(item):
        need(type(item) in (dict, list, str, int), "Manifest type is not permitted")
        if type(item) is dict:
            for key, child in item.items():
                need(type(key) is str, "Manifest key must be a string")
                types(child)
        elif type(item) is list:
            for child in item:
                types(child)
    types(value)
    return value

def canonical(path):
    path = Path(path)
    need(path.is_absolute() and str(path) == os.path.normpath(str(path)),
         "Canonical absolute ordinary path required")
    need(all(not part.startswith(".hepta-") and part not in (".", "..") for part in path.parts),
         "Reserved or relative path")
    need(path.resolve(strict=False) == path, "Symlink or noncanonical path")
    for parent in reversed(path.parents):
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
             "Parent is not an ordinary directory")
    return path

def stat_key(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)

def read(path):
    path = canonical(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not stat.S_ISLNK(before.st_mode),
         "Ordinary regular file required: " + str(path))
    need(0 <= before.st_size <= MAX_READ, "File exceeds explicit read bound")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stat_key(before) == stat_key(opened), "Opened file changed")
        chunks = []
        remaining = MAX_READ + 1
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        ended = os.fstat(fd)
        after = path.lstat()
        need(len(data) == before.st_size and stat_key(before) == stat_key(ended) == stat_key(after),
             "File changed while reading")
    finally:
        os.close(fd)
    identity = {
        "path": str(path), "bytes": len(data), "mode": stat.S_IMODE(before.st_mode),
        "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(),
        "stat": {"device": str(before.st_dev), "inode": str(before.st_ino),
                 "mtime_ns": str(before.st_mtime_ns), "ctime_ns": str(before.st_ctime_ns)},
    }
    return data, identity

def bound(path, pin):
    raw, observed = read(path)
    for key in ("bytes", "sha256", "git_blob", "mode"):
        if key in pin:
            need(exact(observed[key], pin[key]), "File identity differs: " + str(path) + " / " + key)
    return raw, observed

def write_bytes(path, data, mode=0o600):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)

def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".next")
    data = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")
    write_bytes(temporary, data)
    os.replace(temporary, path)

def freeze(manifest_path, self_path, self_sha):
    raw, manifest_id = bound(manifest_path, {"sha256": MANIFEST_SHA256})
    manifest = strict_manifest(raw)
    need(exact(manifest, EXPECTED), "Exact fixed four-source manifest required")
    own, own_id = bound(self_path, {"sha256": self_sha})
    interpreter = Path(sys.executable).resolve(strict=True)
    need(str(interpreter) == EXPECTED["python"]["path"], "Original interpreter path differs")
    _, python_id = bound(interpreter, EXPECTED["python"])
    frozen = {str(manifest_path): manifest_id, str(self_path): own_id,
              str(interpreter): python_id}
    contents = {}
    for row in EXPECTED["files"]:
        path = ROOT / row["path"]
        data, item = bound(path, row)
        frozen[str(path)] = item
        contents[row["path"]] = data
    return frozen, contents, raw, own

class Cancelled(BaseException):
    pass

class Boundary:
    """Audit the reviewed pure-Python import/test scope, not hostile Python."""
    def __init__(self, stream, sources, metadata_paths, output):
        self.stream = stream
        self.sources = set(sources)
        self.metadata = set(metadata_paths)
        self.output = str(output)
        self.stdlib = str(Path(sysconfig.get_path("stdlib")).resolve(strict=True))
        self.zip_roots = tuple(str(Path(p)) for p in sys.path
                               if p and re.fullmatch(r"python[0-9]+\.zip", Path(p).name))
        self.rows = []
        self.active = False
        self.closed = False
        self.completed = False
        self.process_attempts = 0
        self.ctypes_attempts = 0
        self.rejected_attempts = 0
        self.extra_project_import_attempts = 0

    def inside(self, path, root):
        return path == root or path.startswith(root + "/")

    def stdlib_file(self, filename):
        return self.inside(filename, self.stdlib) or any(
            self.inside(filename, path) for path in self.zip_roots)

    def record(self, name, fields, allowed):
        row = {"index": len(self.rows), "event": name, "allowed": allowed,
               "monotonic_ns": str(time.monotonic_ns()), **fields}
        self.rows.append(row)
        self.stream.write(json.dumps(row, sort_keys=True) + "\n")
        self.stream.flush()
        if not allowed:
            self.rejected_attempts += 1
            raise RuntimeError("File-only audit refused " + name)

    def observe(self, name, args):
        if not self.active:
            return
        process = name in {
            "subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.exec",
            "os.posix_spawn", "os.posix_spawnp", "pty.spawn", "os.startfile",
            "os.startfile/2", "_posixsubprocess.fork_exec",
        } or name.startswith("os.spawn")
        if process:
            self.process_attempts += 1
            self.record(name, {"classification": "process"}, False)
        if name.startswith("ctypes."):
            self.ctypes_attempts += 1
            self.record(name, {"classification": "ctypes"}, False)
        if name.startswith("socket."):
            self.record(name, {"classification": "network"}, False)
        if name == "import":
            module = args[0]
            top = module.split(".", 1)[0] if type(module) is str else ""
            permitted = type(module) is str and (
                module in PROJECT or top in sys.stdlib_module_names)
            if top in {"ctypes", "_ctypes", "subprocess", "_posixsubprocess", "multiprocessing"}:
                permitted = False
            if not permitted:
                self.extra_project_import_attempts += 1
            self.record(name, {"module": module if type(module) is str else repr(module)}, permitted)
        elif name in ("exec", "compile"):
            filename = args[0].co_filename if name == "exec" else args[1]
            permitted = type(filename) is str and (
                filename in self.sources or self.stdlib_file(filename)
                or filename.startswith("<frozen "))
            self.record(name, {"filename": filename if type(filename) is str else repr(filename)}, permitted)
        elif name == "open":
            filename, mode, flags = args
            if type(filename) is int:
                self.record(name, {"descriptor": filename, "classification": "existing-fd"}, True)
                return
            filename = os.fsdecode(filename)
            absolute = os.path.abspath(filename)
            write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
            writing = (type(flags) is int and bool(flags & write_flags)) or (
                type(mode) is str and any(letter in mode for letter in "wax+"))
            permitted = not writing and (
                absolute in self.sources or absolute in self.metadata
                or self.stdlib_file(absolute) or self.inside(absolute, self.output))
            if any(piece.startswith(".hepta-") for piece in Path(absolute).parts):
                permitted = False
            self.record(name, {"path": absolute, "writing": writing}, permitted)
        elif name in {
            "os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.link", "os.symlink",
            "os.chmod", "os.chown", "os.truncate", "os.utime", "shutil.copyfile",
            "shutil.copytree", "shutil.rmtree",
        }:
            self.record(name, {"classification": "filesystem-mutation"}, False)

    def start(self):
        need(not self.active and not self.closed, "Audit cannot be reused")
        need("ctypes" not in sys.modules and "_ctypes" not in sys.modules,
             "ctypes imported before file-only audit")
        self.active = True
        sys.addaudithook(self.observe)

    def finish(self, success):
        self.active = False
        self.closed = True
        self.completed = bool(success) and self.rejected_attempts == 0
        self.stream.flush()
        os.fsync(self.stream.fileno())

    def receipt(self):
        return {
            "active": self.active, "scope_closed": self.closed,
            "scope_completed": self.completed, "event_count": len(self.rows),
            "process_attempts": self.process_attempts,
            "ctypes_attempts": self.ctypes_attempts,
            "extra_project_import_attempts": self.extra_project_import_attempts,
            "rejected_attempts": self.rejected_attempts,
            "stdlib_root": self.stdlib, "stdlib_zip_roots": list(self.zip_roots),
        }

def load_module(name):
    path = PROJECT[name]
    need(name not in sys.modules, "Project module was imported before the audited scope")
    spec = importlib.util.spec_from_file_location(name, path)
    need(spec is not None and spec.loader is not None, "Cannot construct pinned source loader")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    need(Path(module.__file__).resolve(strict=True) == path, "Loaded project path differs")
    return module

def project_modules():
    result = {}
    for name, module in tuple(sys.modules.items()):
        filename = getattr(module, "__file__", None)
        if type(filename) is not str:
            continue
        path = Path(filename)
        if path.is_absolute() and (path == ROOT or ROOT in path.parents):
            need(name in PROJECT and path == PROJECT[name], "Extra project module was imported")
            result[name] = str(path)
    return result

class RecordedResult(unittest.TextTestResult):
    def __init__(self, stream, descriptions, verbosity, *, journal, signals):
        super().__init__(stream, descriptions, verbosity)
        self.journal = journal
        self.signals = signals
        self.rows = []
        self.events = []
        self.suite_errors = []
        self.expected = EXPECTED["expected_tests"]

    def emit(self, event, test, **fields):
        row = {"index": len(self.events), "event": event, "test": test.id(),
               "monotonic_ns": str(time.monotonic_ns()), **fields}
        self.events.append(row)
        self.journal.write(json.dumps(row, sort_keys=True) + "\n")
        self.journal.flush()

    def startTest(self, test):
        if self.signals:
            raise Cancelled("Signal observed before the next contract")
        need(len(self.rows) < len(self.expected) and test.id() == self.expected[len(self.rows)],
             "Unexpected actual contract order or extra test")
        self.rows.append({"id": test.id(), "status": "RUNNING",
                          "started_monotonic_ns": str(time.monotonic_ns()),
                          "outcomes": []})
        self.emit("start", test)
        super().startTest(test)

    def outcome(self, test, status, text=None):
        if not self.rows or self.rows[-1]["id"] != test.id():
            item = {"id": test.id(), "status": status, "detail": text}
            self.suite_errors.append(item)
            self.emit("suite-outcome", test, status=status, detail=text)
            return
        row = self.rows[-1]
        if row["status"] in ("RUNNING", "PASS"):
            row["status"] = status
        item = {"status": status}
        if text is not None:
            item["detail"] = text
        row["outcomes"].append(item)
        self.emit("outcome", test, **item)

    def addSuccess(self, test):
        self.outcome(test, "PASS")
        super().addSuccess(test)

    def addFailure(self, test, error):
        self.outcome(test, "FAIL", self._exc_info_to_string(error, test))
        super().addFailure(test, error)

    def addError(self, test, error):
        self.outcome(test, "ERROR", self._exc_info_to_string(error, test))
        super().addError(test, error)

    def addSkip(self, test, reason):
        self.outcome(test, "SKIP", str(reason))
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, error):
        self.outcome(test, "EXPECTED_FAILURE", self._exc_info_to_string(error, test))
        super().addExpectedFailure(test, error)

    def addUnexpectedSuccess(self, test):
        self.outcome(test, "UNEXPECTED_SUCCESS")
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, error):
        if error is not None:
            self.outcome(test, "SUBTEST_FAILURE", self._exc_info_to_string(error, test))
        self.emit("subtest", test, subtest=str(subtest), passed=error is None)
        super().addSubTest(test, subtest, error)

    def stopTest(self, test):
        row = self.rows[-1]
        row["finished_monotonic_ns"] = str(time.monotonic_ns())
        row["duration_monotonic_ns"] = str(
            int(row["finished_monotonic_ns"]) - int(row["started_monotonic_ns"]))
        self.emit("stop", test, status=row["status"])
        os.fsync(self.journal.fileno())
        super().stopTest(test)
        if self.signals:
            self.stop()

def text_stream(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "w", encoding="utf-8", newline="\n")
    except BaseException:
        os.close(fd)
        raise

def inventory(suite):
    rows = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            rows.extend(inventory(item))
        else:
            need(isinstance(item, unittest.TestCase), "Unexpected unittest suite member")
            rows.append(item.id())
    return rows

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--self-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode,
         "Run with the explicit -I -S -B interpreter flags")
    need(args.manifest_sha256 == MANIFEST_SHA256 and
         re.fullmatch(r"[0-9a-f]{64}", args.self_sha256) is not None,
         "Exact manifest SHA256 and explicit controller SHA256 required")
    manifest_path = canonical(args.manifest)
    self_path = canonical(Path(__file__).absolute())
    output = canonical(args.output)
    need(str(manifest_path) == args.manifest and str(output) == args.output,
         "Argument paths must be canonical")
    need(manifest_path.parent == ROOT.parent, "Manifest must be beside the new worktree")
    need(ROOT not in self_path.parents, "Keep the controller outside the four-source worktree")
    need(output.parent == ROOT.parent and
         re.fullmatch(r"fixture-contracts-[a-zA-Z0-9_-]+", output.name) is not None,
         "Use a fresh fixture-contracts-* sibling output")
    need(output not in self_path.parents and output not in manifest_path.parents,
         "Output overlaps a controller or manifest input")
    expected_argv = [str(self_path), "--manifest", str(manifest_path),
        "--manifest-sha256", MANIFEST_SHA256, "--self-sha256", args.self_sha256,
        "--output", str(output)]
    need(sys.argv == expected_argv, "Complete controller argv differs from canonical order")
    try:
        output.lstat()
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError("Output already exists; preserve it and do not retry in place")
    output.mkdir(mode=0o700)
    report = {
        "schema": SCHEMA, "status": "RUNNING", "pid": os.getpid(),
        "argv": list(sys.argv), "cwd": os.getcwd(), "source_root": str(ROOT),
        "source_commit": EXPECTED["source_commit"], "output": str(output),
        "started_monotonic_ns": str(time.monotonic_ns()),
        "prepared_tests": 20, "actual_test_records": [], "actual_tests_run": 0,
        "source_files": 4, "source_bytes": 53948,
        "execution_scope": "literal-fixture-contracts-only",
        "new_native_qualification": False, "new_kernel_image": False,
        "default_runtime_adopted": False, "full_linux_acceptance": "HOLD",
        "signals": [], "pending_signals_at_cutoff": [], "finalization_errors": [],
    }
    save(output / "report.json", report)
    installed = {}
    phase = "initialization"
    failure = None
    failure_traceback = None
    boundary = None
    result = None
    streams = {}
    frozen_before = None
    declared = []
    def interrupted(number, frame):
        report["signals"].append({"signal": number, "phase": phase,
                                   "monotonic_ns": str(time.monotonic_ns())})
    try:
        for number in SIGNALS:
            installed[number] = signal.getsignal(number)
            signal.signal(number, interrupted)
        phase = "freeze-before-import"
        frozen_before, contents, manifest_raw, own_raw = freeze(
            manifest_path, self_path, args.self_sha256)
        report["frozen_inputs_before"] = frozen_before
        for name, raw in contents.items():
            path = output / "source-inputs" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            write_bytes(path, raw, 0o644)
            declared.append(path)
        for name, raw in (("input-manifest.json", manifest_raw), ("controller.py", own_raw)):
            path = output / name
            original_path = manifest_path if name == "input-manifest.json" else self_path
            write_bytes(path, raw, frozen_before[str(original_path)]["mode"])
            declared.append(path)
        for name in ("tests.stdout", "tests.stderr", "test-events.jsonl", "execution-events.jsonl"):
            path = output / name
            streams[name] = text_stream(path)
            declared.append(path)
        sys.pycache_prefix = str(output / "never-bytecode-cache")
        need(not Path(sys.pycache_prefix).exists(), "Fresh nonexisting bytecode prefix required")
        need(all(name not in sys.modules for name in PROJECT), "Preloaded project module")
        need(not report["signals"], "Signal observed before project import")
        boundary = Boundary(streams["execution-events.jsonl"], SOURCE_PATHS,
                            {str(manifest_path), str(self_path), EXPECTED["python"]["path"]}, output)
        boundary.start()
        phase = "audited-project-import"
        with contextlib.redirect_stdout(streams["tests.stdout"]), \
             contextlib.redirect_stderr(streams["tests.stderr"]):
            load_module("x86_vfs_poll_zero_v1_dispatch_cases")
            load_module("x86_vfs_ppoll_zero_v1_dispatch_cases")
            module = load_module(TEST_MODULE)
            report["imported_project_files"] = project_modules()
            need(set(report["imported_project_files"]) == set(PROJECT), "Incomplete project import set")
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(module.PPollProductionFixtures)
            need(inventory(suite) == EXPECTED["expected_tests"] and suite.countTestCases() == 20,
                 "Exact twenty-method contract inventory required")
            need(not report["signals"], "Signal observed before contracts")
            phase = "contracts"
            def make_result(stream, descriptions, verbosity):
                nonlocal result
                result = RecordedResult(stream, descriptions, verbosity,
                    journal=streams["test-events.jsonl"], signals=report["signals"])
                return result
            runner = unittest.TextTestRunner(stream=streams["tests.stderr"], verbosity=2,
                                            resultclass=make_result)
            observed = runner.run(suite)
            need(observed is result, "Unexpected unittest result instance")
            need(result.testsRun == 20 and len(result.rows) == 20 and result.wasSuccessful() and
                 all(row["status"] == "PASS" for row in result.rows) and
                 [row["id"] for row in result.rows] == EXPECTED["expected_tests"],
                 "Twenty actual successful contract results required")
            need(not report["signals"], "Signal observed during contracts")
            report["imported_project_files"] = project_modules()
    except BaseException as error:
        failure = error
        failure_traceback = traceback.format_exc()

    finally:
        phase = "finalization"
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
        except BaseException as error:
            report["finalization_errors"].append({"stage": "block-terminal-signals", "error": repr(error)})
        if frozen_before is not None:
            try:
                after, _, _, _ = freeze(manifest_path, self_path, args.self_sha256)
                report["frozen_inputs_after"] = after
                need(exact(after, frozen_before), "A pinned input changed during file-only contracts")
                report["imported_project_files_after"] = project_modules()
            except BaseException as error:
                report["finalization_errors"].append({"stage": "input-after-check", "error": repr(error)})
        try:
            report["pending_signals_at_cutoff"] = sorted(set(signal.sigpending()) & set(SIGNALS))
        except BaseException as error:
            report["finalization_errors"].append({"stage": "pending-terminal-signals", "error": repr(error)})
        if boundary is not None:
            try:
                boundary.finish(failure is None and not report["finalization_errors"] and
                                not report["signals"] and not report["pending_signals_at_cutoff"])
            except BaseException as error:
                report["finalization_errors"].append({"stage": "close-audit", "error": repr(error)})
            report["execution_audit"] = boundary.receipt()
        for name, stream in streams.items():
            try:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
            except BaseException as error:
                report["finalization_errors"].append({"stage": "close-stream", "name": name,
                                                      "error": repr(error)})
        if result is not None:
            report["actual_test_records"] = result.rows
            report["actual_tests_run"] = result.testsRun
            report["suite_errors"] = result.suite_errors
            report["unittest_summary"] = {
                "failures": len(result.failures), "errors": len(result.errors),
                "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
                "unexpected_successes": len(result.unexpectedSuccesses),
                "successful": result.wasSuccessful(), "event_count": len(result.events),
            }
        report["declared_output_files"] = {}
        for path in declared:
            try:
                _, item = read(path)
                report["declared_output_files"][str(path.relative_to(output))] = item
            except BaseException as error:
                report["finalization_errors"].append({"stage": "capture-output", "path": str(path),
                                                      "error": repr(error)})
        if boundary is not None and "execution-events.jsonl" in report["declared_output_files"]:
            try:
                raw, _ = read(output / "execution-events.jsonl")
                rows = [json.loads(line) for line in raw.splitlines()]
                need(exact(rows, boundary.rows), "Audit journal differs from observed events")
            except BaseException as error:
                report["finalization_errors"].append({"stage": "audit-journal-readback", "error": repr(error)})
        if result is not None and "test-events.jsonl" in report["declared_output_files"]:
            try:
                raw, _ = read(output / "test-events.jsonl")
                rows = [json.loads(line) for line in raw.splitlines()]
                need(exact(rows, result.events), "Test journal differs from recorded results")
            except BaseException as error:
                report["finalization_errors"].append({"stage": "test-journal-readback", "error": repr(error)})
        for number, handler in installed.items():
            try:
                signal.signal(number, handler)
            except BaseException as error:
                report["finalization_errors"].append({"stage": "restore-handler", "signal": number,
                                                      "error": repr(error)})
        # Standalone process: retain the blocked INT/TERM mask after terminal sealing.
        try:
            report["pending_signals_at_cutoff"] = sorted(
                set(report["pending_signals_at_cutoff"]) | (set(signal.sigpending()) & set(SIGNALS)))
            report["terminal_signal_cutoff_monotonic_ns"] = str(time.monotonic_ns())
        except BaseException as error:
            report["finalization_errors"].append({"stage": "final-signal-cutoff", "error": repr(error)})
        report["error"] = None if failure is None else repr(failure)
        report["traceback"] = failure_traceback
        report["finished_monotonic_ns"] = str(time.monotonic_ns())
        report["elapsed_monotonic_ns"] = str(
            int(report["finished_monotonic_ns"]) - int(report["started_monotonic_ns"]))
        audit_ok = boundary is not None and boundary.closed and boundary.completed and not boundary.active
        tests_ok = (result is not None and result.testsRun == 20 and len(result.rows) == 20
                    and result.wasSuccessful() and not result.suite_errors
                    and all(row["status"] == "PASS" for row in result.rows))
        passed = (failure is None and not report["finalization_errors"] and not report["signals"]
                  and not report["pending_signals_at_cutoff"] and audit_ok and tests_ok)
        report["status"] = "PASS" if passed else "FAIL"
        report["exit"] = 0 if passed else 1
        report["new_target_calls"] = 0
        report["new_compiler_processes"] = 0
        report["new_decoder_processes"] = 0
        report["new_subject_library_loads"] = 0
        report["new_ctypes_library_loads"] = 0
        report["new_guest_executions"] = 0
        report["new_source_vm_calls"] = 0
        save(output / "report.json", report)
    print(json.dumps({"schema": SCHEMA, "status": report["status"], "exit": report["exit"],
                      "actual_tests_run": report["actual_tests_run"],
                      "report": str(output / "report.json")}, sort_keys=True))
    if failure_traceback:
        sys.stderr.write(failure_traceback)
    return report["exit"]

if __name__ == "__main__":
    raise SystemExit(main())

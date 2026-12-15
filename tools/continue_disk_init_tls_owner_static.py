#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Continue only the complete static checks of the fixed cancelled c36 image.

The cancelled report and every archived byte remain unchanged. Four distinct
jobs retain the original initial binding pass, BUILDING verification,
manifest verification and final workflow verification. Each is a complete
103-object, four-stack pass. This program never compiles, links, loads a
subject, calls the mixed gate, starts a guest or changes a Git reference.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import inspect
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

if sys.flags.optimize or not __debug__:
    raise SystemExit("Static continuation requires Python assertions")
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("Use the exact isolated interpreter with -I -S -B")

REPOSITORY = "TrillionniumFoundation/HeptaKernel"
ORIGINAL_HEAD = "c36d164c28c5a20becf5682b4963ba997ad7384a"
ORIGINAL_RUN = 49480606898
ORIGINAL_JOB = 152322871000
ORIGINAL_ARTIFACT = 16856898305
ORIGINAL_ROOT = Path("/__w/HeptaKernel/HeptaKernel")
ORIGINAL_OUTPUT = ORIGINAL_ROOT / "build/tls-owner-runtime-static"
RUNTIME_OUTPUT = ORIGINAL_OUTPUT / "runtime"
AUTHOR_ROOT = ORIGINAL_ROOT / "build/tls-owner-continuation-author"
EXECUTION_PROGRAM = Path("/tmp/heptakernel-tls-static-continuation-execution/continue_disk_init_tls_owner_static.py")
PROGRAM_RELATIVE = "tools/continue_disk_init_tls_owner_static.py"
WORKFLOW_RELATIVE = ".github/workflows/native-hia-tls-owner-static-continuation.yml"
DOC_RELATIVE = "docs/native-disk-init-tls-owner-static-continuation.md"
PREFLIGHT_RELATIVE = "tools/preflight_disk_init_tls_owner_static_continuation.py"
IMPORT_INVENTORY_RELATIVE = "validation/tls-owner-static-c36d164c-continuation-followup/import-source-inventory.json"
AUTHOR_FILES = (PROGRAM_RELATIVE, WORKFLOW_RELATIVE, DOC_RELATIVE,
                PREFLIGHT_RELATIVE, IMPORT_INVENTORY_RELATIVE)
PRODUCER_ONLY_MODULE = "prepare_x86_tls_snapshot_compiler"
PRODUCER_ONLY_SOURCE = "tools/prepare_x86_tls_snapshot_compiler.py"
PRODUCER_ONLY_PIN = (14574, "5b77289ab002066390d773261d9396a7a2e338052b9e45bf0e6479e2cc65edb0",
                     "39e3d0e04ac91fd9a0aac31d3ef70594584f0b05")
ORIGINAL_WORKFLOW = ".github/workflows/native-hia-tls-owner-runtime-static.yml"
ORIGINAL_WORKFLOW_SHA256 = "e417ad7aecb2f6298c6e08af26565e1f3792ce6b920a6a737ef9e4a9e5246829"
ORIGINAL_CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
ARCHIVE_BYTES = 305087575
ARCHIVE_SHA256 = "3c97fa18aa0b51fc980e19d657396e840116223fee061d0bb0c3d8df6a8476ea"
ARCHIVE_MEMBERS = 40355
ARCHIVE_EXPANDED_BYTES = 1642618299
PHASES = ("bindings", "verify-building", "verify-manifest", "final-readback")
SCHEMA = "heptakernel.tls-owner-static-continuation-phase.v1"
CHECKOUTS = (
    ("core", ORIGINAL_ROOT / ".toolchain/hepta-core", "f33d8da316de8fdf27b504371f1a5310997ff548"),
    ("kernel", ORIGINAL_ROOT / ".toolchain/hepta-kernel", "565ee9bb13c06e6aaf748611747617379b76c4c2"),
    ("seed", ORIGINAL_ROOT / ".toolchain/tls-runtime-seed-source", "186f95939a37f129497d0369aee9e545f5a87870"),
    ("project", ORIGINAL_ROOT, ORIGINAL_HEAD),
)
REPORT_PINS = {
    "mixed-prelink/report.json": (1130403, "f922a18d9304c5b42a9959753729543b309f7fc835d7a325acea74c0719cbdd4"),
    "native/report.json": (29789766, "3574150ed76e1cdfd8a621c71272e584eaad5ac6d54c7e905e5fed06ef1988f3"),
    "link-report.json": (8762632, "8aa3c365520d73483c05145ee6e98f9eba031dd59bb6a7057fa4aef9228c2111"),
    "physical-binding.json": (86141, "1c313d935c7e2a87ed08d8d44272639c788f9238bf5e8515aed171304a587ccc"),
    "report.json": (31995469, "5da619b699137b89df7a852478644f0db9a6f921dfdb77235fe20919d4fefc34"),
}
IMAGE_PINS = {
    "linked": (2607560, "171cc9f0f67e098af408ebb16761f3ae9aa9d17f0db217040b4d5fd4455f29a8"),
    "image": (2601996, "f576292a90594492594017d5538d687ded36988b7048d78955c10a6d8f857f54"),
}
TOOL_PINS = {
    "cc": ("/usr/bin/x86_64-linux-gnu-gcc-14", 1162264, "a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f"),
    "ld": ("/usr/bin/x86_64-linux-gnu-ld.bfd", 1861256, "d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b"),
    "nm": ("/usr/bin/x86_64-linux-gnu-nm", 45160, "ddb55c0685721bf494aa2d090056b8b32a40614ad4464b305896f527d882c3c1"),
    "objcopy": ("/usr/bin/x86_64-linux-gnu-objcopy", 159568, "403f90bbd5d26c8ab9a2ad51f56255b812e8858a83aa8740ee71791071ddb580"),
    "objdump": ("/usr/bin/x86_64-linux-gnu-objdump", 396336, "96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f"),
    "python": ("/usr/bin/python3.13", 6832784, "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9"),
}
COMPLETION_KEYS = {
    "executable", "link_report", "physical_binding", "physical_report", "static_bindings",
    "assembly_source", "assembly_commands", "image_frozen_monotonic_ns",
    "native_gate_admission_required", "native_gate_admission_pass",
    "original_executable_binding_not_augmented",
    "original_context_and_callback_physical_views_required",
    "exact_callback_source_and_machine_bytes_required",
    "complete_actual_provider_stack_graph_required", "old_boot_fault_checkers_unchanged",
    "complete_103_syscall_and_IRQ_observers", "original_IF_closed_graph_required",
    "original_timer_object_preserved",
}
MANIFEST_KEYS = {"artifact_manifest", "all_sources_tools_inputs_and_artifacts_reread"}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    size = path.stat().st_size
    digest = hashlib.sha256()
    blob = hashlib.sha1(b"blob " + str(size).encode() + b"\0")
    count = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            count += len(chunk)
            digest.update(chunk)
            blob.update(chunk)
    assert count == size == path.stat().st_size
    return dict(path=str(path), bytes=size, sha256=digest.hexdigest(), git_blob=blob.hexdigest())

def short_identity(path):
    row = identity(path)
    return {name: row[name] for name in ("path", "bytes", "sha256")}

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".pending")
    with temporary.open("wb") as stream:
        stream.write(json_bytes(value))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)

def write_new(path, raw):
    path = Path(path)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    assert path.read_bytes() == raw

def safe_relative(name):
    path = PurePosixPath(name)
    assert name and not path.is_absolute() and ".." not in path.parts
    assert "." not in path.parts and "\\" not in name and "\0" not in name
    assert path.as_posix() == name
    return Path(*path.parts)

def no_symlink_path(path):
    path = Path(path)
    assert path.is_absolute() and path.resolve() == path
    for ancestor in (path, *path.parents):
        assert not ancestor.is_symlink(), str(ancestor)
    return path

def run_git(root, *arguments):
    git = Path(shutil.which("git") or "").resolve()
    assert git.is_file()
    return subprocess.check_output([str(git), "-C", str(root), *arguments])

def tree_rows(root):
    result = {}
    for item in run_git(root, "ls-tree", "-rz", "--full-tree", "HEAD").split(b"\0"):
        if not item:
            continue
        header, name = item.split(b"\t", 1)
        mode, kind, blob = header.split()
        if kind == b"blob":
            decoded = name.decode("utf-8")
            safe_relative(decoded)
            assert decoded not in result
            result[decoded] = dict(mode=mode.decode(), git_blob=blob.decode())
    return result

def execution_context(phase):
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ["GITHUB_REPOSITORY"] == REPOSITORY
    assert os.environ["GITHUB_WORKSPACE"] == str(ORIGINAL_ROOT)
    assert os.environ["GITHUB_REF"].startswith("refs/heads/codex/hia-tls-owner-static-continuation-")
    assert os.environ["GITHUB_JOB"] == phase
    assert os.environ["GITHUB_RUN_ID"].isdecimal() and os.environ["GITHUB_RUN_ATTEMPT"].isdecimal()
    commit = os.environ["GITHUB_SHA"]
    assert re.fullmatch("[0-9a-f]{40}", commit)
    assert Path.cwd() == ORIGINAL_ROOT and no_symlink_path(ORIGINAL_ROOT).is_dir()
    executing = no_symlink_path(Path(__file__))
    assert executing == EXECUTION_PROGRAM and not executing.is_relative_to(ORIGINAL_ROOT)
    assert stat.S_ISREG(executing.stat().st_mode) and stat.S_IMODE(executing.stat().st_mode) == 0o400
    assert Path(sys.modules["__main__"].__file__) == executing
    assert run_git(AUTHOR_ROOT, "rev-parse", "HEAD").decode().strip() == commit
    assert not run_git(AUTHOR_ROOT, "status", "--porcelain", "--untracked-files=all")
    tree = tree_rows(AUTHOR_ROOT)
    files = {}
    for name in AUTHOR_FILES:
        row = identity(AUTHOR_ROOT / name)
        assert tree[name]["git_blob"] == row["git_blob"]
        assert tree[name]["mode"] in ("100644", "100755")
        files[name] = row
    execution_copy = identity(executing)
    assert executing.read_bytes() == (AUTHOR_ROOT / PROGRAM_RELATIVE).read_bytes()
    assert all(execution_copy[key] == files[PROGRAM_RELATIVE][key]
               for key in ("bytes", "sha256", "git_blob"))
    return dict(author_commit=commit, author_sources=files,
        author_program_copy=dict(identity=execution_copy, original_author_source=files[PROGRAM_RELATIVE],
            complete_bytes_equal=True, outside_original_root=True, no_module_file_rebinding=True),
        workflow_run_id=os.environ["GITHUB_RUN_ID"], workflow_run_attempt=os.environ["GITHUB_RUN_ATTEMPT"],
        workflow_job=os.environ["GITHUB_JOB"], phase=phase,
        original_source_commit=ORIGINAL_HEAD, original_run_id=ORIGINAL_RUN,
        original_job_id=ORIGINAL_JOB, original_run_conclusion="cancelled",
        fixed_container=ORIGINAL_CONTAINER)

def check_tools():
    result = {}
    for name, (path, size, digest) in TOOL_PINS.items():
        assert str(Path(path).resolve()) == path
        row = short_identity(path)
        assert row == dict(path=path, bytes=size, sha256=digest), (name, row)
        result[name] = row
    assert str(Path(sys.executable).resolve()) == TOOL_PINS["python"][0]
    assert sys.version_info[:2] == (3, 13)
    return result

def check_checkouts():
    result = {}
    for name, root, commit in CHECKOUTS:
        assert no_symlink_path(root).is_dir()
        assert run_git(root, "rev-parse", "HEAD").decode().strip() == commit
        assert not run_git(root, "status", "--porcelain", "--untracked-files=all"), name
        run_git(root, "diff", "--exit-code")
        result[name] = dict(path=str(root), commit=commit, strict_clean=True)
    assert sha((ORIGINAL_ROOT / ORIGINAL_WORKFLOW).read_bytes()) == ORIGINAL_WORKFLOW_SHA256
    return result

class Events:
    def __init__(self, directory, report):
        self.report = report
        self.path = directory / "events.jsonl"
        self.stream = self.path.open("xb")
        self.lock = threading.Lock()
        self.count = 0
        self.main_thread = threading.get_ident()
        self.stopped = threading.Event()
        self.active = "initializing"
        self.started = time.monotonic_ns()
        self.thread = threading.Thread(target=self.heartbeat, daemon=True)

    def emit(self, kind, **fields):
        with self.lock:
            row = dict(index=self.count, kind=kind, monotonic_ns=time.monotonic_ns(), **fields)
            self.stream.write((json.dumps(row, sort_keys=True) + "\n").encode())
            self.stream.flush()
            os.fsync(self.stream.fileno())
            self.count += 1

    def heartbeat(self):
        while not self.stopped.wait(30):
            frame = sys._current_frames().get(self.main_thread)
            stack = []
            while frame is not None:
                stack.append(dict(file=frame.f_code.co_filename, function=frame.f_code.co_name,
                                  line=frame.f_lineno))
                frame = frame.f_back
            self.emit("python-source-progress", operation=self.active, stack=stack,
                      frame_values_recorded=False, subject_observation=False)
            print(json.dumps(dict(phase=self.report["phase"], operation=self.active,
                elapsed_seconds=(time.monotonic_ns()-self.started)/1e9,
                status="STATIC_CONTINUATION_RUNNING"), sort_keys=True), flush=True)

    def call(self, name, function):
        previous = self.active
        self.active = name
        started = time.monotonic_ns()
        self.emit("operation-start", operation=name)
        try:
            value = function()
            self.emit("operation-returned", operation=name,
                      duration_ns=time.monotonic_ns()-started)
            return value
        except BaseException as error:
            self.emit("operation-failed", operation=name, exception_type=type(error).__name__,
                      exception=repr(error), duration_ns=time.monotonic_ns()-started)
            raise
        finally:
            self.active = previous

    def finish(self):
        self.stopped.set()
        self.thread.join(timeout=35)
        assert not self.thread.is_alive()
        self.emit("journal-closed", total_preceding_events=self.count)
        self.stream.close()
        rows = [json.loads(line) for line in self.path.read_bytes().splitlines()]
        assert [row["index"] for row in rows] == list(range(self.count))
        assert rows[-1]["kind"] == "journal-closed"
        return dict(identity(self.path), events=self.count, source_progress_only=True)

class StaticOnlyAudit:
    """Deny a new compiler, linker, gate, provider or guest launch.

    Original verifiers retain their own source, globals and implementations.
    The observer allowlist permits only Git queries, nm and objdump; all
    launches are recorded as observer attempts, never subject-call counts.
    """
    def __init__(self, events):
        self.events = events
        self.attempts = 0
        self.denied = 0
        self.paired_posix_spawns = 0
        self._pending_spawn = {}
        self._execute_child_code = subprocess.Popen._execute_child.__code__
        self._posix_spawn_code = subprocess.Popen._posix_spawn.__code__
        self.subprocess_source = short_identity(Path(subprocess.__file__).resolve())
        self.git = str(Path(shutil.which("git") or "").resolve())
        self.observers = {self.git: "git", TOOL_PINS["nm"][0]: "nm",
                          TOOL_PINS["objdump"][0]: "objdump"}

    def reject(self, event, detail):
        self.denied += 1
        self.events.emit("forbidden-execution-blocked", audit_event=event, detail=detail)
        raise RuntimeError("Static continuation blocked " + event + ": " + detail)

    @staticmethod
    def environment_key(environment):
        # Equality only. No environment value is written to an evidence file.
        selected = os.environ if environment is None else environment
        pairs = tuple(sorted((os.fsencode(key), os.fsencode(value))
                             for key, value in selected.items()))
        return (environment is None, pairs)

    @staticmethod
    def active_frame(code):
        frame = sys._getframe(1)
        while frame is not None:
            if frame.f_code is code:
                return frame
            frame = frame.f_back
        return None

    def admit_paired_posix_spawn(self, arguments):
        # A stale approval from a completed fork/Popen cannot authorize a spawn.
        pending = self._pending_spawn.pop(threading.get_ident(), None)
        child = self.active_frame(self._execute_child_code)
        spawner = self.active_frame(self._posix_spawn_code)
        if (pending is None or child is None or child is not pending["frame"]
                or spawner is None or spawner.f_back is not child
                or pending["cwd"] is not None
                or subprocess.Popen._execute_child.__code__ is not self._execute_child_code
                or subprocess.Popen._posix_spawn.__code__ is not self._posix_spawn_code):
            self.reject("os.posix_spawn", "no matching active standard-library Popen")
        executable, argv, environment = arguments
        if (not isinstance(argv, (list, tuple))
                or os.fsdecode(executable) != pending["executable"]
                or tuple(os.fsdecode(value) for value in argv) != pending["argv"]
                or self.environment_key(environment) != pending["environment"]):
            self.reject("os.posix_spawn", "Popen executable, argv or environment changed")
        self.paired_posix_spawns += 1
        self.events.emit("static-observer-posix-spawn-paired",
                         observer_attempt=pending["attempt"],
                         executable=pending["executable"], argv=list(pending["argv"]),
                         same_active_popen_frame=True, single_use=True)

    def __call__(self, event, arguments):
        if event == "subprocess.Popen":
            executable, argv, cwd, environment = arguments
            if not isinstance(argv, (list, tuple)) or not argv:
                self.reject(event, "non-list command")
            command = [os.fsdecode(value) for value in argv]
            first = os.fsdecode(executable)
            resolved = str(Path(shutil.which(first) or first).resolve())
            if resolved not in self.observers:
                self.reject(event, "unapproved executable " + resolved)
            kind = self.observers[resolved]
            if kind == "git":
                args = command[1:]
                if args[:1] == ["-C"]:
                    if len(args) < 3:
                        self.reject(event, "incomplete Git directory option")
                    args = args[2:]
                if not args or args[0] not in ("rev-parse", "status", "ls-tree", "ls-files", "diff"):
                    self.reject(event, "Git command outside read-only inventory")
            else:
                if any(value.startswith(("--plugin", "--output", "-O")) for value in command[1:]):
                    self.reject(event, "observer command requests plugin or output conversion")
                name = kind
                expected = TOOL_PINS[name]
                row = short_identity(resolved)
                if (row["bytes"], row["sha256"]) != expected[1:]:
                    self.reject(event, "observer bytes changed")
            child = self.active_frame(self._execute_child_code)
            if (child is None
                    or subprocess.Popen._execute_child.__code__ is not self._execute_child_code):
                self.reject(event, "observer launch is not an active standard-library Popen")
            self.attempts += 1
            self._pending_spawn[threading.get_ident()] = dict(
                frame=child, executable=first, argv=tuple(command), cwd=cwd,
                environment=self.environment_key(environment), attempt=self.attempts)
            self.events.emit("static-observer-launch-attempt", executable=resolved,
                             argv=command, cwd=None if cwd is None else os.fsdecode(cwd))
        elif event == "ctypes.dlopen":
            if arguments[0] is not None:
                self.reject(event, "subject/shared-library loading is forbidden")
        elif event in ("ctypes.dlsym", "ctypes.call_function", "ctypes.call_commethod"):
            self.reject(event, "native function lookup or invocation is forbidden")
        elif event == "os.posix_spawn":
            self.admit_paired_posix_spawn(arguments)
        elif event in ("os.system", "os.exec", "os.spawn",
                       "socket.connect", "socket.connect_ex"):
            self.reject(event, "not a static observer operation")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, new_url):
        return None

def acquire_original_archive(directory, supplied):
    if supplied is not None:
        archive = no_symlink_path(Path(supplied).resolve())
        row = identity(archive)
        assert (row["bytes"], row["sha256"]) == (ARCHIVE_BYTES, ARCHIVE_SHA256)
        return archive, dict(source="explicit-fixed-original-archive", identity=row)
    token = os.environ.pop("TLS_C36_READ_TOKEN", None)
    assert token
    api = "https://api.github.com/repos/" + REPOSITORY
    headers = {"Accept": "application/vnd.github+json", "Authorization": "Bearer " + token,
               "X-GitHub-Api-Version": "2022-11-28"}
    responses = {}
    for label, endpoint in (("original-run-api", "/actions/runs/" + str(ORIGINAL_RUN)),
                            ("original-artifact-api", "/actions/artifacts/" + str(ORIGINAL_ARTIFACT))):
        request = urllib.request.Request(api + endpoint, headers=headers)
        with urllib.request.urlopen(request, timeout=60) as stream:
            raw = stream.read()
        write_new(directory / (label + ".json"), raw)
        responses[label] = json.loads(raw)
    run, artifact = responses["original-run-api"], responses["original-artifact-api"]
    assert run["id"] == ORIGINAL_RUN and run["head_sha"] == ORIGINAL_HEAD
    assert run["status"] == "completed" and run["conclusion"] == "cancelled"
    assert artifact["id"] == ORIGINAL_ARTIFACT and artifact["size_in_bytes"] == ARCHIVE_BYTES
    assert artifact["expired"] is False
    assert artifact["workflow_run"]["id"] == ORIGINAL_RUN
    assert artifact["workflow_run"]["head_sha"] == ORIGINAL_HEAD
    if "digest" in artifact:
        assert artifact["digest"] == "sha256:" + ARCHIVE_SHA256
    opener = urllib.request.build_opener(NoRedirect())
    request = urllib.request.Request(api + "/actions/artifacts/" + str(ORIGINAL_ARTIFACT) + "/zip",
                                     headers=headers)
    try:
        opener.open(request, timeout=60)
    except urllib.error.HTTPError as error:
        assert error.code in (301, 302, 303, 307, 308)
        location = error.headers["Location"]
    else:
        raise AssertionError("Expected the original archive download redirect")
    assert urllib.parse.urlsplit(location).scheme == "https"
    del request, headers, token, opener
    archive = directory / "original.zip"
    # The signed redirect URL receives no GitHub authorization header and is
    # never saved in receipts, journals or exception messages.
    count = 0
    try:
        with urllib.request.urlopen(location, timeout=60) as stream, archive.open("xb") as target:
            while chunk := stream.read(1024 * 1024):
                count += len(chunk)
                assert count <= ARCHIVE_BYTES
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
    except BaseException as error:
        raise RuntimeError("Original archive transfer failed: " + type(error).__name__) from None
    finally:
        del location
    row = identity(archive)
    assert count == ARCHIVE_BYTES and row["sha256"] == ARCHIVE_SHA256
    return archive, dict(source="fixed-original-GitHub-artifact", identity=row,
        run_api=identity(directory / "original-run-api.json"),
        artifact_api=identity(directory / "original-artifact-api.json"))

def restore_original_archive(archive, directory):
    assert not ORIGINAL_OUTPUT.exists(), "Use a fresh restored work directory for every phase"
    members, total, seen = [], 0, set()
    with zipfile.ZipFile(archive) as bundle:
        infos = bundle.infolist()
        assert len(infos) == ARCHIVE_MEMBERS
        for ordinal, item in enumerate(infos):
            name = item.filename[:-1] if item.is_dir() else item.filename
            relative = safe_relative(name)
            assert str(relative) not in seen
            seen.add(str(relative))
            target = no_symlink_path(ORIGINAL_ROOT / relative)
            kind = stat.S_IFMT(item.external_attr >> 16)
            assert kind in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)
            inside_output = target.is_relative_to(ORIGINAL_OUTPUT)
            if item.is_dir():
                assert item.file_size == 0
                if inside_output:
                    target.mkdir(parents=True, exist_ok=True)
                assert target.is_dir()
                with bundle.open(item) as source:
                    assert source.read() == b""
                row = dict(path=item.filename, bytes=0, sha256=sha(b""),
                           git_blob=hashlib.sha1(b"blob 0\0").hexdigest(), directory=True)
            else:
                digest = hashlib.sha256()
                blob = hashlib.sha1(b"blob " + str(item.file_size).encode() + b"\0")
                count = 0
                if inside_output:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    assert not target.exists()
                    output = target.open("xb")
                else:
                    assert target.is_file(), item.filename
                    output = None
                try:
                    with bundle.open(item) as source:
                        while chunk := source.read(1024 * 1024):
                            count += len(chunk)
                            assert count <= item.file_size
                            digest.update(chunk)
                            blob.update(chunk)
                            if output is not None:
                                output.write(chunk)
                    if output is not None:
                        output.flush()
                        os.fsync(output.fileno())
                finally:
                    if output is not None:
                        output.close()
                assert count == item.file_size
                if inside_output:
                    mode = (item.external_attr >> 16) & 0o777
                    target.chmod(mode or 0o644)
                row = dict(path=item.filename, bytes=count, sha256=digest.hexdigest(),
                           git_blob=blob.hexdigest(), directory=False)
                actual = identity(target)
                assert all(actual[key] == row[key] for key in ("bytes", "sha256", "git_blob"))
            row.update(index=ordinal, crc32=f"{item.CRC:08x}",
                       zip_date_time=list(item.date_time), archive_mode=oct((item.external_attr >> 16) & 0o777))
            members.append(row)
            total += row["bytes"]
    assert len(members) == ARCHIVE_MEMBERS and total == ARCHIVE_EXPANDED_BYTES
    assert not (RUNTIME_OUTPUT / "artifacts.json").exists()
    assert not (ORIGINAL_OUTPUT / "producer-readback.json").exists()
    inventory = directory / "original-members.jsonl.gz"
    with gzip.GzipFile(filename=str(inventory), mode="wb", compresslevel=6, mtime=0) as stream:
        for row in members:
            stream.write((json.dumps(row, sort_keys=True) + "\n").encode())
    assert list(json_lines_gzip(inventory)) == members
    return members, dict(identity(inventory), members=len(members), expanded_bytes=total,
        every_member_crc_and_full_sha256_git_blob_checked=True,
        all_restored_original_files_full_readback=True)

def json_lines_gzip(path):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    pending = b""
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            pending += decoder.decompress(chunk)
            assert not decoder.unused_data and not decoder.unconsumed_tail
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                yield json.loads(line)
    pending += decoder.flush()
    assert decoder.eof and not decoder.unused_data and not pending

def read_original_reports():
    reports, identities = {}, {}
    for name, expected in REPORT_PINS.items():
        path = RUNTIME_OUTPUT / name
        row = identity(path)
        assert (row["bytes"], row["sha256"]) == expected, name
        identities[name] = row
        reports[name] = json.loads(path.read_bytes())
    original = reports["report.json"]
    native = reports["native/report.json"]
    gate = reports["mixed-prelink/report.json"]
    executable = reports["link-report.json"]
    physical = reports["physical-binding.json"]
    assert original["status"] == "BUILDING" and len(original) == 29
    assert original["output"] == str(RUNTIME_OUTPUT)
    assert not (set(original) & (COMPLETION_KEYS | MANIFEST_KEYS))
    assert original["native"] == native and original["native_mixed_prelink"] == gate
    assert native["status"] == "COMPILED" and native["linked_object_count"] == 103
    assert len(native["object_paths"]) == len(native["object_sha256"]) == 103
    assert len(set(native["object_paths"])) == 103
    assert len(native["source_inputs"]) == 574
    assert gate["status"] == "PASS" and gate["native_gate_pass"] is True
    assert (gate["actual_mixed_gate_entries"], gate["positive_admissions"],
            gate["inert_data_refusals"], len(gate["observations"])) == (31, 2, 29, 31)
    assert gate["provider_objects_loaded"] is False
    assert gate["provider_object_executions"] == gate["guest_executions"] == 0
    assert executable["sealed_inputs"]["objects"] == 103
    assert executable["sealed_inputs"]["object_sha256"] == native["object_sha256"]
    assert executable["sealed_inputs"]["seals"] == executable["sealed_inputs"]["observer_seals"] == 15
    for path, expected in zip(native["object_paths"], native["object_sha256"], strict=True):
        assert Path(path).is_relative_to(RUNTIME_OUTPUT)
        assert identity(path)["sha256"] == expected
    for name, expected in IMAGE_PINS.items():
        actual = short_identity(executable[name]["path"])
        assert actual == executable[name] and (actual["bytes"], actual["sha256"]) == expected
    roots = sorted(physical["resident_roots"], key=lambda row: row["start"])
    assert len(roots) == len({row["name"] for row in roots}) == 38
    assert all(row["end"] == row["start"] + row["bytes"] and row["bytes"] > 0 for row in roots)
    assert all(left["end"] <= right["start"] for left, right in zip(roots, roots[1:]))
    assert physical["all_resident_roots_disjoint"] is physical["all_resource_intervals_disjoint"] is True
    assert original["tools"] == check_tools()
    for name, row in original["source_inputs"].items():
        path = no_symlink_path(ORIGINAL_ROOT / safe_relative(name))
        assert short_identity(path) == row
        assert (RUNTIME_OUTPUT / "inputs" / name).read_bytes() == path.read_bytes()
    return reports, identities

def reread_original_members(members, additions):
    expected = set()
    for row in members:
        target = no_symlink_path(ORIGINAL_ROOT / safe_relative(row["path"].rstrip("/")))
        if row["directory"]:
            assert target.is_dir()
            continue
        actual = identity(target)
        assert all(actual[key] == row[key] for key in ("bytes", "sha256", "git_blob")), row["path"]
        if target.is_relative_to(ORIGINAL_OUTPUT):
            expected.add(str(target.relative_to(ORIGINAL_OUTPUT)))
    actual_files = set()
    for path in ORIGINAL_OUTPUT.rglob("*"):
        no_symlink_path(path)
        if path.is_file():
            actual_files.add(str(path.relative_to(ORIGINAL_OUTPUT)))
    assert actual_files == expected | set(additions), (sorted(actual_files - expected), additions)
    for name in additions:
        assert name not in expected and (ORIGINAL_OUTPUT / safe_relative(name)).is_file()
    return dict(original_member_count=len(members), all_original_bytes_reread=True,
                permitted_new_work_copy_files=sorted(additions),
                cancelled_runtime_report_unchanged=True)

def original_project_modules():
    result = {}
    for name, module in sorted(sys.modules.items()):
        value = getattr(module, "__file__", None)
        if value:
            path = Path(value).resolve()
            if path.is_relative_to(ORIGINAL_ROOT) and not path.is_relative_to(AUTHOR_ROOT):
                assert path.suffix == ".py", (name, str(path))
                result[name] = module
    return result

def producer_only_source_binding(original):
    # This source belongs to the original PREPARED producer, not runtime inputs.
    assert PRODUCER_ONLY_SOURCE not in original["source_inputs"]
    source = ORIGINAL_ROOT / PRODUCER_ONLY_SOURCE
    assert str(source) not in original["native"]["source_inputs"]
    full = identity(source)
    assert tuple(full[key] for key in ("bytes", "sha256", "git_blob")) == PRODUCER_ONLY_PIN
    assert run_git(ORIGINAL_ROOT, "rev-parse", "HEAD").strip().decode() == ORIGINAL_HEAD
    tree = tree_rows(ORIGINAL_ROOT)
    assert tree[PRODUCER_ONLY_SOURCE]["mode"] in ("100644", "100755")
    assert tree[PRODUCER_ONLY_SOURCE]["git_blob"] == full["git_blob"]
    prepared_path = ORIGINAL_OUTPUT / "kernel-buffer-seed/report.json"
    prepared_before = prepared_path.read_bytes()
    prepared = json.loads(prepared_before)
    assert prepared["schema"] == "heptakernel.x86-tls-snapshot-prepared-producer.v1"
    assert prepared["status"] == "PREPARED"
    assert prepared["preparer"] == short_identity(source)
    assert prepared_path.read_bytes() == prepared_before
    return dict(source=full, repository="project", commit=ORIGINAL_HEAD,
        repository_path=PRODUCER_ONLY_SOURCE, source_provenance="original-PREPARED-producer-only",
        original_runtime_source_input=False, original_native_source_input=False,
        original_prepared_report=identity(prepared_path), preparer=prepared["preparer"])

def reread_producers_in_original_import_scope(original, scope_path):
    # The original workflow used separate Python processes for these two steps.
    # Restore only this one original producer-only import before the unchanged
    # runtime verifier computes its strict sys.modules-derived source closure.
    before = original_project_modules()
    assert PRODUCER_ONLY_MODULE not in sys.modules
    producer_path = (ORIGINAL_ROOT / PRODUCER_ONLY_SOURCE).resolve()
    assert all(Path(module.__file__).resolve() != producer_path for module in before.values())
    before_inventory = imported_source_inventory(original)
    original_digest = sha(json_bytes(original))
    before_path = list(sys.path)
    evidence = dict(schema="heptakernel.tls-c36-producer-only-import-scope.v1",
        status="FAIL", original_source_commit=ORIGINAL_HEAD,
        original_workflow_steps_had_separate_python_processes=True,
        producer_only_module=PRODUCER_ONLY_MODULE,
        original_runtime_inputs_unchanged=False, original_module_objects_unchanged=False,
        producer_only_module_absent_before=True, producer_only_module_absent_after=False,
        imported_runtime_sources_before=before_inventory,
        new_subject_calls=0, new_guest_boots=0, new_compiler_calls=0)
    atomic_json(scope_path, evidence)
    result = imported_producer = None
    succeeded = False
    try:
        binding = producer_only_source_binding(original)
        evidence["producer_only_source"] = binding
        atomic_json(scope_path, evidence)
        result = reread_independent_producers()
        after = original_project_modules()
        assert set(after) == set(before) | {PRODUCER_ONLY_MODULE}
        assert all(after[name] is module for name, module in before.items())
        imported_producer = after[PRODUCER_ONLY_MODULE]
        assert Path(imported_producer.__file__).resolve() == producer_path
        during = {}
        for name, module in after.items():
            full = identity(Path(module.__file__))
            if name == PRODUCER_ONLY_MODULE:
                assert full == binding["source"]
                during[name] = dict(identity=full, **{
                    key: binding[key] for key in ("repository", "commit", "repository_path",
                                                  "source_provenance")})
            else:
                assert full == before_inventory[name]["identity"]
                during[name] = before_inventory[name]
        assert producer_only_source_binding(original) == binding
        assert sha(json_bytes(original)) == original_digest
        evidence.update(original_runtime_inputs_unchanged=True,
            original_module_objects_unchanged=True, imported_sources_during_producer_readback=during,
            exactly_one_producer_only_import=True, producer_imported_source=binding["source"],
            unchanged_producer_readback_return=result)
        succeeded = True
    except BaseException as error:
        evidence.update(error=repr(error), exception_type=type(error).__name__,
                        traceback=traceback.format_exc())
        raise
    finally:
        try:
            evidence["project_module_names_after_producer"] = sorted(original_project_modules())
            # No old module, module globals, source_paths function or source-input
            # dictionary is replaced. Remove only the exact new named module.
            current = sys.modules.get(PRODUCER_ONLY_MODULE)
            if current is not None:
                if imported_producer is None:
                    # A failed original readback can stop before the success inventory.
                    imported_producer = current
                    evidence["producer_module_observed_on_failed_readback"] = True
                assert current is imported_producer
                assert Path(current.__file__).resolve() == producer_path
                assert producer_only_source_binding(original) == evidence["producer_only_source"]
                evidence["removed_exact_observed_module_object"] = True
                del sys.modules[PRODUCER_ONLY_MODULE]
            sys.path[:] = before_path
            restored = original_project_modules()
            assert set(restored) == set(before)
            assert all(restored[name] is module for name, module in before.items())
            assert PRODUCER_ONLY_MODULE not in sys.modules
            after_inventory = imported_source_inventory(original)
            assert after_inventory == before_inventory
            assert sha(json_bytes(original)) == original_digest
            evidence.update(producer_only_module_absent_after=True,
                original_module_objects_unchanged=True, original_sys_path_restored=True,
                imported_runtime_sources_after=after_inventory,
                original_runtime_inputs_unchanged=True, strict_runtime_import_inventory_restored=True)
            if succeeded:
                evidence["status"] = "PRODUCER_READBACK_SCOPE_RESTORED"
        except BaseException as cleanup_error:
            evidence.update(status="FAIL", cleanup_error=repr(cleanup_error),
                            cleanup_exception_type=type(cleanup_error).__name__,
                            cleanup_traceback=traceback.format_exc())
            raise
        finally:
            atomic_json(scope_path, evidence)
    assert succeeded and evidence["status"] == "PRODUCER_READBACK_SCOPE_RESTORED"
    assert json.loads(scope_path.read_bytes()) == evidence
    return result

def import_original_runtime():
    sys.path[:0] = [str(ORIGINAL_ROOT / "tools"), str(ORIGINAL_ROOT / "tests")]
    import build_disk_init_tls_owner_runtime as runtime
    assert runtime.ROOT == ORIGINAL_ROOT
    assert Path(runtime.__file__).resolve() == ORIGINAL_ROOT / "tools/build_disk_init_tls_owner_runtime.py"
    return runtime

def imported_source_inventory(original):
    trees = {name: tree_rows(root) for name, root, _ in CHECKOUTS}
    result = {}
    for name, module in sorted(sys.modules.items()):
        value = getattr(module, "__file__", None)
        if not value:
            continue
        path = Path(value).resolve()
        if not path.is_relative_to(ORIGINAL_ROOT) or path.is_relative_to(AUTHOR_ROOT):
            continue
        assert path.suffix == ".py", (name, str(path))
        relative = str(path.relative_to(ORIGINAL_ROOT))
        assert relative in original["source_inputs"], (name, relative, "import source missing from original closure")
        row = short_identity(path)
        assert row == original["source_inputs"][relative]
        matches = [(label, root, commit) for label, root, commit in CHECKOUTS if path.is_relative_to(root)]
        label, root, commit = matches[0]
        local = str(path.relative_to(root))
        full = identity(path)
        assert trees[label][local]["git_blob"] == full["git_blob"]
        result[name] = dict(identity=full, repository=label, commit=commit, repository_path=local)
    assert result and "build_disk_init_tls_owner_runtime" in result
    return result

def save_state(checkpoint, working):
    raw = json_bytes(working)
    path = checkpoint / "working-report.json.gz"
    write_new(path, gzip.compress(raw, compresslevel=6, mtime=0))
    assert inflate_single(path) == raw
    return dict(identity(path), uncompressed_bytes=len(raw), uncompressed_sha256=sha(raw),
                legacy_schema_used_only_for_unchanged_verifier=True,
                original_runtime_report_replaced=False)

def inflate_single(path):
    raw = Path(path).read_bytes()
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    data = decoder.decompress(raw) + decoder.flush()
    assert decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
    return data

def validate_working(working, original, completed_phase):
    manifest_expected = completed_phase >= 2
    allowed = set(original) | COMPLETION_KEYS | (MANIFEST_KEYS if manifest_expected else set())
    assert set(working) == allowed
    for name, value in original.items():
        if name == "status":
            assert working[name] == ("STATIC_BUILT" if manifest_expected else "BUILDING")
        else:
            assert working[name] == value, ("original-report-field-changed", name)
    assert working["image_frozen_monotonic_ns"] > 0
    assert working["executable"] == json.loads((RUNTIME_OUTPUT / "link-report.json").read_bytes())
    assert working["physical_binding"] == json.loads((RUNTIME_OUTPUT / "physical-binding.json").read_bytes())
    assert working["link_report"] == short_identity(RUNTIME_OUTPUT / "link-report.json")
    assert working["physical_report"] == short_identity(RUNTIME_OUTPUT / "physical-binding.json")
    assert working["assembly_source"] == short_identity(RUNTIME_OUTPUT / "disk_init_tls_owner_boot.S")
    assert working["assembly_commands"] == json.loads((RUNTIME_OUTPUT / "commands.json").read_bytes())
    for name in COMPLETION_KEYS - {
            "executable", "link_report", "physical_binding", "physical_report", "static_bindings",
            "assembly_source", "assembly_commands", "image_frozen_monotonic_ns"}:
        assert working[name] is True
    if manifest_expected:
        assert working["all_sources_tools_inputs_and_artifacts_reread"] is True
        assert working["artifact_manifest"]["path"] == str(RUNTIME_OUTPUT / "artifacts.json")

def checkpoint_manifest(directory):
    rows = {}
    for path in sorted(directory.rglob("*")):
        no_symlink_path(path)
        if path.is_file() and path != directory / "manifest.json":
            rows[str(path.relative_to(directory))] = identity(path)
    path = directory / "manifest.json"
    atomic_json(path, rows)
    assert json.loads(path.read_bytes()) == rows
    for name, row in rows.items():
        assert identity(directory / name) == row
    return identity(path)

def check_previous(args, context, original):
    ordinal = PHASES.index(args.phase)
    if ordinal == 0:
        assert args.previous is args.previous_manifest_sha256 is args.previous_checkpoint_id is None
        return None, None
    assert args.previous is not None and args.previous_manifest_sha256 is not None
    assert re.fullmatch("[0-9a-f]{64}", args.previous_manifest_sha256)
    assert args.previous_checkpoint_id and args.previous_checkpoint_id.isdecimal()
    directory = no_symlink_path(args.previous.resolve())
    manifest_path = directory / "manifest.json"
    assert identity(manifest_path)["sha256"] == args.previous_manifest_sha256
    rows = json.loads(manifest_path.read_bytes())
    names = {str(path.relative_to(directory)) for path in directory.rglob("*")
             if path.is_file() and path != manifest_path}
    assert set(rows) == names
    expected_names = {"report.json", "working-report.json.gz"}
    if ordinal == 3:
        expected_names.add("runtime-artifacts.json")
    assert names == expected_names
    for name, expected in rows.items():
        path = no_symlink_path(directory / safe_relative(name))
        row = identity(path)
        origin = ORIGINAL_ROOT / "build/tls-owner-static-continuation" / PHASES[ordinal-1] / "checkpoint" / name
        assert expected["path"] == str(origin)
        # Artifact transport changes only the local directory, never bytes.
        assert all(row[key] == expected[key] for key in ("bytes", "sha256", "git_blob"))
    prior = json.loads((directory / "report.json").read_bytes())
    assert prior["schema"] == SCHEMA and prior["status"] == "COMPLETE_STATIC_PHASE"
    assert prior["phase"] == PHASES[ordinal-1]
    assert prior["completed_original_static_passes"] == ordinal
    old_context = prior["context"]
    assert old_context["phase"] == old_context["workflow_job"] == prior["phase"]
    for key in ("author_commit", "author_sources", "author_program_copy", "workflow_run_id", "original_source_commit",
                "original_run_id", "original_job_id", "original_run_conclusion", "fixed_container"):
        assert old_context[key] == context[key], key
    assert int(old_context["workflow_run_attempt"]) <= int(context["workflow_run_attempt"])
    assert prior["original_zip"]["sha256"] == ARCHIVE_SHA256
    assert prior["original_zip"]["bytes"] == ARCHIVE_BYTES
    for name, value in no_execution_scope().items():
        assert prior[name] == value
    raw = inflate_single(directory / "working-report.json.gz")
    record = prior["working_report"]
    assert len(raw) == record["uncompressed_bytes"] and sha(raw) == record["uncompressed_sha256"]
    assert identity(directory / "working-report.json.gz")["sha256"] == record["sha256"]
    working = json.loads(raw)
    validate_working(working, original, ordinal-1)
    if ordinal == 3:
        saved = directory / "runtime-artifacts.json"
        assert "runtime-artifacts.json" in rows
        receipt = working["artifact_manifest"]
        assert (len(saved.read_bytes()), sha(saved.read_bytes())) == (receipt["bytes"], receipt["sha256"])
        write_new(RUNTIME_OUTPUT / "artifacts.json", saved.read_bytes())
    else:
        assert "runtime-artifacts.json" not in rows
        assert not (RUNTIME_OUTPUT / "artifacts.json").exists()
    previous = dict(artifact_id=int(args.previous_checkpoint_id),
        phase=prior["phase"], manifest_sha256=args.previous_manifest_sha256,
        report=identity(directory / "report.json"), working_report=identity(directory / "working-report.json.gz"),
        original_context=old_context, inherited_chain=prior.get("previous_checkpoint"))
    return working, previous

def no_execution_scope():
    return dict(new_hia_compiler_invocations=0, new_assembly_compiler_invocations=0,
        new_linker_invocations=0, new_mixed_gate_subject_calls=0,
        new_provider_subject_calls=0, new_runtime_subject_calls=0,
        new_privileged_subject_calls=0, new_guest_boots=0,
        new_fault_or_protected_memory_probes=0, modified_subject_code_executions=0,
        original_31_gate_observations_are_historical=True,
        original_run_remains_cancelled=True, runtime_qualified=False,
        default158_qualified=False, full_linux_acceptance="HOLD")

PRODUCER_REPLACEMENTS = [
  [
    "print(json.dumps(result,sort_keys=True))",
    "return result",
    1
  ]
]
FINAL_REPLACEMENTS = [
  [
    "built=runtime.verify_runtime(path)",
    "built=runtime.verify_runtime(working)",
    1
  ],
  [
    "('project',project,os.environ['GITHUB_SHA'])",
    "('project',project,ORIGINAL_HEAD)",
    1
  ],
  [
    "ci=output/'ci'\nci.mkdir()",
    "ci=Path(ci)\nci.mkdir()",
    1
  ],
  [
    "source_commit=os.environ['GITHUB_SHA']",
    "source_commit=ORIGINAL_HEAD",
    2
  ],
  [
    "schema='heptakernel.disk-init-tls-owner-runtime-static-ci.v1'",
    "schema='heptakernel.disk-init-tls-owner-static-continuation-readback.v1'",
    1
  ],
  [
    "status='STATIC_GATES_PASSED_RUNTIME_HOLD'",
    "status='ORIGINAL_FINAL_CHECKS_PASSED'",
    1
  ],
  [
    "runtime_report=runtime.identity(path),native_report=built['native_report'],",
    "cancelled_runtime_report=runtime.identity(path),\n    verification_input=short_identity(verification_input),native_report=built['native_report'],",
    1
  ],
  [
    "print('TLS_OWNER_RUNTIME_STATIC_CI_RECEIPT_BEGIN')\nprint(json.dumps(result,sort_keys=True))\nprint('TLS_OWNER_RUNTIME_STATIC_CI_RECEIPT_END')",
    "return result",
    1
  ]
]

def reread_independent_producers():
    import json,sys
    from pathlib import Path
    sys.path[:0]=[str(Path('tools').resolve()),str(Path('tests').resolve())]
    import bootstrap_hia_tlscall as tlscall
    import bootstrap_hia_kernel_tls as ktls
    import prepare_x86_tls_snapshot_compiler as prepared
    root=Path('build/tls-owner-runtime-static')
    caller=tlscall.validate_compiler(root/'tlscall')
    seed=prepared.verify_prepared(root/'kernel-buffer-seed/report.json')
    producer=ktls.verify(root/'kernel-tls/report.json')
    assert seed['compiler_invocations']==seed['host_subject_calls']==seed['guest_executions']==0
    assert producer['all_four_native_compilers_byte_identical'] is True
    assert producer['normal_subjects']['native_subject_calls']==745
    assert producer['privileged_subject_executions']==producer['guest_executions']==0
    result=dict(status='READBACK_ONLY',new_compiler_or_subject_calls=0,
        tlscall_release=caller,seed_compiler=seed['compiler'],kernel_tls_compiler=producer['compiler'],
        seed_prepare_report=str((root/'kernel-buffer-seed/report.json').resolve()),
        kernel_tls_report=str((root/'kernel-tls/report.json').resolve()),
        tlscall_directory=str((root/'tlscall').resolve()),
        runtime_qualified=False,default158_qualified=False)
    (root/'producer-readback.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result

def reread_final_workflow(working, ci, verification_input):
    import hashlib,json,os,shutil,subprocess,sys
    from pathlib import Path
    project=Path('.').resolve()
    sys.path[:0]=[str(project/'tools'),str(project/'tests')]
    import build_disk_init_tls_owner_runtime as runtime
    output=project/'build/tls-owner-runtime-static'
    path=output/'runtime/report.json'
    before=path.read_bytes()
    built=runtime.verify_runtime(working)
    assert built['status']=='STATIC_BUILT'
    assert built['runtime_qualified'] is built['default158_qualified'] is False
    assert built['full_linux_acceptance']=='HOLD'
    assert built['runtime_subject_calls']==built['privileged_host_executions']==built['guest_boots']==0
    assert built['original_runtime_matrix_execution_credit'] is False
    assert built['native_linked_object_count']==103 and built['prior_native_object_count']==102
    assert built['top_level_native_call_sites']==31 and built['prior_top_level_native_call_sites']==30
    bindings=built['static_bindings']
    assert len(bindings['original_control_bindings'])==30
    assert len(bindings['native_call_binding'])==31
    assert bindings['original_runtime_matrix_execution_still_required'] is True
    assert bindings['actual_runtime_or_guest_execution_credit'] is False
    assert built['native_mixed_prelink_report']==runtime.identity(output/'runtime/mixed-prelink/report.json')
    gate=built['native_mixed_prelink']
    assert gate['native_gate_pass'] is gate['complete_original_reference_bound'] is True
    assert (gate['object_count'],gate['typed_record_count'],gate['external_relocations'])==(7,17,8)
    assert (gate['actual_mixed_gate_entries'],gate['positive_admissions'],gate['inert_data_refusals'])==(31,2,29)
    assert gate['provider_objects_loaded'] is False
    assert gate['provider_object_executions']==gate['guest_executions']==0
    assert gate['compiled_gate']['native_gate_executions']==0
    assert gate['compiled_gate']['mixed_graph_admitted'] is False
    assert built['executable']['executable_binding']['tls_mixed_prelink_gate_qualified'] is False
    assert bindings['native_mixed_gate_receipt_kept_separate'] is True
    proof_names={'boot':('boot_stack_proof',65536),'fault':('fault_stack_proof',16384),
        'syscall':('syscall_stack_proof',262144),'irq':('irq_stack_proof',262144)}
    proofs={}
    for name,(key,extent) in proof_names.items():
        proof=bindings[key]
        assert proof['status']=='PASS' and proof['configured_stack_bytes']==extent
        assert proof['native_regions']==103 and proof['runtime_qualified'] is False
        assert (proof['minimum_capacity_multiple'],proof['additional_reserve_bytes'])==(3,4096)
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=extent
        assert proof['images']=={key:built['executable'][key] for key in ('linked','image')}
        proofs[name]={field:proof[field] for field in ('schema','maximum_stack_bytes',
            'required_stack_bytes','configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')}
    irq=bindings['irq_stack_proof']
    assert irq['kind']=='hia-tls-owner-timer-irq-v1'
    assert irq['maximum_stack_bytes']==max(168,184+irq['provider_transitive_bound_bytes'])
    assert irq['complete_syscall_native_inventory_claim_is_exactly_103'] is True
    assert irq['conditional_syscall_IF_exclusion']['complete_syscall_inventory']==103
    assert irq['conditional_syscall_IF_exclusion']['no_native_or_callback_IF_enable_before_final_iret'] is True
    assert irq['actual_interrupt_delivery_qualified'] is False
    timer=built['native']['tls_timer_irq']
    assert timer['native_compiles']==2 and timer['new_native_object_count']==1
    assert timer['scope']['provider_calls']==timer['scope']['guest_boots']==0
    assert timer['source_helpers_preserved']==5 and timer['source_service_blocks_preserved']==9
    assert built['mixed_gate_native_input_report']==built['native']['preserved_tls_dispatch_runtime_report']
    assert len(built['known_semantic_blockers'])==1
    blocker=built['known_semantic_blockers'][0]
    assert blocker['id']=='owner-aware-timer-needs-normal-CPL3-qualification' and blocker['status']=='OPEN'
    assert blocker['original_zero_GS_timer_blocker']['irq_disabled_to_hide_conflict'] is False
    assert blocker['no_original_timer_gate_or_stack_budget_weakened'] is True
    assert built['nonzero_SET_GS_timer_runtime_qualified'] is False
    git=Path(shutil.which('git') or '').resolve()
    assert git.is_file()
    observer_tools={'git':runtime.identity(git),'python':runtime.identity(Path(sys.executable).resolve())}
    assert observer_tools['python']==built['tools']['python']
    roots=[
        ('core',project/'.toolchain/hepta-core','f33d8da316de8fdf27b504371f1a5310997ff548'),
        ('kernel',project/'.toolchain/hepta-kernel','565ee9bb13c06e6aaf748611747617379b76c4c2'),
        ('seed',project/'.toolchain/tls-runtime-seed-source','186f95939a37f129497d0369aee9e545f5a87870'),
        ('project',project,ORIGINAL_HEAD)]
    revisions={}
    trees={}
    for name,root,pin in roots:
        actual=subprocess.check_output([str(git),'-C',str(root),'rev-parse','HEAD']).strip().decode()
        assert actual==pin,(name,actual,pin)
        status=subprocess.check_output([str(git),'-C',str(root),'status','--porcelain','--untracked-files=all'])
        (output/'environment'/(name+'-after.txt')).write_bytes(status)
        assert not status,(name,status.decode(errors='replace'))
        revisions[name]=dict(path=str(root),commit=pin,strict_clean=True)
        rows=subprocess.check_output([str(git),'-C',str(root),'ls-tree','-rz','--full-tree','HEAD'])
        tree={}
        for entry in rows.split(b'\0'):
            if entry:
                head,relative=entry.split(b'\t',1)
                mode,kind,digest=head.split()
                if kind==b'blob':
                    tree[relative.decode()]=dict(mode=mode.decode(),git_blob=digest.decode())
        trees[name]=tree
    assert '.github/workflows/native-hia-tls-owner-runtime-static.yml' in built['source_inputs']
    current_paths={str(value.relative_to(project)):value for value in runtime.source_paths()}
    assert set(current_paths)==set(built['source_inputs'])
    source_rows={}
    for relative,value in sorted(current_paths.items()):
        raw=value.read_bytes()
        assert runtime.identity(value)==built['source_inputs'][relative]
        assert (output/'runtime/inputs'/relative).read_bytes()==raw
        matches=[(name,root,pin) for name,root,pin in roots if value.is_relative_to(root)]
        assert matches
        name,root,pin=matches[0]
        local=str(value.relative_to(root))
        blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        assert trees[name][local]['mode'] in ('100644','100755')
        assert trees[name][local]['git_blob']==blob,(name,local)
        source_rows[relative]=dict(identity=runtime.identity(value),
            repository=name,revision=pin,repository_path=local,git_blob=blob)
    ci=Path(ci)
    ci.mkdir()
    source_path=ci/'source-binding.json'
    source_path.write_text(json.dumps(dict(source_commit=ORIGINAL_HEAD,
        revisions=revisions,inputs=source_rows),indent=2,sort_keys=True)+'\n')
    readback=json.loads((output/'producer-readback.json').read_bytes())
    assert readback['status']=='READBACK_ONLY' and readback['new_compiler_or_subject_calls']==0
    assert readback['tlscall_release']['released'] is True
    assert readback['runtime_qualified'] is readback['default158_qualified'] is False
    inventory_path=ci/'artifact-manifest.json'
    receipt_path=ci/'report.json'
    excluded={inventory_path,receipt_path}
    inventory={str(value.relative_to(output)):runtime.identity(value)
        for value in sorted(output.rglob('*')) if value.is_file() and value not in excluded}
    inventory_path.write_text(json.dumps(inventory,indent=2,sort_keys=True)+'\n')
    assert json.loads(inventory_path.read_bytes())==inventory
    assert set(inventory)=={str(value.relative_to(output)) for value in output.rglob('*')
        if value.is_file() and value not in excluded}
    for relative,wanted in inventory.items():
        assert runtime.identity(output/relative)==wanted
    for relative,row in source_rows.items():
        assert runtime.identity(current_paths[relative])==row['identity']
    assert path.read_bytes()==before
    assert observer_tools=={'git':runtime.identity(git),'python':runtime.identity(Path(sys.executable).resolve())}
    result=dict(schema='heptakernel.disk-init-tls-owner-static-continuation-readback.v1',
        status='ORIGINAL_FINAL_CHECKS_PASSED',
        source_commit=ORIGINAL_HEAD,run_id=os.environ['GITHUB_RUN_ID'],
        run_attempt=os.environ['GITHUB_RUN_ATTEMPT'],job=os.environ['GITHUB_JOB'],
        cancelled_runtime_report=runtime.identity(path),
        verification_input=short_identity(verification_input),native_report=built['native_report'],
        link_report=built['link_report'],physical_report=built['physical_report'],
        images={key:built['executable'][key] for key in ('linked','image')},
        original_released_runtime_profile_arguments=13,
        tlscall_release=readback['tlscall_release'],
        kernel_buffer_seed_report=runtime.identity(output/'kernel-buffer-seed/report.json'),
        kernel_tls_producer_report=runtime.identity(output/'kernel-tls/report.json'),
        independent_producer_readback=runtime.identity(output/'producer-readback.json'),
        original_runtime_core=runtime.identity(output/'profiles/core-compiler/native-compiler'),
        mixed_gate_final_core=runtime.identity(output/'profiles/core-compiler/native-compiler-rebuilt-2'),
        mixed_prelink_report=built['native_mixed_prelink_report'],
        mixed_gate_admission=dict(objects=7,typed_records=17,external_relocations=8,
            ordinary_entries=gate['actual_mixed_gate_entries'],
            positive_admissions=gate['positive_admissions'],inert_data_refusals=gate['inert_data_refusals'],
            original_raw_reference_bound=True,provider_objects_loaded=False),
        native_objects=103,preserved_original_objects=102,top_level_call_sites=31,
        preserved_tls_call_sites=30,timer_compile_report=built['native']['tls_timer_irq_report'],
        timer_export_stack_bytes=timer['stack']['export_stack_bytes'],
        timer_actual_full_IRQ_bound=irq['maximum_stack_bytes'],
        timer_publication_bound=True,complete_103_syscall_IF_exclusion_bound=True,
        preserved_original_call_sites=27,retained_control_bindings=30,
        whole_image_stack_proofs=proofs,
        source_binding=runtime.identity(source_path),source_inputs=len(source_rows),
        artifact_manifest=runtime.identity(inventory_path),artifacts=len(inventory),
        observer_tools=observer_tools,
        original_matrix_workflow=built['source_contract']['original_regression_workflow'],
        original_matrix_make=built['source_contract']['original_make'],
        original_runtime_matrix_executed_by_this_job=False,
        ordinary_compiler_and_gate_counts_are_not_runtime_calls=True,
        runtime_subject_calls=0,privileged_host_executions=0,guest_boots=0,
        changed_image_executions=0,runtime_hardware_fault_probes=0,
        default_kernel_replaced=False,default158_qualified=False,runtime_qualified=False,
        original_zero_GS_timer_object_retained=True,versioned_timer_selected=True,
        actual_IRQ_delivery_and_current_task_authority_qualified=False,
        nonzero_SET_GS_timer_runtime_qualified=False,
        known_semantic_blockers=built['known_semantic_blockers'],full_linux_acceptance='HOLD')
    receipt_path.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    assert json.loads(receipt_path.read_bytes())==result
    return result

def workflow_python_body(title):
    text = (ORIGINAL_ROOT / ORIGINAL_WORKFLOW).read_text(encoding="utf-8")
    assert sha(text.encode()) == ORIGINAL_WORKFLOW_SHA256
    marker = "      - name: " + title + "\n"
    assert text.count(marker) == 1
    block = text.split(marker, 1)[1]
    opener = "          python3 -I -S -B - <<'PYCODE'\n"
    assert opener in block
    body = block.split(opener, 1)[1].split("          PYCODE\n", 1)[0]
    lines = body.splitlines(keepends=True)
    assert all(line.startswith("          ") for line in lines)
    return "".join(line[10:] for line in lines)

def source_reconstruction():
    result = {}
    for title, function, signature, replacements in (
        ("Reread independent TLS producers without another subject call",
         reread_independent_producers, "def reread_independent_producers():", PRODUCER_REPLACEMENTS),
        ("Reread the complete image, every gate, source Git blobs and retained artifacts",
         reread_final_workflow, "def reread_final_workflow(working, ci, verification_input):", FINAL_REPLACEMENTS),
    ):
        original = workflow_python_body(title)
        expected = original
        for before, after, count in replacements:
            assert expected.count(before) == count
            expected = expected.replace(before, after)
        derived = signature + "\n" + "\n".join("    " + line for line in expected.rstrip().splitlines())
        actual = inspect.getsource(function).rstrip()
        assert actual == derived
        # Every original assertion remains in the same relative order.
        old_asserts = [line.strip() for line in original.splitlines() if line.lstrip().startswith("assert ")]
        new_asserts = [line.strip() for line in actual.splitlines() if line.lstrip().startswith("assert ")]
        assert old_asserts == new_asserts
        result[function.__name__] = dict(original_bytes=len(original.encode()), original_sha256=sha(original.encode()),
            derived_bytes=len(actual.encode()), derived_sha256=sha(actual.encode()),
            exact_replacements=replacements, unchanged_assertion_lines=len(old_asserts))
    return result

def complete_first_pass(runtime, reports, events):
    original, built, gate = reports["report.json"], reports["native/report.json"], reports["mixed-prelink/report.json"]
    executable, physical = reports["link-report.json"], reports["physical-binding.json"]
    generated = RUNTIME_OUTPUT / "disk_init_tls_owner_boot.S"
    commands = json.loads((RUNTIME_OUTPUT / "commands.json").read_bytes())
    assert generated.read_bytes() == runtime.wiring.assembly_source()
    assert all(word not in generated.read_text() for word in ("SCENARIO", "CALL_COUNT", "isa-debug-exit", ".incbin"))
    runtime.command_custody(RUNTIME_OUTPUT, commands)
    bindings = events.call("unchanged-initial-complete-static-bindings",
        lambda: runtime.static_bindings(executable, physical, built, gate))
    working = dict(original)
    working.update(executable=executable, link_report=runtime.identity(RUNTIME_OUTPUT / "link-report.json"),
        physical_binding=physical, physical_report=runtime.identity(RUNTIME_OUTPUT / "physical-binding.json"),
        static_bindings=bindings, assembly_source=runtime.identity(generated), assembly_commands=commands,
        image_frozen_monotonic_ns=time.monotonic_ns(),
        native_gate_admission_required=True, native_gate_admission_pass=True,
        original_executable_binding_not_augmented=True,
        original_context_and_callback_physical_views_required=True,
        exact_callback_source_and_machine_bytes_required=True,
        complete_actual_provider_stack_graph_required=True,
        old_boot_fault_checkers_unchanged=True, complete_103_syscall_and_IRQ_observers=True,
        original_IF_closed_graph_required=True, original_timer_object_preserved=True)
    validate_working(working, original, 0)
    return working

def complete_original_phase(runtime, reports, working, args, checkpoint, events):
    ordinal = PHASES.index(args.phase)
    if ordinal == 0:
        assert working is None
        return complete_first_pass(runtime, reports, events), None
    before = sha(json_bytes(working))
    if ordinal == 1:
        result = events.call("unchanged-BUILDING-verify-runtime", lambda: runtime.verify_runtime(working))
        assert result is working and sha(json_bytes(working)) == before
    elif ordinal == 2:
        assert not (RUNTIME_OUTPUT / "artifacts.json").exists()
        receipt = events.call("unchanged-complete-runtime-manifest", lambda: runtime.manifest(RUNTIME_OUTPUT))
        working.update(status="STATIC_BUILT", all_sources_tools_inputs_and_artifacts_reread=True,
                       artifact_manifest=receipt)
        before_verification = sha(json_bytes(working))
        result = events.call("unchanged-STATIC_BUILT-verify-runtime", lambda: runtime.verify_runtime(working))
        assert result is working and sha(json_bytes(working)) == before_verification
    else:
        assert ordinal == 3
        assert not (ORIGINAL_OUTPUT / "producer-readback.json").exists()
        for name, _, _ in CHECKOUTS:
            assert not (ORIGINAL_OUTPUT / "environment" / (name + "-after.txt")).exists()
        events.call("unchanged-three-independent-producer-readbacks",
            lambda: reread_producers_in_original_import_scope(reports["report.json"],
                checkpoint / "producer-import-scope.json"))
        result = events.call("complete-original-final-workflow-readback",
            lambda: reread_final_workflow(working, checkpoint / "ci",
                args.previous.resolve() / "working-report.json.gz"))
        assert result["status"] == "ORIGINAL_FINAL_CHECKS_PASSED"
        assert sha(json_bytes(working)) == before
        return working, result
    return working, None

def proof_summary(working):
    result = {}
    for label, key, capacity in (
        ("boot", "boot_stack_proof", 65536), ("fault", "fault_stack_proof", 16384),
        ("syscall", "syscall_stack_proof", 262144), ("irq", "irq_stack_proof", 262144)):
        proof = working["static_bindings"][key]
        assert proof["status"] == "PASS" and proof["native_regions"] == 103
        assert proof["configured_stack_bytes"] == capacity
        assert (proof["minimum_capacity_multiple"], proof["additional_reserve_bytes"]) == (3, 4096)
        assert proof["required_stack_bytes"] == 3 * proof["maximum_stack_bytes"] + 4096 <= capacity
        result[label] = {name: proof[name] for name in (
            "schema", "maximum_stack_bytes", "required_stack_bytes", "configured_stack_bytes",
            "minimum_capacity_multiple", "additional_reserve_bytes")}
    return result

def final_diagnostic_inventory(directory):
    excluded = {directory / "diagnostic-manifest.json"}
    rows = {str(path.relative_to(directory)): identity(path) for path in sorted(directory.rglob("*"))
            if path.is_file() and path not in excluded and path.name != "original.zip"}
    atomic_json(directory / "diagnostic-manifest.json", rows)
    for relative, row in rows.items():
        assert identity(directory / relative) == row
    return identity(directory / "diagnostic-manifest.json")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=PHASES, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--previous-manifest-sha256")
    parser.add_argument("--previous-checkpoint-id")
    args = parser.parse_args()
    ordinal = PHASES.index(args.phase)
    output = args.output.resolve()
    assert output == ORIGINAL_ROOT / "build/tls-owner-static-continuation" / args.phase
    no_symlink_path(output)
    output.mkdir(parents=True, exist_ok=False)
    checkpoint, diagnostics = output / "checkpoint", output / "diagnostics"
    checkpoint.mkdir()
    diagnostics.mkdir()
    report = dict(schema=SCHEMA, status="RUNNING", phase=args.phase,
        completed_original_static_passes=0, phase_completed=False,
        static_observer_launch_attempts=0, paired_static_observer_posix_spawns=0,
        forbidden_execution_attempts_blocked=0,
        original_zip=dict(bytes=ARCHIVE_BYTES, sha256=ARCHIVE_SHA256),
        qualification_requires_all_four_ordered_phases=True, **no_execution_scope())
    atomic_json(checkpoint / "report.json", report)
    events = Events(diagnostics, report)
    events.thread.start()
    guard = None
    error_code = 1
    try:
        context = events.call("continuation-author-Git-custody", lambda: execution_context(args.phase))
        report["context"] = context
        for relative in AUTHOR_FILES:
            target = diagnostics / ("author-" + Path(relative).name)
            write_new(target, (AUTHOR_ROOT / relative).read_bytes())
        write_new(diagnostics / "executed-continuation.py", EXECUTION_PROGRAM.read_bytes())
        report["executed_source_snapshot"] = identity(diagnostics / "executed-continuation.py")
        assert all(report["executed_source_snapshot"][key] == context["author_program_copy"]["identity"][key]
                   for key in ("bytes", "sha256", "git_blob"))
        report["tools"] = events.call("exact-six-original-tool-identities", check_tools)
        report["checkouts"] = events.call("exact-four-original-checkouts", check_checkouts)
        archive, acquisition = events.call("fixed-original-archive-acquisition",
                                           lambda: acquire_original_archive(diagnostics, args.archive))
        report["archive_acquisition"] = acquisition
        members, archive_receipt = events.call("all-original-archive-members-restore-and-readback",
                                              lambda: restore_original_archive(archive, diagnostics))
        report["original_member_inventory"] = archive_receipt
        reports, pins = events.call("five-original-report-and-image-identities", read_original_reports)
        report["original_reports"] = pins
        working, previous = events.call("previous-complete-phase-custody",
                                        lambda: check_previous(args, context, reports["report.json"]))
        report["previous_checkpoint"] = previous
        report["completed_original_static_passes"] = ordinal
        atomic_json(checkpoint / "report.json", report)
        guard = StaticOnlyAudit(events)
        report["standard_library_subprocess"] = guard.subprocess_source
        sys.addaudithook(guard)
        runtime = events.call("import-unchanged-static-verifiers", import_original_runtime)
        report["exact_workflow_body_reconstruction"] = events.call("original-workflow-body-reconstruction",
                                                                   source_reconstruction)
        working, final_readback = complete_original_phase(runtime, reports, working, args, checkpoint, events)
        validate_working(working, reports["report.json"], ordinal)
        report["whole_image_stack_proofs"] = proof_summary(working)
        report["complete_native_objects"] = 103
        report["original_mixed_gate_observations_reread"] = 31
        report["retained_control_bindings"] = len(working["static_bindings"]["original_control_bindings"])
        report["bound_direct_call_sites"] = len(working["static_bindings"]["native_call_binding"])
        assert report["retained_control_bindings"] == 30 and report["bound_direct_call_sites"] == 31
        additions = []
        if ordinal >= 2:
            additions.append("runtime/artifacts.json")
            write_new(checkpoint / "runtime-artifacts.json", (RUNTIME_OUTPUT / "artifacts.json").read_bytes())
        if ordinal == 3:
            additions.append("producer-readback.json")
            additions += ["environment/" + name + "-after.txt" for name, _, _ in CHECKOUTS]
            report["producer_only_import_scope"] = short_identity(checkpoint / "producer-import-scope.json")
            report["final_workflow_readback"] = short_identity(checkpoint / "ci/report.json")
            assert final_readback is not None
            assert final_readback["source_commit"] == ORIGINAL_HEAD
        report["complete_original_final_readback"] = events.call("all-original-bytes-final-readback",
            lambda: reread_original_members(members, additions))
        assert events.call("all-six-tools-final-readback", check_tools) == report["tools"]
        assert events.call("all-four-checkouts-final-readback", check_checkouts) == report["checkouts"]
        assert events.call("continuation-author-final-readback",
                           lambda: execution_context(args.phase)) == context
        report["imported_original_sources"] = events.call("all-imported-original-source-Git-custody",
            lambda: imported_source_inventory(reports["report.json"]))
        for name, expected in REPORT_PINS.items():
            row = identity(RUNTIME_OUTPUT / name)
            assert (row["bytes"], row["sha256"]) == expected
        report["working_report"] = events.call("save-complete-actual-verification-state",
                                               lambda: save_state(checkpoint, working))
        assert guard.denied == 0
        report.update(phase_completed=True, completed_original_static_passes=ordinal+1,
            all_original_bytes_preserved=True, original_report_status="BUILDING",
            final_static_qualified=(ordinal == 3))
        error_code = 0
    except BaseException as error:
        report.update(error=repr(error), exception_type=type(error).__name__,
                      phase_completed=False, final_static_qualified=False)
        atomic_json(diagnostics / "failure.json", dict(exception=repr(error),
            exception_type=type(error).__name__, traceback=traceback.format_exc(),
            completed_original_static_passes=report["completed_original_static_passes"],
            failed_phase=args.phase))
        print(traceback.format_exc(), file=sys.stderr, flush=True)
    finally:
        if guard is not None:
            report["static_observer_launch_attempts"] = guard.attempts
            report["paired_static_observer_posix_spawns"] = guard.paired_posix_spawns
            report["forbidden_execution_attempts_blocked"] = guard.denied
        try:
            report["source_progress_journal"] = events.finish()
            report["status"] = ("STATIC_CONTINUATION_PASSED_RUNTIME_HOLD" if ordinal == 3
                                else "COMPLETE_STATIC_PHASE") if error_code == 0 else "FAIL"
            atomic_json(checkpoint / "report.json", report)
            manifest = checkpoint_manifest(checkpoint)
            final_diagnostic_inventory(diagnostics)
            assert json.loads((checkpoint / "report.json").read_bytes()) == report
            if error_code == 0:
                assert report["phase_completed"] and report["completed_original_static_passes"] == ordinal+1
                with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
                    stream.write("checkpoint_sha256=" + manifest["sha256"] + "\n")
                    stream.flush()
                print(json.dumps(dict(status=report["status"], phase=args.phase,
                    checkpoint_manifest=manifest, new_subject_calls=0, new_guest_boots=0,
                    original_run_conclusion="cancelled", runtime_qualified=False), sort_keys=True), flush=True)
        except BaseException as final_error:
            error_code = 1
            report.update(status="FAIL", phase_completed=False, final_static_qualified=False,
                          finalization_error=repr(final_error))
            atomic_json(checkpoint / "report.json", report)
            checkpoint_manifest(checkpoint)
            print(traceback.format_exc(), file=sys.stderr, flush=True)
    return error_code

if __name__ == "__main__":
    raise SystemExit(main())

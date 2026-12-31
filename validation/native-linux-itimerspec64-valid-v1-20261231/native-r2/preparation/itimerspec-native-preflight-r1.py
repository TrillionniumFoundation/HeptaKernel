#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""First itimerspec64_valid source/tool preflight; never runs a native qualification."""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib
import importlib.abc
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import struct
import sys
import time
import traceback
import types

SCHEMA = "heptakernel.itimerspec64-valid-native-first-source-preflight.v1"
MANIFEST_SCHEMA = "heptakernel.itimerspec64-valid-native-first-preflight-inputs.v1"
FILE_KEYS = {"path", "bytes", "sha256", "git_blob", "mode"}
TOOL_ROLES = {"c-as", "c-cc1", "c-collect2", "c-compiler", "c-ld", "objdump", "python"}
BASE_SOURCE_FINGERPRINT = "ad02f00b01f4bd24b7e1f84683cef8116f40ed8664ac2cc62a4aa51162665067"
COMPONENT_FINGERPRINT = "2d2cf2fbc784fa435e48d6bc957474ac3d9d233c2790a103fde96b2e1e4bcb02"
EXTERNAL_FINGERPRINT = "53af61a5147e2e7b686a340ee3cdb34d7ebcf329c0629c2222bebdbb503102f0"
QUALIFIED_FINGERPRINT = "96c1ada3eb762f0c8f0b16c1cdfffa01db0ea4af1b60cd837665b7b2c0de9c5e"
COMPONENT_PATHS = tuple(json.loads("[\"compatibility/native-linux-itimerspec64-valid-v1-abi.json\",\"compatibility/native-linux-itimerspec64-valid-v1-linux-source-lock.json\",\"docs/native-linux-itimerspec64-valid-v1-qualification.md\",\"docs/native-linux-itimerspec64-valid-v1.md\",\"src/linux_itimerspec64_valid_v1.hepta\",\"src/linux_itimerspec64_valid_v1.hepta.LICENSE\",\"src/linux_time64_predicates_v1.hepta\",\"tests/linux_itimerspec64_valid_v1_cases.py\",\"tests/linux_itimerspec64_valid_v1_native_adapter.py\",\"tests/linux_itimerspec64_valid_v1_native_reference.py\",\"tests/linux_itimerspec64_valid_v1_reference.c\",\"tests/linux_itimerspec64_valid_v1_reference.py\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/stddef.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/time.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/time64.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/types.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/uapi/asm-generic/int-ll64.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/vdso/time64.h\",\"tests/test_author_linux_time64_values_v1.py\",\"tests/test_linux_itimerspec64_valid_v1_cases.py\",\"tests/test_linux_itimerspec64_valid_v1_native.py\",\"tests/test_linux_itimerspec64_valid_v1_native_contract.py\",\"tests/test_linux_itimerspec64_valid_v1_native_reference.py\",\"tests/test_linux_itimerspec64_valid_v1_reference.py\",\"tools/author_linux_itimerspec64_valid_v1.py\"]"))
NATIVE_PATHS = tuple(json.loads("[\"docs/native-linux-itimerspec64-valid-v1-qualification.md\",\"tests/linux_itimerspec64_valid_v1_native_adapter.py\",\"tests/linux_itimerspec64_valid_v1_native_reference.py\",\"tests/test_linux_itimerspec64_valid_v1_native.py\",\"tests/test_linux_itimerspec64_valid_v1_native_contract.py\",\"tests/test_linux_itimerspec64_valid_v1_native_reference.py\"]"))
EXPECTED_EXPORTS = {"native_linux_itimerspec64_valid_v1": {"parameters": [6], "effects": 10}}
EXPECTED_PLAN = {"HIA": 7704, "original_C": 7566, "FFI_events": 30540, "modules": 13,
                 "HIA_compiler_processes": 39, "prelinks": 13, "saved_decoders": 39}
SIGNALS = []
MAX_FILE_BYTES = 134217728
MAX_MANIFEST_BYTES = 4194304
MAX_AUDIT_EVENTS = 4096


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON key: " + key)
            result[key] = value
        return result

    def bad_number(token):
        raise ValueError("Only JSON integer tokens are permitted: " + token)

    def integer(token):
        require(re.fullmatch(r"0|[1-9][0-9]*", token) is not None, "Noncanonical integer token")
        value = int(token)
        require(value <= 9007199254740991, "Manifest integer exceeds the exact safe range")
        return value

    return json.loads(raw, object_pairs_hook=pairs, parse_float=bad_number,
                      parse_constant=bad_number, parse_int=integer)


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns, value.st_nlink)


def direct_directory(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "Indirect directory path")
    require(stat.S_ISDIR(path.lstat().st_mode), "Directory required: " + str(path))
    return path


def read_file(path, maximum=MAX_FILE_BYTES):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "Indirect input path: " + str(path))
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= maximum, "Input kind/size refused")
        pieces = []
        total = 0
        while True:
            piece = os.read(descriptor, 1048576)
            if not piece:
                break
            total += len(piece)
            require(total <= before.st_size, "Input grew while reading")
            pieces.append(piece)
        require(total == before.st_size and stamp(before) == stamp(os.fstat(descriptor)) ==
                stamp(path.lstat()), "Input changed during complete read")
        raw = b"".join(pieces)
        return raw, dict(path=str(path), bytes=total, sha256=sha(raw), git_blob=git_blob(raw),
                         mode=stat.S_IMODE(before.st_mode))
    finally:
        os.close(descriptor)


def relative_name(value):
    require(type(value) is str and value and "\\" not in value and "\0" not in value,
            "Invalid relative path")
    path = PurePosixPath(value)
    require(bool(path.parts) and not path.is_absolute() and str(path) == value and
            all(part not in ("", ".", "..") and not part.startswith(".hepta-") for part in path.parts),
            "Noncanonical or runtime-sidecar path")
    return value


def file_row(row, *, external=False):
    require(type(row) is dict and set(row) == FILE_KEYS | ({"role"} if external else set()),
            "Unexpected file identity fields")
    if external:
        require(type(row["role"]) is str and row["role"] in TOOL_ROLES, "Unexpected external tool role")
        require(type(row["path"]) is str and Path(row["path"]).is_absolute(), "Absolute tool path required")
    else:
        relative_name(row["path"])
    require(type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_FILE_BYTES, "Invalid exact byte count")
    require(type(row["mode"]) is int and row["mode"] in (0o600, 0o644, 0o700, 0o755), "Invalid exact file mode")
    require(type(row["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]), "Invalid SHA256")
    require(type(row["git_blob"]) is str and re.fullmatch(r"[0-9a-f]{40}", row["git_blob"]), "Invalid Git blob")
    return dict(row)


def rows_by_path(rows, count):
    require(type(rows) is list and len(rows) == count, "Wrong fixed file count")
    checked = [file_row(row) for row in rows]
    require([r["path"] for r in checked] == sorted(r["path"] for r in checked), "File rows must be sorted")
    require(len({r["path"] for r in checked}) == count, "Duplicate file path")
    return {r["path"]: r for r in checked}


def match(actual, expected):
    require(all(type(actual[key]) is type(expected[key]) and actual[key] == expected[key]
                for key in ("bytes", "sha256", "git_blob", "mode")),
            "Pinned file identity differs: " + actual["path"])


def tree_names(root):
    names = []
    pending = [root]
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                require(not entry.name.startswith(".hepta-"), "Runtime sidecar entry refused without opening it")
                relative = str(Path(entry.path).relative_to(root))
                relative_name(relative)
                item = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(item.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(item.st_mode):
                    names.append(relative)
                else:
                    raise ValueError("Symlink or special entry refused: " + relative)
    return sorted(names)


def capture_tree(root, expected, *, keep_bytes=False):
    require(tree_names(root) == sorted(expected), "Full fixed file inventory differs: " + str(root))
    identities = {}
    raw_files = {}
    for name, wanted in expected.items():
        raw, actual = read_file(root / name)
        match(actual, wanted)
        identities[name] = actual
        if keep_bytes:
            raw_files[name] = raw
    require(tree_names(root) == sorted(expected), "File inventory changed during capture")
    return identities, raw_files


def interrupted(number, _frame):
    SIGNALS.append(number)


def no_signal():
    require(not SIGNALS, "Preflight cancelled")


class ReadOnlyAudit:
    """A guard for this reviewed controller, not an arbitrary-Python sandbox."""
    def __init__(self, source_root):
        self.source_prefix = str(source_root) + os.sep
        self.events = []
        self.rejections = []
        self.process_scope_loads = 0
        self.probe_seen = False
        self.phase = "source"
        self.active = True
        self.report_path = None
        self.publishing = False
        self.approved_code = set()
        self.semantic_files = {str(source_root / name) for name in (
            "tests/linux_timeconv_v1_text.py", "tests/linux_timeconv_v1_cases.py",
            "tests/test_linux_timeconv_v1_cases.py",
            "tests/test_linux_timeconv_v1_native_contract.py",
            "tests/test_linux_timeconv_v1_native_reference.py",
            "tests/linux_itimerspec64_valid_v1_cases.py",
            "tests/test_linux_itimerspec64_valid_v1_cases.py",
            "tests/test_linux_itimerspec64_valid_v1_native_contract.py",
            "tests/test_linux_itimerspec64_valid_v1_native_reference.py",
            "tests/test_linux_itimerspec64_valid_v1_reference.py",
            "tests/test_author_linux_time64_values_v1.py")}
        self.semantic_functions = {
            (str(source_root / "tools/author_linux_itimerspec64_valid_v1.py"), name)
            for name in ("derive_source", "outputs", "write_outputs", "check", "main")}

    def record(self, event, detail, allowed):
        require(len(self.events) < MAX_AUDIT_EVENTS, "Audit event bound exceeded")
        row = dict(event=event, detail=detail, allowed=allowed)
        self.events.append(row)
        if not allowed:
            self.rejections.append(row)
            raise RuntimeError("Read-only preflight denied: " + event + ": " + detail)

    def reject(self, event, reason):
        self.record(event, str(reason), False)

    def profile(self, frame, event, _argument):
        if self.active and event == "call":
            code = frame.f_code
            if (code.co_filename in self.semantic_files or
                    (code.co_filename, code.co_name) in self.semantic_functions) and code.co_flags & 0x02:
                self.reject("semantic-python-call", code.co_filename + ":" + code.co_name)

    def observe(self, event, arguments):
        if not self.active:
            return
        if event == "heptakernel.itimerspec64-valid.preflight.probe":
            require(arguments == ("readonly-scope-v1",), "Unexpected audit probe")
            self.probe_seen = True
            self.record(event, "Installed audit hook observed its neutral scope probe", True)
            return
        if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                     "os.posix_spawnp", "os.fork", "os.forkpty", "pty.spawn",
                     "_posixsubprocess.fork_exec"):
            self.reject(event, "No process or compiler/decoder launch is permitted")
        if event.startswith("socket."):
            self.reject(event, "No network operation is permitted")
        if event == "ctypes.dlopen":
            if self.phase == "import" and len(arguments) == 1 and arguments[0] is None and self.process_scope_loads == 0:
                self.process_scope_loads += 1
                self.record(event, "Single standard-library ctypes.PyDLL(None) process-scope initialization", True)
            else:
                self.reject(event, "Only the single standard-library process-scope initializer is permitted")
        elif event == "ctypes.dlsym":
            library, symbol = arguments
            if (self.phase == "import" and type(library).__module__ == "ctypes" and
                    type(library).__name__ == "PyDLL" and getattr(library, "_name", object()) is None and
                    type(symbol) is str):
                self.record(event, "Standard-library process-scope symbol lookup: " + symbol, True)
            else:
                self.reject(event, "Target-library symbol resolution is forbidden")
        elif event.startswith("ctypes."):
            self.reject(event, "Target FFI, raw memory observation, and native entry are forbidden")
        if event in ("mmap.__new__", "os.memfd_create"):
            self.reject(event, "No mapped or sealed native target is needed by preflight")
        if event in ("os.remove", "os.unlink", "os.rename", "os.rmdir", "os.mkdir",
                     "os.link", "os.symlink", "os.chmod", "os.chown", "os.truncate"):
            self.reject(event, "No filesystem mutation is permitted during source/tool checks")
        if event == "open":
            path, mode, flags = arguments
            writable = (type(mode) is str and any(letter in mode for letter in "wax+")) or (
                type(flags) is int and bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)))
            if writable and not (self.publishing and type(path) is str and path == self.report_path):
                self.reject(event, "Only the final exclusive report may be written")
        if event == "exec":
            code = arguments[0]
            if type(code) is types.CodeType and code.co_filename.startswith(self.source_prefix):
                require(code in self.approved_code, "Unapproved local code object or bytecode cache")


class SourceLoader(importlib.abc.Loader):
    def __init__(self, owner, fullname, relative):
        self.owner, self.fullname, self.relative = owner, fullname, relative

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        require(module.__name__ == self.fullname, "Local module name changed")
        filename = str(self.owner.root / self.relative)
        raw = self.owner.raw_files[self.relative]
        require(module.__spec__.origin == filename and module.__file__ == filename,
                "Local source module origin changed")
        code = compile(raw, filename, "exec", dont_inherit=True, optimize=0)
        self.owner.audit.approved_code.add(code)
        self.owner.loaded.append(dict(module=self.fullname, path=self.relative,
            bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw),
            local_bytecode_cache_read=False, loader="verified-source-bytes"))
        exec(code, module.__dict__)


class SourceFinder(importlib.abc.MetaPathFinder):
    def __init__(self, root, raw_files, audit):
        self.root, self.raw_files, self.audit, self.loaded = root, raw_files, audit, []
        self.modules = {}
        for relative in raw_files:
            path = PurePosixPath(relative)
            if path.suffix != ".py" or path.parts[0] not in ("tests", "tools"):
                continue
            require(len(path.parts) == 2 and path.name != "__init__.py",
                    "This flat frozen local-module contract does not admit packages")
            name = path.stem
            require(name not in self.modules and name not in sys.modules,
                    "Local module collision or preloaded candidate: " + name)
            self.modules[name] = relative

    def find_spec(self, fullname, path=None, target=None):
        if fullname in self.modules:
            require(path is None and target is None, "Local package or reload refused")
            relative = self.modules[fullname]
            require(relative not in ("tests/test_linux_timeconv_v1_cases.py",
                    "tests/test_linux_timeconv_v1_native_contract.py",
                    "tests/test_linux_timeconv_v1_native_reference.py",
                    "tests/test_linux_itimerspec64_valid_v1_cases.py",
                    "tests/test_linux_itimerspec64_valid_v1_native_contract.py",
                    "tests/test_linux_itimerspec64_valid_v1_native_reference.py",
                    "tests/test_linux_itimerspec64_valid_v1_reference.py"),
                    "New contract tests are AST inputs, not import/execution targets")
            loader = SourceLoader(self, fullname, relative)
            return importlib.util.spec_from_file_location(fullname, self.root / relative, loader=loader)
        if path is not None:
            require(not any(Path(item).is_relative_to(self.root) for item in path),
                    "Unlisted local package import refused")
        return None


def static_edges(raw_files):
    edges = {}
    python_names = []
    for name, raw in raw_files.items():
        if not name.endswith(".py"):
            continue
        tree = ast.parse(raw, filename=name)
        python_names.append(name)
        local = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom):
                require(node.level == 0, "Relative local imports are outside this frozen flat-module contract")
                modules = [] if node.module is None else [node.module]
            else:
                continue
            for module in modules:
                for prefix in ("tests/", "tools/"):
                    candidate = prefix + module.replace(".", "/") + ".py"
                    if candidate in raw_files:
                        local.add(candidate)
        edges[name] = sorted(local)
    return edges, sorted(python_names)


def import_closure(seeds, edges):
    found = set()
    pending = list(seeds)
    while pending:
        name = pending.pop()
        if name in found:
            continue
        found.add(name)
        pending.extend(edges.get(name, ()))
    return sorted(found)


def verify_runtime(expected_python):
    actual = read_file(Path(sys.executable).resolve(strict=True))[1]
    require(actual["path"] == expected_python["path"], "Running interpreter path differs from manifest")
    match(actual, expected_python)
    uname = os.uname()
    require(uname.sysname == "Linux" and uname.machine == "x86_64" and sys.byteorder == "little" and
            struct.calcsize("P") == struct.calcsize("l") == 8 and struct.calcsize("i") == 4,
            "GNU Linux x86_64 little-endian LP64 runtime required")
    required_os = ("memfd_create", "waitid", "WNOWAIT", "P_PID", "O_NOFOLLOW", "O_CLOEXEC")
    require(all(hasattr(os, name) for name in required_os), "Required later native API unavailable")
    require(all(hasattr(signal, name) for name in ("pthread_sigmask", "sigpending", "SIG_BLOCK")),
            "Required terminal signal APIs unavailable")
    return dict(python=actual,version=sys.version,implementation=sys.implementation.name,
                version_info=list(sys.version_info),system=uname.sysname,machine=uname.machine,
                release=uname.release,byteorder=sys.byteorder,pointer_bytes=struct.calcsize("P"),
                long_bytes=struct.calcsize("l"),int_bytes=struct.calcsize("i"),
                later_native_API_presence_only=list(required_os),no_native_API_invoked=True)


def write_report(path, report, audit):
    raw = (json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    audit.report_path = str(path)
    audit.publishing = True
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            written = os.write(descriptor, raw[offset:])
            require(written > 0, "Report write made no progress")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
        audit.publishing = False
    saved_raw, saved = read_file(path, MAX_MANIFEST_BYTES)
    require(saved_raw == raw and saved["mode"] == 0o600, "Final report byte/mode readback differs")
    return saved


def configuration(raw):
    value = strict(raw)
    required = {"schema", "root", "worktree", "qualified_root", "source_files",
                "qualified_files", "external_tools"}
    require(type(value) is dict and set(value) == required and value["schema"] == MANIFEST_SCHEMA,
            "Unexpected preflight manifest schema/fields")
    root = direct_directory(value["root"])
    source = direct_directory(value["worktree"])
    qualified = direct_directory(value["qualified_root"])
    require(source == root / "worktree" and qualified == root / "qualified-tools",
            "Worktree and tool roots must be explicit direct children of the selected root")
    sources = rows_by_path(value["source_files"], 182)
    tools = rows_by_path(value["qualified_files"], 43)
    require(set(COMPONENT_PATHS) <= set(sources) and len(set(sources) - set(COMPONENT_PATHS)) == 157,
            "Frozen 157 + 17 component + 2 shared-provider + 6 native source partition differs")
    component = [sources[name] for name in COMPONENT_PATHS]
    base = [row for name, row in sources.items() if name not in COMPONENT_PATHS]
    require(sha(canonical(base)) == BASE_SOURCE_FINGERPRINT,
            "A source from the retained complete 157-file baseline changed")
    require(sha(canonical(component)) == COMPONENT_FINGERPRINT,
            "The fixed 25-file itimerspec component/provider/native addition changed")
    require(sum(row["bytes"] for row in sources.values()) == 2266780,
            "The complete 182-source byte count differs")
    require(sha(canonical(list(tools.values()))) == QUALIFIED_FINGERPRINT,
            "The previously qualified 43-file bundle changed")
    require(type(value["external_tools"]) is list and len(value["external_tools"]) == 7,
            "Exactly seven new-host external identities are required")
    external = {}
    for row in value["external_tools"]:
        row = file_row(row, external=True)
        require(row["role"] not in external and row["mode"] in (0o700, 0o755),
                "Duplicate or nonexecutable external tool")
        external[row["role"]] = row
    require(set(external) == TOOL_ROLES and len({r["path"] for r in external.values()}) == 7,
            "External role/path inventory differs")
    require(sha(canonical([external[role] for role in sorted(external)])) == EXTERNAL_FINGERPRINT,
            "The retained seven actual external-tool identities changed")
    return root, source, qualified, sources, tools, external


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--expected-controller-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            __debug__ and not sys.flags.optimize, "Use -I -S -B without optimization")
    own_raw, own = read_file(Path(__file__).resolve(strict=True))
    require(own["sha256"] == args.expected_controller_sha256, "Preflight source differs")
    manifest_raw, manifest_identity = read_file(args.manifest, MAX_MANIFEST_BYTES)
    require(manifest_identity["sha256"] == args.expected_manifest_sha256, "Expected input manifest differs")
    root, source, qualified, expected_sources, expected_tools, expected_external = configuration(manifest_raw)
    output = args.output
    require(output.is_absolute() and output.parent == root and
            output.name not in ("worktree", "qualified-tools") and
            not output.name.startswith(".hepta-"), "Fresh direct sibling output required")
    require(not args.manifest.is_relative_to(source) and not args.manifest.is_relative_to(qualified) and
            not Path(own["path"]).is_relative_to(source) and not Path(own["path"]).is_relative_to(qualified),
            "Preflight source/manifest must stay outside both frozen trees")
    output.mkdir(mode=0o700)
    require(direct_directory(output) == output, "Indirect output directory")
    report = dict(schema=SCHEMA,status="RUNNING",stage="audit-installation",argv=list(sys.argv),
                  root=str(root),worktree=str(source),qualified_root=str(qualified),
                  source=own,input_manifest=manifest_identity,completed_stages=[],
                  source_stage_files=182,source_partition=dict(retained_timeconv_stage=157,
                      itimerspec_source=17,shared_provider_additions=2,itimerspec_native=6),
                  fixed_base_source_fingerprint=BASE_SOURCE_FINGERPRINT,
                  fixed_component_fingerprint=COMPONENT_FINGERPRINT,
                  fixed_qualified_fingerprint=QUALIFIED_FINGERPRINT,
                  fixed_external_fingerprint=EXTERNAL_FINGERPRINT,
                  expected_plan_not_executed=EXPECTED_PLAN,
                  all_source_and_tool_bytes_unchanged=None,
                  candidate_import_performed=False,new_unit_tests=0,new_source_VM_calls=0,
                  new_model_or_catalog_evaluations=0,new_HIA_compilers=0,new_C_compilers=0,
                  new_target_calls=0,new_target_library_loads=0,new_static_decoder_processes=0,
                  new_guests=0,bootstrap_rerun=False,plan_executed=False,
                  original_qualification_reexecuted=False,default_runtime_changed=False,
                  full_linux_acceptance="HOLD")
    started = time.monotonic_ns()
    guard = ReadOnlyAudit(source)
    profile_hook = guard.profile
    finder = None
    old_profile = sys.getprofile()
    old_handlers = {}
    old_replay_active = None
    replay_module = None
    before_sources = before_tools = before_external = None
    try:
        require(old_profile is None, "Unexpected prior Python profiling hook")
        for number in (signal.SIGINT, signal.SIGTERM):
            old_handlers[number] = signal.getsignal(number)
            signal.signal(number, interrupted)
        sys.addaudithook(guard.observe)
        sys.audit("heptakernel.itimerspec64-valid.preflight.probe", "readonly-scope-v1")
        require(guard.probe_seen, "Execution audit hook was not installed")
        sys.setprofile(profile_hook)
        require(os.environ.get("LC_ALL") == "C" and os.environ.get("LANG") == "C",
                "Launch the preflight with LC_ALL=C and LANG=C")
        no_signal()
        report["stage"] = "complete-source-tool-preflight"
        before_sources, raw_files = capture_tree(source, expected_sources, keep_bytes=True)
        before_tools, _ = capture_tree(qualified, expected_tools)
        before_external = {}
        for role, wanted in sorted(expected_external.items()):
            actual = read_file(Path(wanted["path"]))[1]
            require(actual["path"] == wanted["path"], "Resolved external path differs")
            match(actual, wanted)
            before_external[role] = actual
        report["runtime"] = verify_runtime(expected_external["python"])
        report["source_stage_bytes"] = sum(row["bytes"] for row in before_sources.values())
        report["worktree_files"] = before_sources
        report["qualified_tools"] = before_tools
        report["external_tools"] = before_external
        report["completed_stages"].append(report["stage"])
        no_signal()

        report["stage"] = "source-AST-and-static-import-edges"
        edges, python_inputs = static_edges(raw_files)
        report["AST"] = dict(files=python_inputs,count=len(python_inputs),static_local_import_edges=edges,
            executed_test_methods=0,source_VM_calls=0,local_packages_supported=False)
        report["completed_stages"].append(report["stage"])

        report["stage"] = "verified-source-only-import"
        finder = SourceFinder(source, raw_files, guard)
        sys.meta_path.insert(0, finder)
        guard.phase = "import"
        runner = importlib.import_module("test_linux_itimerspec64_valid_v1_native")
        guard.phase = "file-checks"
        require(Path(runner.__file__) == source / "tests/test_linux_itimerspec64_valid_v1_native.py",
                "Unexpected native driver origin")
        report["candidate_import_performed"] = True
        require(guard.process_scope_loads == 1, "Standard ctypes process-scope initialization was not observed exactly once")
        replay_module = runner.audit
        old_replay_active = replay_module._ACTIVE
        require(old_replay_active is None, "Unexpected pre-existing replay execution scope")
        replay_module._ACTIVE = guard
        report["completed_stages"].append(report["stage"])
        no_signal()

        report["stage"] = "original-source-and-ABI-file-gates"
        closure = runner.inputs()
        require(type(closure) is dict and set(closure) <= set(before_sources),
                "Native input closure escaped the frozen 182 files")
        for name, row in closure.items():
            require(type(name) is str and type(row) is dict and
                    set(row) == {"path", "bytes", "sha256", "mode"},
                    "Unexpected native source identity shape")
            actual = before_sources[name]
            require(row["path"] == actual["path"] and all(type(row[k]) is type(actual[k]) and
                    row[k] == actual[k] for k in ("bytes", "sha256", "mode")),
                    "Native input identity differs: " + name)
        closure_names = sorted(closure)
        independent = import_closure(closure_names, edges)
        require(independent == closure_names, "Native dependency list omits a static local import")
        driver_imports = import_closure(["tests/test_linux_itimerspec64_valid_v1_native.py"], edges)
        require(set(driver_imports) <= set(closure), "Driver static import closure is incomplete")
        require(set(item["path"] for item in finder.loaded) <= set(closure),
                "Actually imported local source is absent from the native input closure")
        report["source_inputs"] = closure
        report["source_inputs_count"] = len(closure)
        report["source_input_bytes"] = sum(row["bytes"] for row in closure.values())
        report["independent_static_closure"] = independent
        report["driver_static_import_closure"] = driver_imports
        report["original_C_source_check"] = runner.reference.original.verify_sources(source)
        report["HIA_source_check"] = runner.check_source()
        report["public_ABI"] = runner.public_abi()
        require(canonical(runner.EXPORTS) == canonical(EXPECTED_EXPORTS),
                "The single readonly-view HIA export contract changed")
        expected_public = {"native_linux_itimerspec64_valid_v1":
            {"parameters": [6], "physical_widths": [2], "physical_words": 2}}
        require(canonical(report["public_ABI"]["exports"]) == canonical(expected_public) and
                type(report["public_ABI"]["maximum_public_words"]) is int and
                report["public_ABI"]["maximum_public_words"] == 6,
                "The original six-word public ABI or two-word readonly export changed")
        source_bytes = raw_files["src/linux_itimerspec64_valid_v1.hepta"]
        counts = dict(functions=len(re.findall(rb"^fn ", source_bytes, re.M)),
                      blocks=len(re.findall(rb"^block ", source_bytes, re.M)),
                      instructions=len(re.findall(rb"^  ", source_bytes, re.M)))
        expected_counts = {"functions": 2, "blocks": 12, "instructions": 51}
        # This exact pinned ABI includes a signed shape errno; it is not an unsigned manifest.
        declared = json.loads(raw_files["compatibility/native-linux-itimerspec64-valid-v1-abi.json"])
        require(canonical(counts) == canonical(expected_counts) and
                canonical(declared["authorship"]["counts"]) == canonical(expected_counts) and
                canonical({"export_count": declared["export_count"],
                    "import_count": declared["import_count"],
                    "exact_bytes": declared["itimerspec64"]["exact_bytes"],
                    "c_alignment": declared["itimerspec64"]["c_alignment"],
                    "ctypes_parameters": declared["c_abi"]["ctypes_parameters"],
                    "ctypes_result": declared["c_abi"]["ctypes_result"]}) ==
                canonical({"export_count": 1, "import_count": 0, "exact_bytes": 32,
                    "c_alignment": 8, "ctypes_parameters": ["c_void_p"], "ctypes_result": "c_bool"}),
                "Fixed source counts, readonly32 layout, or genuine original-C bool ABI changed")
        report["component_source_counts"] = counts
        report["invoked_candidate_entrypoints"] = [
            "inputs", "reference.original.verify_sources", "check_source", "public_abi"]
        report["completed_stages"].append(report["stage"])
        no_signal()

        report["stage"] = "existing-qualified-tool-file-gates"
        core = read_file(qualified / "core/native-compiler-rebuilt-2")[1]
        core_lock = strict(raw_files["compatibility/hia-toolchain-lock.json"])
        require(core["sha256"] == core_lock["compiler_sha256"], "Original core lock differs")
        qualification = runner.native.disjoint.validate_compiler(qualified / "disjoint")
        decoder = runner.native.trusted_decoder()
        require(type(decoder) is dict and set(decoder) == {"path", "bytes", "sha256"},
                "Unexpected decoder file identity shape")
        require(all(decoder[key] == before_external["objdump"][key] and
                    type(decoder[key]) is type(before_external["objdump"][key])
                    for key in ("path", "bytes", "sha256")),
                "PATH-selected decoder differs from the new-host manifest")
        compiler = runner.reference.common.tool_path("/usr/bin/gcc",
                    runner.reference.common.environment(output))
        require(str(compiler) == before_external["c-compiler"]["path"],
                "The original C builder default compiler resolves to a different file")
        require(tuple(runner.reference.TOOL_ROLES) == ("cc1", "as", "collect2", "ld"),
                "Original C helper role contract differs")
        report["core_compiler"] = core
        report["existing_disjoint_qualification"] = dict(
            source="Previously completed qualification report; no rebuild occurs in this preflight",
            original_validator_result=qualification,new_rebuilds=0)
        report["decoder"] = decoder
        report["original_C_default_compiler"] = str(compiler)
        report["C_helper_binding"] = dict(
            paths_from_operator_manifest=True,actual_GNU_driver_queries_performed=False,
            later_original_seven_process_C_build_gate_unchanged=True)
        report["completed_stages"].append(report["stage"])
        no_signal()

        report["stage"] = "complete-input-postflight"
        after_sources, _ = capture_tree(source, expected_sources)
        after_tools, _ = capture_tree(qualified, expected_tools)
        after_external = {role:read_file(Path(row["path"]))[1] for role,row in expected_external.items()}
        require(after_sources == before_sources and after_tools == before_tools and
                after_external == before_external, "Source/tool identities changed across preflight")
        require(read_file(args.manifest, MAX_MANIFEST_BYTES) == (manifest_raw, manifest_identity) and
                read_file(Path(own["path"])) == (own_raw, own), "Preflight manifest/source changed")
        local_loaded = []
        for name, module in tuple(sys.modules.items()):
            filename = getattr(module, "__file__", None)
            if type(filename) is str and Path(filename).is_relative_to(source):
                require(type(module.__loader__) is SourceLoader and
                        name in finder.modules and filename == str(source / finder.modules[name]),
                        "Unverified local package, loader, or bytecode cache entered sys.modules")
                local_loaded.append(name)
        require(sorted(local_loaded) == sorted(row["module"] for row in finder.loaded),
                "Local import receipt differs from actual loaded modules")
        report["local_imports"] = list(finder.loaded)
        report["all_source_and_tool_bytes_unchanged"] = True
        report["completed_stages"].append(report["stage"])
        no_signal()
        require(not guard.rejections and guard.probe_seen and sys.getprofile() is profile_hook,
                "Execution audit contained a denial or its semantic profile hook changed")
        report.update(status="PASS",stage="FILE_ONLY_SOURCE_TOOL_PREFLIGHT_COMPLETE")
    except BaseException as error:
        report.update(status="FAIL",error_type=type(error).__name__,error=str(error),
                      traceback=traceback.format_exc())
    finally:
        if replay_module is not None:
            replay_module._ACTIVE = old_replay_active
        if finder is not None and finder in sys.meta_path:
            sys.meta_path.remove(finder)
        sys.setprofile(old_profile)
        blocked = {signal.SIGINT, signal.SIGTERM}
        signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
        cutoff = dict(received=list(SIGNALS),pending=sorted(set(signal.sigpending()) & blocked))
        if cutoff["received"] or cutoff["pending"]:
            report.update(status="FAIL",terminal_cancellation=True)
        report["terminal_signal_seal"] = cutoff
        report["duration_monotonic_ns"] = time.monotonic_ns() - started
        report["audit"] = dict(events=guard.events,rejections=guard.rejections,audit_probe_observed=guard.probe_seen,
            process_scope_initializations=guard.process_scope_loads,
            scope_completed=report["status"] == "PASS",
            target_library_loads=0,subprocesses=0,compilers=0,decoders=0,
            assurance="Guard for the fixed reviewed source/import path; not an arbitrary-Python sandbox")
        if finder is not None:
            report["local_imports"] = list(finder.loaded)
        saved = write_report(output / "report.json", report, guard)
    print(json.dumps(dict(status=report["status"],report=saved,
        source_files=182,qualified_tool_files=43,external_tool_files=7,
        source_inputs=report.get("source_inputs_count"),new_unit_tests=0,new_compilers=0,
        new_targets=0,new_decoders=0,new_guests=0),sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

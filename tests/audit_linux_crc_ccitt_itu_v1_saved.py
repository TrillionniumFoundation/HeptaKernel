#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict file-only audit of the published CCITT/ITU campaign; five decodes only."""
from __future__ import annotations
import argparse
import copy
import gzip
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import sysconfig
import time
import traceback
from collections.abc import Mapping

SCHEMA = "heptakernel.ccitt-itu-saved-independent-audit.v1"
MASK = (1 << 64) - 1
DRIVER = "tests/test_linux_crc_ccitt_itu_v1_native.py"
PINS = {
    "report": (596289, "d4a8797e39c7db2350c87cb84c0231037fe505e9abcb47d928fa0c1e084dba44"),
    "summary": (1532, "9e1538b6dd0d380799ece743ab4e86adcd2f870c567c52dcde4c44677b937137"),
    "members": (58690, "bdb521ea269689d5a7d1afd4b6797a0c64172aac0b37b64690aa0e90021885a2"),
}
COUNT_KEYS = {"hia_bulk", "hia_byte", "hia_control", "hia_protected",
              "hia_protection_faults", "hia_stream", "linux_bulk", "linux_byte",
              "linux_protected", "linux_stream"}
VARIANTS = ("ccitt-wrong-polynomial", "ccitt-wrong-extent",
            "itu_t-wrong-polynomial", "itu_t-wrong-extent")


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def integer(value, name, maximum=MASK):
    require(type(value) is int and 0 <= value <= maximum,
            name + " must be unsigned int, not bool/float")
    return value


def text(value, name):
    require(type(value) is str and "\0" not in value, name + " must be text")
    return value


def keys(value, expected, name):
    require(type(value) is dict and set(value) == set(expected), name + " fields differ")


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON key: " + key)
            result[key] = value
        return result
    def invalid(value):
        raise ValueError("Nonfinite JSON number: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def hex_bytes(value, name):
    text(value, name)
    require(len(value) % 2 == 0 and all(ch in "0123456789abcdef" for ch in value),
            name + " is not canonical byte hex")


def identity_contract(row, *, path=True, mode=False):
    keys(row, {"bytes", "sha256"} | ({"path"} if path else set()) |
         ({"mode"} if mode else set()), "identity")
    integer(row["bytes"], "identity.bytes")
    digest = text(row["sha256"], "identity.sha256")
    require(len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest),
            "Invalid SHA256")
    if path:
        spelling = text(row["path"], "identity.path")
        require(Path(spelling).is_absolute() and str(Path(spelling)) == spelling,
                "Canonical absolute identity path required")
    if mode:
        integer(row["mode"], "identity.mode", 0o777)


def file_identity(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, "Canonical absolute path required")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "Direct regular file required")
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
    require(all(getattr(before, k) == getattr(after, k) for k in fields) and
            len(raw) == before.st_size, "File changed during read: " + str(path))
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                mode=stat.S_IMODE(before.st_mode))


def check_identity(row):
    identity_contract(row)
    actual = file_identity(Path(row["path"]))
    require({key:actual[key] for key in row} == row, "Identity changed: " + row["path"])
    return actual


def counts_contract(value):
    keys(value, COUNT_KEYS, "counts")
    for name, count in value.items():
        integer(count, "counts." + name)


def scope_contract(value):
    keys(value, {"guest_calls", "default_runtime_integrated",
                 "actual_kernel_caller_integration", "full_linux_acceptance"}, "scope")
    integer(value["guest_calls"], "scope.guest_calls")
    require(value["guest_calls"] == 0, "Guest scope differs")
    for name in ("default_runtime_integrated", "actual_kernel_caller_integration"):
        require(type(value[name]) is bool and value[name] is False, "Scope boolean differs")
    require(type(value["full_linux_acceptance"]) is str and
            value["full_linux_acceptance"] == "HOLD", "Linux scope differs")


def case_contract(case, phase):
    base = {"id", "profile", "raw_crc"}
    if phase == "byte":
        numeric = {"raw_crc", "raw_byte"}
        expected = base | {"raw_byte", "family"}
    elif phase in ("bulk", "stream-whole", "stream"):
        numeric = {"offset", "length", "nbytes", "raw_crc"}
        expected = base | {"offset", "length", "nbytes"}
        if phase == "stream":
            numeric |= {"step", "c_raw_crc"}
            expected |= {"step", "c_raw_crc"}
    elif phase == "protected":
        numeric = {"length", "nbytes", "raw_crc"}
        expected = base | {"length", "nbytes", "protection"}
    else:
        raise ValueError("Unknown observation phase")
    keys(case, expected, "case")
    require(text(case["id"], "case.id") != "", "Empty id")
    require(type(case["profile"]) is str and case["profile"] in ("ccitt", "itu_t"), "Wrong profile")
    for name in numeric:
        integer(case[name], "case." + name)
    if phase == "byte":
        require(text(case["family"], "case.family") != "", "Empty family")
    if phase == "protected":
        require(type(case["protection"]) is str and
                case["protection"] in ("none", "readonly", "fault"), "Wrong protection")


def observation_contract(row):
    require(type(row) is dict and type(row.get("phase")) is str, "Missing phase")
    phase = row["phase"]
    memory = phase != "byte"
    keys(row, {"phase", "case", "hia", "linux"} | ({"before", "after"} if memory else set()), "observation")
    case_contract(row["case"], phase)
    integer(row["hia"], "observation.hia")
    admitted = phase == "byte" or row["case"]["nbytes"] <= row["case"]["length"]
    if admitted:
        integer(row["linux"], "observation.linux", 65535)
    else:
        require(row["linux"] is None, "Refusal has an invented C result")
    if memory:
        hex_bytes(row["before"], "observation.before")
        hex_bytes(row["after"], "observation.after")
    return phase


def protected_contract(row):
    keys(row, {"case", "wait_status", "before", "after", "result"}, "protected")
    case_contract(row["case"], "protected")
    integer(row["wait_status"], "protected.wait_status", (1 << 32) - 1)
    hex_bytes(row["before"], "protected.before")
    hex_bytes(row["after"], "protected.after")
    if row["case"]["protection"] == "fault":
        require(row["result"] is None, "A fault cannot supply a return")
    else:
        keys(row["result"], {"hia", "linux"}, "protected.result")
        integer(row["result"]["hia"], "protected.result.hia")
        if row["case"]["nbytes"] <= row["case"]["length"]:
            integer(row["result"]["linux"], "protected.result.linux", 65535)
        else:
            require(row["result"]["linux"] is None, "Refused protected C result")


def report_contract(report):
    require(type(report) is dict and report.get("schema") ==
            "heptakernel.linux-crc-ccitt-itu-native.v1" and report.get("status") == "PASS", "Wrong original report")
    scope_contract(report["scope"])
    counts_contract(report["counts"])
    for field in ("native_build_report", "reference_report"):
        identity_contract(report[field])
    for field, count in (("source_inputs", 105), ("artifacts", 194)):
        require(type(report[field]) is dict and len(report[field]) == count, "Wrong " + field + " inventory")
        for row in report[field].values():
            identity_contract(row)
    require(type(report["protected"]) is list and len(report["protected"]) == 30, "Wrong protected inventory")
    for row in report["protected"]:
        protected_contract(row)
    require(type(report["controls"]) is list and tuple(row["name"] for row in report["controls"]) == VARIANTS,
            "Wrong control inventory")
    for row in report["controls"]:
        keys(row, {"name", "actual", "expected", "build_report"}, "control")
        integer(row["actual"], "control.actual")
        integer(row["expected"], "control.expected", 65535)
        identity_contract(row["build_report"])


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".new")
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    os.replace(temporary, path)


def pinned_json(path, role):
    path = Path(path).resolve(strict=True)
    frozen = file_identity(path)
    require((frozen["bytes"], frozen["sha256"]) == PINS[role], "Published " + role + " identity differs")
    raw = path.read_bytes()
    require((len(raw), sha(raw)) == PINS[role], "Pinned JSON changed")
    return strict(raw), frozen


def relative_name(name):
    text(name, "member name")
    path = Path(name)
    require(name and "\\" not in name and not path.is_absolute() and str(path) == name and
            all(part not in ("", ".", "..") for part in path.parts), "Noncanonical member path")


def snapshot_members(members, roots):
    require(type(members) is dict and len(members) == 300, "Expected original 300 members")
    expected, found = {}, set()
    for name, row in members.items():
        relative_name(name)
        prefix, rest = name.split("/", 1)
        require(prefix in roots, "Unknown archive component")
        identity_contract(row, path=False, mode=True)
        expected[str(roots[prefix] / rest)] = row
    for root in roots.values():
        require(root.is_dir() and not root.is_symlink() and root.resolve() == root, "Original tree missing")
        for directory, subdirs, names in os.walk(root, followlinks=False):
            for child in subdirs:
                require(not (Path(directory) / child).is_symlink(), "Symlink directory in retained tree")
            for child in names:
                path = Path(directory) / child
                row = file_identity(path)
                require(str(path) in expected and
                        {key:row[key] for key in ("bytes", "sha256", "mode")} == expected[str(path)],
                        "Unexpected or changed retained member: " + str(path))
                found.add(str(path))
    require(found == set(expected), "Incomplete retained trees")
    return expected


def snapshot_sources(report, root, members):
    result = {}
    for name, row in report["source_inputs"].items():
        relative_name(name)
        require(row["path"] == str(root / name), "Source path changed")
        saved = members["campaign/source-inputs/" + name]
        require(saved["bytes"] == row["bytes"] and saved["sha256"] == row["sha256"], "Source snapshot binding differs")
        result[name] = check_identity(row)
        require(result[name]["mode"] == saved["mode"], "Original/source-copy mode differs")
    return result


def typed_observations(path):
    names = ("hia_byte", "linux_byte", "hia_bulk", "linux_bulk", "hia_stream", "linux_stream")
    counts = dict.fromkeys(names, 0)
    first = None
    lines = 0
    with gzip.open(path, "rt", encoding="utf-8", errors="strict", newline="") as stream:
        for line in stream:
            require(line.endswith("\n") and len(line) <= 1024 * 1024, "Invalid observation framing")
            row = strict(line)
            phase = observation_contract(row)
            if first is None:
                first = copy.deepcopy(row)
            category = "stream" if phase in ("stream", "stream-whole") else phase
            counts["hia_" + category] += 1
            counts["linux_" + category] += int(row["linux"] is not None)
            lines += 1
    require(first is not None, "Empty observation stream")
    return dict(lines=lines, counts=counts, preserves_original_values=True), first


def memory_type_controls(report, first, member):
    """Corrupt only copies, never write or synthesize native observations."""
    controls = []
    def refused(name, validate, value):
        try:
            validate(value)
        except (ValueError, TypeError, KeyError) as error:
            controls.append(dict(name=name, rejection=type(error).__name__, message=str(error)))
        else:
            raise ValueError("Type corruption accepted: " + name)
    for name, replacement in (("bool", False), ("float", 0.0)):
        changed = copy.deepcopy(first)
        changed["hia"] = replacement
        refused("observation-hia-" + name, observation_contract, changed)
        changed = copy.deepcopy(first)
        changed["case"]["raw_crc"] = replacement
        refused("case-crc-" + name, observation_contract, changed)
        changed = copy.deepcopy(report["counts"])
        changed["hia_control"] = replacement
        refused("count-" + name, counts_contract, changed)
        changed = copy.deepcopy(report["scope"])
        changed["guest_calls"] = replacement
        refused("scope-integer-" + name, scope_contract, changed)
        changed = copy.deepcopy(report["protected"][0])
        changed["wait_status"] = replacement
        refused("wait-status-" + name, protected_contract, changed)
        for field in ("bytes", "mode"):
            changed = copy.deepcopy(member)
            changed[field] = replacement
            refused("identity-" + field + "-" + name,
                    lambda x:identity_contract(x, path=False, mode=True), changed)
    changed = copy.deepcopy(report["scope"])
    changed["default_runtime_integrated"] = 0
    refused("scope-boolean-as-int", scope_contract, changed)
    return dict(scope="in-memory copies only", rejected=controls,
                original_records_written=0, target_calls=0)


def result_contract(result, expected):
    keys(result, {"status", "counts", "actual_hia_returns", "actual_original_c_calls",
                  "maximum_required_stack"}, "original verification result")
    require(result["status"] == "PASS", "Original verifier did not pass")
    counts_contract(result["counts"])
    for name in ("actual_hia_returns", "actual_original_c_calls", "maximum_required_stack"):
        integer(result[name], "result." + name)
    require(result == expected, "Original saved result differs from published result")


class ExecutionDenied(RuntimeError):
    pass


class AuditCancelled(RuntimeError):
    pass


class Cancellation:
    """Signals never interrupt child construction, cleanup or terminal writes."""
    def __init__(self):
        self.received = []
        self.sealed = False
        self.original = {}

    def handle(self, signum, frame):
        if not self.sealed:
            self.received.append(dict(signal=signum, received_ns=time.time_ns()))

    def install(self):
        for signum in (signal.SIGTERM, signal.SIGINT):
            self.original[signum] = signal.getsignal(signum)
            signal.signal(signum, self.handle)

    def check(self):
        if self.received:
            raise AuditCancelled("Cancellation signal recorded")

    def restore(self):
        for signum, handler in self.original.items():
            signal.signal(signum, handler)


def finalize_result(path, result, cancellation, writer=write_json):
    """A signal during the terminal write must not leave PASS plus failure exit."""
    def stamp():
        result["cancellation_signals"] = list(cancellation.received)
        if cancellation.received:
            result["status"] = "FAIL"
            result.setdefault("error", "Cancellation recorded before terminal receipt")
        result["finished_ns"] = time.time_ns()
    stamp()
    writer(path, result)
    # All subject work and held-child cleanup have finished. This is the final
    # cancellation boundary. No later check can introduce an unsaved failure.
    cancellation.sealed = True
    if result["cancellation_signals"] != cancellation.received:
        stamp()
        writer(path, result)


class ExecutionAudit:
    """Observe process creation once; a lower spawn event is not another process."""
    def __init__(self, output, cancellation):
        self.output = output
        self.cancellation = cancellation
        self.stream = None
        self.active = False
        self.phase = "imports"
        self.completed = False
        self.events = []
        self.rejected = []
        self.process_scope_loads = 0
        self.attempts = []
        # Private correlation only. Environment contents never enter receipts.
        self._inherited_environments = []
        self.processes = []
        self.cleanup = []
        self.allowed_text = {}
        self.decoder = None
        self.decoder_function = None
        self.decoder_code = None
        self.original_popen = subprocess.Popen
        self.execute_child_code = subprocess.Popen._execute_child.__code__
        self.ctypes_source = file_identity(Path(sysconfig.get_path("stdlib")).resolve() / "ctypes/__init__.py")
        self.wrapper = None

    def log(self, row):
        self.events.append(row)
        if self.stream is not None:
            self.stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")
            self.stream.flush()

    def reject(self, event, reason):
        row = dict(event=event, allowed=False, reason=reason)
        self.rejected.append(row)
        self.log(row)
        raise ExecutionDenied(reason)

    def inside(self, code):
        frame = sys._getframe(1)
        try:
            while frame is not None:
                if frame.f_code is code:
                    return True
                frame = frame.f_back
            return False
        finally:
            del frame

    def initial_process_pydll(self):
        frame = sys._getframe(1)
        module = constructor = False
        try:
            while frame is not None:
                if frame.f_code.co_filename == self.ctypes_source["path"]:
                    module |= frame.f_code.co_name == "<module>" and frame.f_globals.get("__name__") == "ctypes"
                    obj = frame.f_locals.get("self")
                    constructor |= (frame.f_code.co_name == "__init__" and type(obj).__name__ == "PyDLL" and
                                    type(obj).__module__ == "ctypes")
                frame = frame.f_back
            return module and constructor
        finally:
            del frame

    def __enter__(self):
        require("ctypes" not in sys.modules, "Use a fresh isolated process before importing ctypes")
        self.stream = (self.output / "execution-audit.jsonl").open("x", encoding="utf-8")
        self.active = True
        def observed_popen(*args, **kwargs):
            self.cancellation.check()
            process = self.original_popen(*args, **kwargs)
            self.processes.append(process)
            self.log(dict(event="decoder-started", pid=process.pid, argv=list(process.args)))
            self.cancellation.check()
            return process
        self.wrapper = observed_popen
        try:
            sys.addaudithook(self.audit)
            subprocess.Popen = observed_popen
        except BaseException:
            self.active = False
            subprocess.Popen = self.original_popen
            self.stream.close()
            raise
        return self

    def __exit__(self, kind, value, tb):
        errors = []
        try:
            for process in self.processes:
                row = dict(event="decoder-cleanup", pid=process.pid, killed=False)
                try:
                    if process.poll() is None:
                        process.kill()
                        row["killed"] = True
                    row["exit"] = process.wait(timeout=10)
                except BaseException as error:
                    row["error"] = repr(error)
                    errors.append(row["error"])
                self.cleanup.append(row)
                try:
                    self.log(row)
                except BaseException as error:
                    row["journal_error"] = repr(error)
                    errors.append(row["journal_error"])
        finally:
            self.active = False
            subprocess.Popen = self.original_popen
            if self.stream is not None:
                try:
                    self.stream.close()
                except BaseException as error:
                    row = dict(event="journal-close", error=repr(error))
                    self.cleanup.append(row)
                    errors.append(row["error"])
        self.completed = kind is None and not errors and not self.cancellation.received
        if kind is None:
            require(not errors, "Decoder cleanup failed: " + repr(errors))
            self.cancellation.check()
        return False


    def decoder_event(self, executable, argv):
        require(self.phase == "verify" and self.decoder_code is not None and
                self.inside(self.decoder_code), "Caller is not original static decode")
        require(self.decoder_function.__code__ is self.decoder_code, "Decoder function changed")
        require(file_identity(Path(self.decoder_code.co_filename)) == self.decoder_source, "Decoder source changed")
        require(type(argv) in (list, tuple) and len(argv) == 13 and
                all(type(x) in (str, bytes) for x in argv), "Wrong decoder argv")
        argv = [os.fsdecode(x) for x in argv]
        for spelling in (os.fsdecode(executable), argv[0]):
            require(file_identity(Path(spelling).resolve()) == self.decoder, "Unpinned executable")
        options = ["-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", "--insn-width=16"]
        require(argv[1:11] == options, "Wrong decoder options")
        raw_base = argv[11].removeprefix("--adjust-vma=")
        require(argv[11].startswith("--adjust-vma=") and raw_base.isdecimal() and
                str(int(raw_base)) == raw_base, "Noncanonical text base")
        path = Path(argv[12])
        require(path.is_absolute() and path.name == "text.bin" and
                path.parent.name.startswith("hepta-boot-stack-") and not path.is_symlink(),
                "Not the original decoder snapshot")
        data = path.read_bytes()
        key = (int(raw_base), len(data), sha(data))
        require(key in self.allowed_text, "Decode is not complete bound ELF text")
        return argv, key

    def audit(self, event, arguments):
        if not self.active:
            return
        try:
            if event == "ctypes.dlopen":
                require(arguments == (None,) and self.phase == "imports" and self.process_scope_loads == 0 and
                        self.initial_process_pydll() and
                        file_identity(Path(self.ctypes_source["path"])) == self.ctypes_source,
                        "Only single stdlib PyDLL(None) initialization is allowed")
                self.process_scope_loads += 1
                self.log(dict(event=event, allowed=True, scope="stdlib-process-PyDLL-initialization",
                              target_library=False, argument=None))
            elif event.startswith("ctypes."):
                raise ValueError("ctypes target loading, lookup, buffers and entries forbidden")
            elif event == "subprocess.Popen":
                self.cancellation.check()
                require(len(arguments) == 4, "Wrong Popen audit shape")
                executable, argv, cwd, environment = arguments
                require(cwd is None and environment is None, "Original decoder cwd/environment changed")
                argv, key = self.decoder_event(executable, argv)
                require(len(self.attempts) < 5, "More than five decoder attempts")
                row = dict(event=event, allowed=True, popen_index=len(self.attempts), argv=argv,
                           text_base=key[0], text_bytes=key[1], text_sha256=key[2],
                           matching_modules=self.allowed_text[key], lower_posix_spawn_events=0)
                self._inherited_environments.append(dict(os.environ))
                self.attempts.append(row)
                self.log(dict(row))
            elif event == "os.posix_spawn":
                require(len(arguments) == 3 and self.inside(self.execute_child_code) and self.attempts,
                        "Direct posix_spawn forbidden")
                executable, argv, environment = arguments
                argv, key = self.decoder_event(executable, argv)
                previous = self.attempts[-1]
                inherited = self._inherited_environments[previous["popen_index"]]
                require(previous["argv"] == argv and previous["lower_posix_spawn_events"] == 0 and
                        dict(os.environ) == inherited, "Lower spawn differs from its Popen")
                require(environment is None or
                        isinstance(environment, Mapping) and dict(environment) == inherited,
                        "Lower spawn environment differs from its inherited Popen environment")
                previous["lower_posix_spawn_events"] = 1
                self.log(dict(event=event, allowed=True, scope="same-Popen-lower-event",
                              popen_index=previous["popen_index"], counted_as_new_process=False,
                              environment_form="inherit-none" if environment is None else "matching-mapping"))
            elif event in ("os.system", "os.exec", "os.posix_spawnp", "os.fork", "os.forkpty",
                           "pty.spawn", "mmap.__new__"):
                raise ValueError("Only bound original decoder subprocesses may execute")
        except (ValueError, TypeError, KeyError, IndexError, OSError) as error:
            self.reject(event, str(error))


    def bind(self, driver, builds):
        self.decoder_function = driver.native.stack.decode
        self.decoder_code = self.decoder_function.__code__
        self.decoder_source = file_identity(Path(self.decoder_code.co_filename).resolve())
        require(self.decoder_code.co_name == "decode", "Wrong original decoder")
        self.decoder = check_identity(builds[0]["decoder"])
        self.modules = {}
        self.expected_text = []
        for name, built in zip(("correct",) + VARIANTS, builds, strict=True):
            require(check_identity(built["decoder"]) == self.decoder, "Different static decoders")
            frozen = check_identity(built["library"])
            raw = Path(frozen["path"]).read_bytes()
            section = driver.native.elf(raw)["sections"][".text"]
            key = (section["address"], len(section["data"]), sha(section["data"]))
            self.allowed_text.setdefault(key, []).append(name)
            self.expected_text.append(key)
            self.modules[name] = dict(file=frozen, text_base=key[0],
                                     text_bytes=key[1], text_sha256=key[2])
        def denied_boundary(*args, **kwargs):
            self.reject("subject-boundary", "Compiler/library/target boundary forbidden in saved replay")
        for owner, names in (
            (driver, ("run", "observations", "protected_call", "controls", "c_library")),
            (driver.native, ("build", "Loaded", "gate_call")),
            (driver.reference, ("build",)),
            (driver.native.prelink, ("load_gate",)),
        ):
            for name in names:
                setattr(owner, name, denied_boundary)
        self.phase = "verify"

    def validate_completion(self):
        self.cancellation.check()
        require(subprocess.Popen is self.wrapper, "Popen observer changed")
        require(self.process_scope_loads == 1 and not self.rejected, "Import/denial audit differs")
        require(len(self.attempts) == len(self.processes) == 5, "Expected five decoder processes")
        actual = sorted((r["text_base"], r["text_bytes"], r["text_sha256"]) for r in self.attempts)
        require(actual == sorted(self.expected_text), "Wrong complete ELF decode inventory")
        for process in self.processes:
            require(type(process.pid) is int and process.pid > 0 and process.returncode == 0,
                    "Original decoder did not complete successfully")
        require(file_identity(Path(self.decoder["path"])) == self.decoder and
                file_identity(Path(self.decoder_source["path"])) == self.decoder_source, "Decoder changed")
        for row in self.modules.values():
            require(file_identity(Path(row["file"]["path"])) == row["file"], "Bound ELF changed")

    def receipt(self):
        return dict(scope_completed=self.completed, active=self.active,
                    popen_decoder_attempts=len(self.attempts),
                    lower_posix_spawn_events=sum(r["lower_posix_spawn_events"] for r in self.attempts),
                    lower_events_counted_as_additional_processes=False,
                    decoder_processes=[dict(pid=p.pid, exit=p.returncode, argv=list(p.args))
                                       for p in self.processes],
                    process_scope_pydll_initializations=self.process_scope_loads,
                    cleanup=list(self.cleanup), cancellation_signals=list(self.cancellation.received),
                    target_library_loads=0, target_calls=0, compiler_processes=0, guests=0,
                    rejected_events=list(self.rejected), modules=getattr(self, "modules", {}),
                    event_journal=file_identity(self.output / "execution-audit.jsonl"))


def load_builds(report, retained):
    references = [report["native_build_report"]] + [r["build_report"] for r in report["controls"]]
    result = []
    for row in references:
        frozen = check_identity(row)
        require(row["path"] in retained and
                all(frozen[k] == retained[row["path"]][k] for k in ("bytes", "sha256", "mode")),
                "Build is outside retained members")
        value = strict(Path(row["path"]).read_bytes())
        for name in ("library", "decoder", "source", "object", "core", "compiler"):
            identity_contract(value[name])
        require(value["library"]["path"] in retained, "ELF is outside retained members")
        check_identity(value["library"])
        result.append(value)
    require(len(result) == 5, "Five builds required")
    return result


class BoundSourceLoader:
    def __init__(self, row):
        self.row = row

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        check_identity(self.row)
        raw = Path(self.row["path"]).read_bytes()
        require(len(raw) == self.row["bytes"] and sha(raw) == self.row["sha256"], "Import source changed")
        # Python module initialization only. No local .pyc is read or written.
        exec(compile(raw, self.row["path"], "exec", dont_inherit=True, optimize=0), module.__dict__)


class BoundSourceFinder:
    def __init__(self, mapping):
        self.mapping = mapping

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in self.mapping:
            return None
        row = self.mapping[fullname]
        return importlib.util.spec_from_file_location(fullname, row["path"], loader=BoundSourceLoader(row))


def import_original(root, report):
    mapping = {}
    for name, row in report["source_inputs"].items():
        path = root / name
        if path.suffix == ".py" and path.parent in (root / "tests", root / "tools"):
            require(path.stem not in sys.modules and path.stem not in mapping,
                    "Preloaded or ambiguous original module: " + path.stem)
            mapping[path.stem] = row
    sys.meta_path.insert(0, BoundSourceFinder(mapping))
    sys.path[:0] = [str(root / "tests"), str(root / "tools")]
    driver = importlib.import_module("test_linux_crc_ccitt_itu_v1_native")
    require(Path(driver.__file__).resolve() == root / DRIVER and driver.ROOT == root, "Wrong original driver")
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if not filename:
            continue
        path = Path(filename).resolve()
        if path.is_relative_to(root):
            name = str(path.relative_to(root))
            require(name in report["source_inputs"], "Imported unbound local source: " + name)
            check_identity(report["source_inputs"][name])
    return driver


def run(args):
    require(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site and
            sys.dont_write_bytecode and __debug__ and not sys.flags.optimize,
            "Use Linux CPython with -I -S -B and assertions")
    require(not any(os.environ.get(k) for k in ("LD_PRELOAD", "LD_AUDIT", "PYTHONINSPECT")),
            "Injected loader/debug environment")
    report, report_id = pinned_json(args.report, "report")
    summary, summary_id = pinned_json(args.summary, "summary")
    members, members_id = pinned_json(args.members, "members")
    report_contract(report)
    scope_contract(summary["scope"])
    counts_contract(summary["counts"])
    require(summary["counts"] == report["counts"] and summary["scope"] == report["scope"], "Published scope/counts differ")
    expected_result = summary["replay"]
    result_contract(expected_result, expected_result)
    roots = {name:Path(value) for name,value in summary["original_directories"].items()}
    require(set(roots) == {"campaign", "native-build", "original-c-build"}, "Wrong original directories")
    require(Path(report["output"]) == roots["campaign"] and Path(report_id["path"]) == roots["campaign"] / "report.json",
            "Use the unchanged report at its original campaign path")
    source_root = Path(report["source_inputs"][DRIVER]["path"]).parents[1]
    output = args.output.resolve()
    require(not output.exists() and not any(output.is_relative_to(p) for p in (*roots.values(), source_root)),
            "Audit output must be fresh and outside retained/source trees")
    output.mkdir(parents=True, mode=0o700)
    result = dict(schema=SCHEMA, status="RUNNING", output=str(output),
                  command=list(sys.argv), pid=os.getpid(), started_ns=time.time_ns(),
                  published_inputs=dict(report=report_id, summary=summary_id, members=members_id),
                  original_records_written=0, full_linux_acceptance="HOLD")
    guard = None
    cancellation = Cancellation()
    original_path = list(sys.path)
    original_meta_path = list(sys.meta_path)
    try:
        cancellation.install()
        write_json(output / "report.json", result)
        cancellation.check()
        retained = snapshot_members(members, roots)
        sources = snapshot_sources(report, source_root, members)
        cancellation.check()
        for name, row in report["artifacts"].items():
            relative_name(name)
            require(row["path"] == str(roots["campaign"] / name), "Artifact path differs")
            expected = members["campaign/" + name]
            require((row["bytes"], row["sha256"]) == (expected["bytes"], expected["sha256"]),
                    "Artifact/member identity differs")
        own_source = file_identity(Path(__file__).resolve())
        builds = load_builds(report, retained)
        typed, first = typed_observations(roots["campaign"] / "observations.jsonl.gz")
        cancellation.check()
        require(all(report["counts"][key] == value for key,value in typed["counts"].items()),
                "Typed observation counts differ")
        result["typed_observations"] = typed
        result["type_controls"] = memory_type_controls(report, first, next(iter(members.values())))
        result["auditor_source"] = own_source
        result["python"] = dict(identity=file_identity(Path(sys.executable).resolve()), version=sys.version)
        result["source_snapshot"] = sources
        write_json(output / "report.json", result)
        guard = ExecutionAudit(output, cancellation)
        with guard:
            driver = import_original(source_root, report)
            cancellation.check()
            guard.bind(driver, builds)
            original_result = driver.verify_report(report)
            result_contract(original_result, expected_result)
            guard.validate_completion()
            require(snapshot_sources(report, source_root, members) == sources, "Source changed during audit")
            require(snapshot_members(members, roots) == retained, "Retained evidence changed during audit")
            require(file_identity(Path(__file__).resolve()) == own_source, "Auditor changed during execution")
        result["execution_audit"] = guard.receipt()
        require(result["execution_audit"]["scope_completed"] and not result["execution_audit"]["active"],
                "Audit did not close successfully")
        for row in (report_id, summary_id, members_id):
            require(file_identity(Path(row["path"])) == row, "Published metadata changed")
        cancellation.check()
        result.update(status="PASS", original_saved_result=original_result,
                      retained_members=300, retained_sources=105,
                      new_hia_calls=0, new_original_c_calls=0, new_compiler_processes=0,
                      decoder_processes=5, new_guest_calls=0,
                      output_scope="Independent file readback; historical call totals are not new execution")
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if guard is not None:
            try:
                result["execution_audit"] = guard.receipt()
            except BaseException as receipt_error:
                result["audit_receipt_error"] = repr(receipt_error)
        raise
    finally:
        try:
            sys.path[:] = original_path
            sys.meta_path[:] = original_meta_path
            finalize_result(output / "report.json", result, cancellation)
        finally:
            cancellation.restore()
    if result["status"] != "PASS":
        raise AuditCancelled("Audit failed; terminal failure was saved")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--members", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    result = run(parser.parse_args())
    print(json.dumps({key:result[key] for key in (
        "schema", "status", "decoder_processes", "new_hia_calls",
        "new_original_c_calls", "new_compiler_processes", "new_guest_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()

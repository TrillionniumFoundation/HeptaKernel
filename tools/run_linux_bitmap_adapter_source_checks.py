#!/usr/bin/env python3
"""One isolated pure-data/ABI adapter suite; no HIA interpreter or machine execution."""
import argparse
import ast
import contextlib
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import sys
import time
import traceback
import unittest

FIELDS = ("bytes", "sha256", "git_blob", "mode")
LISTS = ("OBSERVATIONS", "GOLDEN_OBSERVATIONS", "REFUSAL_OBSERVATIONS", "DOMAIN_OBSERVATIONS")
JSONL_NAMES = dict(zip(LISTS, ("observations.jsonl", "goldens.jsonl", "refusals.jsonl", "domain.jsonl")))
EXPECTED_LIST_ROWS = dict(zip(LISTS, (36432, 1024, 234, 460)))
MODULE = "test_linux_bitmap_bitremap_native_cases"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw, mode):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}

def stable(path):
    path = Path(path)
    before = path.lstat()
    require(path.is_absolute() and path.resolve() == path and
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "canonical regular input: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in fields), "changed during read: " + str(path))
    return raw, identity(raw, stat.S_IMODE(before.st_mode))

def inside(path, root):
    return path == root or root in path.parents

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode), "symlink in source tree")
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode), "special source-tree entry")
        _, result[path.relative_to(root).as_posix()] = stable(path)
    return result

def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    path.write_bytes(raw)
    path.chmod(0o644)
    return identity(raw, 0o644)

class Audit:
    def __init__(self, root, output, declared, modules):
        self.root, self.output = root, output
        self.declared, self.modules = set(declared), dict(modules)
        self.phase = "snapshot"
        self.reads = {}
        self.forbidden = []
        self.python_exec_events = 0
        self.stdlib_imports = set()
        self.fd_reads = []
        self.attributions = []
        self.open_contexts = []
        self.real_open = os.open
        self.stdlib_roots = tuple(Path(p).resolve() for p in
                                  (sys.base_prefix, sys.base_exec_prefix, "/usr/lib", "/usr/local/lib"))
        self.enabled = True

    def reject(self, event, args, reason):
        self.forbidden.append({"phase": self.phase, "event": event,
                               "arguments": repr(args), "reason": reason})
        raise PermissionError(reason)

    def fd_path(self, fd, *, directory, event):
        if type(fd) is not int or fd < 0:
            self.reject(event, fd, "invalid supplied descriptor")
        first = os.fstat(fd)
        if directory and not stat.S_ISDIR(first.st_mode):
            self.reject(event, fd, "dir_fd is not a directory")
        raw = os.readlink("/proc/self/fd/" + str(fd))
        path = Path(raw)
        if (not path.is_absolute() or path.resolve(strict=True) != path or
                not inside(path, self.output)):
            self.reject(event, (fd, raw), "descriptor not bound to fresh output")
        current = path.stat()
        last = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode")
        if any(getattr(first, k) != getattr(last, k) or
               getattr(first, k) != getattr(current, k) for k in fields):
            self.reject(event, (fd, raw), "descriptor binding changed")
        return path, {"fd": fd, "path": str(path), "device": first.st_dev,
                      "inode": first.st_ino, "mode": first.st_mode}

    def attributed(self, value, dir_fd, event):
        if not isinstance(value, (str, bytes, os.PathLike)):
            self.reject(event, value, "unrecognized path carrier")
        raw = os.fsdecode(value)
        path = Path(raw)
        binding = None
        if not path.is_absolute():
            if dir_fd not in (None, -1):
                base, binding = self.fd_path(dir_fd, directory=True, event=event)
                path = base / path
            else:
                path = Path.cwd() / path
        resolved = path.resolve()
        if binding is not None and not inside(resolved, self.output):
            self.reject(event, (raw, dir_fd), "dir_fd relative path escaped output")
        item = {"phase": self.phase, "event": event, "raw_path": raw,
                "supplied_dir_fd": dir_fd, "resolved_path": str(resolved)}
        if binding is not None:
            item["directory_binding"] = binding
        self.attributions.append(item)
        return resolved

    def wrapped_open(self, *arguments, **keywords):
        # Call the original with precisely the original supplied arguments.
        path = arguments[0] if arguments else keywords.get("path")
        flags = arguments[1] if len(arguments) > 1 else keywords.get("flags")
        context = {"path": path, "supplied_flags": flags,
                   "dir_fd": keywords.get("dir_fd"),
                   "original_positional_count": len(arguments),
                   "original_keyword_names": sorted(keywords)}
        self.open_contexts.append(context)
        try:
            return self.real_open(*arguments, **keywords)
        finally:
            if self.open_contexts.pop() is not context:
                raise RuntimeError("os.open attribution stack changed")

    def __call__(self, event, args):
        if not self.enabled:
            return
        if (event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                      "os.posix_spawn", "os.posix_spawnp", "pty.spawn") or
                event.startswith(("subprocess.", "os.exec", "os.spawn", "ctypes.", "socket."))):
            self.reject(event, args, "source-only execution boundary")
        if event == "exec":
            self.python_exec_events += 1
            if args:
                location = Path(args[0].co_filename)
                if location.is_absolute() and inside(location, self.root):
                    relative = location.relative_to(self.root).as_posix()
                    if relative not in self.modules.values():
                        self.reject(event, relative, "undeclared project execution")
        if event == "import":
            name = args[0]
            top = name.split(".", 1)[0]
            if name not in self.modules and top not in sys.stdlib_module_names and top not in sys.builtin_module_names:
                self.reject(event, args, "undeclared Python module")
            if name not in self.modules:
                self.stdlib_imports.add(name)
        if event == "open":
            value, mode, flags = args
            if type(value) is int:
                path, binding = self.fd_path(value, directory=False, event=event)
                self.fd_reads.append({"phase": self.phase, "fd": value,
                                      "mode": mode, "flags": flags, "binding": binding})
                return
            dir_fd = None
            context = None
            if self.open_contexts:
                context = self.open_contexts[-1]
                if os.fsdecode(context["path"]) != os.fsdecode(value):
                    self.reject(event, args, "os.open raw path does not match supplied invocation")
                dir_fd = context["dir_fd"]
            path = self.attributed(value, dir_fd, event)
            self.attributions[-1]["audit_flags"] = flags
            self.attributions[-1]["audit_mode"] = mode
            if context is not None:
                self.attributions[-1].update({k: v for k, v in context.items() if k != "path"})
            writes = bool((flags or 0) & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            writes = writes or (isinstance(mode, str) and any(c in mode for c in "wax+"))
            if inside(path, self.output):
                return
            if inside(path, self.root):
                relative = path.relative_to(self.root).as_posix()
                if (writes or relative not in self.declared or
                        (self.phase == "functional" and relative not in self.functional_declared)):
                    self.reject(event, args, "source mutation or undeclared source read")
                self.reads.setdefault(self.phase, set()).add(relative)
                return
            if not writes and any(inside(path, allowed) for allowed in self.stdlib_roots):
                return
            self.reject(event, args, "file access outside source/stdlib/fresh output")
        if event in ("os.scandir", "os.listdir"):
            value = args[0] if args else "."
            if type(value) is int:
                self.fd_path(value, directory=True, event=event)
            else:
                path = self.attributed("." if value is None else value, None, event)
                if not (inside(path, self.root) or inside(path, self.output) or
                        any(inside(path, allowed) for allowed in self.stdlib_roots)):
                    self.reject(event, args, "directory read outside allowed roots")
        if event == "os.chdir":
            self.reject(event, args, "changing working directory is forbidden")
        if event in ("os.remove", "os.rmdir", "os.rename", "os.mkdir",
                     "os.chmod", "os.link", "os.symlink", "os.truncate"):
            if event in ("os.rename", "os.link"):
                targets = [(args[0], args[2] if len(args) > 2 else None),
                           (args[1], args[3] if len(args) > 3 else None)]
            elif event == "os.symlink":
                targets = [(args[0], args[2] if len(args) > 2 else None),
                           (args[1], args[2] if len(args) > 2 else None)]
            elif event in ("os.remove", "os.rmdir"):
                targets = [(args[0], args[1] if len(args) > 1 else None)]
            elif event in ("os.mkdir", "os.chmod"):
                targets = [(args[0], args[2] if len(args) > 2 else None)]
            else:
                targets = [(args[0], None)]
            for value, dir_fd in targets:
                if type(value) is int:
                    path, _ = self.fd_path(value, directory=False, event=event)
                else:
                    path = self.attributed(value, dir_fd, event)
                if not inside(path, self.output):
                    self.reject(event, args, "filesystem mutation outside fresh output")


def streamed_jsonl_identity(path, expected_rows):
    """Read every saved byte with bounded extra memory; never reserialize it."""
    path = Path(path)
    before = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "canonical regular JSONL evidence")
    require(type(expected_rows) is int and expected_rows >= 0, "exact JSONL row count")
    sha = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
    count = lines = 0
    last = b""
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            sha.update(chunk)
            git.update(chunk)
            count += len(chunk)
            lines += chunk.count(b"\n")
            last = chunk[-1:]
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields)
            and count == before.st_size and after.st_nlink == 1,
            "complete stable JSONL readback")
    require(lines == expected_rows and
            ((count == 0 and expected_rows == 0 and last == b"") or
             (count > 0 and last == b"\n")), "complete JSONL rows and final LF")
    return {"bytes": count, "sha256": sha.hexdigest(), "git_blob": git.hexdigest(),
            "mode": stat.S_IMODE(before.st_mode)}


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.outcomes = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.outcomes.append({"test": test.id(), "outcome": "OK"})

    def addFailure(self, test, error):
        super().addFailure(test, error)
        self.outcomes.append({"test": test.id(), "outcome": "FAIL",
                              "detail": self._exc_info_to_string(error, test)})

    def addError(self, test, error):
        super().addError(test, error)
        self.outcomes.append({"test": test.id(), "outcome": "ERROR",
                              "detail": self._exc_info_to_string(error, test)})

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.outcomes.append({"test": test.id(), "outcome": "SKIP", "reason": reason})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selection", required=True, type=Path)
    parser.add_argument("--selection-sha256", required=True)
    parser.add_argument("--driver-sha256", required=True)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--inputs-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and not sys.flags.optimize and __debug__, "required -I -S -B process with assertions")
    driver_raw, driver_identity = stable(Path(__file__).resolve())
    require(driver_identity["sha256"] == args.driver_sha256, "exact reviewed auditor")
    selection_raw, selection_identity = stable(args.selection)
    require(selection_identity["sha256"] == args.selection_sha256, "exact selection")
    selection = json.loads(selection_raw)
    inputs_raw, inputs_identity = stable(args.inputs)
    require(inputs_identity["sha256"] == args.inputs_sha256, "exact measured input manifest")
    inputs = json.loads(inputs_raw)
    expected = {r["path"]: {k: r[k] for k in FIELDS} for r in selection["files"]}
    require(inputs["files"] == expected and inputs["root"] == selection["root"], "prepared declaration equals selection")
    root = Path(selection["root"])
    output = args.output
    require(root.is_absolute() and root.resolve() == root and root.is_dir(), "canonical source root")
    require(output.is_absolute() and output.resolve() == output and
            not inside(output, root) and not inside(root, output), "absolute separate output")
    require(not output.exists(), "fresh output required")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    original_cache = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    temporary = output / "temporary"
    temporary.mkdir()
    require(os.environ.get("TMPDIR") == str(temporary), "exact output-local TMPDIR")
    tempfile.tempdir = str(temporary)
    stdlib_before = {str(Path(module.__file__).resolve()): stable(Path(module.__file__).resolve())[1]
                     for module in (shutil, tempfile)}
    require(stdlib_before == selection["stdlib_files"], "exact cleanup stdlib")
    audit = Audit(root, output, expected, selection["expected_project_modules"])
    audit.functional_declared = set(selection["functional_source_paths"])
    require(audit.functional_declared <= set(expected), "functional inputs are declared")
    sys.addaudithook(audit)
    os.open = audit.wrapped_open
    started = time.time_ns()
    report = {"schema": "heptakernel.bitmap-bitremap-native-adapter-controls.v1",
              "status": "FAILED", "scope": "Two bounded readonly bitmap_bitremap adapters; complete raw-u64 carriers, signed low32 semantics and both whole roots. Data/ABI controls only; no physical-address alias or native execution claim.",
              "driver_identity": driver_identity, "original_source20_reruns": 0,
              "TMPDIR": str(temporary), "stdlib_files_before": stdlib_before,
              "root": str(root), "output": str(output),
              "selection": selection_identity, "inputs_manifest": inputs_identity,
              "pycache_prefix": {"old": original_cache, "new": sys.pycache_prefix},
              "started_unix_ns": started,
              "source_read_scope": "Phase-separated exact source reads include initial full snapshot, functional imports/tests, and final full readback. Functional paths are separately listed."}
    result = None
    module = None
    fatal = None
    before = {}
    after = {}
    observations = {}
    loaded = {}
    stdout_path, stderr_path = output / "stdout.txt", output / "stderr.txt"
    with stdout_path.open("w", encoding="utf-8", newline="") as stdout, \
            stderr_path.open("w", encoding="utf-8", newline="") as stderr:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                before = inventory(root)
                require(before == expected, "complete source tree before differs")
                snapshots = output / "sources"
                snapshots.mkdir()
                for relative, pin in before.items():
                    raw, actual = stable(root / relative)
                    require(actual == pin, "snapshot input changed")
                    target = snapshots / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(raw)
                    target.chmod(pin["mode"])
                    require(stable(target)[1] == pin, "snapshot bytes/mode mismatch")
                sys.path[:0] = [str(root / "tools"), str(root / "tests")]
                audit.phase = "functional"
                module = importlib.import_module(MODULE)
                module.OUTPUT = output
                suite = unittest.defaultTestLoader.loadTestsFromModule(module)
                observed_names = sorted(n for n in vars(module.AdapterControls) if n.startswith("test_"))
                require(observed_names == sorted(selection["test_methods"]) and suite.countTestCases() == 16,
                        "exact new16 captured-view adapter data methods")
                result = unittest.TextTestRunner(stream=stderr, verbosity=2,
                                                 resultclass=RecordingResult).run(suite)
                print(json.dumps({"tests": result.testsRun, "failures": len(result.failures),
                                  "errors": len(result.errors)}, sort_keys=True))
            except BaseException as error:
                fatal = {"type": type(error).__name__, "message": str(error)}
                traceback.print_exc(file=stderr)
            finally:
                audit.phase = "evidence"
                if module is not None:
                    for name in LISTS:
                        rows = getattr(module, name, None)
                        if type(rows) is not list:
                            fatal = fatal or {"type": "EvidenceError", "message": name + " missing list"}
                            continue
                        path = output / JSONL_NAMES[name]
                        count = 0
                        with path.open("wb") as stream:
                            for row in rows:
                                stream.write((json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode())
                                count += 1
                        path.chmod(0o644)
                        item = streamed_jsonl_identity(path, count)
                        observations[name] = {"path": str(path), "rows": count, **item}
                    report["adapter_facts"] = {
                        "original_corpus_rows": len(getattr(module.AdapterControls, "original", ())),
                        "adapter_corpus_rows": len(getattr(module.AdapterControls, "cases", ())),
                        "planned_offsets": list(module.adapter.PLANNED_ALIGNMENTS),
                        "planned_native_calls": 36432,
                        "export_count": 2,
                        "buffer_argument_indices": [0, 1],
                        "raw_scalar_argument_indices": [2, 3],
                        "parameter_codes": [6, 6, 1, 1],
                        "scalar_register_words": 6,
                        "output_index": None,
                        "mutable_output_roots": 0,
                        "readonly_roots_per_call": 2,
                        "input_capture_caps": {"old": 4096, "new": 4096},
                        "scalar_normalization": "Retain both complete raw-u64 carriers; C int signed low32; sign-extend identity return.",
                        "admitted_minus22_distinct_from_refusal": True,
                        "planned_admitted_calls": 21056,
                        "planned_refused_calls": 15376,
                        "planned_admitted_minus22_calls": 80,
                        "all_complete_roots_retained_in_observations": True,
                        "planned_root_records": 72864,
                        "planned_single_comparison_root_bytes": 24935296,
                        "planned_double_comparison_root_bytes": 49870592,
                        "physical_address_alias_execution_claimed": False,
                        "actual_native_calls": 0,
                        "text_interpreter_executions": 0,
                    }
                    report["control_evidence"] = {
                        "whole_lists": list(LISTS),
                        "jsonl_identity_readback": "complete fixed chunks, full SHA256/Git and LF count",
                        "source20_and_typed_vm_reruns": 0,
                        "native_and_static_whole_modules_imported": False,
                        "pure_native_functions": ["guard", "encoded_arguments", "validate_observation",
                                                  "validate_cases", "campaign_alignments", "expected_records"],
                        "pure_static_functions": ["expected_records", "composition"],
                    }
                for name, imported in sorted(sys.modules.items()):
                    location = getattr(imported, "__file__", None)
                    if not location:
                        continue
                    path = Path(location).resolve()
                    if inside(path, root):
                        relative = path.relative_to(root).as_posix()
                        require(relative in expected, "undeclared project module path")
                        loaded[name] = {"path": relative, **stable(path)[1]}
                audit.phase = "after"
                try:
                    after = inventory(root)
                    require(after == expected == before, "source input changed during suite")
                    require(audit.reads.get("functional", set()) == audit.functional_declared,
                            "complete exact functional read closure")
                    require(not audit.forbidden, "forbidden operations observed")
                    require(set(loaded) == set(selection["expected_project_modules"]), "exact loaded project module closure")
                except BaseException as error:
                    fatal = fatal or {"type": type(error).__name__, "message": str(error)}
                    traceback.print_exc(file=stderr)
    audit.phase = "final"
    os.open = audit.real_open
    require(not audit.open_contexts, "all os.open attribution frames retired")
    stdlib_after = {path: stable(Path(path))[1] for path in stdlib_before}
    if stdlib_after != stdlib_before:
        fatal = fatal or {"type": "EvidenceError", "message": "cleanup stdlib changed"}
    report["stdlib_files_after"] = stdlib_after
    report["raw_path_attributions"] = audit.attributions
    report.update({"source_inputs_before": before, "source_inputs_after": after,
                   "source_input_count": len(expected), "source_bytes_modes_unchanged": before == after == expected,
                   "source_reads_by_phase": {phase: sorted(paths) for phase, paths in audit.reads.items()},
                   "functional_read_paths": sorted(audit.reads.get("functional", set())),
                   "actual_read_paths": sorted(set().union(*audit.reads.values()) if audit.reads else set()),
                   "loaded_project_modules": loaded, "loaded_project_module_count": len(loaded),
                   "raw_observations": observations, "forbidden_attempts": audit.forbidden,
                   "standard_library_imports": sorted(audit.stdlib_imports),
                   "python_code_exec_events": audit.python_exec_events, "descriptor_open_events": audit.fd_reads,
                   "tests": 0 if result is None else result.testsRun,
                   "failures": [] if result is None else [{"test": str(t), "traceback": e} for t, e in result.failures],
                   "errors": [] if result is None else [{"test": str(t), "traceback": e} for t, e in result.errors],
                   "fatal": fatal, "stdout": stable(stdout_path)[1], "stderr": stable(stderr_path)[1],
                   "execution": {"compiler": 0, "decoder": 0, "gate": 0,
                                 "subject_loads": 0, "subject_calls": 0, "guest": 0,
                                 "observer": "Python audit hook rejects subprocess/exec/spawn/fork/ctypes/socket events before project imports"}})
    outcomes = [] if result is None else getattr(result, "outcomes", [])
    outcome_names = [row["test"] for row in outcomes]
    expected_outcomes = [MODULE + ".AdapterControls." + name for name in selection["test_methods"]]
    outcomes_exact = (len(outcomes) == len(set(outcome_names)) == 16
                      and sorted(outcome_names) == sorted(expected_outcomes)
                      and all(row["outcome"] == "OK" for row in outcomes))
    list_counts = {name: row["rows"] for name, row in observations.items()}
    facts = report.get("adapter_facts", {})
    counts_exact = (list_counts == EXPECTED_LIST_ROWS
                    and facts.get("original_corpus_rows") == 4554
                    and facts.get("adapter_corpus_rows") == 4554
                    and facts.get("planned_offsets") == list(range(8)))
    report["test_outcomes"] = outcomes
    report["all16_outcomes_OK"] = outcomes_exact
    report["raw_list_counts_match_plan"] = counts_exact
    report["expected_raw_list_counts"] = EXPECTED_LIST_ROWS
    if (result is not None and result.wasSuccessful() and result.testsRun == 16
            and not result.skipped and outcomes_exact and counts_exact
            and fatal is None and not audit.forbidden):
        report["status"] = "PASS"
    report["finished_unix_ns"] = time.time_ns()
    report_identity = write_json(output / "report.json", report)
    print(json.dumps({"status": report["status"], "tests": report["tests"],
                      "failures": len(report["failures"]), "errors": len(report["errors"]),
                      "source_inputs": len(expected), "project_modules": len(loaded),
                      "corpus_observations": observations.get("OBSERVATIONS", {}).get("rows", 0),
                      "report": str(output / "report.json"), "report_sha256": report_identity["sha256"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1



# Repository entry only; the executed SOURCE16 auditor above remains complete.
ENTRY_PARENT_AUDITOR_GIT = "044a6bae8535ed248657a41bf51b0aeaccde4b3b"
ENTRY_MAIN_COMMIT = "e9d8844d5f0ed5923de7679b348f1368c813fbae"
ENTRY_EXTRA_PINS = json.loads(r'''[
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_native_adapter/controls-whole-inverse.json",
    "bytes": 170857,
    "sha256": "9f72c4ec224e52f2ae4635572f11d095ec4c22516a18b093aef7400f2a3a3cb7",
    "git_blob": "0d315e62119355508698cc8c910fc719f02ebd01",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_bitremap_native_cases.py",
    "bytes": 24308,
    "sha256": "e45da7a0c49fe15dcf2577d5d222c18b3a90f81fea44ef1a718ff0c61b696b06",
    "git_blob": "9dc58535d39f770d5309e3c1476a61203a922fd6",
    "mode": 420
  },
  {
    "path": "tests/test_linux_bitmap_bitremap_native_cases.py",
    "bytes": 84137,
    "sha256": "825195af9454266da0db91ca9f59d59d40bb5c0989a2cebad91e9207880e0907",
    "git_blob": "82192552b5d716f336d480e0cba419919e32ce5e",
    "mode": 420
  }
]''')
ENTRY_METHODS = ["test_01_whole_sources_two_readonly_roots_and_fixed_resource_bounds","test_02_original_order_duplicate_labels_and_exact_four_arguments","test_03_original_oracle_and_owned_complete_capture_preservation","test_04_all_original_cases_eight_offsets_and_two_whole_roots","test_05_all_literal_facts_eleven_fields_and_eight_offsets","test_06_high_raw_words_signed_low32_and_admitted_minus22","test_07_weight_before_old_target_rank_zero_tail_and_prefix_extent","test_08_all_refusals_retain_both_whole_allocations_and_reason","test_09_exact_argument_types_and_malformed_original_rows","test_10_malformed_oracle_records_are_rejected_without_scalar_shortcuts","test_11_original_author_and_flat_linux_lock_literal_bindings","test_12_all_fifty_four_pins_thirty_five_files_and_forty_three_definitions","test_13_path_identity_refusals_and_other_component_empty_branch","test_14_private_registration_whole_ancestry_and_two_root_strict_observer","test_15_synthetic_and_current_generic_json_refusals","test_16_complete_inverses_and_source_only_import_boundary"]
ENTRY_MODULES = {
  "linux_bitmap_bitremap_native_cases": "tests/linux_bitmap_bitremap_native_cases.py",
  "linux_bitmap_bitremap_v1_cases": "tests/linux_bitmap_bitremap_v1_cases.py",
  "linux_bitmap_bitremap_v1_reference": "tests/linux_bitmap_bitremap_v1_reference.py",
  "test_linux_bitmap_bitremap_native_cases": "tests/test_linux_bitmap_bitremap_native_cases.py"
}


def repository_pins(root):
    """Read only frozen literals; never import the source suite during preparation."""
    control = next(row for row in ENTRY_EXTRA_PINS
                   if row["path"] == "tests/test_linux_bitmap_bitremap_native_cases.py")
    raw, found = stable(root / control["path"])
    require(found == {key: control[key] for key in FIELDS}, "exact frozen adapter controls")
    tree = ast.parse(raw.decode("utf-8"), filename=str(root / control["path"]))
    assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                   and len(node.targets) == 1
                   and isinstance(node.targets[0], ast.Name)
                   and node.targets[0].id == "FROZEN_INPUTS"]
    require(len(assignments) == 1, "one literal input declaration")
    outer = assignments[0].value
    require(isinstance(outer, ast.Call) and isinstance(outer.func, ast.Name)
            and outer.func.id == "tuple" and len(outer.args) == 1 and not outer.keywords,
            "frozen tuple expression")
    inner = outer.args[0]
    require(isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute)
            and isinstance(inner.func.value, ast.Name) and inner.func.value.id == "json"
            and inner.func.attr == "loads" and len(inner.args) == 1 and not inner.keywords
            and isinstance(inner.args[0], ast.Constant)
            and type(inner.args[0].value) is str, "literal JSON only")
    pins = json.loads(inner.args[0].value)
    require(type(pins) is list and len(pins) == 73, "exact original 73 frozen inputs")
    rows = pins + ENTRY_EXTRA_PINS
    expected = {}
    for row in rows:
        require(type(row) is dict and set(row) == {"path", *FIELDS},
                "exact input identity fields")
        name = row["path"]
        path = Path(name)
        require(type(name) is str and not path.is_absolute()
                and path.as_posix() == name and ".." not in path.parts
                and name not in expected, "unique relative source path")
        require(type(row["bytes"]) is int and row["bytes"] >= 0
                and type(row["mode"]) is int and row["mode"] == 0o644
                and type(row["sha256"]) is str and len(row["sha256"]) == 64
                and type(row["git_blob"]) is str and len(row["git_blob"]) == 40,
                "fixed source identity types")
        expected[name] = {key: row[key] for key in FIELDS}
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef)
               and node.name == "AdapterControls"]
    require(len(classes) == 1, "one original adapter suite")
    methods = sorted(node.name for node in classes[0].body
                     if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"))
    require(methods == ENTRY_METHODS and len(methods) == 16, "exact original sixteen methods")
    require(len(expected) == 76 and set(ENTRY_MODULES.values()) <= set(expected),
            "complete frozen 76-source closure")
    return dict(sorted(expected.items()))


def repository_entry():
    """Prepare exactly the canonical inputs, then call the unchanged audited main."""
    parser = argparse.ArgumentParser(description="Bitremap adapter source controls only")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and not sys.flags.optimize and __debug__, "required -I -S -B process with assertions")
    root, output = args.root, args.output
    require(root.is_absolute() and root.resolve() == root and root.is_dir(), "canonical checkout root")
    require(output.is_absolute() and output.resolve() == output
            and not inside(output, root) and not inside(root, output), "separate canonical output")
    require(not output.exists() and not output.is_symlink(), "fresh output only")
    expected = repository_pins(root)
    original_before = {}
    for relative, pin in expected.items():
        _, found = stable(root / relative)
        require(found == pin, "canonical source differs: " + relative)
        original_before[relative] = found
    driver_raw, driver_identity = stable(Path(__file__).resolve())
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    stage = output / "source"
    stage.mkdir(mode=0o700)
    original_after_copy = {}
    for relative, pin in expected.items():
        raw, found = stable(root / relative)
        require(found == pin, "source changed before copy: " + relative)
        target = stage / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(pin["mode"])
        require(stable(target)[1] == pin, "staged source identity: " + relative)
        original_after_copy[relative] = found
    require(original_before == original_after_copy == expected
            and inventory(stage) == expected, "exact complete isolated source tree")
    run = output / "run"
    stdlib_files = {str(Path(module.__file__).resolve()):
                   stable(Path(module.__file__).resolve())[1] for module in (shutil, tempfile)}
    selection = {
        "schema": "heptakernel.repository-bitremap-adapter-source-selection.v1",
        "root": str(stage), "files": [{"path": name, **pin} for name, pin in expected.items()],
        "functional_source_paths": list(expected),
        "expected_project_modules": ENTRY_MODULES, "test_methods": ENTRY_METHODS,
        "stdlib_files": stdlib_files,
        "scope": "Fresh repository source-only invocation; it does not inherit a prior execution result.",
        "auditor_parent_git": ENTRY_PARENT_AUDITOR_GIT, "review_basis_commit": ENTRY_MAIN_COMMIT,
    }
    inputs = {"schema": "heptakernel.bitmap-bitremap-native-adapter-inputs.v1",
              "root": str(stage), "files": expected}
    selection_path, inputs_path = output / "selection.json", output / "inputs.json"
    selection_identity = write_json(selection_path, selection)
    inputs_identity = write_json(inputs_path, inputs)
    previous_tmpdir = os.environ.get("TMPDIR")
    write_json(output / "entry.json", {
        "schema": "heptakernel.repository-bitremap-adapter-source-entry.v1",
        "state": "PREPARED_NOT_YET_RUN", "argv": sys.argv, "cwd": str(Path.cwd()),
        "checkout": str(root), "isolated_source": str(stage), "output": str(run),
        "launcher": driver_identity, "auditor_parent_git": ENTRY_PARENT_AUDITOR_GIT,
        "source_inputs_before": original_before, "source_inputs_after_copy": original_after_copy,
        "source_inputs": 76, "selection": selection_identity, "inputs": inputs_identity,
        "old_TMPDIR": previous_tmpdir, "new_TMPDIR": str(run / "temporary"),
        "result_authority": "run/report.json and complete run/stdout.txt, run/stderr.txt",
        "scope": "Source-only adapter controls; no SOURCE20, compiler, native or guest execution.",
    })
    os.environ["TMPDIR"] = str(run / "temporary")
    sys.argv = [str(Path(__file__).resolve()), "--selection", str(selection_path),
                "--selection-sha256", selection_identity["sha256"],
                "--driver-sha256", driver_identity["sha256"],
                "--inputs", str(inputs_path), "--inputs-sha256", inputs_identity["sha256"],
                "--output", str(run)]
    return main()


if __name__ == "__main__":
    raise SystemExit(repository_entry())

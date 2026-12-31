#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent first legacy-dirent native operation; fixed inputs and honest receipts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import traceback
ROOT = Path("/tmp/heptakernel-0095-legacy-dirent-desktop-native-r1")
WORK = ROOT / "worktree"
QUALIFIED = Path("/tmp/heptakernel-0095-poll0-desktop-tools-restored-r1/qualified-tools")
GENERIC_COPY = Path("/tmp/heptakernel-0095-poll0-desktop-native-r2/worktree")
COMPONENT_COPY = Path("/tmp/heptakernel-0095-dirent-legacy-source-r1/worktree")
PYTHON = Path("/usr/bin/python3.12")
DRIVER = "tests/test_linux_dirent_batch_v1_native.py"
CONTRACT = "tests/test_linux_dirent_batch_v1_native_contract.py"
MANIFEST_SCHEMA = "heptakernel.legacy-dirent-native-first-inputs.v1"
SOURCE_COUNT = 74
SOURCE_BYTES = 1167297
SIGNALS = (signal.SIGINT, signal.SIGTERM)
IDENTITY_KEYS = ("bytes", "sha256", "git_blob", "mode")
SEEN_SIGNALS = []
SOURCE_FINGERPRINT = "0f281df76a0b7800400976b27801de242fdfe3bf8e0c7eaab661da79d03b9306"
QUALIFIED_FINGERPRINT = "96c1ada3eb762f0c8f0b16c1cdfffa01db0ea4af1b60cd837665b7b2c0de9c5e"
EXTERNAL = [{"role":"python","path":"/usr/bin/python3.12","bytes":8014048,"sha256":"665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a","mode":493},{"role":"ld","path":"/usr/bin/x86_64-linux-gnu-ld.bfd","bytes":1359128,"sha256":"41e1b3cc98a1248d89ed85d25eb2b89cc198e6b84827d4ca0d11c08c57a90426","mode":493},{"role":"nm","path":"/usr/bin/x86_64-linux-gnu-nm","bytes":44544,"sha256":"ea5fc06fbd570afad1aed34eabd3b0013c2e17d63886037e5b164bb1e60105dc","mode":493},{"role":"objdump","path":"/usr/bin/x86_64-linux-gnu-objdump","bytes":390848,"sha256":"667a7e87b556cd4e1cff3a1cc96f5ded6c5ca83206bbf6c96132d5d49bf48223","mode":493}]
COMPONENT_PATHS = ["compatibility/native-linux-dirent-batch-v1-abi.json","compatibility/native-linux-dirent-batch-v1-linux-source-lock.json","compatibility/native-linux-dirent64-batch-abi.json","compatibility/native-linux-dirent64-batch-linux-source-lock.json","docs/native-linux-dirent-batch-v1.md","src/linux_dirent64_batch.hepta","src/linux_dirent_batch_v1.hepta","tests/linux_dirent_batch_v1_cases.py","tests/linux_reference/dirent64_locked/arch/x86/entry/syscalls/syscall_64.tbl","tests/linux_reference/dirent64_locked/fs/readdir.c","tests/linux_reference/dirent64_locked/include/linux/dirent.h","tests/linux_reference/dirent64_locked/include/linux/fs.h","tests/linux_reference/dirent64_locked/include/linux/fs_dirent.h","tests/linux_reference/dirent64_locked/include/uapi/linux/limits.h","tests/linux_reference/dirent64_locked/include/uapi/linux/stat.h","tests/linux_reference/dirent_batch_v1_locked/arch/x86/include/uapi/asm/bitsperlong.h","tests/linux_reference/dirent_batch_v1_locked/include/uapi/asm-generic/bitsperlong.h","tests/test_linux_dirent_batch_v1_source.py","tools/author_linux_dirent_batch_v1.py"]
CONTRACT_METHODS = ["test_01_complete_source_pins","test_02_logical_and_physical_signatures","test_03_six_words_preserve_high_addresses_and_view_offsets","test_04_argument_metadata_refuses_raw_bad_roles_and_overflow","test_05_return_is_a_complete_exact_u64","test_06_function_declaration_never_narrows_words","test_07_only_one_captured_capacity_word_can_be_assigned","test_08_capacity_assignment_rejects_other_roles_offsets_and_lengths","test_09_three_wrong_outcomes_have_manual_complete_owners","test_10_mutations_are_three_exact_reversible_function_windows","test_11_wrong_expectations_refuse_modified_or_protected_witnesses","test_12_protected_captures_are_exact_ends_and_separate_denials","test_13_declared_plan_contains_48_plus_5_plus_3_and_four","test_14_outcomes_check_hand_vectors_against_a_literal_model_double","test_15_actual_before_owners_are_never_replaced_by_expected_ones","test_16_complete_ordinary_memory_has_three_independent_high_owners","test_17_whole_owner_prefix_body_suffix_and_snapshot_are_checked","test_18_owner_aliasing_and_out_of_owner_views_are_refused","test_19_memory_metadata_uses_exact_types_and_fixed_flags","test_20_protected_memory_requires_guard_geometry_and_readonly_snapshot","test_21_protected_guard_pages_must_not_overlap_other_owners","test_22_permission_events_bind_real_role_order_span_mask_and_return","test_23_logical_no_read_metadata_never_drives_native_denial","test_24_saved_row_binds_complete_bytes_six_words_and_text","test_25_saved_row_rejects_typed_scope_argv_binding_and_owner_damage","test_26_owner_only_and_wide_wrong_records_remain_distinguishable","test_27_protected_saved_refusal_requires_all_six_permission_events","test_28_five_retained_steps_carry_manual_actual_snapshots","test_29_retained_actual_owner_reset_and_extra_assignments_are_rejected","test_30_locally_consistent_relocation_fails_retained_identity","test_31_first_ordinary_saved_control_has_nonempty_complete_owners","test_32_first_protected_saved_control_tags_have_the_needed_bytes","test_33_control_source_entry_points_do_not_load_or_execute"]

def need(value, message):
    if value is not True:
        raise ValueError(message)

def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "Duplicate JSON key")
            result[key] = value
        return result
    def reject(value):
        raise ValueError("Noninteger JSON number: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_float=reject, parse_constant=reject)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()

def digest(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest())

def valid_sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None

def relative(name):
    need(type(name) is str and bool(name), "Relative name required")
    path = Path(name)
    need(not path.is_absolute() and str(path) == name and
         all(part not in ("", ".", "..") and not part.startswith(".hepta-") for part in path.parts),
         "Noncanonical/private relative path")
    return path

def parents(path):
    path = Path(path)
    need(path.is_absolute() and path == path.resolve(strict=False), "Canonical absolute path required")
    need(not any(part.startswith(".hepta-") for part in path.parts), "Ordinary path required")
    for parent in reversed(path.parents):
        need(stat.S_ISDIR(parent.lstat().st_mode), "Real directory parent required")
    return path

def stat_key(row):
    return (row.st_dev, row.st_ino, row.st_mode, row.st_nlink, row.st_size,
            row.st_mtime_ns, row.st_ctime_ns)

def read(path, expected=None):
    path = parents(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "Single ordinary file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        need(stat_key(os.fstat(fd)) == stat_key(before), "File changed before open")
        pieces = []
        while True:
            block = os.read(fd, 1048576)
            if not block:
                break
            pieces.append(block)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    need(stat_key(before) == stat_key(after) == stat_key(path.lstat()), "File changed during read")
    raw = b"".join(pieces)
    need(len(raw) == before.st_size, "Short read")
    row = dict(digest(raw), path=str(path), mode=stat.S_IMODE(before.st_mode),
               stat=dict(device=str(before.st_dev), inode=str(before.st_ino),
                         mtime_ns=str(before.st_mtime_ns), ctime_ns=str(before.st_ctime_ns)))
    if expected is not None:
        for key in IDENTITY_KEYS:
            if key in expected:
                need(type(row[key]) is type(expected[key]) and row[key] == expected[key],
                     "Pinned identity differs: " + str(path) + ":" + key)
    return raw, row

def require_fresh(path):
    parents(path)
    need(not os.path.lexists(path), "Output must be absent: " + str(path))

def write_new(path, data, mode, within):
    path = Path(path)
    need(path.is_relative_to(within), "Write outside fresh owned output")
    path.parent.mkdir(parents=True, exist_ok=True)
    parents(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data); stream.flush(); os.fsync(stream.fileno())
    finally:
        os.close(fd)
    observed, row = read(path)
    need(observed == data and row["mode"] == mode, "New-file readback differs")
    return row

def save(path, report):
    path = Path(path)
    parents(path)
    temporary = path.with_name(path.name + ".next")
    raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    write_new(temporary, raw, 0o600, path.parent)
    os.replace(temporary, path)

def source_row(row, absolute=False):
    need(type(row) is dict and set(row) == {"path","bytes","sha256","git_blob","mode"}, "Exact file row required")
    need(type(row["bytes"]) is int and row["bytes"] >= 0 and type(row["mode"]) is int,
         "Exact integer bytes/mode required")
    need(valid_sha(row["sha256"]) and type(row["git_blob"]) is str and
         re.fullmatch(r"[0-9a-f]{40}", row["git_blob"]) is not None, "Digest syntax")
    if absolute:
        path = Path(row["path"])
        need(path.is_absolute() and path.is_relative_to(QUALIFIED), "Qualified file escaped root")
        name = str(path.relative_to(QUALIFIED)); relative(name)
    else:
        name = row["path"]; relative(name)
        need(row["mode"] == 0o644, "Source mode differs")
    return {key: (name if key == "path" else row[key]) for key in sorted(row)}

def check_manifest(raw):
    manifest = strict(raw)
    need(type(manifest) is dict and set(manifest) == {
        "schema","root","worktree","qualified_root","source_files","qualified_files","external_tools"},
        "Exact manifest keys required")
    need(manifest["schema"] == MANIFEST_SCHEMA and manifest["root"] == str(ROOT) and
         manifest["worktree"] == str(WORK) and manifest["qualified_root"] == str(QUALIFIED), "Manifest roots/schema differ")
    need(type(manifest["source_files"]) is list and type(manifest["qualified_files"]) is list,
         "File inventories must be arrays")
    sources = [source_row(row) for row in manifest["source_files"]]
    tools = [source_row(row, True) for row in manifest["qualified_files"]]
    need(len(sources) == SOURCE_COUNT and sum(row["bytes"] for row in sources) == SOURCE_BYTES, "Source inventory differs")
    need([row["path"] for row in sources] == sorted({row["path"] for row in sources}), "Source order/uniqueness")
    need(len(tools) == 43 and sum(row["bytes"] for row in tools) == 10241934 and
         [row["path"] for row in tools] == sorted({row["path"] for row in tools}), "Qualified inventory differs")
    need(hashlib.sha256(canonical(sources)).hexdigest() == SOURCE_FINGERPRINT, "Source fingerprint differs")
    need(hashlib.sha256(canonical(tools)).hexdigest() == QUALIFIED_FINGERPRINT, "Qualified fingerprint differs")
    need(canonical(manifest["external_tools"]) == canonical(EXTERNAL), "Actual desktop external pins differ")
    return manifest

def freeze(manifest):
    result = []
    for row in manifest["source_files"]:
        _, actual = read(WORK / row["path"], row); result.append(actual)
    for row in manifest["qualified_files"] + manifest["external_tools"]:
        _, actual = read(row["path"], row); result.append(actual)
    return result

def aliases(manifest):
    import shutil
    observed = {}
    for role in ("ld", "nm", "objdump"):
        value = shutil.which(role, path="/usr/bin:/bin")
        wanted = next(row for row in EXTERNAL if row["role"] == role)
        need(type(value) is str and str(Path(value).resolve(strict=True)) == wanted["path"], "PATH alias differs: " + role)
        observed[role] = dict(invocation_path=value, resolved_path=wanted["path"])
    return observed

def start_signals():
    old = {number: signal.getsignal(number) for number in SIGNALS}
    def record(number, frame):
        SEEN_SIGNALS.append(dict(number=number, monotonic_ns=str(time.monotonic_ns())))
    for number in SIGNALS:
        signal.signal(number, record)
    return old

def boundary():
    if SEEN_SIGNALS:
        raise InterruptedError("Operator signal observed")

def finish(report, report_path, old):
    report["signals"] = list(SEEN_SIGNALS)
    report.setdefault("finalization_errors", [])
    try:
        signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
        report["terminal_signal_mask_blocked"] = True
    except BaseException as error:
        report["finalization_errors"].append(dict(phase="block_signals", error=repr(error)))
    try:
        pending = set(signal.sigpending()) & set(SIGNALS)
    except BaseException as error:
        pending = set(); report["finalization_errors"].append(dict(phase="read_pending", error=repr(error)))
    for number, handler in old.items():
        try:
            signal.signal(number, handler)
        except BaseException as error:
            report["finalization_errors"].append(dict(phase="restore_handler", error=repr(error)))
    try:
        pending |= set(signal.sigpending()) & set(SIGNALS)
        report["terminal_signal_cutoff_monotonic_ns"] = str(time.monotonic_ns())
    except BaseException as error:
        report["finalization_errors"].append(dict(phase="final_pending", error=repr(error)))
    report["pending_signals_at_cutoff"] = sorted(pending)
    report["signals"] = list(SEEN_SIGNALS)
    if report["signals"] or pending or report["finalization_errors"]:
        report["status"] = "FAIL"
    if report_path is not None:
        try:
            save(report_path, report)
        except BaseException as error:
            report["status"] = "FAIL"
            report["finalization_errors"].append(dict(phase="save_terminal", error=repr(error)))
    if report_path is None:
        try:
            # Preserve the complete sealed receipt when no output root was created.
            print(json.dumps(report,sort_keys=True,indent=2,allow_nan=False),file=sys.stderr,flush=True)
        except BaseException as error:
            report["status"] = "FAIL"
            report["finalization_errors"].append(dict(phase="emit_no_path_terminal", error=repr(error)))
    # Keep SIGINT/SIGTERM blocked through one-shot process exit.
    print(json.dumps(dict(status=report["status"], report=str(report_path) if report_path else None,
          primary_error=report.get("primary_error"), finalization_errors=report["finalization_errors"],
          pending_signals_at_cutoff=report["pending_signals_at_cutoff"]), sort_keys=True), flush=True)
    return 0 if report["status"] == "PASS" and not report["finalization_errors"] else 1

def interpreter_and_self(expected_self_sha):
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode is True,
         "Use original isolated -I -S -B interpreter")
    need(str(Path(sys.executable).resolve(strict=True)) == str(PYTHON), "Interpreter path differs")
    need(sys.orig_argv == [str(PYTHON), "-I", "-S", "-B", str(Path(__file__).resolve()), *sys.argv[1:]],
         "Canonical interpreter argv required")
    need(valid_sha(expected_self_sha), "Self SHA256 required")
    _, own = read(Path(__file__).resolve(), {"sha256": expected_self_sha})
    _, python = read(PYTHON, EXTERNAL[0])
    return own, python

PHASES = ("preflight", "contracts", "plan", "build", "run", "replay")
LIGHT = ("preflight", "contracts", "plan")
BUDGETS = dict(preflight=600, contracts=600, plan=600, build=5400, run=3600, replay=1800)
TARGETS = dict(build=ROOT/"hia-build-r1", run=ROOT/"native-r1", replay=ROOT/"saved-replay-r1")
SELF = ROOT / "phase-outer.py"

def imported(name, path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    need(spec is not None and spec.loader is not None, "Module loader absent")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

class LightAudit:
    def __init__(self, manifest, directory):
        self.active = True
        self.events = []
        self.none_loads = 0
        self.cache_probe_refusals = 0
        self.allowed = {str(WORK/row["path"]):row for row in manifest["source_files"] if row["path"].endswith(".py")}
        self.all_files = {str(WORK/row["path"]) for row in manifest["source_files"]}
        import importlib.util
        need(sys.pycache_prefix is None, "No alternate project bytecode cache root")
        self.cache_probes = {importlib.util.cache_from_source(path):path for path in self.allowed}
        self.stdlib = Path(os.__file__).resolve().parent
        self.path = directory/"execution-audit.jsonl"
        self.stream = self.path.open("x", encoding="utf-8")
        sys.addaudithook(self.hook)

    def record(self, kind, rejected, **fields):
        row = dict(index=len(self.events), event=kind, rejected=rejected,
                   monotonic_ns=str(time.monotonic_ns()), **fields)
        self.events.append(row)
        self.stream.write(json.dumps(row, sort_keys=True, allow_nan=False)+"\n"); self.stream.flush()

    def standard_origin(self):
        frame = sys._getframe(2)
        while frame is not None:
            filename = frame.f_code.co_filename
            if filename not in (str(SELF), "<string>", "<unknown>") and not filename.startswith("<frozen "):
                return Path(filename).is_absolute() and Path(filename).is_relative_to(self.stdlib)
            frame = frame.f_back
        return False

    def hook(self, event, args):
        if not self.active:
            return
        if event in ("subprocess.Popen","os.system","os.posix_spawn","os.fork","os.forkpty",
                     "os.exec","ctypes.call_function","mmap.__new__"):
            self.record(event, True); raise RuntimeError("Light phase execution denied: "+event)
        if event == "ctypes.dlopen":
            frame = sys._getframe(1); startup = False
            while frame is not None:
                if (frame.f_code.co_name == "<module>" and
                    Path(frame.f_code.co_filename) == self.stdlib/"ctypes/__init__.py"):
                    startup = True
                frame = frame.f_back
            allowed = args[0] is None and startup and self.none_loads == 0
            self.record(event, not allowed, process_image=args[0] is None, startup=startup)
            if not allowed:
                raise RuntimeError("Only initial ctypes process-image handle is allowed")
            self.none_loads += 1

        if event == "exec":
            filename = args[0].co_filename
            if filename in self.allowed:
                read(Path(filename), self.allowed[filename])
                self.record(event, False, source=filename)
            elif filename.startswith("<frozen "):
                return
            elif filename.startswith("<"):
                allowed = self.standard_origin()
                self.record(event, not allowed, source=filename, scope="stdlib-generated-code")
                if not allowed:
                    raise RuntimeError("Unbound dynamic execution")
            elif not (Path(filename).is_absolute() and Path(filename).is_relative_to(self.stdlib)):
                self.record(event, True, source=filename)
                raise RuntimeError("Unfrozen project/module execution")
        if event == "open" and isinstance(args[0], (str, bytes)):
            name = os.path.abspath(os.fsdecode(args[0]))
            if name.startswith(str(WORK)+"/"):
                allowed = name in self.all_files
                mode = args[1]; flags = args[2]
                writing = ((isinstance(mode,str) and any(c in mode for c in "wax+")) or
                           (type(flags) is int and bool(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC))))
                if name in self.cache_probes and not writing:
                    self.cache_probe_refusals += 1
                    self.record("project-bytecode-cache-probe", False, path=name,
                                source=self.cache_probes[name], expected_refusal=True,
                                action="FileNotFoundError_before_open")
                    # SourceLoader catches OSError and reads the frozen .py next.
                    # Never open or read cached .pyc bytes, even when present.
                    raise FileNotFoundError(2, "Frozen project bytecode cache is deliberately unavailable", name)
                if not allowed or writing:
                    self.record(event, True, path=name)
                    raise RuntimeError("Project file read/write outside freeze")

    def close(self, completed):
        self.active = False
        self.stream.flush(); os.fsync(self.stream.fileno()); self.stream.close()
        return dict(scope_completed=completed, active=False, event_count=len(self.events),
                    rejected_attempts=sum(row["rejected"] for row in self.events),
                    startup_process_image_loads=self.none_loads, journal=read(self.path)[1],
                    project_cache_probe_refusals=self.cache_probe_refusals, project_bytecode_reads=0,
                    rejected_attempt_scope="Unexpected audit failures; expected source-cache misses counted separately",
                    new_compilers=0, new_decoders=0, new_subject_calls=0, new_subject_library_loads=0)

def flatten(suite):
    import unittest
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item

def contract_runner(report):
    import unittest
    class Result(unittest.TextTestResult):
        def emit(self, kind, test, **fields):
            report.setdefault("test_events", []).append(dict(
                index=len(report.get("test_events", [])), event=kind, test=test.id(),
                monotonic_ns=str(time.monotonic_ns()), **fields))
        def startTest(self,test):
            super().startTest(test); report["tests_run"]=self.testsRun; self.emit("start",test)
        def stopTest(self,test):
            self.emit("stop",test); report["tests_completed"]=report.get("tests_completed",0)+1; super().stopTest(test)
        def addSuccess(self,test):
            self.emit("success",test); super().addSuccess(test)
        def addFailure(self,test,err):
            self.emit("failure",test,detail=self._exc_info_to_string(err,test)); super().addFailure(test,err)
        def addError(self,test,err):
            self.emit("error",test,detail=self._exc_info_to_string(err,test)); super().addError(test,err)
        def addSkip(self,test,reason):
            self.emit("skip",test,reason=reason); super().addSkip(test,reason)
        def addSubTest(self,test,subtest,err):
            self.emit("subtest",test,subtest=str(subtest),
                      error=self._exc_info_to_string(err,test) if err else None)
            super().addSubTest(test,subtest,err)
    return unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=Result, failfast=False)

def worker(phase, manifest, manifest_id, self_id):
    need(phase in LIGHT, "Only light phase worker permitted")
    directory = ROOT/"operations"/(phase+"-r1")/"worker"
    require_fresh(directory)
    before = freeze(manifest)
    directory.mkdir(mode=0o700)
    report = dict(schema="heptakernel.legacy-dirent-native.light-phase.v1", status="RUNNING",
                  phase=phase, manifest=manifest_id, controller=self_id, before=before,
                  operation={"preflight":"driver metadata APIs","contracts":"exact unittest suite","plan":"driver.planned()"}[phase],
                  primary_error=None, finalization_errors=[], tests_run=0, tests_completed=0, tests_declared=33,
                  actual_model_calls=None, model_count_status="NOT_COUNTED",
                  compiler_processes=0, decoder_processes=0, subject_calls=0, guest_boots=0)
    guard = None; result = None; old = start_signals(); began=time.monotonic_ns()
    save(directory/"report.json",report)
    try:
        guard = LightAudit(manifest,directory)
        sys.path[:0] = [str(WORK/"tests"), str(WORK/"tools")]
        boundary()
        if phase == "contracts":
            import unittest
            module = imported("legacy_dirent_operator_contract",WORK/CONTRACT)
            suite = unittest.defaultTestLoader.loadTestsFromModule(module)
            names = [test.id().rsplit(".",1)[-1] for test in flatten(suite)]
            need(names == CONTRACT_METHODS, "Exact33 test method roster differs")
            report["method_names"] = names
            result = contract_runner(report).run(suite)
            report["tests_run"] = result.testsRun
            report["failures"] = len(result.failures); report["errors"] = len(result.errors)
            report["skipped"] = len(result.skipped)
            need(result.wasSuccessful() and result.testsRun == 33 and not result.skipped,
                 "Synthetic contracts did not complete successfully")
        else:
            module = imported("legacy_dirent_operator_subject",WORK/DRIVER)
            if phase == "preflight":
                actual = module.inputs()
                wanted = {row["path"]:row for row in manifest["source_files"]}
                need(set(actual) == set(wanted), "Dynamic source closure differs")
                for name,row in wanted.items():
                    need(all(type(actual[name][key]) is type(row[key]) and actual[name][key] == row[key]
                             for key in ("bytes","sha256","mode")), "Dynamic source identity differs: "+name)
                report["source_inputs"] = actual
                report["source_count"] = len(actual)
                report["source_bytes"] = sum(row["bytes"] for row in actual.values())
                report["source_check"] = module.check_source()
                report["public_abi"] = module.public_abi()
                report["compiler_metadata"] = module.native.disjoint.validate_compiler(QUALIFIED/"disjoint")
            else:
                planned = module.planned()
                need(type(planned) is dict and planned["status"] == "PLAN_ONLY", "Plan status differs")
                expected = dict(ordinary_rows=56, protected_rows=4, hia_calls=60, original_c_calls=0,
                                hia_modules=4,compiler_processes=12,native_prelink_calls=4,
                                saved_decoder_processes=12,ffi_events=120,subject_library_loads=5,
                                retained_groups=1,retained_transitions=4,caller_assignment_segments=1,
                                caller_assignment_bytes=8,new_target_calls=0,new_compilers=0,guest_executions=0)
                for key,value in expected.items():
                    need(type(planned[key]) is int and planned[key] == value, "Plan field differs: "+key)
                report["plan"] = planned
                print(json.dumps(planned,sort_keys=True),flush=True)
        boundary()
        report["after"] = freeze(manifest)
        need(report["after"] == before, "Input identities changed")
        need(not any(row["rejected"] for row in guard.events), "Light audit rejected an operation")
        report["status"] = "PASS"
    except BaseException as error:
        report["status"] = "FAIL"
        report["primary_error"] = dict(type=type(error).__name__,message=str(error))
        report["traceback"] = traceback.format_exc()
        print(report["traceback"],file=sys.stderr,flush=True)
    finally:
        if result is not None:
            report["tests_run"] = result.testsRun
        if guard is not None:
            try:
                report["execution_audit"] = guard.close(report["status"] == "PASS")
            except BaseException as error:
                report["status"]="FAIL";report["finalization_errors"].append(dict(phase="close_audit",error=repr(error)))
        try:
            report["after"] = freeze(manifest)
            need(report["after"] == before, "Input identities changed during finalization")
        except BaseException as error:
            report["status"]="FAIL";report["finalization_errors"].append(dict(phase="final_input_check",error=repr(error)))
        report["elapsed_monotonic_ns"] = str(time.monotonic_ns()-began)
    return finish(report,directory/"report.json",old)

def predecessor(phase, manifest_id, self_id):
    paths = [ROOT/"materialization-report.json"]
    index = PHASES.index(phase)
    paths += [ROOT/"operations"/(name+"-r1")/"report.json" for name in PHASES[:index]]
    result = []
    for path in paths:
        raw,row = read(path)
        value = strict(raw)
        need(value["status"] == "PASS", "Prior phase/materialization is not PASS: "+str(path))
        if path.name == "materialization-report.json":
            need(value["schema"] == "heptakernel.legacy-dirent-native.materialization.v1" and
                 value["root"] == str(ROOT) and value["source_count"] == SOURCE_COUNT and
                 value["source_bytes"] == SOURCE_BYTES, "Materialization scope differs")
            need(value["phase_outer"]["sha256"] == self_id["sha256"] and
                 value["manifest"]["sha256"] == manifest_id["sha256"], "Materialized controller/manifest differs")
        else:
            name = path.parent.name[:-3]
            need(value["schema"] == "heptakernel.legacy-dirent-native.phase-outer.v1" and
                 value["phase"] == name and value["controller_before"]["sha256"] == self_id["sha256"] and
                 value["manifest_before"]["sha256"] == manifest_id["sha256"] and
                 type(value["process"]["exit"]) is int and value["process"]["exit"] == 0 and value["process"]["terminal_observed"] is True and
                 value["process"]["process_group_stopped"] is True, "Prior phase binding differs")
            read(value["result"]["path"], value["result"])
        result.append(row)
    return result

def canonical_command(phase, manifest_id, self_id):
    if phase in LIGHT:
        return [str(PYTHON),"-I","-S","-B",str(SELF),"--worker",phase,
                "--manifest-sha256",manifest_id["sha256"],"--self-sha256",self_id["sha256"]]
    command = [str(PYTHON),"-I","-S","-B",str(WORK/DRIVER)]
    if phase == "build":
        command += ["--build","--core-compiler",str(QUALIFIED/"core/native-compiler-rebuilt-2"),
                    "--disjoint-compiler-dir",str(QUALIFIED/"disjoint")]
    elif phase == "run":
        command += ["--run",str(TARGETS["build"]/"report.json")]
    else:
        command += ["--replay",str(TARGETS["run"]/"report.json")]
    return command+["--output",str(TARGETS[phase])]

def stop_owned(process, receipt):
    if process is None:
        receipt["cleanup_events"].append(dict(action="no_process",attempted=False))
        return True
    try:
        terminal = os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None
    except BaseException as error:
        receipt["cleanup_errors"].append(dict(action="establish_unreaped_leader",error=repr(error)))
        return False
    if not terminal:
        try:
            os.killpg(process.pid,signal.SIGTERM)
            receipt["cleanup_events"].append(dict(action="SIGTERM",sent=True))
        except ProcessLookupError:
            receipt["cleanup_events"].append(dict(action="SIGTERM",sent=False,reason="group_absent"))
        except BaseException as error:
            receipt["cleanup_errors"].append(dict(action="SIGTERM",error=repr(error)))
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            try:
                if os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None:
                    break
            except BaseException as error:
                receipt["cleanup_errors"].append(dict(action="retain_leader_identity",error=repr(error)))
                return False
            time.sleep(0.02)
    # No wait/poll has reaped the leader, so SIGKILL uses our original PGID.
    try:
        os.killpg(process.pid,signal.SIGKILL)
        receipt["cleanup_events"].append(dict(action="SIGKILL",sent=True))
    except ProcessLookupError:
        receipt["cleanup_events"].append(dict(action="SIGKILL",sent=False,reason="group_absent"))
    except BaseException as error:
        receipt["cleanup_errors"].append(dict(action="SIGKILL",error=repr(error)))
    try:
        process.wait(timeout=30)
        receipt["cleanup_events"].append(dict(action="wait",exit=process.returncode))
    except BaseException as error:
        receipt["cleanup_errors"].append(dict(action="wait",error=repr(error)))
    return type(process.returncode) is int and not receipt["cleanup_errors"]

def result_metadata(phase, capture):
    path = capture/"worker/report.json" if phase in LIGHT else TARGETS[phase]/"report.json"
    raw,row = read(path)
    result = strict(raw)
    status = "COMPILED" if phase == "build" else "PASS"
    need(result["status"] == status, "Original phase report is not terminal success")
    if phase in LIGHT:
        need(result["schema"] == "heptakernel.legacy-dirent-native.light-phase.v1" and result["phase"] == phase,
             "Light report scope differs")
        audit = result["execution_audit"]
        need(audit["scope_completed"] is True and audit["active"] is False and
             type(audit["rejected_attempts"]) is int and audit["rejected_attempts"] == 0, "Light audit incomplete")
        need(type(audit["project_cache_probe_refusals"]) is int and audit["project_cache_probe_refusals"] >= 0 and
             type(audit["project_bytecode_reads"]) is int and audit["project_bytecode_reads"] == 0 and
             audit["rejected_attempt_scope"] == "Unexpected audit failures; expected source-cache misses counted separately",
             "Project bytecode cache boundary differs")
        expected = dict(compiler_processes=0,decoder_processes=0,subject_calls=0,guest_boots=0)
        if phase == "preflight":
            expected.update(source_count=SOURCE_COUNT,source_bytes=SOURCE_BYTES,tests_run=0)
        elif phase == "contracts":
            expected.update(tests_run=33,tests_completed=33,failures=0,errors=0,skipped=0)
        else:
            expected.update(tests_run=0)
        for key,value in expected.items():
            need(type(result[key]) is int and result[key] == value, "Light report counter differs: "+key)
    else:
        schema = "heptakernel.linux-dirent-batch-v1-native.v1"
        need(result["schema"] == schema + (".build" if phase=="build" else ".replay" if phase=="replay" else ""),
             "Native report schema differs")
        if phase == "build":
            expected = dict(hia_compiler_processes=12,attempted_compiler_processes=12,
                            native_prelink_calls=4,subject_calls=0,guest_executions=0)
            need(len(result["builds"]) == 4 and result["compiler_attempts"]["scope_completed"] is True,
                 "Original build did not close four modules")
        elif phase == "run":
            expected = dict(hia_calls=60,hia_attempts=60,hia_returns=60,original_c_calls=0,
                            protected_hia_calls=4,subject_library_loads=5,new_hia_compilers=0,
                            new_native_gate_calls=0,guest_executions=0)
            need(result["actual_counts_status"] == "COMPLETE" and
                 result["default_runtime_adopted"] is False, "Original acquisition scope incomplete")
        else:
            expected = dict(replayed_hia_calls=60,replayed_original_c_calls=0,new_subject_calls=0,
                            new_original_c_calls=0,new_compilers=0,new_library_loads=0,new_guests=0)
            audit=result["execution_audit"]
            need(audit["scope_completed"] is True and audit["active"] is False and
                 type(audit["static_decoder_subprocess_attempts"]) is int and
                 audit["static_decoder_subprocess_attempts"] == 12 and
                 type(audit["rejected_attempts"]) is int and audit["rejected_attempts"] == 0,
                 "Original saved replay did not close exactly12 permitted decoders")
        for key,value in expected.items():
            need(type(result[key]) is int and result[key] == value, "Original counter differs: "+key)
        need(result["full_linux_acceptance"] == "HOLD", "Integration claim changed")
    return row,dict(status=result["status"],phase=phase,counters={key:result[key] for key in expected})

def phase_main(phase, manifest, manifest_id, self_id):
    import subprocess
    capture = ROOT/"operations"/(phase+"-r1")
    (ROOT/"operations").mkdir(mode=0o700,exist_ok=True)
    require_fresh(capture)
    if phase in TARGETS:
        require_fresh(TARGETS[phase])
    before = freeze(manifest)
    prior = predecessor(phase,manifest_id,self_id)
    command = canonical_command(phase,manifest_id,self_id)
    capture.mkdir(mode=0o700)
    temporary=capture/"tmp";temporary.mkdir(mode=0o700)
    environment=dict(PATH="/usr/bin:/bin",LANG="C",LC_ALL="C",TMPDIR=str(temporary))
    process_receipt=dict(argv=command,cwd=str(WORK),environment=environment,
        timeout_seconds=BUDGETS[phase],start_new_session=True,stdin="DEVNULL",
        popen_attempted=False,started=False,parent_pid=os.getpid(),pid=None,exit=None,terminal_observed=False,
        execution_effects="NOT_STARTED",process_group_stopped=False,cleanup_events=[],cleanup_errors=[])
    report=dict(schema="heptakernel.legacy-dirent-native.phase-outer.v1",status="RUNNING",
        phase=phase,root=str(ROOT),controller_before=self_id,manifest_before=manifest_id,
        before=before,prior_reports=prior,path_aliases=aliases(manifest),process=process_receipt,
        primary_error=None,finalization_errors=[],result=None,
        nested_process_scope="Direct phase child only; nested native/decoder counts remain in original reports. No extra verifier is invoked.")
    process=None; old=start_signals(); began=time.monotonic_ns()
    save(capture/"report.json",report)
    try:
        with (capture/"stdout").open("xb") as stdout,(capture/"stderr").open("xb") as stderr:
            os.fchmod(stdout.fileno(),0o600);os.fchmod(stderr.fileno(),0o600)
            boundary()
            process_receipt["popen_attempted"]=True
            process_receipt["execution_effects"]="UNKNOWN"
            process=subprocess.Popen(command,cwd=WORK,env=environment,stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,start_new_session=True)
            process_receipt.update(started=True,pid=process.pid,execution_effects="STARTED")
            save(capture/"report.json",report)
            deadline=time.monotonic()+BUDGETS[phase]
            while True:
                boundary()
                if os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None:
                    process_receipt["terminal_observed"]=True;break
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(command,BUDGETS[phase])
                time.sleep(0.02)
    except BaseException as error:
        report["primary_error"]=dict(type=type(error).__name__,message=str(error))
        report["traceback"]=traceback.format_exc()
    finally:
        try:
            process_receipt["process_group_stopped"]=stop_owned(process,process_receipt)
        except BaseException as error:
            process_receipt["cleanup_errors"].append(dict(error=repr(error)))
        if process is not None:
            process_receipt["exit"]=process.returncode
            process_receipt["terminal_observed"]=type(process.returncode) is int
        process_receipt["elapsed_monotonic_ns"]=str(time.monotonic_ns()-began)

    for channel in ("stdout","stderr"):
        try:
            process_receipt[channel]=read(capture/channel)[1]
        except BaseException as error:
            report["finalization_errors"].append(dict(phase="capture_"+channel,error=repr(error)))
    try:
        need(not report["finalization_errors"], "A raw process stream could not be retained")
        report["after"]=freeze(manifest)
        need(report["after"] == before, "Sources/tools changed across phase")
        report["controller_after"]=read(SELF,self_id)[1]
        report["manifest_after"]=read(ROOT/"input-manifest.json",manifest_id)[1]
        need(report["controller_after"] == self_id and report["manifest_after"] == manifest_id,
             "Controller/manifest changed across phase")
        report["prior_reports_after"]=[read(row["path"],row)[1] for row in prior]
        need(report["prior_reports_after"] == prior, "Prior evidence changed")
        need(report["primary_error"] is None and not process_receipt["cleanup_errors"] and
             process_receipt["started"] is True and process_receipt["terminal_observed"] is True and
             process_receipt["process_group_stopped"] is True and
             type(process_receipt["exit"]) is int and process_receipt["exit"] == 0,
             "Phase child did not complete cleanly")
        report["result"],report["actual_result_summary"]=result_metadata(phase,capture)
        report["status"]="PASS"
    except BaseException as error:
        report["status"]="FAIL"
        if report["primary_error"] is None:
            report["primary_error"]=dict(type=type(error).__name__,message=str(error))
            report["traceback"]=traceback.format_exc()
        else:
            report["finalization_errors"].append(dict(phase="post_execution",error=repr(error)))
        target=capture/"worker/report.json" if phase in LIGHT else TARGETS[phase]/"report.json"
        if os.path.lexists(target):
            try:
                raw,row=read(target)
                original=strict(raw)
                report["partial_original_report"]=row
                report["partial_reported_counts"]={key:original[key] for key in (
                    "status","tests_run","tests_completed","hia_calls","hia_attempts","hia_returns",
                    "hia_compiler_processes","attempted_compiler_processes","native_prelink_calls",
                    "actual_counts_status") if key in original}
                report["partial_count_scope"]="Unverified original failure-prefix fields; null remains unknown"
            except BaseException as capture_error:
                report["finalization_errors"].append(dict(phase="partial_report",error=repr(capture_error)))
    if report.get("traceback"):
        print(report["traceback"],file=sys.stderr,flush=True)
    return finish(report,capture/"report.json",old)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--phase",choices=PHASES)
    modes.add_argument("--worker",choices=LIGHT)
    parser.add_argument("--manifest-sha256",required=True)
    parser.add_argument("--self-sha256",required=True)
    args=parser.parse_args()
    need(Path(__file__).resolve() == SELF, "Fixed external phase controller path required")
    self_id,python_id=interpreter_and_self(args.self_sha256)
    need(valid_sha(args.manifest_sha256), "Manifest SHA required")
    raw,manifest_id=read(ROOT/"input-manifest.json",{"sha256":args.manifest_sha256,"mode":0o644})
    manifest=check_manifest(raw)
    if args.worker:
        outer_raw,_=read(ROOT/"operations"/(args.worker+"-r1")/"report.json")
        outer=strict(outer_raw)
        need(outer["status"] == "RUNNING" and outer["phase"] == args.worker and
             outer["controller_before"]["sha256"] == self_id["sha256"] and
             outer["manifest_before"]["sha256"] == manifest_id["sha256"] and
             type(outer["process"]["parent_pid"]) is int and
             outer["process"]["parent_pid"] == os.getppid() and
             outer["process"]["argv"] == sys.orig_argv,
             "Light worker is not the recorded original phase child")
        return worker(args.worker,manifest,manifest_id,self_id)
    return phase_main(args.phase,manifest,manifest_id,self_id)

if __name__ == "__main__":
    raise SystemExit(main())

# SPDX-License-Identifier: GPL-2.0-only
"""Byte preservation for the first itimerspec64_valid native campaign.

Only standard-library file operations are permitted.  No candidate module,
compiler, target, decoder, saved verifier, source VM, or test is imported or run.
"""
import argparse
import decimal
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import sys
import tarfile
import time

BASE = "heptakernel.itimerspec64-valid-native-byte-capsule.v1"
SEAL_SCHEMA = "heptakernel.itimerspec64-valid-native-preservation-inputs.v1"
INPUT_SCHEMA = "heptakernel.itimerspec64-valid-native-first-preflight-inputs.v1"
PREFLIGHT_SCHEMA = "heptakernel.itimerspec64-valid-native-first-source-preflight.v1"
NATIVE_SCHEMA = "heptakernel.linux-itimerspec64-valid-native.v1"
PART_BYTES = 8388480
MAX_FILE = 256 * 1024 * 1024
MAX_TOTAL = 2 * 1024 * 1024 * 1024
MAX_FILES = 20000
MAX_JSON = 32 * 1024 * 1024
EXTERNAL_ROLES = {"python", "objdump", "c-compiler", "c-cc1", "c-as", "c-collect2", "c-ld"}
TERMINALS = {
    "hia_build": ("hia-build-r1/report.json", NATIVE_SCHEMA + ".build", "COMPILED"),
    "native_run": ("native-run-r1/report.json", NATIVE_SCHEMA, "PASS"),
    "original_c": ("native-run-r1/linux-reference/report.json",
                   "heptakernel.itimerspec64-valid-v1.native-original-C-reference.v1", "BUILT"),
    "ordinary": ("native-run-r1/ordinary/report.json", NATIVE_SCHEMA + ".part", "PASS"),
    "protected": ("native-run-r1/protected/observed/report.json", NATIVE_SCHEMA + ".part", "PASS"),
    "protected_process": ("native-run-r1/protected/process.json", None, "PASS"),
    "saved_replay": ("native-replay-r1/report.json", NATIVE_SCHEMA + ".replay", "PASS"),
}
IDENTITY_KEYS = ("bytes", "sha256", "git_blob", "mode")
ZERO_SCOPE = dict(new_compilers=0, new_target_calls=0, new_target_library_loads=0,
                  new_decoders=0, new_guests=0, new_tests=0, new_source_VM_calls=0,
                  candidate_imports=0, saved_verifier_calls=0, new_subprocesses=0)
CANCELLED = []
REJECTED_EVENTS = []

def require(condition, message):
    if not condition:
        raise ValueError(message)

def integer(value, label, lower=0, upper=MAX_TOTAL):
    require(type(value) is int and lower <= value <= upper, "Invalid integer: " + label)
    return value

def hexdigest(value, width, label):
    require(type(value) is str and len(value) == width and
            all(c in "0123456789abcdef" for c in value), "Invalid digest: " + label)
    return value

def exact(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return set(left) == set(right) and all(exact(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(exact(a, b) for a, b in zip(left, right))
    return left == right

def object_pairs(rows):
    result = {}
    for key, value in rows:
        require(key not in result, "Duplicate JSON key: " + key)
        result[key] = value
    return result

def strict_json(raw):
    require(type(raw) is bytes and len(raw) <= MAX_JSON, "JSON byte limit exceeded")
    def invalid(value):
        raise ValueError("Nonfinite JSON number: " + value)
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=object_pairs,
                      parse_float=decimal.Decimal, parse_constant=invalid)

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("utf-8")

def relative_name(value):
    require(type(value) is str and value and value.isascii() and
            "\\" not in value and "\x00" not in value and
            all(ord(c) >= 32 and ord(c) != 127 for c in value),
            "Unsafe relative pathname")
    p = PurePosixPath(value)
    require(not p.is_absolute() and str(p) == value and
            all(x not in ("", ".", "..", ".git") and not x.startswith(".hepta-")
                for x in p.parts), "Reserved or noncanonical relative pathname: " + value)
    require(len(value) <= 2048, "Pathname too long")
    return value

def absolute_name(value):
    require(type(value) is str and value.startswith("/") and
            value != "/" and str(PurePosixPath(value)) == value,
            "Absolute canonical pathname required")
    relative_name(value[1:])
    return value

def under(path, parent):
    return path == parent or path.startswith(parent + "/")

def identity_fields(row, full=True):
    require(type(row) is dict, "File identity is not an object")
    absolute_name(row["path"])
    integer(row["bytes"], "bytes", 0, MAX_FILE)
    hexdigest(row["sha256"], 64, "sha256")
    if full or "git_blob" in row:
        hexdigest(row["git_blob"], 40, "git_blob")
    if full or "mode" in row:
        integer(row["mode"], "mode", 0, 0o777)
    return row

def bytes_identity(raw, path, mode):
    return dict(path=path, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
                mode=mode)

def check_identity(actual, expected, message):
    identity_fields(expected, full=False)
    require(actual["path"] == expected["path"], message + ": path")
    for key in IDENTITY_KEYS:
        if key in expected:
            require(type(actual[key]) is type(expected[key]) and actual[key] == expected[key],
                    message + ": " + key)

def signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)

def parent_fd(path):
    absolute_name(path)
    pieces = PurePosixPath(path).parts[1:]
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for piece in pieces[:-1]:
            child = os.open(piece, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        return fd, pieces[-1]
    except BaseException:
        os.close(fd)
        raise

def safe_read(path, expected=None, maximum=MAX_FILE):
    checkpoint()
    fd_parent, name = parent_fd(path)
    fd = None
    try:
        before_name = os.stat(name, dir_fd=fd_parent, follow_symlinks=False)
        require(stat.S_ISREG(before_name.st_mode), "Not a plain file: " + path)
        require(stat.S_IMODE(before_name.st_mode) <= 0o777, "Special permission bits: " + path)
        integer(before_name.st_size, "actual file length", 0, maximum)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd_parent)
        before = os.fstat(fd)
        require(signature(before) == signature(before_name), "File replaced before open: " + path)
        chunks = []
        remaining = before.st_size
        while remaining:
            checkpoint()
            block = os.read(fd, min(1024 * 1024, remaining))
            require(block, "File truncated while reading: " + path)
            chunks.append(block)
            remaining -= len(block)
        require(os.read(fd, 1) == b"", "File grew while reading: " + path)
        after = os.fstat(fd)
        after_name = os.stat(name, dir_fd=fd_parent, follow_symlinks=False)
        require(signature(before) == signature(after) == signature(after_name),
                "File metadata changed while reading: " + path)
        raw = b"".join(chunks)
        actual = bytes_identity(raw, path, stat.S_IMODE(after.st_mode))
        if expected is not None:
            check_identity(actual, expected, "File differs: " + path)
        return raw, actual
    finally:
        if fd is not None:
            os.close(fd)
        os.close(fd_parent)

def checkpoint():
    if CANCELLED:
        raise InterruptedError("Cancellation recorded during byte preservation")

def install_guards():
    def cancelled(number, frame):
        CANCELLED.append(dict(signal=number, monotonic_ns=time.monotonic_ns()))
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, cancelled)
    def audit(event, args):
        if event in {"subprocess.Popen", "os.system", "os.posix_spawn", "os.fork", "os.forkpty",
                     "ctypes.dlopen", "ctypes.dlsym"} or event.startswith("socket."):
            REJECTED_EVENTS.append(event)
            raise PermissionError("File-only preservation rejects: " + event)
    sys.addaudithook(audit)

def write_new(path, raw, mode=0o644):
    fd_parent, name = parent_fd(path)
    fd = None
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=fd_parent)
        position = 0
        while position < len(raw):
            checkpoint()
            wrote = os.write(fd, raw[position:position + 1024 * 1024])
            require(wrote > 0, "Short file write")
            position += wrote
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(fd_parent)

def fresh_directory(path, campaign_root):
    absolute_name(path)
    absolute_name(campaign_root)
    require(str(PurePosixPath(path).parent) == str(PurePosixPath(campaign_root).parent) and
            path != campaign_root, "Output must be a distinct fresh campaign sibling")
    fd_parent, name = parent_fd(path)
    try:
        os.mkdir(name, 0o700, dir_fd=fd_parent)
    finally:
        os.close(fd_parent)

def report_file(output, value):
    # This is the new tool's own receipt; original campaign files are never changed.
    value = dict(value, signals=list(CANCELLED), rejected_execution_events=list(REJECTED_EVENTS))
    raw = json_bytes(value)
    temporary = output + "/.receipt-" + str(time.monotonic_ns()) + ".tmp"
    old = list(CANCELLED)
    CANCELLED.clear()
    try:
        write_new(temporary, raw, 0o600)
        os.replace(temporary, output + "/report.json")
    finally:
        CANCELLED[:0] = old

def row_projection(row):
    return {key: row[key] for key in ("path",) + IDENTITY_KEYS}

def item_matches(left, right):
    for key in ("path", "bytes", "sha256", "mode"):
        require(type(left.get(key)) is type(right.get(key)) and left.get(key) == right.get(key),
                "Identity table mismatch: " + str(left.get("path")) + " / " + key)
    if "git_blob" in left and "git_blob" in right:
        require(left["git_blob"] == right["git_blob"], "Git object mismatch")


class Inventory:
    def __init__(self):
        self.rows = {}

    def add(self, name, identity, category):
        relative_name(name)
        identity_fields(identity, full=False)
        require("mode" in identity, "Archive member lacks an original mode")
        row = {key: identity[key] for key in ("path", "bytes", "sha256", "mode")}
        if "git_blob" in identity:
            row["git_blob"] = identity["git_blob"]
        if name in self.rows:
            old = self.rows[name]
            item_matches(old, row)
            if "git_blob" in row:
                old["git_blob"] = row["git_blob"]
            old["categories"] = sorted(set(old["categories"] + [category]))
        else:
            self.rows[name] = dict(row, archive_path=name, categories=[category])
        require(len(self.rows) <= MAX_FILES, "Archive member-count limit exceeded")

    def complete(self):
        result = [self.rows[name] for name in sorted(self.rows)]
        require(sum(row["bytes"] for row in result) <= MAX_TOTAL, "Archive input-size limit exceeded")
        names = set(self.rows)
        for name in names:
            require(not any(str(parent) in names for parent in PurePosixPath(name).parents
                            if str(parent) != "."), "A file shadows an archive parent")
        return result

def metadata_plan(seal_raw, seal_identity, source_rows, load):
    """Derive the exact byte-copy allowlist, without importing a candidate.

    'load' is the only input access.  Packing supplies a stable local-file reader.
    Restore supplies an archived-member lookup, so it never opens original paths.
    """
    seal = strict_json(seal_raw)
    require(type(seal) is dict and set(seal) == {
        "schema", "campaign_root", "input_manifest", "preflight_report",
        "terminal_reports", "extra_files"}, "Unexpected preservation seal shape")
    require(seal["schema"] == SEAL_SCHEMA, "Wrong preservation seal schema")
    root = absolute_name(seal["campaign_root"])
    worktree = root + "/worktree"
    qualified = root + "/qualified-tools"
    expected_raw, expected_id = load(identity_fields(seal["input_manifest"]))
    expected = strict_json(expected_raw)
    require(type(expected) is dict and set(expected) == {
        "schema", "root", "worktree", "qualified_root", "source_files",
        "qualified_files", "external_tools"}, "Unexpected first-preflight input shape")
    require(expected["schema"] == INPUT_SCHEMA and expected["root"] == root and
            expected["worktree"] == worktree and expected["qualified_root"] == qualified,
            "First-preflight input roots differ")
    preflight_raw, preflight_id = load(identity_fields(seal["preflight_report"]))
    preflight = strict_json(preflight_raw)
    require(preflight.get("schema") == PREFLIGHT_SCHEMA and preflight.get("status") == "PASS",
            "Original preflight is not terminal PASS")
    require(preflight.get("root") == root and preflight.get("worktree") == worktree and
            preflight.get("qualified_root") == qualified, "Original preflight roots differ")
    check_identity(expected_id, preflight["input_manifest"], "Preflight input manifest")
    inventory = Inventory()
    inventory.add("preservation/input-seal.json", seal_identity, "preservation-seal")
    inventory.add("preservation/input-manifest.json", expected_id, "original-input-manifest")
    inventory.add("preservation/preflight-report.json", preflight_id, "original-preflight")
    require(set(source_rows) == {"packer", "reader"}, "Missing preservation source")
    for role, row in source_rows.items():
        identity_fields(row)
        inventory.add("preservation/" + role + ".py", row, "preservation-source")

    def staged(rows, count, byte_count, prefix, base, retained):
        require(type(rows) is list and len(rows) == count, "Wrong explicit staged-file count")
        names = [relative_name(row["path"]) for row in rows]
        require(names == sorted(set(names)), "Staged paths are not sorted and unique")
        require(sum(integer(row["bytes"], "staged bytes", 0, MAX_FILE) for row in rows) == byte_count,
                "Wrong explicit staged-byte count")
        full = {}
        for row, name in zip(rows, names):
            require(set(row) == {"path", "bytes", "sha256", "git_blob", "mode"},
                    "Unexpected staged identity fields")
            original = dict(row, path=base + "/" + name)
            identity_fields(original)
            inventory.add(prefix + "/" + name, original, prefix)
            full[name] = original
        require(exact(full, retained), "Preflight staged identities differ")
        return full

    source_bytes = integer(preflight["source_stage_bytes"], "actual source-stage bytes")
    require(source_bytes == 2266780, "Actual 182-source byte count differs")
    sources = staged(expected["source_files"], 182, source_bytes, "campaign/worktree",
                     worktree, preflight["worktree_files"])
    tools = staged(expected["qualified_files"], 43, 10241934, "qualified-tools",
                   qualified, preflight["qualified_tools"])
    require(sources["tests/test_linux_itimerspec64_valid_v1_native.py"]["git_blob"] ==
            "9ff0367ee3b3549e02bc66e441bb21f4e187f978", "Different native driver")
    require(sources["src/linux_itimerspec64_valid_v1.hepta"]["git_blob"] ==
            "35c0de8945d4cc1bb6fc2b38139b697185013afb", "Different HIA source")
    external = expected["external_tools"]
    require(type(external) is list and len(external) == 7 and
            {row.get("role") for row in external} == EXTERNAL_ROLES, "Wrong external-tool set")
    ext_by_role = {}
    for row in external:
        require(set(row) == {"role", "path", "bytes", "sha256", "git_blob", "mode"},
                "Unexpected external-tool identity fields")
        original = {key: value for key, value in row.items() if key != "role"}
        identity_fields(original)
        inventory.add("external-tools/" + row["role"], original, "external-tools")
        ext_by_role[row["role"]] = original
    require(exact(ext_by_role, preflight["external_tools"]), "External tools differ from actual preflight")

    frozen = preflight["source_inputs"]
    require(type(frozen) is dict and len(frozen) == 101 and
            type(preflight["source_inputs_count"]) is int and preflight["source_inputs_count"] == 101 and
            type(preflight["source_input_bytes"]) is int and preflight["source_input_bytes"] == 1280781 and
            sum(integer(row["bytes"], "native source bytes", 0, MAX_FILE) for row in frozen.values()) == 1280781,
            "Actual native closure is not the original 101 inputs / 1280781 bytes")
    for name, row in frozen.items():
        relative_name(name)
        require(name in sources, "Native closure escapes the fixed 182 sources")
        item_matches(row, sources[name])

    terminal_rows = seal["terminal_reports"]
    require(type(terminal_rows) is list and len(terminal_rows) == 7 and
            {row.get("role") for row in terminal_rows} == set(TERMINALS),
            "Incomplete or repeated terminal role")
    reports = {}
    report_ids = {}
    for row in terminal_rows:
        require(set(row) == {"role", "path", "bytes", "sha256", "git_blob", "mode"},
                "Unexpected terminal identity fields")
        role = row["role"]
        relative, schema, status = TERMINALS[role]
        require(row["path"] == root + "/" + relative, "Wrong terminal report location: " + role)
        raw, actual = load(identity_fields(row))
        report = strict_json(raw)
        require(type(report) is dict and report.get("status") == status,
                "Original report is not complete: " + role)
        if schema is None:
            require("schema" not in report, "Original protected-process schema unexpectedly changed")
        else:
            require(report.get("schema") == schema, "Wrong original report schema: " + role)
        if role not in {"protected_process", "saved_replay"}:
            require(report.get("output") == str(PurePosixPath(row["path"]).parent),
                    "Wrong original output binding: " + role)
        inventory.add("campaign/" + relative, actual, "terminal-" + role)
        reports[role] = report
        report_ids[role] = actual

    def output_table(role, relative):
        report = reports[role]
        table = report.get("output_files")
        require(type(table) is dict and table, "Missing original output inventory: " + role)
        base = root + "/" + relative
        for name, row in table.items():
            relative_name(name)
            require(name != "report.json" and row.get("path") == base + "/" + name,
                    "Original inventory path escapes its output: " + role)
            identity_fields(row, full=False)
            require(type(row.get("mode")) is int, "Original output inventory lacks a file mode")
            inventory.add("campaign/" + relative + "/" + name, row, "output-" + role)
        return table

    build_files = output_table("hia_build", "hia-build-r1")
    run_files = output_table("native_run", "native-run-r1")
    for role, prefix in (("original_c", "linux-reference"), ("ordinary", "ordinary"),
                         ("protected", "protected/observed")):
        table = output_table(role, "native-run-r1/" + prefix)
        selected = {name[len(prefix) + 1:]: row for name, row in run_files.items()
                    if name.startswith(prefix + "/") and name != prefix + "/report.json"}
        require(exact(table, selected), "Nested output inventory is not the complete original prefix: " + role)

    native = reports["native_run"]
    check_identity(report_ids["hia_build"], native["build_report"], "Run/build link")
    for key, role in (("reference_report", "original_c"), ("ordinary_report", "ordinary"),
                      ("protected_report", "protected"), ("protected_process", "protected_process")):
        check_identity(report_ids[role], native[key], "Original run link: " + key)

    for role, relative, table in (
            ("hia_build", "hia-build-r1", build_files),
            ("ordinary", "native-run-r1/ordinary", reports["ordinary"]["output_files"]),
            ("protected", "native-run-r1/protected/observed", reports["protected"]["output_files"])):
        require(exact(reports[role].get("source_inputs"), frozen), "Original 101-source closure differs: " + role)
        for name, row in frozen.items():
            snapshot_name = "source-inputs/" + name
            require(snapshot_name in table, "Missing original source snapshot: " + role + "/" + name)
            snapshot = table[snapshot_name]
            require(snapshot["path"] == root + "/" + relative + "/" + snapshot_name,
                    "Source snapshot path differs")
            for key in ("bytes", "sha256", "mode"):
                require(type(snapshot.get(key)) is type(row[key]) and snapshot.get(key) == row[key],
                        "Original source snapshot identity differs: " + role + "/" + name)
    for role, wanted in (("ordinary", False), ("protected", True)):
        require(reports[role].get("protected") is wanted, "Part protected flag differs")
        check_identity(report_ids["hia_build"], reports[role]["build_report"], "Part/build link")
        check_identity(report_ids["original_c"], reports[role]["reference_report"], "Part/C link")

    reference = reports["original_c"]
    require(type(reference.get("source_inputs")) is dict and reference["source_inputs"],
            "Missing original-C source closure")
    for name, row in reference["source_inputs"].items():
        relative_name(name)
        require(name in sources, "Original-C source escapes staged source set")
        item_matches(row, sources[name])
        snapshot_name = "inputs/" + name
        snapshot = reference["output_files"].get(snapshot_name)
        require(type(snapshot) is dict, "Missing original-C source snapshot")
        for key in ("bytes", "sha256", "mode"):
            require(type(snapshot.get(key)) is type(row[key]) and snapshot.get(key) == row[key],
                    "Original-C source snapshot differs")

    process = reports["protected_process"]
    require(process.get("report_path") == report_ids["protected"]["path"],
            "Protected process selects a different report")
    for stream in ("stdout", "stderr"):
        name = "protected/" + stream
        require(name in run_files, "Missing protected capture")
        check_identity(run_files[name], process[stream], "Protected process capture")
    replay = reports["saved_replay"]
    check_identity(report_ids["native_run"], replay["original_report"], "Replay/original link")
    journal_path = root + "/native-replay-r1/execution-audit.jsonl"
    require(replay["execution_audit_journal"]["path"] == journal_path,
            "Replay journal path differs")
    journal_raw, journal_id = load(replay["execution_audit_journal"])
    audit = replay.get("execution_audit")
    require(type(audit) is dict and audit.get("schema") ==
            "heptakernel.ucs2-saved-replay-execution-audit.v1" and
            audit.get("scope_completed") is True and audit.get("active") is False,
            "Original saved audit is not complete")
    check_identity(journal_id, audit["event_log"], "Replay event-log link")
    check_identity(ext_by_role["objdump"], audit["decoder"], "Replay decoder file")
    inventory.add("campaign/native-replay-r1/execution-audit.jsonl", journal_id,
                  "saved-replay-original-journal")

    extras = seal["extra_files"]
    require(type(extras) is list and extras, "No explicit preparation/capture files")
    extra_kinds = {row.get("kind") for row in extras}
    require({"operator-receipts", "source-history"} <= extra_kinds,
            "Complete actual operator receipts and source history are required")
    require(("prior-failure-archive" in extra_kinds) == ("prior-failure-report" in extra_kinds),
            "An explicitly retained prior-failure archive/report pair is incomplete")
    extra_names = []
    for row in extras:
        require(set(row) == {"kind", "archive_path", "path", "bytes", "sha256", "git_blob", "mode"},
                "Unexpected extra-file identity fields")
        require(type(row["kind"]) is str and row["kind"] and
                all(c in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in row["kind"]),
                "Invalid extra-file kind")
        name = relative_name(row["archive_path"])
        require(name.startswith(("preparation/", "captures/")), "Extra-file archive prefix is reserved")
        require(not under(row["path"], worktree) and not under(row["path"], qualified) and
                not any(under(row["path"], root + "/" + prefix) for prefix in
                        ("hia-build-r1", "native-run-r1", "native-replay-r1")),
                "Extra file aliases a frozen input/output tree")
        identity_fields(row)
        inventory.add(name, row, "extra-" + row["kind"])
        extra_names.append(name)
    require(len(extra_names) == len(set(extra_names)), "Repeated extra-file archive path")

    summary = dict(
        terminal_statuses={role: reports[role]["status"] for role in sorted(reports)},
        source_files=182, source_bytes=source_bytes, qualified_files=43, qualified_bytes=10241934,
        external_files=7, native_source_inputs=101,
        original_C_source_inputs=len(reference["source_inputs"]),
        original_build_inventory_files=len(build_files),
        original_run_inventory_files=len(run_files),
        extra_files=len(extras),
        metadata_checks=[
            "seven original terminal identities and paths",
            "original source/tool preflight identities",
            "complete original build/run output inventories",
            "nested C/ordinary/protected inventory equality",
            "101 native and actual C source snapshot identities",
            "original report links and saved-journal identity"],
        qualification_reexecuted=False,
        scope="BYTE_IDENTITIES_AND_ORIGINAL_METADATA_ONLY")
    # These are read from original reports; they are not new execution counts.
    observed = {}
    for role, keys in {
        "hia_build": ("attempted_compiler_processes", "hia_compiler_processes", "native_prelink_calls", "subject_calls"),
        "native_run": ("hia_calls", "original_c_calls", "original_c_compilations", "original_c_driver_processes"),
        "saved_replay": ("replayed_hia_calls", "replayed_original_c_calls", "new_subject_calls", "new_original_c_calls",
                         "new_compilers", "new_library_loads", "new_guests")}.items():
        observed[role] = {key: integer(reports[role][key], role + "." + key) for key in keys}
    observed["saved_replay"]["static_decoder_subprocess_attempts"] = integer(
        audit["static_decoder_subprocess_attempts"], "original static decoder count")
    summary["recorded_original_counts"] = observed
    return inventory.complete(), summary, report_ids

class SplitWriter:
    def __init__(self, output):
        self.output, self.file, self.name = output, None, None
        self.part_size, self.total, self.parts = 0, 0, []
        self.digest = hashlib.sha256()

    def tell(self):
        return self.total

    def _finish(self):
        if self.file is None:
            return
        self.file.flush()
        os.fsync(self.file.fileno())
        self.file.close()
        raw, actual = safe_read(self.output + "/" + self.name)
        require(actual["bytes"] == self.part_size and 0 < self.part_size <= PART_BYTES,
                "Split-part size changed")
        self.parts.append(dict(actual, path=self.name))
        self.file, self.name, self.part_size = None, None, 0

    def write(self, value):
        raw = bytes(value)
        self.digest.update(raw)
        self.total += len(raw)
        require(self.total <= MAX_TOTAL, "Compressed-byte limit exceeded")
        position = 0
        while position < len(raw):
            checkpoint()
            if self.file is None:
                self.name = "complete-evidence.tar.gz.part" + str(len(self.parts)).zfill(4)
                self.file = open(self.output + "/" + self.name, "xb")
                os.fchmod(self.file.fileno(), 0o644)
            amount = min(PART_BYTES - self.part_size, len(raw) - position)
            require(self.file.write(raw[position:position + amount]) == amount,
                    "Short compressed-part write")
            self.part_size += amount
            position += amount
            if self.part_size == PART_BYTES:
                self._finish()
        return len(raw)

    def flush(self):
        if self.file is not None:
            self.file.flush()

    def finish(self):
        self._finish()
        require(self.parts and all(row["bytes"] == PART_BYTES for row in self.parts[:-1]),
                "Invalid split-part sequence")

class HashWriter:
    def __init__(self, target):
        self.target, self.total = target, 0
        self.digest = hashlib.sha256()

    def write(self, raw):
        self.digest.update(raw)
        self.total += len(raw)
        require(self.total <= MAX_TOTAL + 8192 * MAX_FILES, "Tar-byte limit exceeded")
        return self.target.write(raw)

    def flush(self):
        self.target.flush()

def pack(args):
    began = time.monotonic_ns()
    hexdigest(args.seal_sha256, 64, "input seal pin")
    hexdigest(args.reader_sha256, 64, "reader source pin")
    seal_path = absolute_name(args.seal)
    output = absolute_name(args.output)
    seal_raw, seal_id = safe_read(seal_path, maximum=MAX_JSON)
    require(seal_id["sha256"] == args.seal_sha256, "Input seal pin differs")
    seal = strict_json(seal_raw)
    root = absolute_name(seal["campaign_root"])
    packer_raw, packer_id = safe_read(absolute_name(os.path.abspath(__file__)))
    reader_raw, reader_id = safe_read(absolute_name(args.reader_source))
    require(reader_id["sha256"] == args.reader_sha256, "Reader source pin differs")
    sources = {"packer": packer_id, "reader": reader_id}
    rows, metadata, terminal_ids = metadata_plan(seal_raw, seal_id, sources, lambda row: safe_read(row["path"], row))
    require(not any(under(row["path"], output) for row in rows),
            "An allowlisted input is inside the delivery output")
    fresh_directory(output, root)
    receipt = dict(schema=BASE + ".pack", status="RUNNING", output=output,
                   input_seal=seal_id, preservation_sources=sources, argv=list(sys.argv),
                   scope=dict(ZERO_SCOPE), qualification_reexecuted=False)
    report_file(output, receipt)
    try:
        writer = SplitWriter(output)
        with gzip.GzipFile(filename="", mode="wb", fileobj=writer, compresslevel=6, mtime=0) as zipped:
            tar_writer = HashWriter(zipped)
            with tarfile.open(mode="w|", fileobj=tar_writer, format=tarfile.PAX_FORMAT) as archive:
                for row in rows:
                    raw, actual = safe_read(row["path"], row)
                    row.update(actual)
                    member = tarfile.TarInfo(row["archive_path"])
                    member.size, member.mode, member.mtime = len(raw), actual["mode"], 0
                    member.uid = member.gid = 0
                    member.uname = member.gname = ""
                    member.type = tarfile.REGTYPE
                    archive.addfile(member, io.BytesIO(raw))
        writer.finish()
        for row in rows:
            safe_read(row["path"], row)
        safe_read(seal_path, seal_id)

        members = dict(schema=BASE + ".members", input_seal=seal_id,
                       files=rows, file_count=len(rows),
                       file_bytes=sum(row["bytes"] for row in rows))
        members_raw = json_bytes(members)
        require(len(members_raw) <= MAX_JSON, "Member manifest too large")
        write_new(output + "/members.json", members_raw)
        write_new(output + "/seal.json", seal_raw, seal_id["mode"])
        _, members_id = safe_read(output + "/members.json")
        _, copied_seal = safe_read(output + "/seal.json")
        require(all(copied_seal[key] == seal_id[key] for key in IDENTITY_KEYS),
                "Delivered seal copy differs")
        capsule = dict(
            schema=BASE, scope="FILE_BYTES_AND_METADATA_ONLY", campaign_root=root,
            input_seal=seal_id, preservation_sources=sources,
            members_manifest=dict(members_id, path="members.json"),
            seal_file=dict(copied_seal, path="seal.json"),
            file_count=len(rows), file_bytes=sum(row["bytes"] for row in rows),
            terminal_reports=[dict(row, role=role) for role, row in sorted(terminal_ids.items())],
            original_metadata=metadata, new_execution=dict(ZERO_SCOPE),
            qualification_reexecuted=False,
            archive=dict(format="pax", compression="gzip", gzip_mtime=0,
                         uncompressed_bytes=tar_writer.total,
                         uncompressed_sha256=tar_writer.digest.hexdigest(),
                         compressed_bytes=writer.total,
                         compressed_sha256=writer.digest.hexdigest(),
                         part_bytes=PART_BYTES, parts=writer.parts),
            restore_policy="FRESH_SIBLING_ONLY_NO_ORIGINAL_PATH_WRITES",
            no_directory_inventory_claim=True,
            no_runtime_internal_state_claim=True)
        write_new(output + "/capsule.json", json_bytes(capsule))
        _, capsule_id = safe_read(output + "/capsule.json")
        receipt.update(status="BYTE_CAPSULE_WRITTEN", capsule=capsule_id,
                       members_manifest=members_id, file_count=len(rows),
                       file_bytes=capsule["file_bytes"], part_count=len(writer.parts),
                       compressed_bytes=writer.total, original_metadata=metadata,
                       input_bytes_unchanged=True, duration_monotonic_ns=time.monotonic_ns() - began)
        report_file(output, receipt)
        print(json.dumps({key: receipt[key] for key in
                          ("status", "file_count", "file_bytes", "part_count", "compressed_bytes")},
                         sort_keys=True))
        return 0
    except BaseException as error:
        receipt.update(status="FAIL", error=repr(error),
                       duration_monotonic_ns=time.monotonic_ns() - began)
        report_file(output, receipt)
        raise

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seal", required=True)
    parser.add_argument("--seal-sha256", required=True)
    parser.add_argument("--reader-source", required=True)
    parser.add_argument("--reader-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "Invoke with -I -S -B")
    install_guards()
    return pack(args)

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Root-reviewed, create-only passive bindings for ordinary receipt host296.

Preparation agent writes this source; only /root executes it after reading it.
This program reads immutable files, ASTs, JSON, TAR members and an ELF section.
It never imports a project module, calls an oracle/host, launches a subprocess,
loads a library, compiles an object, runs a decoder or creates launch approval.
Successful output still requires a separately reviewed controller and one
explicit root launch. A partial failure preserves every file already created.
"""
from __future__ import annotations

import ast
import collections
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import sys
import tarfile

BASE = Path("/workspace/scratch/284970d60e09")
HOST_DIR = BASE / "local-dispatch-receipt-host296"
PREP = HOST_DIR / "controller-preparation"
CONTROLLER_DIR = HOST_DIR / "controller-source"
BINDING_DIR = HOST_DIR / "binding-preparation"
ROOT_REVIEW = BASE / "dispatch296-root-review/source-binding-review.json"
HOST = HOST_DIR / "source/host.py"
DRIVER = CONTROLLER_DIR / "driver.py"
FROZEN = HOST_DIR / "source/host-freeze.json"
MANIFEST = CONTROLLER_DIR / "input-manifest.json"
PLAN = CONTROLLER_DIR / "plan.json"
DURABLE_NATIVE = BINDING_DIR / "native-report295.original.json"
RECEIPT = BINDING_DIR / "finalization-receipt.json"
BUILD = BASE / "local-dispatch-receipt-build295-preparation"
ROOT = BUILD / "source-root"
ORIGINAL_MANIFEST = BUILD / "controller-source/input-manifest.json"
BUILD_REPORT = BUILD / "controller-execution01/report.json"
RETENTION = BUILD / "controller-execution01/after-verify-retention.json"
NATIVE_ARCHIVE = BUILD / "controller-execution01/after-verify-original-output.tar.xz"
NATIVE_REPORT = Path("/tmp/heptakernel-284970-dispatch-receipt-build295/execution01/native/report.json")
NATIVE_ROOT = NATIVE_REPORT.parent
LIBRARY = NATIVE_ROOT / "admission/linked/native_task_accounting_dispatch_receipt_init.so"
BUILD_PEER = BASE / "receipt295-execution01-independent-peer/independent-review.json"
HOST_PEER = BASE / "dispatch-receipt296-host-peer/revision01/independent-source-review.json"
MODEL_ARCHIVE = HOST_DIR / "source-preparation/retained-composed-report.tar.xz"
MODEL_PLAN = HOST_DIR / "source-preparation/ordinary-cases-plan.json"
PYTHON = Path("/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12")
OBJDUMP = Path("/usr/bin/x86_64-linux-gnu-objdump")
COMPILERS = BASE / "local-toolchain113/ci-restored"
COMPILER_REPORT = COMPILERS / "link-disjoint-compiler/report.json"
OUTPUT = Path("/tmp/heptakernel-284970-dispatch-receipt-host296/execution01/host")
RUNTIME = HOST_DIR / "controller-execution01"
KEY = "heptakernel-284970-dispatch-receipt-host296-controller-execution01"
MODEL_RAW_SHA = "3ef0f53d967482120d85ce93974c13c4a35f85413d4b76bc17863ae0e1b29894"
MODEL_RAW_BYTES = 3641092
PINS = {
    HOST: (57382, "d6395b6436880850afb17346775041e9ccb596e42b7a24c77ddedcb5b191cc71"),
    DRIVER: (53555, "6ef2c91e345b4d8e8bd37664b1742e13bb93796ec274fef9f4e3fb35d93b365f"),
    ORIGINAL_MANIFEST: (33133, "d835e02140767c142a3e0b7282de0d4b7d62a526b0b58d6ae4cbf500c04beb27"),
    NATIVE_REPORT: (495292, "ef86c4cc06a4402b1324d1a9658b972b461c5ca29977dc6932dee5029953ff41"),
    BUILD_REPORT: (22526, "3876938c451127b19349332895633218d11efe63625123caab8320a2783504aa"),
    RETENTION: (48816, "6b3d98a3008751aadecc10029c7757d345fe5e42dec160c4cb2d75dae9457813"),
    NATIVE_ARCHIVE: (296184, "aeb27d0b2af250cd96cf12856a478e748246c736cf359ddc65c186829ebf7e7b"),
    LIBRARY: (204880, "ef48271e95791b0c89a5e27123508f7e8e7d4269c752beb9e4755da12982ed2e"),
    BUILD_PEER: (27505, "5afadba57b7aa115cfd0ba0a624218131be8a4bb854e21e37818d8dccc4341e1"),
    HOST_PEER: (78539, "d1e5ea441e59851c6ea9061dd8d62eff878aa21df50164926dd54fd245f70583"),
    MODEL_ARCHIVE: (14644, "fb4f793921e06e3d1ac02c23ea9fb806385b7d62a216ef997bc51785a2a99748"),
    MODEL_PLAN: (31607, "8eb85491301c2e64000e99c51dd5f62de42a3deb604dc3ef81f6260f2a339a7d"),
    PYTHON: (13363368, "ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796"),
    OBJDUMP: (396336, "96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f"),
}
COMPILER_NAMES = (
    "core-compiler/native-compiler",
    "link-disjoint-compiler/compiler",
    "link-disjoint-compiler/compiler-seed",
    "link-disjoint-compiler/compiler-rebuilt-1",
    "link-disjoint-compiler/compiler-rebuilt-2",
    "link-disjoint-compiler/candidate/candidate-seed.hepta",
    "link-disjoint-compiler/candidate/candidate-self.hepta",
    "link-disjoint-compiler/report.json",
)
STATUS_NAMES = {
    0: "success", 18446744073709551502: "closed",
    18446744073709551541: "exhausted", 18446744073709551594: "invalid",
    18446744073709551605: "stale", 18446744073709551600: "busy",
    18446744073709551501: "incomplete",
}
INPUT_BYTES = {"initialize": 256, "capture": 224, "observe": 112, "account": 64}
WRITTEN = []
READ_IDENTITIES = {}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def three_from_bytes(path, raw):
    return dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=sha(raw))


def four_from_bytes(path, raw):
    return dict(three_from_bytes(path, raw), git_blob=git_blob(raw))


def read_regular(path):
    path = Path(path)
    require(path.is_absolute() and not path.is_symlink(), "Nonregular input: " + str(path))
    before = path.stat()
    require(stat.S_ISREG(before.st_mode), "Input is not a regular file: " + str(path))
    with path.open("rb") as stream:
        raw = stream.read()
        after = os.fstat(stream.fileno())
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
             stat.S_IMODE(before.st_mode)) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
             stat.S_IMODE(after.st_mode)), "Input changed during read: " + str(path))
    require(len(raw) == after.st_size, "Short input read: " + str(path))
    row = dict(four_from_bytes(path, raw), mode=stat.S_IMODE(after.st_mode))
    previous = READ_IDENTITIES.setdefault(row["path"], row)
    require(previous == row, "Input identity changed: " + str(path))
    return raw


def three(path):
    return three_from_bytes(path, read_regular(path))


def four(path):
    return four_from_bytes(path, read_regular(path))


def projection(row, keys=("path", "bytes", "sha256")):
    return {key: row[key] for key in keys}


def pinned(path):
    raw = read_regular(path)
    require((len(raw), sha(raw)) == PINS[path], "Pinned input differs: " + str(path))
    return raw


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def relative_name(name):
    require(type(name) is str and "\\" not in name and "\0" not in name, "Invalid member name")
    part = PurePosixPath(name)
    require(not part.is_absolute() and str(part) == name and
            all(value not in ("", ".", "..") for value in part.parts), "Unsafe member path: " + name)
    return name


def file_set(root):
    require(root.is_dir() and not root.is_symlink(), "Missing regular directory: " + str(root))
    result = {}
    for path in root.rglob("*"):
        require(not path.is_symlink(), "Symlink in fixed tree: " + str(path))
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        require(stat.S_ISREG(mode), "Special file in fixed tree: " + str(path))
        name = relative_name(str(path.relative_to(root)))
        require(name not in result, "Repeated tree path")
        result[name] = path
    return result


def ast_hash(raw):
    return sha(ast.dump(ast.parse(raw), include_attributes=False).encode())


def literal_assignment(raw, name):
    module = ast.parse(raw)
    values = [node.value for node in module.body if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    require(len(values) == 1, "Expected one literal assignment: " + name)
    return ast.literal_eval(values[0])


def deny_execution(event, args):
    if (event in ("subprocess.Popen", "ctypes.dlopen", "ctypes.dlsym", "ctypes.dlsym/handle",
                  "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp")
            or event.startswith("os.exec") or event.startswith("os.spawn")):
        raise RuntimeError("Passive finalizer forbids execution event: " + event)
    if event == "import" and args and str(args[0]).split(".")[0] in {
            "validate_dispatch_receipt_build295", "validate_supplied_interval_build245",
            "task_accounting_dispatch_receipt_oracle", "task_accounting_supplied_interval_oracle",
            "task_accounting_owned_group_oracle", "task_accounting_leaf_oracle",
            "task_group_accounting_oracle"}:
        raise RuntimeError("Passive finalizer forbids project imports")


def safe_directory(path):
    path = Path(path)
    require(path.is_absolute(), "Output directory must be absolute")
    if path.exists() or path.is_symlink():
        require(path.is_dir() and not path.is_symlink(), "Unsafe output parent: " + str(path))
        return
    safe_directory(path.parent)
    path.mkdir(mode=0o755, exist_ok=False)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def exclusive_write(path, raw, mode=0o644):
    """Never replace a file; retain a partial file if a later write/readback fails."""
    require(not path.exists() and not path.is_symlink(), "Final output already exists: " + str(path))
    safe_directory(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    descriptor = os.open(path, flags, mode)
    WRITTEN.append(str(path))
    with os.fdopen(descriptor, "wb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)
    require(read_regular(path) == raw, "Final output readback failed: " + str(path))
    require(stat.S_IMODE(path.stat().st_mode) == mode, "Final output mode changed")
    return four(path)


def tar_members(raw, expected_names):
    members = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as archive:
        entries = archive.getmembers()
        require(len(entries) == len(expected_names), "Archive member count differs")
        for member in entries:
            name = relative_name(member.name)
            require(member.isfile() and not member.islnk() and not member.issym(),
                    "Archive contains a nonregular member")
            require(name not in members and name in expected_names, "Unexpected/repeated archive member")
            with archive.extractfile(member) as stream:
                content = stream.read()
            require(len(content) == member.size, "Short archive member")
            members[name] = (content, member.mode)
    require(set(members) == set(expected_names), "Archive file set differs")
    return members


def verify_original_sources(manifest, native):
    require(manifest["schema"] == "heptakernel.dispatch-receipt295.build-input-manifest.v1",
            "Wrong original source manifest schema")
    rows = manifest["sources"]
    current = file_set(ROOT)
    require(len(rows) == 95 and set(current) == set(rows) == set(native["source_inputs"]),
            "Actual source closure differs")
    for name, row in rows.items():
        relative_name(name)
        raw = read_regular(current[name])
        saved = NATIVE_ROOT / "inputs" / name
        require(raw == read_regular(saved), "Current/saved source differs: " + name)
        require(len(raw) == row["bytes"] == native["source_inputs"][name]["bytes"] and
                sha(raw) == row["sha256"] == native["source_inputs"][name]["sha256"] and
                git_blob(raw) == row["git_blob"], "Source identity differs: " + name)
        require(stat.S_IMODE(current[name].stat().st_mode) == row["mode"], "Source mode differs: " + name)
        require(native["source_inputs"][name]["path"] == str(current[name]), "Native source path differs")
    asts = manifest["critical_ASTs"]
    require(len(asts) == 7 and asts == native["source_check"]["fresh_critical_ASTs"], "Seven AST pins differ")
    require(native["source_check"]["current_source_count"] == 95 and
            native["source_check"]["current_and_saved_bytes_equal"] is True, "Original source check was not PASS")
    for name, digest in asts.items():
        require(name in rows and ast_hash(read_regular(ROOT / name)) == digest, "Fresh critical AST differs")
    return dict(current_and_saved_sources=95, critical_ASTs=7, all_current_bytes_and_modes_equal=True)


def verify_compilers_and_external(manifest):
    external = {row["path"]: row for row in manifest["external_files"]}
    require(len(external) == len(manifest["external_files"]) == 20, "Original external set differs")
    for row in external.values():
        raw = read_regular(row["path"])
        require(four_from_bytes(row["path"], raw) == projection(row, ("path", "bytes", "sha256", "git_blob")),
                "External identity differs: " + row["path"])
        require(stat.S_IMODE(Path(row["path"]).stat().st_mode) == row["mode"], "External mode differs")
    compiler_files = []
    for name in COMPILER_NAMES:
        path = COMPILERS / name
        row = external[str(path)]
        compiler_files.append(dict(projection(row), mode=oct(row["mode"])))
    require(len(compiler_files) == manifest["compiler_files"] == 8, "Compiler set differs")
    require(manifest["host_tools_including_python"] == 7, "Original host tool count differs")
    compiler = json.loads(read_regular(COMPILER_REPORT))
    locks = compiler["source_inputs"]
    require(compiler["status"] == "PASS" and len(locks) == 27 and
            locks == manifest["prior_compiler_report_inputs"], "Compiler historical lock set differs")
    for name, digest in locks.items():
        relative_name(name)
        require(name in manifest["sources"] and sha(read_regular(ROOT / name)) == digest,
                "Compiler historical lock input differs: " + name)
    for path in (PYTHON, OBJDUMP):
        require(projection(external[str(path)]) == three(path), "Pinned runtime tool differs")
    return compiler_files, locks, external


def verify_native_archive(retention, native_raw, archive_raw):
    require(retention["schema"] == "heptakernel.raw-output-retention.v1" and
            retention["full_bytes_read_back"] is True and
            retention["report_paths_not_rewritten"] is True, "Native retention not complete")
    require(retention["original_root"] == str(NATIVE_ROOT), "Native retention root differs")
    require(retention["archive"] == four(NATIVE_ARCHIVE), "Native retention archive identity differs")
    current = file_set(NATIVE_ROOT)
    rows = retention["files"]
    require(len(rows) == 135 and set(current) == set(rows), "Native output set differs")
    members = tar_members(archive_raw, rows)
    outputs = {}
    for name in sorted(rows):
        raw, mode = members[name]
        path = current[name]
        require(raw == read_regular(path), "Archive/current native bytes differ: " + name)
        require(four_from_bytes(path, raw) == rows[name], "Original native identity differs: " + name)
        require(mode == stat.S_IMODE(path.stat().st_mode), "Archive/current native mode differs: " + name)
        outputs[name] = dict(bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw), mode=mode)
    require(members["report.json"][0] == native_raw, "Original report archive bytes differ")
    return outputs


def passive_text_section(raw):
    """Bounded ELF64 section-byte extraction only; never instruction decoding."""
    require(len(raw) >= 64, "Short ELF header")
    fields = struct.unpack_from("<16sHHIQQQIHHHHHH", raw, 0)
    ident, kind, machine, version = fields[:4]
    require(ident[:7] == b"\x7fELF\x02\x01\x01" and kind == 3 and machine == 62 and version == 1,
            "Expected little-endian x86-64 shared ELF")
    offset, entry_bytes, count, names_index = fields[6], fields[11], fields[12], fields[13]
    require(fields[8] == 64 and entry_bytes == 64 and 0 < count < 65536 and 0 <= names_index < count,
            "Unexpected ELF section table")
    require(0 <= offset <= len(raw) and count * entry_bytes <= len(raw) - offset, "ELF table exceeds file")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + index * entry_bytes) for index in range(count)]
    names_row = sections[names_index]
    require(names_row[1] == 3, "Missing ELF section name table")
    names_start, names_bytes = names_row[4], names_row[5]
    require(names_start <= len(raw) and names_bytes <= len(raw) - names_start, "Name table exceeds file")
    names = raw[names_start:names_start + names_bytes]
    found = []
    for section in sections:
        require(section[0] < len(names), "Section name offset outside name table")
        end = names.find(b"\0", section[0])
        require(end >= 0, "Unterminated section name")
        if names[section[0]:end] == b".text":
            start, length = section[4], section[5]
            require(section[1] == 1 and section[2] & 4 and
                    start <= len(raw) and length <= len(raw) - start, "Invalid text section")
            found.append(dict(address=section[3], bytes=length, sha256=sha(raw[start:start + length])))
    require(len(found) == 1, "Expected exactly one complete text section")
    return found[0]


def verify_original_native(native, controller, build_peer, host_peer, library_raw):
    require(native["schema"] == "heptakernel.validation-dispatch-receipt295-native.v1" and
            native["status"] == "COMPILED", "Actual build report is not COMPILED")
    graph = tuple(native[key] for key in ("object_count", "record_count", "external_relocations",
                                         "export_count", "metadata_bytes"))
    require(graph == (5, 20, 12, 13, 6560), "Actual graph differs")
    require(controller["schema"] == "heptakernel.dispatch-receipt295.bounded-build-controller.v1" and
            controller["status"] == "BUILD_AND_ORIGINAL_NATIVE_REPORT_VERIFIED" and
            controller["original_native_report_unchanged"] is True, "Actual build controller not complete")
    require(controller["build_original_report"] == four(NATIVE_REPORT), "Controller binds a different report")
    require(len(controller["phases"]) == 2, "Wrong build phase count")
    for phase, label in zip(controller["phases"], ("build", "native-verify"), strict=True):
        require(phase["label"] == label and phase["status"] == "PASS", "Build phase did not PASS")
        terminal = phase["termination"]
        require(terminal["status"] == "TERMINAL_CONFIRMED" and terminal["group_absent"] is True and
                terminal["leader_returncode"] == 0 and terminal["errors"] == [], "Build group not cleanly terminal")
    require(build_peer["status"] ==
            "PASS_INDEPENDENT_PASSIVE_BUILD_EVIDENCE_AUDIT_SUBJECT_RUNTIME_PENDING" and
            build_peer["changes_to_originals"] == 0, "Independent build peer is not PASS")
    for key, path in (("controller", BUILD_REPORT), ("native", NATIVE_REPORT)):
        require(projection(build_peer["original_reports"][key]) == three(path), "Build peer report binding differs")
    require(host_peer["status"] == "SOURCE_REVIEW_PASS_FINAL_BINDING_AND_NATIVE_PENDING" and
            host_peer["blockers"] == [] and projection(host_peer["host"]) == three(HOST),
            "Independent host peer does not bind this exact source")
    require(host_peer["planned_entries"] == 164 and host_peer["planned_allocations"] == 426,
            "Host peer planned counts differ")
    require(native["shared_library"] == three(LIBRARY) and
            native["graph"]["linked"]["path"] == str(LIBRARY) and
            native["graph"]["linked"]["shared_sha256"] == sha(library_raw), "Complete DSO binding differs")
    text = passive_text_section(library_raw)
    require(text == native["native_text_binding"]["linked_complete_text"], "Complete ELF text differs")
    require(native["native_text_binding"]["metadata"]["bytes"] == 6560 and
            native["native_text_binding"]["metadata"]["record_counts"] == [6, 4, 6, 3, 1],
            "Recorded metadata topology differs")
    stack = native["stack"]
    require(stack["fixed_stack_bytes"] == 65536 and stack["required_stack_bytes"] == 61840 and
            stack["minimum_capacity_multiple"] == 3 and stack["additional_reserve_bytes"] == 4096,
            "Recorded stack policy/requirement differs")
    require(len(stack["exports"]) == 13 and stack["complete_export_graphs_analyzed"] is True,
            "Missing recorded export stack rows")
    needs = []
    for name, row in stack["exports"].items():
        require(row["with_one_call_return_bytes"] == row["export_stack_bytes"] + 8,
                "Recorded return-address stack arithmetic differs: " + name)
        need = 3 * row["with_one_call_return_bytes"] + 4096
        require(need == row["required_stack_bytes"] and need <= 65536, "Recorded export exceeds fixed gate")
        needs.append(need)
    require(max(needs) == 61840, "Maximum recorded stack requirement differs")
    require(native["completed_component_source_pairs"] == 5 and
            native["completed_component_compiles"] == controller["actual_component_compiles"] == 10 and
            native["compiler_invocation_total"] is controller["compiler_invocation_total"] is None,
            "Build compiler facts differ")
    for name in ("subject_entry_calls", "direct_provider_entry_calls", "host_entries"):
        require(native[name] == controller[name] == 0, "Unexpected original subject/provider/host entry")
    require(native["stack"]["decoder"] == three(OBJDUMP) and native["tools"]["python"] == three(PYTHON),
            "Original decoder/Python binding differs")
    return dict(objects=5, ABI_records=20, rel32=12, exports=13, metadata_bytes=6560,
                completed_component_pairs=5, completed_component_compiles=10,
                compiler_invocation_total=None, recorded_required_stack_bytes=61840,
                fixed_stack_bytes=65536, original_subject_entries=0, original_host_entries=0,
                original_direct_provider_entries=0, complete_text=text,
                new_stack_analysis_or_decoder_execution=False)


def derive_inventory(archive_raw, selection_raw):
    """Read completed model data only; no transition/reference function executes."""
    members = tar_members(archive_raw, {"composed-model-report.json"})
    raw, _mode = members["composed-model-report.json"]
    require((len(raw), sha(raw)) == (MODEL_RAW_BYTES, MODEL_RAW_SHA), "Completed composed report differs")
    model = json.loads(raw)
    selection = json.loads(selection_raw)
    require(model["schema"] == "heptakernel.dispatch-receipt-composed-model-report.v1" and
            model["status"] == "COMPOSED_PURE_BYTE_MODEL_PASS", "Completed composed model not PASS")
    require(selection["schema"] == "heptakernel.dispatch-receipt294.native296-ordinary-data-plan.v1",
            "Wrong ordinary selection schema")
    require(selection["model_member"] == "composed-model-report.json" and
            selection["model"]["bytes"] == len(raw) and selection["model"]["sha256"] == sha(raw) and
            selection["archive"] == four(MODEL_ARCHIVE), "Selection's immutable model binding differs")
    rows = model["records"]
    require(len(rows) == 164 and selection["selected_indices"] == list(range(164)), "Selection size differs")
    abstracts = list(range(33)) + list(range(45, 164)) + list(range(173, 185))
    excluded = [33] + list(range(164, 173))
    dependent = list(range(34, 45))
    require(selection["selected_original_abstract_indices"] == abstracts and
            selection["excluded_synthetic_reply_indices"] == excluded and
            selection["excluded_dependent_history_indices"] == dependent and
            sorted(abstracts + excluded + dependent) == list(range(185)), "Synthetic exclusions differ")
    record_pins = selection["selected_record_identities"]
    require(len(record_pins) == 164, "Missing raw record pins")
    pairs = {}
    histories = {}
    operations = collections.Counter()
    statuses = collections.Counter()
    seed_indices, seed_dependent_indices, private_changed = [], [], []
    reused = no_provider = 0
    for index, row in enumerate(rows):
        canonical = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
        require(record_pins[index] == dict(index=index, abstract_index=abstracts[index], sha256=sha(canonical)),
                "Raw record canonical identity differs")
        require(row["index"] == index and row["abstract_index"] == abstracts[index] and
                row["returned"] is True, "Raw record index/return differs")
        for key in ("synthetic_provider_reply", "synthetic_control_history_dependency",
                    "abstract_work_after_used_as_expected"):
            require(row[key] is False, "Ineligible synthetic record: " + str(index))
        operation = row["operation"]
        require(operation in INPUT_BYTES, "Unknown ordinary operation")
        payload = bytes.fromhex(row["input_hex"])
        before = bytes.fromhex(row["record_before_hex"])
        after = bytes.fromhex(row["record_after_hex"])
        work_before = bytes.fromhex(row["work_before_hex"])
        work_after = bytes.fromhex(row["work_after_hex"])
        require((len(payload), len(before), len(after), len(work_before), len(work_after)) ==
                (INPUT_BYTES[operation], 800, 800, 2216, 2216), "Nonordinary root shape")
        code = row["actual_status"]
        require(type(code) is int and 0 <= code < 1 << 64 and code in STATUS_NAMES and
                code == row["expected_status"], "Full-u64 record status differs")
        require(row["expected_record_after_hex"] == row["record_after_hex"], "Original public expectation differs")
        seed, seed_dependency = row["numeric_seeded_state"], row["numeric_seed_history_dependency"]
        require(type(seed) is bool and type(seed_dependency) is bool, "Numeric seed flags are not booleans")
        if seed:
            seed_indices.append(index)
        if seed_dependency:
            seed_dependent_indices.append(index)
        history = row["history"]
        unit = row["pair_id"]
        require(type(unit) is str, "Pair ID is not a string")
        if history is not None:
            require(type(history) is str and unit == "history:" + history, "History pair ID differs")
            histories.setdefault(history, []).append(index)
        if unit in pairs:
            require(history is not None and row["pair_reused"] is True and seed is False,
                    "Independent/seeded case reused roots")
            require(pairs[unit] == (before, work_before), "Public/private history continuity differs")
            reused += 1
        else:
            require(row["pair_reused"] is False, "First pair marked reused")
        if code:
            require(before == after, "Refusal altered public800 in original data")
            if work_before != work_after:
                private_changed.append(index)
        if operation == "observe":
            require(work_before == work_after, "Observe altered original private work")
        if operation == "capture" and code == 0:
            require(before[320:800] == after[320:800], "Capture did not restore embedded provider owner")
        if not row["reference_provider_entries"]:
            require(work_before == work_after, "No-provider model row changed private work")
            no_provider += 1
        pairs[unit] = (after, work_after)
        operations[operation] += 1
        statuses[code] += 1
    require(histories == selection["planned_histories"] and
            seed_indices == selection["planned_numeric_seed_indices"] and
            seed_dependent_indices == selection["planned_numeric_seed_dependent_indices"] and
            private_changed == selection["planned_refusal_private_changed_indices"],
            "Selection histories/seed/private observations differ")
    entries, pair_count = len(rows), len(pairs)
    totals = dict(entries=entries, allocations=entries + 2 * pair_count,
        root_uses=3 * entries, reused_root_uses=2 * reused,
        input_allocations=entries, owner_allocations=pair_count, work_allocations=pair_count,
        chained_histories=len(histories), history_entries=sum(map(len, histories.values())),
        continuous_owner_reuses=reused, continuous_work_reuses=reused, input_refreshes=0,
        successes=statuses[0], refusals=entries - statuses[0],
        dispositions={name:statuses[code] for code, name in STATUS_NAMES.items()},
        operation_counts=dict(operations), status_counts={str(code):statuses[code] for code in STATUS_NAMES},
        numeric_seeded_state_cases=len(seed_indices), private_changed_refusal_poststates=len(private_changed),
        journal_records=4 * entries, entry_source_checks=2 * entries)
    require((entries, totals["allocations"], totals["root_uses"], totals["reused_root_uses"],
             pair_count, len(histories), totals["history_entries"], reused,
             statuses[0], entries - statuses[0], len(seed_indices), len(private_changed), no_provider) ==
            (164, 426, 492, 66, 131, 13, 46, 33, 51, 113, 99, 11, 129),
            "Actual retained ordinary data totals differ")
    require(totals["operation_counts"] == selection["planned_operations"] ==
            dict(initialize=29, capture=50, observe=41, account=44), "Operation totals differ")
    require(totals["status_counts"] == selection["planned_unsigned_status_counts"] and
            totals["dispositions"] == dict(success=51, closed=7, exhausted=3,
                invalid=68, stale=26, busy=5, incomplete=4), "Disposition totals differ")
    require(model["counters"] == selection["actual_composed_model_counters"] and
            model["counters"]["direct245_entries"] == model["counters"]["direct245_returns"] == 35,
            "Original model counters differ")
    require(model["source_before"] == model["source_after"], "Original composed model sources changed")
    return totals, dict(model_member="composed-model-report.json", bytes=len(raw), sha256=sha(raw),
        original_records=164, selected_abstract_indices=abstracts,
        excluded_synthetic_reply_indices=excluded, excluded_dependent_history_indices=dependent,
        ordinary_pairs=pair_count, no_provider_model_rows=no_provider,
        original_model_counters=model["counters"], model_counts_are_not_native_counts=True,
        original_private2216_values_are_baseline_observations_not_public_ABI=True,
        rows_checked_without_project_import_or_transition_calls=164,
        new_oracle_calls=0, new_native_entries=0)


def controller_limits(raw):
    limits = literal_assignment(raw, "FIXED_LIMITS")
    expected = dict(actual_native_stack_requirement_bytes=61840,
        address_space_bytes_per_child=2147483648, aggregate_cgroup_limit_not_claimed=True,
        archive_bytes=16777216, child_nice_increment=15, core_dump_bytes=0, cpu_count=1,
        cpu_hard_grace_seconds=35, cpu_soft_grace_seconds=30, fixed_native_stack_bytes=65536,
        raw_file_count=256, raw_per_file_bytes=33554432, raw_total_bytes=100663296,
        retention_metadata_reserve_bytes=2097152, sample_interval_seconds=0.25,
        sampled_aggregate_guard_not_a_kernel_quota=True, selected_cpu=4, term_grace_seconds=5.0,
        tmp_minimum_bytes=262144000, workspace_minimum_bytes=33554432)
    require(limits == expected, "Controller resource controls differ")
    return limits


def recheck_reads():
    for expected in list(READ_IDENTITIES.values()):
        raw = read_regular(expected["path"])
        require(dict(four_from_bytes(expected["path"], raw),
                     mode=stat.S_IMODE(Path(expected["path"]).stat().st_mode)) == expected,
                "Input changed before final publication: " + expected["path"])


def main():
    require(not sys.flags.optimize and __debug__, "Run without -O/-OO")
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            sys.version_info[:2] == (3, 12), "Use pinned Python3.12 -I -S -B")
    require(len(sys.argv) == 1, "No alternate mode or destination")
    require(Path(__file__).resolve() == PREP / "finalize-bindings.py", "Unexpected finalizer path")
    sys.addaudithook(deny_execution)
    targets = (DURABLE_NATIVE, ROOT_REVIEW, FROZEN, MANIFEST, PLAN, RECEIPT)
    for path in targets:
        require(not path.exists() and not path.is_symlink(), "Exclusive final target already exists: " + str(path))
    for path in (CONTROLLER_DIR / "launch-review.json", RUNTIME, OUTPUT.parent):
        require(not path.exists() and not path.is_symlink(), "Attempt/launch already exists: " + str(path))
    original = {path: pinned(path) for path in PINS}
    require(Path(sys.executable).resolve() == PYTHON and three(sys.executable) == three(PYTHON),
            "Finalization Python differs from pinned executable")
    finalizer_identity = four(Path(__file__))
    manifest295 = json.loads(original[ORIGINAL_MANIFEST])
    native = json.loads(original[NATIVE_REPORT])
    controller295 = json.loads(original[BUILD_REPORT])
    actual_peer = json.loads(original[BUILD_PEER])
    source_peer = json.loads(original[HOST_PEER])
    retention = json.loads(original[RETENTION])
    source_check = verify_original_sources(manifest295, native)
    compiler_rows, compiler_locks, external = verify_compilers_and_external(manifest295)
    native_outputs = verify_native_archive(retention, original[NATIVE_REPORT], original[NATIVE_ARCHIVE])
    native_check = verify_original_native(native, controller295, actual_peer, source_peer, original[LIBRARY])
    expected_inventory, data_check = derive_inventory(original[MODEL_ARCHIVE], original[MODEL_PLAN])
    limits = controller_limits(original[DRIVER])
    host_ast = ast_hash(original[HOST])
    phases = [
        dict(label="inventory", timeout_seconds=120,
             argv=[str(PYTHON), "-I", "-S", "-B", str(HOST), "--inventory"]),
        dict(label="host", timeout_seconds=1200,
             argv=[str(PYTHON), "-I", "-S", "-B", str(HOST), "--output", str(OUTPUT)]),
        dict(label="saved", timeout_seconds=600,
             argv=[str(PYTHON), "-I", "-S", "-B", str(HOST), "--verify-only", str(OUTPUT / "report.json")]),
    ]
    # Materialized only when root runs this reviewed finalizer. Root's manual
    # source review and the fresh passive checks below remain distinct facts.
    review = dict(
        schema="heptakernel.receipt296.root-source-binding-review.v1",
        status="SOURCE_AND_ACTUAL295_BINDING_REVIEWED", reviewer="/root",
        host=three(HOST), host_AST=host_ast, source_peer=four(HOST_PEER),
        independent_host_source_peer=four(HOST_PEER), source_peer_status=source_peer["status"],
        source_peer_blockers=source_peer["blockers"],
        root_manual_review="All nine changed host definitions fully read by root before finalizer execution",
        root_manual_review_attestation_source="Parent/root instruction authorizing this reviewed finalizer",
        root_manual_review_is_not_a_new_independent_runtime_test=True,
        actual295_native_report=three(NATIVE_REPORT), actual295_controller_report=four(BUILD_REPORT),
        actual295_independent_peer=four(BUILD_PEER), actual295_after_verify_archive=four(NATIVE_ARCHIVE),
        source_manifest=four(ORIGINAL_MANIFEST), source_check=source_check,
        actual295_build_and_archive_check=native_check,
        native_archive_members=len(native_outputs), native_archive_current_bytes_and_modes_equal=True,
        original_compiler_files=8, original_compiler_lock_inputs=27,
        original_external_identity_and_mode_checks=len(external),
        expected_inventory=expected_inventory, cold_data_readback=data_check,
        planned_entries=expected_inventory["entries"], planned_allocations=expected_inventory["allocations"],
        planned_counts_are_cold_model_data_not_actual_native=True,
        fixed_workspace_gate_bytes=limits["workspace_minimum_bytes"],
        fixed_tmp_gate_bytes=limits["tmp_minimum_bytes"], limits=limits, finalizer=finalizer_identity,
        separate_bounded_controller_review_and_root_launch_required=True,
        execution_authorized_by_preparation_agent=False,
        new_project_imports=0, new_host_inventory_runs=0, new_oracle_calls=0,
        new_compiler_calls=0, new_decoder_calls=0, new_DSO_loads=0, new_native_entries=0,
        actual_host296_entries=None, actual_host296_result="NOT_STARTED",
        native_indirect_provider_entry_counts=None, full_linux_acceptance="HOLD",
        original_source_and_actual_build_reports_unchanged=True)
    review_raw = json_bytes(review)
    review_three = three_from_bytes(ROOT_REVIEW, review_raw)
    durable_three = three_from_bytes(DURABLE_NATIVE, original[NATIVE_REPORT])
    binding_paths = dict(
        host=HOST, native_report=NATIVE_REPORT, shared_library=LIBRARY, python=PYTHON,
        objdump=OBJDUMP, source_manifest=ORIGINAL_MANIFEST, retained_model_archive=MODEL_ARCHIVE,
        ordinary_cases_plan=MODEL_PLAN, actual295_controller_report=BUILD_REPORT,
        actual295_independent_peer=BUILD_PEER, actual295_after_verify_archive=NATIVE_ARCHIVE,
        independent_host_source_peer=HOST_PEER)
    frozen = {key: three(path) for key, path in binding_paths.items()}
    frozen.update(durable_native_report=durable_three, root_source_binding_review=review_three)
    identity_fields = [
        "host", "native_report", "durable_native_report", "shared_library", "python", "objdump",
        "source_manifest", "retained_model_archive", "ordinary_cases_plan",
        "actual295_controller_report", "actual295_independent_peer", "actual295_after_verify_archive",
        "root_source_binding_review", "independent_host_source_peer",
    ]
    critical = {}
    critical_paths = {ROOT / name for name in manifest295["sources"]}
    critical_paths.update(Path(path) for path in external)
    critical_paths.update(PINS)
    critical_paths.add(Path(__file__).resolve())
    for path in sorted(critical_paths):
        row = three(path)
        critical[row["path"]] = row
    for row in (durable_three, review_three):
        require(row["path"] not in critical, "Future output collides with original input")
        critical[row["path"]] = row
    critical_rows = [critical[path] for path in sorted(critical)]
    require({str(ROOT / name) for name in manifest295["sources"]} <= set(critical),
            "Not all95 source files bound before project import")
    frozen.update(
        schema="heptakernel.dispatch-receipt-host296-native-binding.v1",
        native_binding_status="ACTUAL_VERIFIED_NATIVE_REPORT", host_ast_sha256=host_ast,
        native_text_sha256=native_check["complete_text"]["sha256"],
        critical_before_import=critical_rows, original_compiler_files=compiler_rows,
        original_compiler_report=three(COMPILER_REPORT),
        actual295_required_stack_bytes=61840, fixed_stack_bytes=65536,
        actual295_graph=native_check, host_inventory_or_run_authorized=True,
        separate_bounded_controller_review_and_unique_root_launch_required=True,
        execution_authorized_by_preparation_agent=False,
        authorization_materialized_by_reviewed_root_finalizer=True,
        preparer_authorized_execution=False, actual_subject_entries=None,
        actual_host296_result="NOT_STARTED", native_indirect_provider_entry_counts=None,
        planned_inventory=expected_inventory, model_counts_are_not_native_counts=True,
        full_linux_acceptance="HOLD")
    frozen_raw = json_bytes(frozen)
    manifest = dict(
        schema="heptakernel.receipt296.controller-inputs.v1",
        frozen_identity_fields=identity_fields, critical_before_import=critical_rows,
        critical_ASTs=manifest295["critical_ASTs"], host_AST=host_ast,
        compiler_report=four(COMPILER_REPORT), compiler_source_inputs=compiler_locks,
        original_compiler_files=compiler_rows, original_external_files=list(external.values()),
        native_outputs=native_outputs, native_archive=four(NATIVE_ARCHIVE),
        original_after_verify_retention=four(RETENTION), source_manifest=four(ORIGINAL_MANIFEST),
        original_sources=manifest295["sources"], source_root=str(ROOT),
        source_file_count=95, native_output_file_count=135,
        passive_complete_bytes_and_modes_verified=True, passive_source_ASTs=7,
        passive_external_host_ASTs=1, finalizer=finalizer_identity,
        project_imports=0, model_runs=0, host_inventory_runs=0,
        compiler_calls=0, decoder_calls=0, subject_library_loads=0, subject_entries=0,
        actual_host296_result="NOT_STARTED", full_linux_acceptance="HOLD")
    manifest_raw = json_bytes(manifest)
    fixed_inputs = {key: four(path) for key, path in binding_paths.items()}
    fixed_inputs.update(
        host_freeze=four_from_bytes(FROZEN, frozen_raw),
        root_binding_review=four_from_bytes(ROOT_REVIEW, review_raw),
        input_manifest=four_from_bytes(MANIFEST, manifest_raw),
        durable_native_report=four_from_bytes(DURABLE_NATIVE, original[NATIVE_REPORT]),
        binding_finalizer=finalizer_identity)
    plan = dict(
        schema="heptakernel.receipt296.bounded-controller-plan.v1",
        preparation_status="SOURCE_ONLY_PROPOSAL_NOT_EXECUTED",
        execution_key=KEY, driver=four(DRIVER), fixed_inputs=fixed_inputs,
        root_source=str(ROOT), runtime_directory=str(RUNTIME), output=str(OUTPUT),
        selected_cpu=4, cpu_count=1, python=three(PYTHON), phases=phases, limits=limits,
        expected_inventory=expected_inventory, expected_inventory_is_cold_data_not_actual_native=True,
        cold_data_readback=data_check, original_native_stack_required_bytes=61840,
        original_native_stack_capacity_bytes=65536, maximum_subject_entries=164,
        subject_exports=["native_task_accounting_dispatch_receipt_" + suffix
                         for suffix in ("init", "capture", "observe", "account")],
        actual_host_entries=None, actual_indirect_provider_entries=None,
        no_compiler_or_provider_control_objects=True, ordinary_disjoint_exact_shape_owned_roots_only=True,
        owner_public_bytes=800, work_private_bytes=2216,
        private_byte_comparison_scope="FIXED_SOURCE_BASELINE_OBSERVATION_NOT_PUBLIC_ABI",
        actual_EOI_or_scheduler_qualification=False, original_UNKNOWN_records_unchanged=True,
        separate_bounded_controller_review_and_unique_root_launch_required=True,
        execution_authorized_by_preparation_agent=False, launch_review_created=False,
        full_linux_acceptance="HOLD")
    plan_raw = json_bytes(plan)
    payloads = [(DURABLE_NATIVE, original[NATIVE_REPORT]), (ROOT_REVIEW, review_raw),
                (FROZEN, frozen_raw), (MANIFEST, manifest_raw), (PLAN, plan_raw)]
    # Recheck original byte/mode identities and exact tree membership before
    # create-only writes. Existing final outputs are never overwritten.
    recheck_reads()
    require(set(file_set(ROOT)) == set(manifest295["sources"]) and
            set(file_set(NATIVE_ROOT)) == set(native_outputs), "Tree membership changed before finalization")
    for path in targets:
        require(not path.exists() and not path.is_symlink(), "Concurrent final target creation: " + str(path))
    written = {str(path): exclusive_write(path, raw) for path, raw in payloads}
    for field in identity_fields:
        require(three(frozen[field]["path"]) == frozen[field], "Final frozen identity readback differs")
    for row in fixed_inputs.values():
        require(four(row["path"]) == row, "Final controller identity readback differs")
    for row in critical_rows:
        require(three(row["path"]) == row, "Final critical byte readback differs")
    recheck_reads()
    require(set(file_set(ROOT)) == set(manifest295["sources"]) and
            set(file_set(NATIVE_ROOT)) == set(native_outputs), "Original tree membership changed")
    for path in (CONTROLLER_DIR / "launch-review.json", RUNTIME, OUTPUT.parent):
        require(not path.exists() and not path.is_symlink(), "Unexpected launch/execution during finalization")
    receipt = dict(
        schema="heptakernel.receipt296.passive-binding-finalization.v1",
        status="FINAL_BINDINGS_CREATED_CONTROLLER_REVIEW_AND_UNIQUE_ROOT_LAUNCH_PENDING",
        reviewer="/root", finalizer=finalizer_identity, created_outputs=written,
        created_modes={str(path): oct(stat.S_IMODE(path.stat().st_mode)) for path, _raw in payloads},
        all_created_files_exclusive_fsynced_and_full_bytes_read_back=True,
        source_files=95, source_saved_files=95, source_ASTs=7, host_ASTs=1,
        compiler_files=8, compiler_lock_inputs=27, native_archive_members=135,
        native_output_bytes_modes_and_original_archive_equal=True,
        original_native_report_unchanged=True, durable_native_report_exact_copy=True,
        original_inputs_rechecked_before_and_after=True,
        critical_before_import_count=len(critical_rows), expected_inventory=expected_inventory,
        cold_data_model_counts_are_not_actual_native=True,
        new_project_imports=0, new_model_runs=0, new_host_inventory_runs=0,
        new_compiler_calls=0, new_decoder_calls=0, new_DSO_loads=0, new_native_entries=0,
        actual_host296_entries=None, actual_host296_result="NOT_STARTED",
        launch_review_created=False, execution_directory_created=False,
        execution_authorized_by_preparation_agent=False, full_linux_acceptance="HOLD")
    receipt_id = exclusive_write(RECEIPT, json_bytes(receipt))
    print(json.dumps(dict(status=receipt["status"], receipt=receipt_id, created_outputs=written,
        actual_host296_entries=None, new_native_entries=0, full_linux_acceptance="HOLD"), sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, Exception) as error:
        print(json.dumps(dict(status="PASSIVE_FINALIZATION_FAILED", error=repr(error),
            created_paths_preserved=WRITTEN, project_or_native_execution_attempted=False,
            finalization_does_not_authorize_controller_launch=True), sort_keys=True), file=sys.stderr)
        raise SystemExit(1)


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

SELF = Path("/tmp/heptakernel-0095-legacy-dirent-desktop-native-controller-r1/materialize.py")
PHASE_OUTER_PIN = {"bytes":44430,"sha256":"7ffaec6e24af5faa617afe0da63c349264a7c76f5e80c0d19303f3c8f99b4274","git_blob":"84c2c75a29d0d3a6ded8774e08d350c7e17a48ad"}
NATIVE_SOURCE_MANIFEST_PIN = {"bytes":62888,"sha256":"78e7895b72defd652ac25c96d6bd9f1d72c70935e47e88b29a6e88c8d82d4f3f","git_blob":"5898d93a3510784b8080b9d8a3526c5fcf8278b4"}
NEW_PATHS = ["docs/native-linux-dirent-batch-v1-qualification.md","tests/linux_dirent_batch_v1_native_adapter.py","tests/linux_dirent_batch_v1_native_cases.py","tests/test_linux_dirent_batch_v1_native.py","tests/test_linux_dirent_batch_v1_native_contract.py"]

def checked_text(value, pin):
    need(type(value) is str, "UTF-8 text required")
    raw=value.encode("utf-8"); actual=digest(raw)
    for key in ("bytes","sha256","git_blob"):
        need(type(actual[key]) is type(pin[key]) and actual[key] == pin[key], "Embedded source identity differs: "+key)
    return raw

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-sha256",required=True)
    parser.add_argument("--payload-sha256",required=True)
    args=parser.parse_args()
    report=dict(schema="heptakernel.legacy-dirent-native.materialization.v1",status="PREPARING",
        root=str(ROOT),copied=[],new_sources=[],auxiliary=[],source_origins_before=[],
        primary_error=None,finalization_errors=[],candidate_imports=0,compiler_processes=0,
        decoder_processes=0,subject_calls=0,source_VM_calls=0,tests=0,guest_boots=0)
    old=start_signals();report_path=None;began=time.monotonic_ns()
    try:
        need(Path(__file__).resolve() == SELF, "Fixed materializer path required")
        report["controller_before"],report["python_before"]=interpreter_and_self(args.self_sha256)
        need(valid_sha(args.payload_sha256), "Payload SHA required")
        raw_payload=sys.stdin.buffer.read(4194305)
        need(len(raw_payload)<=4194304 and hashlib.sha256(raw_payload).hexdigest()==args.payload_sha256,
             "Bounded exact payload differs")
        report["payload"]=digest(raw_payload)
        payload=strict(raw_payload)
        need(type(payload) is dict and set(payload)=={
            "input_manifest_raw","native_source_manifest_raw","phase_outer_raw","new_sources"}, "Exact payload shape required")
        need(type(payload["input_manifest_raw"]) is str, "Manifest text required")
        manifest_raw=payload["input_manifest_raw"].encode("utf-8")
        manifest=check_manifest(manifest_raw)
        native_raw=checked_text(payload["native_source_manifest_raw"],NATIVE_SOURCE_MANIFEST_PIN)
        outer_raw=checked_text(payload["phase_outer_raw"],PHASE_OUTER_PIN)
        need(type(payload["new_sources"]) is list and
             [row["path"] for row in payload["new_sources"]]==NEW_PATHS, "Exact five new sources required")
        wanted={row["path"]:row for row in manifest["source_files"]}
        new={}
        for row in payload["new_sources"]:
            need(type(row) is dict and set(row)=={"path","content"}, "Exact new-source descriptor")
            relative(row["path"])
            new[row["path"]]=checked_text(row["content"],wanted[row["path"]])
        retained=[]
        for name,row in wanted.items():
            if name in new:
                continue
            origin=(COMPONENT_COPY if name in COMPONENT_PATHS else GENERIC_COPY)/name
            raw,actual=read(origin,row)
            retained.append((name,raw,actual))
            report["source_origins_before"].append(actual)
            boundary()
        need(len(retained)==69 and sum(name in COMPONENT_PATHS for name,_,_ in retained)==19,
             "Exact50 generic plus19 component copies required")
        tools=[]
        for row in manifest["qualified_files"]+manifest["external_tools"]:
            _,actual=read(row["path"],row);tools.append(actual);boundary()
        report["tools_before"]=tools
        report["path_aliases"]=aliases(manifest)
        require_fresh(ROOT)
        boundary()
        ROOT.mkdir(mode=0o700);WORK.mkdir(mode=0o700)
        report_path=ROOT/"materialization-report.json"
        report["status"]="RUNNING";save(report_path,report)

        report["manifest"]=write_new(ROOT/"input-manifest.json",manifest_raw,0o644,ROOT)
        report["phase_outer"]=write_new(ROOT/"phase-outer.py",outer_raw,0o644,ROOT)
        report["auxiliary"].append(write_new(ROOT/"preparation/native-source-manifest.json",native_raw,0o644,ROOT))
        report["auxiliary"].append(write_new(ROOT/"preparation/materialization-payload.json",raw_payload,0o600,ROOT))
        for name,raw,origin in retained:
            boundary()
            actual=write_new(WORK/name,raw,0o644,WORK)
            report["copied"].append(dict(source_path=origin["path"],**actual))
            save(report_path,report)
        for name in NEW_PATHS:
            boundary()
            report["new_sources"].append(write_new(WORK/name,new[name],0o644,WORK))
            save(report_path,report)
        after_origins=[read(row["path"],row)[1] for row in report["source_origins_before"]]
        need(after_origins==report["source_origins_before"], "Copy origins changed")
        report["source_origins_after"]=after_origins
        after_tools=[read(row["path"],row)[1] for row in tools]
        need(after_tools==tools, "Qualified or external tools changed")
        report["tools_after"]=after_tools
        written=[]
        for name,row in wanted.items():
            _,actual=read(WORK/name,row)
            written.append(dict(actual,path=name))
        report["source_files"]=written
        report["source_count"]=len(written)
        report["source_bytes"]=sum(row["bytes"] for row in written)
        need(report["source_count"]==SOURCE_COUNT and report["source_bytes"]==SOURCE_BYTES,
             "Materialized source inventory differs")
        report["qualified_count"]=43;report["external_count"]=4
        report["copied_count"]=69;report["new_count"]=5
        report["controller_after"]=read(SELF,report["controller_before"])[1]
        report["python_after"]=read(PYTHON,report["python_before"])[1]
        need(report["controller_after"]==report["controller_before"] and
             report["python_after"]==report["python_before"], "Controller/interpreter changed")
        project_modules=sorted(name for name in sys.modules
            if name.startswith(("linux_dirent_","test_linux_dirent_","author_linux_dirent_","hia_")))
        need(project_modules==[], "Unexpected project import during byte materialization")
        report["source_imports"]=project_modules
        boundary()
        report["status"]="PASS"
    except BaseException as error:
        report["status"]="FAIL"
        report["primary_error"]=dict(type=type(error).__name__,message=str(error))
        report["traceback"]=traceback.format_exc()
        print(report["traceback"],file=sys.stderr,flush=True)
    report["elapsed_monotonic_ns"]=str(time.monotonic_ns()-began)
    return finish(report,report_path,old)

if __name__ == "__main__":
    raise SystemExit(main())

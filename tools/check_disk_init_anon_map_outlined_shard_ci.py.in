#!/usr/bin/env python3
"""Run one fixed anon-map shard and preserve complete original bytes.

The only child uses the unchanged original17640 Python model on ordinary
bytearrays. The original fixture, source ABI, source-model controls and limits
are unchanged. A whole persistent history stays in one of three fixed shards.
Per-shard success leaves whole-union qualification pending.
No author, compiler, linker, native library, provider, subject or guest runs.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/check_disk_init_anon_map_outlined_shard_ci.py"
WORKFLOW = ".github/workflows/anon-map-outlined-source-model-shards.yml"
DRIVER = "tools/check_disk_init_anon_map_outlined_source_shard.py"
ORIGINAL_DRIVER = "tools/check_disk_init_anon_map_outlined_source.py"
REVIEW = "validation/anon-map-outlined-source-shards-8180/independent-review.json"
REVIEW_ID = {
    "bytes": 9759,
    "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4",
    "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69"
}
MODEL_INPUTS = {
    "compatibility/disk-init-anon-map-outlined-abi.json": {
        "bytes": 5479,
        "sha256": "082d5801273518ff1db71396e57ca167c483844f56c8ec3f7f6a6d8355488294",
        "git_blob": "239999dbd85b13e24a4335edd12068c17850f6c7"
    },
    "compatibility/disk-init-anon-map-outlined-model-plan.json": {
        "bytes": 3855,
        "sha256": "ac0a14c0a694992afc6c05faaf9189f0fa61a9d80cdcb89aed8ac33d7f8b73e8",
        "git_blob": "ba2fb7f624128505f5fc3f316ea641d781f42192"
    },
    "compatibility/disk-init-anon-map-outlined-source-proof.json": {
        "bytes": 6381,
        "sha256": "938085e8765b7c4d4ee105357c3c75cd42709dd3e368c579c64442c2410939bd",
        "git_blob": "69037c80ab91e91472850fedf6574d4a8180862b"
    },
    "docs/disk-init-anon-map-outlined.md": {
        "bytes": 6328,
        "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589",
        "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053"
    },
    "src/disk_init_anon_map_outlined.hepta": {
        "bytes": 72419,
        "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4",
        "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275"
    },
    "tools/author_disk_init_anon_map_outlined.py": {
        "bytes": 11148,
        "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8",
        "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3"
    },
    "tools/check_disk_init_anon_map_outlined_source_shard.py": {
        "bytes": 63974,
        "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57",
        "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd"
    },
    "tools/check_disk_init_anon_map_outlined_source.py": {
        "bytes": 56419,
        "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497",
        "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78"
    },
    "validation/anon-map-outlined-source-8180/delivery-manifest.json": {
        "bytes": 7619,
        "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899",
        "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6"
    },
    "validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json": {
        "bytes": 2823,
        "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
        "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
    },
    "validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": {
        "bytes": 5667,
        "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec",
        "git_blob": "7e36f80594a843249aa91c66693684a266c5a150"
    },
    "validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md": {
        "bytes": 12791,
        "sha256": "5a16fa15408f59b306635dfaffce222e1246bcdc11850a1ced003f01bef10df5",
        "git_blob": "e0fe030d4f14e2e76b3cd7ae8660ecdb176df477"
    },
    "validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": {
        "bytes": 70222,
        "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a",
        "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"
    },
    "validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta": {
        "bytes": 70151,
        "sha256": "022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3",
        "git_blob": "d340872a8cba3643b8170e87b9f63fe5e5eb1fb4"
    },
    "validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py": {
        "bytes": 13899,
        "sha256": "35980efad6cf5ca612a18088d30d6feb96058bf4608db57af0509b6f885ea94d",
        "git_blob": "c0480e3f3bae95d5fda7b0bcc27c489774058e77"
    },
    "validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py": {
        "bytes": 27033,
        "sha256": "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a",
        "git_blob": "8fb9d238776a1fb41c13445e990dffea1c3335b6"
    },
    "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
        "bytes": 44786,
        "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
        "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
    },
    "validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py": {
        "bytes": 86483,
        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
    },
    "validation/anon-map-outlined-source-8180/structural-mapping.json": {
        "bytes": 29022,
        "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9",
        "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f"
    },
    "validation/anon-map-outlined-source-8180/text-readback.json": {
        "bytes": 705,
        "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618",
        "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7"
    }
}
SHARD_COUNT = 3
SHARD_CASE_COUNTS = (398, 393, 399)
FULL_INVENTORY_ID = {
    "bytes": 3288110,
    "sha256": "4d49df1f5c4f8fd5bab28a2cad1dc31b7ebe0b849d3fbbc5f65f05dee328b11e",
    "git_blob": "6979f7da4f67684b2eec7581e171c96e11fc4ee9",
}
FIXTURE_SELECTION_ID = {
    "bytes": 5547,
    "sha256": "8f6378aea4c348376ab7c7dddb492e353b7ad8ed4b6fd6e8797f006e0adce42d",
    "git_blob": "1026192eeab32139d9ae52e286feb80ebccb5cd9",
}
CHILD_TIMEOUT_SECONDS = 2400
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
MODEL_REPORT_SCHEMA = "heptakernel.anon-map-outlined-source-model-shard.v1"
MODEL_REPORT_STATUS = "SOURCE_MODEL_DIFFERENTIAL_SHARD_PASS"
CI_SCHEMA = "heptakernel.anon-map-outlined-source-shard-ci.v1"
CI_PASS_STATUS = "SOURCE_MODEL_SHARD_CI_PASS"
FILE_MARKER = "HEPTAKERNEL_ANON_SHARD_MODEL_FILE_V1"
PART_MARKER = "HEPTAKERNEL_ANON_SHARD_MODEL_PART_V1"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def serialized(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular file: " + str(path))
    need(0 <= info.st_size <= MAX_MEMBER_BYTES, "bounded regular file: " + str(path))
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "complete read: " + str(path))
    return raw

def safe_path(root, relative):
    rel = Path(relative)
    need(not rel.is_absolute() and bool(rel.parts) and all(p not in ("", ".", "..") for p in rel.parts),
         "fixed relative path")
    current = root
    for part in rel.parts:
        current = current / part
        need(not current.is_symlink(), "path symlink refused: " + str(current))
    need(current.resolve(strict=True).is_relative_to(root), "input within fixed root")
    return current

def remove_created(path, primary, label):
    try:
        path.unlink(missing_ok=True)
        return None
    except BaseException as cleanup:
        detail = {"operation": label, "type": type(cleanup).__name__, "message": str(cleanup)}
        try:
            primary.add_note(label + ": " + repr(detail))
        except BaseException:
            pass
        return detail

def save(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(read(path) == raw, "whole saved-byte readback")
    except BaseException as error:
        if created:
            remove_created(path, error, "remove partial newly created file")
        raise

def inventory(root):
    need(root.is_dir() and not root.is_symlink(), "regular output root")
    result, total = {}, 0
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "artifact symlink refused")
        if path.is_dir():
            continue
        raw = read(path)
        relative = path.relative_to(root).as_posix()
        total += len(raw)
        need(len(result) < MAX_ARCHIVE_FILES and total <= MAX_ARCHIVE_BYTES, "bounded complete archive inventory")
        result[relative] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result

def archive(run, output):
    before = inventory(run)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name, row in sorted(before.items()):
            raw = read(run / name)
            need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "member changed before archive")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "bounded compressed original evidence")
    need(inventory(run) == before, "all original run files stable through archive creation")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isfile() and member.name in before and member.name not in recovered,
                 "exact regular original archive members")
            handle = source.extractfile(member)
            need(handle is not None, "member byte stream")
            raw = handle.read(MAX_MEMBER_BYTES + 1)
            need(raw == read(run / member.name), "whole archive member bytes")
            recovered[member.name] = {**identity(raw), "mode": member.mode}
    need(recovered == before, "complete original archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.anon-map-outlined-source-shard-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw

def export_plan(named_raw):
    result, total = [], 0
    for name, raw in named_raw:
        encoded = base64.b64encode(raw).decode("ascii")
        need(base64.b64decode(encoded, validate=True) == raw, "complete export base64 roundtrip")
        total += len(encoded)
        result.append((name, raw, encoded))
    need(total <= MAX_LOG_BASE64_CHARS, "whole log export would exceed fixed bound; complete artifact retained")
    return result

def publish_original_bytes(name, raw, encoded):
    count = (len(encoded) + 4095) // 4096
    print(FILE_MARKER + " " + json.dumps({
        "name": name, **identity(raw), "encoding": "base64", "part_chars": 4096,
        "parts": count}, sort_keys=True), flush=True)
    for index in range(count):
        print(PART_MARKER + " " + json.dumps({
            "name": name, "index": index, "parts": count,
            "base64": encoded[index * 4096:(index + 1) * 4096]},
            sort_keys=True), flush=True)

def source_inputs():
    need(Path(__file__).resolve(strict=True) == (ROOT / OWN_PATH).resolve(strict=True),
         "active fixed observation entry path")
    saved = {}
    for relative, wanted in sorted(MODEL_INPUTS.items()):
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == wanted, "complete fixed model input: " + relative)
        saved[relative] = raw
    need(len(saved) == 20, "eighteen original inputs, original baseline driver and shard driver")
    review_raw = read(safe_path(ROOT, REVIEW))
    need(identity(review_raw) == REVIEW_ID, "complete independent source review")
    review = json.loads(review_raw)
    need(review["schema"] == "heptakernel.anon-map-outlined-source-shards-independent-review.v1"
         and review["status"] == "STATIC_SOURCE_REVIEW_PASS" and review["blocking_findings"] == [],
         "independent shard source review result")
    need({key: review["source"][key] for key in MODEL_INPUTS[DRIVER]} == MODEL_INPUTS[DRIVER],
         "review covers this exact shard driver")
    need(review["original_driver"] == MODEL_INPUTS[ORIGINAL_DRIVER]
         and review["source_preservation"]["original_core"] ==
         MODEL_INPUTS["validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"]["git_blob"]
         and review["source_preservation"]["changed_core_primitives_validator_or_alias_preconditions"] is False,
         "review preserves the original driver baseline, model and caller contract")
    saved[REVIEW] = review_raw
    for relative in (OWN_PATH, WORKFLOW):
        need(relative not in saved, "distinct CI source input")
        saved[relative] = read(safe_path(ROOT, relative))
    need(len(saved) == 23, "complete twenty-three CI source inputs")
    return saved

def run_original_driver(run, report, shard_index):
    command = [sys.executable, "-I", "-S", "-B", str(ROOT / DRIVER),
               "--root", str(ROOT), "--output", str(run / "model"),
               "--shard-index", str(shard_index)]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": CHILD_TIMEOUT_SECONDS}
    start_raw = serialized({"schema": "heptakernel.anon-map-shard-model-invocation-start.v1",
                            "command": declared, "driver": MODEL_INPUTS[DRIVER],
                            "process_start_not_yet_observed": True})
    save(run / "invocation-start.json", start_raw)
    report["command"] = dict(declared)
    stdout_path, stderr_path = run / "driver.stdout", run / "driver.stderr"
    process, problem, copied_stdout_bytes = None, None, 0
    started = time.monotonic()

    def forward_progress():
        nonlocal copied_stdout_bytes
        # Read only the prefix observed on this open descriptor.  The child
        # may append after fstat; final complete-file checks remain unchanged.
        need(not stdout_path.is_symlink(), "progress stdout symlink refused")
        with stdout_path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= MAX_MEMBER_BYTES,
                 "bounded regular progress stream")
            raw = stream.read(info.st_size)
            need(len(raw) == info.st_size, "complete observed progress prefix")
        need(len(raw) >= copied_stdout_bytes, "original child stdout truncated")
        suffix = raw[copied_stdout_bytes:]
        if suffix:
            sys.stdout.write(suffix.decode("ascii"))
            sys.stdout.flush()
            copied_stdout_bytes = len(raw)

    try:
        with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            report["model_driver_spawn_attempts"] = 1
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       cwd=ROOT, env=environment, close_fds=True)
            report["model_driver_process_starts"] = 1
            while process.poll() is None:
                remaining = CHILD_TIMEOUT_SECONDS - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError("the fixed ordinary source-model driver exceeded its timeout")
                try:
                    process.wait(timeout=min(5, remaining))
                except subprocess.TimeoutExpired:
                    forward_progress()
            forward_progress()
    except BaseException as error:
        problem = error
    finally:
        cleanup_errors = []
        if process is not None:
            try:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
            except BaseException as cleanup:
                cleanup_errors.append({"operation": "stop/wait original Python child",
                                       "type": type(cleanup).__name__, "message": str(cleanup)})
                if problem is None:
                    problem = cleanup
        result = {"schema": "heptakernel.anon-map-shard-model-invocation-result.v1",
                  "command": declared, "spawn_attempts": report["model_driver_spawn_attempts"],
                  "process_starts": report["model_driver_process_starts"],
                  "exit_code": process.returncode if process is not None else None,
                  "elapsed_seconds": round(time.monotonic() - started, 6),
                  "cleanup_errors": cleanup_errors}
        report["command"]["exit_code"] = result["exit_code"]
        report["command"]["elapsed_seconds"] = result["elapsed_seconds"]
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            try:
                if path.exists():
                    result[name] = identity(read(path))
                    report[name] = result[name]
            except BaseException as stream_error:
                result[name + "_read_error"] = {"type": type(stream_error).__name__,
                                               "message": str(stream_error)}
                if problem is None:
                    problem = stream_error
        if problem is not None:
            result["error"] = {"type": type(problem).__name__, "message": str(problem)}
        result_raw = serialized(result)
        try:
            save(run / "invocation-result.json", result_raw)
            report["invocation_start"] = identity(start_raw)
            report["invocation_result"] = identity(result_raw)
        except BaseException as receipt_error:
            if problem is None:
                problem = receipt_error
            else:
                try:
                    problem.add_note("invocation receipt: " + repr(receipt_error))
                except BaseException:
                    pass
    if problem is not None:
        raise problem
    need(result["exit_code"] == 0 and report["stderr"]["bytes"] == 0,
         "original ordinary model driver must exit zero with empty stderr")
    return start_raw, result_raw


def verify_original_model(run, saved, shard_index):
    model_root = run / "model"
    raw = read(model_root / "report.json")
    model = json.loads(raw)
    count = SHARD_CASE_COUNTS[shard_index]
    aliases = 6 if shard_index == 0 else 0
    need(model["schema"] == MODEL_REPORT_SCHEMA and model["status"] == MODEL_REPORT_STATUS,
         "complete positive original shard report")
    need(model["shard_count"] == SHARD_COUNT and model["shard_index"] == shard_index
         and model["combined_union_qualified"] is False,
         "exact shard identity and pending union boundary")
    need(model["source_root"] == str(ROOT) and model["source_input_count"] == 20,
         "original shard checkout and twenty complete source inputs")
    expected_inputs = {name: identity(saved[name]) for name in sorted(MODEL_INPUTS) if name != DRIVER}
    need(len(expected_inputs) == 19 and model["source_inputs"] == expected_inputs
         and model["driver"] == {"path": DRIVER, **MODEL_INPUTS[DRIVER]}
         and model["original_driver_baseline"] == MODEL_INPUTS[ORIGINAL_DRIVER],
         "nineteen original inputs and separate exact shard driver")
    need(model["original_full_fixture_inventory"] == FULL_INVENTORY_ID
         and model["full_planned_differential_cases"] == 1190
         and model["full_planned_history_count"] == 6,
         "unchanged full original plan and all six planned histories")
    need(model["completed_differential_cases"] == count
         and model["source_model_export_entries"] == model["source_model_export_returns"] == 2 * count
         and model["pre_entry_alias_attempts"] == model["pre_entry_alias_refusals"] == aliases,
         "complete shard entries and separate pre-entry alias refusals")
    core_path = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
    fixture_path = "validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py"
    loaded = model["verified_python_loads"]
    need(loaded["model_core"] == MODEL_INPUTS[core_path]
         and loaded["fixture_selected_from_complete_raw"] == MODEL_INPUTS[fixture_path]
         and loaded["model_loaded_from_same_verified_bytes"] is True
         and loaded["core_primitives_or_validator_changed"] is False
         and loaded["source_model_controls_rerun"] is False
         and loaded["new_interpreter_implemented"] is False,
         "unchanged original model and original pure fixture selection")
    need(set(model["source_structure"]) == {"original", "outlined"},
         "exact two original parsed source roles")
    for name in ("all_inputs_and_complete_artifacts_reread",
                 "full_expected_actual_buffers_and_guards_saved",
                 "full_ordered_access_journals_saved"):
        need(model[name] is True, "complete original evidence: " + name)
    for name in ("native_or_full_runtime_qualified", "stack_budget_qualified"):
        need(model[name] is False, "component qualification remains pending: " + name)
    expected_zero = {"author_processes": 0, "native_compilers": 0, "linkers": 0,
                     "native_subject_entries": 0, "native_library_loads": 0,
                     "providers": 0, "guests": 0, "privileged_operations": 0}
    need(model["executions"] == expected_zero, "no broadened model execution")
    need(model["remaining_component_policy_bytes"] == 76480
         and model["component_reservation_bytes"] == 65536,
         "original unqualified component stack observations retained")
    counts = model["counter_totals"]
    need(counts["completed_differential_cases"] == count
         and counts.get("contract_attempts", 0) == counts.get("contract_refusals", 0) == aliases,
         "original completed campaign and alias counters")
    for variant in ("original", "outlined"):
        need(counts[variant + "_export_attempts"] == counts[variant + "_export_returns"] == count,
             "every selected case returned for " + variant)
    replay = model["saved_trace_readback"]
    need(replay["ordinary_differential_cases"] == count
         and replay["contract_refusals"] == aliases
         and replay["source_entries_and_returns"] == 2 * count
         and replay["persistent_state_allocations"] == 4
         and replay["additional_HIA_calls_during_readback"] == 0
         and replay["extra_request_octet_reads"] == counts["extra_request_octet_reads"],
         "original driver saved-trace and two complete-history receipts")
    need(sum(replay["phase_counts"].values()) == count
         and type(replay["uncompressed_bytes"]) is int and replay["uncompressed_bytes"] > 0
         and re.fullmatch(r"[0-9a-f]{64}", replay["uncompressed_sha256"]) is not None,
         "whole saved trace receipt identity and phase counts")
    for variant in ("original", "outlined"):
        need(sum(replay["status_counts"][variant].values()) == count
             and 0 < replay["maximum_case_steps"][variant] <= 2000000
             and 0 < replay["maximum_case_depth"][variant] <= 32,
             "original per-source saved receipt bounds")
    ordinals = model["selected_global_ordinals"]
    need(type(ordinals) is list and len(ordinals) == count
         and all(type(value) is int and 1 <= value <= 1190 for value in ordinals)
         and ordinals == sorted(set(ordinals)),
         "complete ordered original global case ordinals")
    selection_raw = read(model_root / "shard-selection.json")
    selection = json.loads(selection_raw)
    need(identity(selection_raw) == model["shard_selection"]
         and selection["schema"] == "heptakernel.anon-map-outlined-source-shard-selection.v1"
         and selection["shard_count"] == SHARD_COUNT and selection["shard_index"] == shard_index
         and selection["original_full_fixture_inventory"] == FULL_INVENTORY_ID
         and selection["full_planned_differential_cases"] == 1190
         and selection["selected_planned_differential_cases"] == count
         and selection["global_ordinal_base"] == 1
         and selection["selected_global_ordinals"] == ordinals
         and len(selection["selected_case_names"]) == count
         and len(set(selection["selected_case_names"])) == count
         and selection["planned_pre_entry_alias_attempts"] == aliases,
         "complete original shard-selection receipt")
    need(selection["nonhistory_rule"] == "(global ordinal - 1) modulo3"
         and selection["history_rule"] ==
         "whole original history assigned by its actual planned seed modulo3"
         and selection["global_relative_order_preserved"] is True
         and selection["complete_original_fixture_and_RNG_construction_before_selection"] is True
         and selection["cross_shard_model_state_or_checkpoint_used"] is False
         and selection["combined_union_qualified"] is False,
         "unchanged selection rules and explicit union boundary")
    assignments = [
        {"history_ordinal": index, "lifetime": "original-map-history-" + str(index),
         "seed": 2026121208 + index, "shard_index": (2026121208 + index) % SHARD_COUNT}
        for index in range(6)]
    need(selection["all_history_assignments"] == assignments
         and model["ordinary_history_count"] == 2
         and selection["selected_histories"] == model["histories"]
         and len(model["histories"]) == 2,
         "six fixed lifetime assignments and two full selected histories")
    expected_lifetimes = [row["lifetime"] for row in assignments if row["shard_index"] == shard_index]
    need([row["lifetime"] for row in model["histories"]] == expected_lifetimes,
         "whole selected histories in original relative order")
    model_inventory = inventory(model_root)
    expected_paths = {"inputs/" + name for name in MODEL_INPUTS} | {
        "fixture-selection.json", "fixture-inventory.json", "shard-selection.json", "cases.jsonl.gz"}
    need(set(model_inventory) == expected_paths | {"report.json"} and len(model_inventory) == 25,
         "all twenty-five original shard model files")
    observed = {name: {key: row[key] for key in ("bytes", "sha256", "git_blob")}
                for name, row in model_inventory.items() if name != "report.json"}
    need(observed == model["artifact_inventory"] and model["artifact_count"] == len(observed) == 24,
         "all twenty-four original artifact identities; original report does not claim modes")
    need(all(row["mode"] & 0o400 and not row["mode"] & 0o7111
             and not row["mode"] & 0o022 for row in model_inventory.values()),
         "original readable nonexecutable model modes preserved without chmod")
    need(identity(read(model_root / "fixture-inventory.json")) == FULL_INVENTORY_ID
         and identity(read(model_root / "fixture-selection.json")) == FIXTURE_SELECTION_ID,
         "complete unchanged original plan and pure-fixture selection")
    for name in MODEL_INPUTS:
        need(read(model_root / "inputs" / name) == saved[name], "whole original model input snapshot: " + name)
    stdout_raw = read(run / "driver.stdout")
    lines = stdout_raw.decode("ascii").splitlines()
    need(bool(lines), "original child summary is present")
    summaries = [json.loads(line) for line in lines]
    need(summaries[-1] == {
        "status": MODEL_REPORT_STATUS, "shard_index": shard_index, "shard_count": SHARD_COUNT,
        "cases": count, "full_planned_cases": 1190, "source_entries": 2 * count,
        "alias_refusals": aliases, "report": identity(raw)},
        "original printed shard summary belongs to original raw report")
    expected_progress = list(range(25, count + 1, 25))
    if not expected_progress or expected_progress[-1] != count:
        expected_progress.append(count)
    need(len(summaries) - 1 == len(expected_progress), "all original shard progress lines")
    for row, completed in zip(summaries[:-1], expected_progress):
        need(row == {
            "event": "SOURCE_MODEL_SHARD_PROGRESS",
            "shard_count": SHARD_COUNT, "shard_index": shard_index,
            "last_global_ordinal": ordinals[completed - 1],
            "completed_differential_cases": completed,
            "original_returns": completed, "outlined_returns": completed,
            "planned_differential_cases": count, "full_planned_differential_cases": 1190},
            "actual original per-shard progress only")
    need(read(model_root / "report.json") == raw
         and read(model_root / "shard-selection.json") == selection_raw,
         "original report and selection bytes remain unchanged")
    return raw, {
        "shard_count": SHARD_COUNT, "shard_index": shard_index,
        "completed_differential_cases": count,
        "source_model_export_entries": 2 * count, "source_model_export_returns": 2 * count,
        "pre_entry_alias_attempts": aliases, "pre_entry_alias_refusals": aliases,
        "original_full_fixture_inventory": FULL_INVENTORY_ID,
        "original_shard_selection": identity(selection_raw),
        "original_model_source_input_count": 20, "original_model_regular_files": 25,
        "original_model_report": identity(raw),
        "original_model_artifacts": model_inventory,
        "original_model_report_not_reserialized": True,
        "original_model_modes_observed_and_preserved": True,
        "driver_reported_full_trace_readback": True,
        "combined_union_qualified": False,
        "independent_numeric_oracle_or_HIA_rerun_in_CI_wrapper": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--shard-index", type=int, choices=(0, 1, 2), required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:2] == (3, 12), "fixed Python3.12 execution family")
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / "build") and not output.exists()
         and not output.is_symlink(), "fresh checkout build output")
    output.mkdir(parents=True, mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    receipt = run / "report.json"
    report = {
        "schema": CI_SCHEMA, "status": "STARTED",
        "shard_count": SHARD_COUNT, "shard_index": args.shard_index,
        "combined_union_qualified": False,
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "source_commit": os.environ.get("GITHUB_SHA"), "source_ref": os.environ.get("GITHUB_REF"),
        "python_version": sys.version, "model_driver_spawn_attempts": 0,
        "model_driver_process_starts": 0, "author_process_starts": 0,
        "compiler_processes": 0, "linker_processes": 0, "native_subject_entries": 0,
        "provider_entries": 0, "library_loads": 0, "native_prelink_entries": 0,
        "guest_entries": 0, "runtime_activation": False, "full_linux_acceptance": "HOLD",
        "new_HIA_interpreter_or_validator": False,
        "independent_saved_data_qualification_performed_by_wrapper": False,
    }
    saved, invocation_raw, original_model_raw = {}, None, None
    expected_artifacts = None
    try:
        need(report["repository"] == "TrillionniumFoundation/HeptaKernel"
             and report["source_ref"] == "refs/heads/codex/hia-shared-vm-8180"
             and re.fullmatch(r"[0-9a-f]{40}", report["source_commit"] or ""),
             "fixed repository and development branch")
        saved = source_inputs()
        report["inputs"] = {name: identity(raw) for name, raw in sorted(saved.items())}
        report["source_input_count"] = len(saved)
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        invocation_raw = run_original_driver(run, report, args.shard_index)
        original_model_raw, checked = verify_original_model(run, saved, args.shard_index)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "whole original CI source and snapshot bytes reread: " + name)
        for name in ("stdout", "stderr"):
            need(identity(read(run / ("driver." + name))) == report[name],
                 "complete original command stream reread")
        need(read(run / "invocation-start.json") == invocation_raw[0]
             and read(run / "invocation-result.json") == invocation_raw[1],
             "complete original invocation observations reread")
        need(read(run / "model" / "report.json") == original_model_raw,
             "whole original model report retained")
        expected_artifacts = {
            "model/" + name: dict(row)
            for name, row in checked["original_model_artifacts"].items()}
        for name, raw in saved.items():
            expected_artifacts["inputs/" + name] = {**identity(raw), "mode": 0o600}
        for name in ("stdout", "stderr"):
            expected_artifacts["driver." + name] = {**report[name], "mode": 0o600}
        expected_artifacts["invocation-start.json"] = {**identity(invocation_raw[0]), "mode": 0o600}
        expected_artifacts["invocation-result.json"] = {**identity(invocation_raw[1]), "mode": 0o600}
        need(len(expected_artifacts) == 52 and inventory(run) == expected_artifacts,
             "all 52 current artifacts equal their previously verified original identities")
        report.update(checked)
        report.update(status=CI_PASS_STATUS, all_source_and_model_artifact_bytes_reread=True,
                      original_streams_reread=True, original_invocation_receipts_reread=True,
                      artifacts_excluding_ci_report=expected_artifacts)
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified CI PASS before secondary I/O")
        report.update(status="FAIL",
                      error={"type": type(error).__name__, "message": str(error),
                             "notes": list(getattr(error, "__notes__", ()))},
                      report_cleanup_error=cleanup,
                      retained_input_identities={name: identity(raw) for name, raw in saved.items()})
        # Preserve, but never rewrite or promote, any original child failure.
        try:
            child_failure = run / "model" / "failure.json"
            if child_failure.exists():
                report["original_child_failure"] = identity(read(child_failure))
        except BaseException as secondary:
            report["child_failure_read_error"] = {"type": type(secondary).__name__,
                                                 "message": str(secondary)}
        try:
            report["partial_artifact_inventory"] = inventory(run)
        except BaseException as secondary:
            report["partial_inventory_error"] = {"type": type(secondary).__name__,
                                                "message": str(secondary)}
    try:
        receipt_raw = serialized(report)
        save(receipt, receipt_raw)
        packed, manifest, manifest_raw = archive(run, output)
        if report["status"] == CI_PASS_STATUS:
            need(expected_artifacts is not None, "previously verified artifact baseline")
            expected_members = {**expected_artifacts,
                                "report.json": {**identity(receipt_raw), "mode": 0o600}}
            need(manifest["members"] == expected_members,
                 "all 53 archived identities equal the original verified bytes and CI receipt")
        named = [("evidence.tar.gz", packed),
                 ("archive-manifest.json", manifest_raw),
                 ("run/report.json", receipt_raw)]
        child_report = run / "model" / "report.json"
        if child_report.exists():
            child_raw = read(child_report)
            if original_model_raw is not None:
                need(child_raw == original_model_raw, "raw original child report before export")
            named.append(("run/model/report.json", child_raw))
        # Check the complete real encoded size before emitting any export marker.
        planned = export_plan(named)
        for name, raw, encoded in planned:
            publish_original_bytes(name, raw, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw, "all original export bytes finally reread")
        need(inventory(run) == manifest["members"], "all original members stable through log export")
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "last original source/snapshot byte comparison")
        # This final print belongs to the same protected export closure.
        print(json.dumps({"status": report["status"], "report": identity(receipt_raw),
                          "shard_index": args.shard_index, "shard_count": SHARD_COUNT,
                          "combined_union_qualified": False,
                          "archive": identity(packed),
                          "original_member_count": len(manifest["members"]),
                          "model_driver_process_starts": report["model_driver_process_starts"],
                          "original_model_report": report.get("original_model_report"),
                          "native_subject_entries": 0},
                         sort_keys=True), flush=True)
        return 0 if report["status"] == CI_PASS_STATUS else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove CI PASS after incomplete final export")
        failure = {
            "schema": "heptakernel.anon-map-outlined-source-shard-ci-export-failure.v1",
            "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup,
            "model_driver_spawn_attempts": report["model_driver_spawn_attempts"],
            "model_driver_process_starts": report["model_driver_process_starts"],
            "original_child_report_is_historical_and_not_rewritten": True,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "successful_GitHub_run_and_complete_final_export_required": True,
            "native_subject_entries": 0, "compiler_processes": 0, "linker_processes": 0}
        try:
            save(output / "export-failure.json", serialized(failure))
        except BaseException as secondary:
            try:
                error.add_note("failure receipt: " + repr(secondary))
            except BaseException:
                pass
        try:
            print(json.dumps(failure, sort_keys=True), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

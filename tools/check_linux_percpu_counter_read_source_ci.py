#!/usr/bin/env python3
"""Run one frozen ordinary bytearray campaign and preserve complete original bytes.

This file is staged as .py.in.  Activation and the matching workflow are owned by
the parent integrator after independent source review.  The only child is the
fixed Python campaign using unchanged model17640.  No author, compiler, linker,
native library, provider, emitted subject or guest is invoked.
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
OWN_PATH = "tools/check_linux_percpu_counter_read_source_ci.py"
WORKFLOW = ".github/workflows/linux-percpu-counter-read-source-model.yml"
DRIVER = "tools/check_linux_percpu_counter_read_source.py"
REVIEW = "validation/linux-percpu-counter-read-model-source-8180/independent-review.json"
REVIEW_ID = {
    "bytes": 11923,
    "sha256": "15f7055c2fcb059e402d47d82e49ee95a22fa57ce3ffdb93b10fcc7f9160b386",
    "git_blob": "2b34bd54d7144cb796fc7195c0fe3ed2a4e53b5d"
}
MODEL_INPUTS = {
    "src/linux_percpu_counter_read.hepta": {
        "bytes": 5192,
        "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7",
        "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c"
    },
    "compatibility/linux-percpu-counter-read-abi.json": {
        "bytes": 9810,
        "sha256": "9e098945692c6eb390b774a73d9150fd475a34a1cb1b6ededc4510848c1643ee",
        "git_blob": "743884a9dd93a5e10b3edea882c61d7148bbc1f4"
    },
    "compatibility/linux-percpu-counter-read-config-map.json": {
        "bytes": 4668,
        "sha256": "a9c7ae41493f710bf22ef89d5e5847c7a76df4bfe108df7f4eb780c638fa385f",
        "git_blob": "eeb08ea7c6fe3a76500a39e0c762ee1399716986"
    },
    "compatibility/linux-percpu-counter-read-source-relation.json": {
        "bytes": 18966,
        "sha256": "1a51bc68711a0a5f65cc241e32a0282e7d1fe2d4e48c6f05b3539e9ff0699dbd",
        "git_blob": "988d89e3a5e3fc8ec4ecffc81c55f580744611ab"
    },
    "docs/linux-percpu-counter-read.md": {
        "bytes": 5868,
        "sha256": "6fd650892c9f1d62ceef7a6907784e539f4e4ed2dbebe5923323b9dfc218ec54",
        "git_blob": "32762740ebed69c9b9df23cca67646ea9df334d0"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/linux/include/linux/percpu_counter.h": {
        "bytes": 6977,
        "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
        "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/linux/mm/util.c": {
        "bytes": 43965,
        "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
        "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/linux/lib/percpu_counter.c": {
        "bytes": 10932,
        "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
        "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
        "bytes": 5300,
        "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe",
        "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-fold-abi.json": {
        "bytes": 5882,
        "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61",
        "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
        "bytes": 2823,
        "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
        "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
        "bytes": 13305,
        "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
        "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
        "bytes": 17992,
        "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
        "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
    },
    "validation/linux-percpu-counter-read-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
        "bytes": 13948,
        "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
        "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
    },
    "validation/linux-percpu-counter-read-source-8180/delivery-manifest.json": {
        "bytes": 12143,
        "sha256": "73f8dcb6b74c72c3130f78ba6058bc60dbf228db7d2e417504e0f64011910b79",
        "git_blob": "9a778a99b30bf8c3fc0c06de5e9fed588c6c2f52"
    },
    "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
        "bytes": 44786,
        "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
        "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
    },
    "validation/linux-percpu-counter-read-source-review-8180/independent-review.json": {
        "bytes": 13614,
        "sha256": "fde16cc5fbfd200622e4e93b51ece0f6106a19320219c8a5ea5fc53efc3b009b",
        "git_blob": "434175e3f69df7ab3d566dd2601152aa19db09be"
    },
    "tools/check_linux_percpu_counter_add_batch_source.py": {
        "bytes": 59071,
        "sha256": "e77d90e049885a1a98ee944adc072c950cb144ded8f604ddc91f8f352906ba92",
        "git_blob": "a2cc6067424a9c5b299002a22133f69cc2dea5bf"
    },
    "tools/check_linux_percpu_counter_read_source.py": {
        "bytes": 54095,
        "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe",
        "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa"
    }
}
CHILD_TIMEOUT_SECONDS = 2400
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
MODEL_REPORT_SCHEMA = "heptakernel.linux-percpu-counter-read-source-model.v1"
MODEL_REPORT_STATUS = "SOURCE_MODEL_NUMERIC_PASS"
CI_SCHEMA = "heptakernel.linux-percpu-counter-read-source-model-ci.v1"
FILE_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_READ_MODEL_FILE_V1"
PART_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_READ_MODEL_PART_V1"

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
    manifest = {"schema": "heptakernel.linux-percpu-counter-read-model-ci-archive.v1",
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
    need(len(saved) == 19, "eighteen dependencies and original driver")
    review_raw = read(safe_path(ROOT, REVIEW))
    need(identity(review_raw) == REVIEW_ID, "complete independent source review")
    review = json.loads(review_raw)
    need(review["schema"] == "heptakernel.linux-percpu-counter-read-campaign-independent-review.v1"
         and review["status"] == "STATIC_SOURCE_REVIEW_PASS" and review["blocking_findings"] == [],
         "independent source review result")
    need({key: review["candidate"][key] for key in MODEL_INPUTS[DRIVER]} == MODEL_INPUTS[DRIVER],
         "review covers this exact driver")
    saved[REVIEW] = review_raw
    for relative in (OWN_PATH, WORKFLOW):
        need(relative not in saved, "distinct CI source input")
        saved[relative] = read(safe_path(ROOT, relative))
    need(len(saved) == 22, "complete twenty-two CI source inputs")
    return saved

def run_original_driver(run, report):
    command = [sys.executable, "-I", "-S", "-B", str(ROOT / DRIVER),
               "--root", str(ROOT), "--output", str(run / "model")]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": CHILD_TIMEOUT_SECONDS}
    start_raw = serialized({"schema": "heptakernel.percpu-counter-read-model-invocation-start.v1",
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
        result = {"schema": "heptakernel.percpu-counter-read-model-invocation-result.v1",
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


def verify_original_model(run, saved):
    model_root = run / "model"
    raw = read(model_root / "report.json")
    model = json.loads(raw)
    need(model["schema"] == MODEL_REPORT_SCHEMA and model["status"] == MODEL_REPORT_STATUS,
         "complete positive original source-model report")
    count = model["ordinary_case_count"]
    need(type(count) is int and 0 < count <= 3000, "actual bounded ordinary case count")
    actual = {"attempts": count + 6, "returns": count,
              "source_entries": count, "preentry_refusals": 6}
    need(model["actual_invocations"] == actual and model["source_parser_calls"] == 1
         and model["private_export_calls"] == 0, "actual entries versus pre-entry refusals")
    expected_inputs = {name: identity(saved[name]) for name in sorted(MODEL_INPUTS)}
    need(model["source_input_count"] == 19 and model["source_inputs"] == expected_inputs,
         "all nineteen original model source inputs")
    need(model["source"] == MODEL_INPUTS["src/linux_percpu_counter_read.hepta"], "exact original HIA source")
    core_path = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
    core = model["original_source_model"]
    need({key: core[key] for key in ("bytes", "sha256", "git_blob")} == MODEL_INPUTS[core_path]
         and core["path"] == core_path and core["loaded_from_same_verified_raw_bytes"] is True
         and core["cached_project_code_loaded"] is False and core["modified"] is False
         and core["step_limit"] == 2000000 and core["call_depth_limit"] == 32,
         "unchanged original model, verified source and original limits")
    structure = model["source_structure_from_original_parser"]
    for key, wanted in {"functions": 4, "blocks": 16, "statements": 71,
                        "internal_call_sites": 4, "imports": 0}.items():
        need(structure[key] == wanted, "original parser observation: " + key)
    for name in ("source_model_access_event_replaced", "source_model_subclassed",
                 "source_model_profile_hook_used", "original_source_or_limits_changed",
                 "runtime_activation", "genuine_accounting_observed",
                 "live_CPU_or_lock_authority_authenticated", "live_SMP_or_atomicity_qualified",
                 "actual_percpu_or_vm_committed_as_publication",
                 "actual_READ_ONCE_or_atomic_read_qualified",
                 "actual_count_producer_authenticated", "actual_configuration_authenticated",
                 "actual_caller_export_selection_qualified", "live_lock_IRQ_migration_qualified",
                 "actual_counter_update"):
        need(model[name] is False, "unchanged ordinary-only boundary: " + name)
    for name in ("complete_input_and_output_byte_transcript",
                 "preentry_alias_refusals_are_not_HIA_returns",
                 "complete_input_readback", "complete_artifact_readback"):
        need(model[name] is True, "original complete-byte observation: " + name)
    for name in ("compiler_invocations", "linker_invocations", "native_subject_entries",
                 "native_libraries_loaded", "native_prelink_entries", "provider_entries", "guest_entries"):
        need(model[name] == 0, "no broadened execution: " + name)
    need(model["full_linux_acceptance"] == "HOLD", "full-system boundary")
    trace = model["saved_trace_readback"]
    ledger = model["attempt_ledger_readback"]
    need(trace["rows"] == count + 6 and trace["counters"]["ordinary_rows"] == count
         and trace["counters"]["alias_rows"] == 6 and trace["HIA_calls_during_readback"] == 0
         and trace["all_original_row_bytes_reread"] is True
         and trace["all_roots_oracle_and_receipts_rechecked"] is True,
         "original driver complete saved trace verification")
    need(ledger["events"] == 2 * (count + 6) and ledger["complete_raw_equality"] is True
         and model["complete_original_receipts_saved"] == count + 6,
         "complete original attempt ledger and per-case receipts")
    need(model["raw_trace_identity"] == {"bytes": trace["uncompressed_bytes"], "sha256": trace["sha256"]},
         "whole decompressed raw trace identity")
    model_inventory = inventory(model_root)
    expected_paths = {"inputs/" + name for name in MODEL_INPUTS} | {
        "case-inventory.json", "cases.jsonl.gz", "attempt-ledger.jsonl", "trace-record-index.json"}
    need(set(model_inventory) == expected_paths | {"report.json"}, "all twenty-four original model files")
    observed = {name: row for name, row in model_inventory.items() if name != "report.json"}
    need(observed == model["artifact_inventory"] and len(observed) == 23,
         "all twenty-three original model artifact identities and modes")
    need(all(row["mode"] == 0o600 for row in model_inventory.values()), "original model artifact modes")
    need(identity(read(model_root / "case-inventory.json")) == model["finite_expected_inventory"]
         and identity(read(model_root / "trace-record-index.json")) == model["trace_row_index"]
         and identity(read(model_root / "attempt-ledger.jsonl")) == ledger["identity"],
         "complete original plan, row index and attempt ledger identities")
    for name in MODEL_INPUTS:
        need(read(model_root / "inputs" / name) == saved[name], "whole original model input snapshot: " + name)
    stdout_raw = read(run / "driver.stdout")
    lines = stdout_raw.decode("ascii").splitlines()
    need(bool(lines), "original child summary is present")
    summaries = [json.loads(line) for line in lines]
    final = summaries[-1]
    need(final["status"] == MODEL_REPORT_STATUS and final["report_identity"] == identity(raw)
         and final["report"] == str(model_root / "report.json")
         and final["actual_invocations"] == actual, "original printed summary belongs to original report")
    expected_progress = list(range(50, count + 1, 50))
    need(len(summaries) - 1 == len(expected_progress), "all actual fifty-case progress lines")
    for row, completed in zip(summaries[:-1], expected_progress):
        need(row == {"event": "percpu-counter-read-source-progress",
                     "completed_ordinary_returns": completed, "observed_source_entries": completed,
                     "recorded_rows": completed}, "actual progress counters only")
    need(read(model_root / "report.json") == raw, "original model report bytes remain unchanged")
    return raw, {
        "ordinary_case_count": count, "actual_invocations": actual,
        "original_model_source_input_count": 19, "original_model_regular_files": 24,
        "original_model_report": identity(raw),
        "original_model_artifacts": model_inventory,
        "original_model_report_not_reserialized": True,
        "driver_reported_full_trace_readback": True,
        "independent_numeric_oracle_or_HIA_rerun_in_CI_wrapper": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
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
        invocation_raw = run_original_driver(run, report)
        original_model_raw, checked = verify_original_model(run, saved)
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
        need(len(expected_artifacts) == 50 and inventory(run) == expected_artifacts,
             "all 50 current artifacts equal their previously verified original identities")
        report.update(checked)
        report.update(status="PASS", all_source_and_model_artifact_bytes_reread=True,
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
        if report["status"] == "PASS":
            need(expected_artifacts is not None, "previously verified artifact baseline")
            expected_members = {**expected_artifacts,
                                "report.json": {**identity(receipt_raw), "mode": 0o600}}
            need(manifest["members"] == expected_members,
                 "all 51 archived identities equal the original verified bytes and CI receipt")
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
                          "archive": identity(packed),
                          "original_member_count": len(manifest["members"]),
                          "model_driver_process_starts": report["model_driver_process_starts"],
                          "original_model_report": report.get("original_model_report"),
                          "native_subject_entries": 0},
                         sort_keys=True), flush=True)
        return 0 if report["status"] == "PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove CI PASS after incomplete final export")
        failure = {
            "schema": "heptakernel.linux-percpu-counter-read-model-ci-export-failure.v1",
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

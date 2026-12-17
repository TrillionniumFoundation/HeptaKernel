#!/usr/bin/env python3
"""Run one fixed ordinary Python source-model driver and seal original CI bytes.

The only child is the pinned Python driver using unchanged model17640.  No
compiler, linker, native library, subject, shadow provider or guest is invoked.
"""
from __future__ import annotations
import argparse
import ast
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
DRIVER = "tools/check_disk_init_anon_map_outlined_source.py"
WORKFLOW = ".github/workflows/anon-map-outlined-source-model.yml"
MANIFEST = "validation/anon-map-outlined-source-8180/delivery-manifest.json"
DRIVER_ID = {
    "bytes": 56419,
    "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497",
    "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78",
}
MANIFEST_ID = {
    "bytes": 7619,
    "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899",
    "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
}
CHILD_TIMEOUT_SECONDS = 2400

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular file: " + str(path))
    return path.read_bytes()

def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(read(path) == raw, "complete saved-byte readback")
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise

def serialized(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def inventory(run):
    result = {}
    for path in sorted(run.rglob("*")):
        if path.is_dir():
            continue
        raw = read(path)
        result[path.relative_to(run).as_posix()] = {
            **identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result

def archive(run, output):
    before = inventory(run)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as stream:
        for name, row in sorted(before.items()):
            raw = read(run / name)
            need(identity(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                 "archive member changed")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            stream.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(inventory(run) == before, "all original run files stable through archive")
    restored = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as stream:
        for member in stream.getmembers():
            need(member.isfile() and member.name in before and member.name not in restored,
                 "exact regular archive members")
            handle = stream.extractfile(member)
            need(handle is not None, "archive member bytes")
            raw = handle.read()
            need(raw == read(run / member.name), "whole archive member byte equality")
            restored[member.name] = {**identity(raw), "mode": member.mode}
    need(restored == before, "complete archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.anon-map-outlined-model-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    save(output / "archive-manifest.json", serialized(manifest))
    return packed, manifest


def publish_original_bytes(name, raw):
    encoded = base64.b64encode(raw).decode("ascii")
    count = (len(encoded) + 4095) // 4096
    print("HEPTAKERNEL_ANON_MODEL_FILE_V1 " + json.dumps({
        "name": name, **identity(raw), "encoding": "base64", "part_chars": 4096,
        "parts": count}, sort_keys=True), flush=True)
    for index in range(count):
        print("HEPTAKERNEL_ANON_MODEL_PART_V1 " + json.dumps({
            "name": name, "index": index, "parts": count,
            "base64": encoded[index * 4096:(index + 1) * 4096]},
            sort_keys=True), flush=True)


def source_inputs():
    saved = {MANIFEST: read(ROOT / MANIFEST), DRIVER: read(ROOT / DRIVER)}
    need(identity(saved[MANIFEST]) == MANIFEST_ID and identity(saved[DRIVER]) == DRIVER_ID,
         "fixed complete manifest and driver source")
    manifest = json.loads(saved[MANIFEST])
    need(manifest["schema"] == "heptakernel.anon-map-outlined-source-delivery.v1"
         and manifest["status"] == "SOURCE_ONLY_REMOTE_BYTES_FROZEN"
         and manifest["file_count"] == 17 and manifest["total_bytes"] == 469192,
         "exact source-delivery package")
    for row in manifest["files"]:
        name = row["path"]
        need(not Path(name).is_absolute() and ".." not in Path(name).parts and name not in saved,
             "unique relative fixed input path")
        path = (ROOT / name).resolve()
        need(path.is_relative_to(ROOT), "fixed input stays inside checkout")
        raw = read(path)
        need(identity(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
             "complete input binding: " + name)
        saved[name] = raw
    own_path = Path(__file__).resolve().relative_to(ROOT).as_posix()
    for name in (own_path, WORKFLOW):
        need(name not in saved, "distinct observation input")
        saved[name] = read(ROOT / name)
    need(len(saved) == 21, "complete twenty-one source inputs")
    return saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:2] == (3, 12), "fixed Python3.12 execution family")
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / "build") and not output.exists(), "fresh build output")
    output.mkdir(parents=True)
    run = output / "run"
    run.mkdir()
    report = {
        "schema": "heptakernel.anon-map-outlined-source-model-ci.v1", "status": "STARTED",
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "source_commit": os.environ.get("GITHUB_SHA"), "source_ref": os.environ.get("GITHUB_REF"),
        "python_version": sys.version, "model_driver_process_starts": 0,
        "author_process_starts": 0, "compiler_processes": 0, "linker_processes": 0,
        "native_subject_entries": 0, "provider_entries": 0, "library_loads": 0,
        "guest_entries": 0, "runtime_activation": False, "full_linux_acceptance": "HOLD",
        "new_HIA_interpreter_or_validator": False,
    }
    saved = {}
    receipt = run / "report.json"
    try:
        need(report["repository"] == "TrillionniumFoundation/HeptaKernel"
             and report["source_ref"] == "refs/heads/codex/hia-shared-vm-8180"
             and re.fullmatch(r"[0-9a-f]{40}", report["source_commit"] or ""),
             "fixed repository and development branch")
        saved = source_inputs()
        parsed = ast.parse(saved[DRIVER], filename=DRIVER)
        forbidden = {"subprocess", "ctypes", "mmap", "cffi"}
        need(not any((isinstance(node, ast.Import) and
                      any(alias.name.split(".")[0] in forbidden for alias in node.names)) or
                     (isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in forbidden)
                     for node in ast.walk(parsed)), "driver has no native or process import path")
        report["driver_Python_AST_parsed"] = True
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        report["inputs"] = {name: identity(raw) for name, raw in saved.items()}
        command = [sys.executable, "-I", "-S", "-B", str(ROOT / DRIVER),
                   "--root", str(ROOT), "--output", str(run / "model")]
        environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
        report["command"] = {"argv": command, "cwd": str(ROOT), "environment": environment,
                             "timeout_seconds": CHILD_TIMEOUT_SECONDS}
        started = time.monotonic()
        stdout_path, stderr_path = run / "driver.stdout", run / "driver.stderr"
        copied_stdout_bytes = 0
        def forward_progress():
            nonlocal copied_stdout_bytes
            raw = read(stdout_path)
            need(len(raw) >= copied_stdout_bytes, "child stdout unexpectedly truncated")
            suffix = raw[copied_stdout_bytes:]
            if suffix:
                sys.stdout.write(suffix.decode("ascii"))
                sys.stdout.flush()
                copied_stdout_bytes = len(raw)
        with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       cwd=ROOT, env=environment, close_fds=True)
            report["model_driver_process_starts"] = 1
            try:
                while process.poll() is None:
                    remaining = CHILD_TIMEOUT_SECONDS - (time.monotonic() - started)
                    if remaining <= 0:
                        raise TimeoutError("ordinary source-model driver exceeded its fixed timeout")
                    try:
                        process.wait(timeout=min(5, remaining))
                    except subprocess.TimeoutExpired:
                        forward_progress()
                forward_progress()
            except BaseException:
                process.kill()
                process.wait()
                raise
            finally:
                report["command"]["exit_code"] = process.returncode
                report["command"]["elapsed_seconds"] = round(time.monotonic() - started, 6)
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            path.chmod(0o600)
            report[name] = identity(read(path))
        need(report["command"]["exit_code"] == 0 and report["stderr"]["bytes"] == 0,
             "ordinary source-model driver refused")
        model_raw = read(run / "model" / "report.json")
        model = json.loads(model_raw)
        need(model["schema"] == "heptakernel.anon-map-outlined-source-model.v1"
             and model["status"] == "SOURCE_MODEL_DIFFERENTIAL_PASS",
             "complete positive ordinary-model receipt")
        count = model["completed_differential_cases"]
        need(type(count) is int and 0 < count <= 3000
             and model["source_model_export_entries"] == model["source_model_export_returns"] == 2 * count
             and model["pre_entry_alias_attempts"] == model["pre_entry_alias_refusals"] == 6,
             "source calls versus pre-entry contract refusals")
        need(model["all_inputs_and_complete_artifacts_reread"] is True
             and model["full_expected_actual_buffers_and_guards_saved"] is True
             and model["full_ordered_access_journals_saved"] is True
             and model["native_or_full_runtime_qualified"] is False
             and model["stack_budget_qualified"] is False
             and all(value == 0 for value in model["executions"].values()),
             "ordinary-only qualification boundary")
        need(model["verified_python_loads"]["model_core"]["git_blob"] ==
             "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
             and model["verified_python_loads"]["model_loaded_from_same_verified_bytes"] is True
             and model["verified_python_loads"]["core_primitives_or_validator_changed"] is False
             and model["verified_python_loads"]["new_interpreter_implemented"] is False,
             "unchanged fixed source model")
        need(model["saved_trace_readback"]["ordinary_differential_cases"] == count
             and model["saved_trace_readback"]["contract_refusals"] == 6
             and model["saved_trace_readback"]["additional_HIA_calls_during_readback"] == 0,
             "whole saved trace replay scope")
        model_inventory = inventory(run / "model")
        observed = {name: {key: row[key] for key in ("bytes", "sha256", "git_blob")}
                    for name, row in model_inventory.items() if name != "report.json"}
        need(observed == model["artifact_inventory"]
             and len(observed) == model["artifact_count"], "every original model artifact reread")
        for name, raw in saved.items():
            need(read(ROOT / name) == raw == read(run / "inputs" / name), "all source/snapshot bytes reread")
        for name in ("stdout", "stderr"):
            need(identity(read(run / ("driver." + name))) == report[name], "original full command streams reread")
        need(read(run / "model" / "report.json") == model_raw, "original model JSON bytes retained")
        report.update(status="PASS", model_report=identity(model_raw),
                      completed_differential_cases=count,
                      source_model_entries=2 * count, source_model_returns=2 * count,
                      pre_entry_contract_refusals=6,
                      source_input_count=len(saved),
                      all_source_and_model_artifact_bytes_reread=True,
                      original_streams_reread=True,
                      artifacts_excluding_ci_report=inventory(run))
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error)},
                      retained_inputs={name: identity(raw) for name, raw in saved.items()})
    try:
        save(receipt, serialized(report))
        packed, manifest = archive(run, output)
        publish_original_bytes("evidence.tar.gz", packed)
        manifest_raw = read(output / "archive-manifest.json")
        publish_original_bytes("archive-manifest.json", manifest_raw)
        publish_original_bytes("run/report.json", read(receipt))
        need(read(output / "evidence.tar.gz") == packed, "archive final byte readback after log export")
        need(inventory(run) == manifest["members"], "all run originals stable through log export")
    except BaseException as error:
        # save() deletes a receipt that failed its own final readback.  A
        # separately verified child report is retained as historical evidence.
        failure = {"schema": "heptakernel.anon-map-outlined-model-ci-export-failure.v1",
                   "status": "FAIL", "error": {"type": type(error).__name__, "message": str(error)},
                   "model_driver_process_starts": report["model_driver_process_starts"],
                   "native_subject_entries": 0}
        try:
            save(output / "export-failure.json", serialized(failure))
        except BaseException:
            pass
        print(json.dumps(failure, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps({"status": report["status"], "report": identity(read(receipt)),
                     "archive": identity(packed),
                     "model_driver_process_starts": report["model_driver_process_starts"],
                     "native_subject_entries": 0}, sort_keys=True), flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

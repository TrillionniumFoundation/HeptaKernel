#!/usr/bin/env python3
"""Preserve completed scalar-task bytes only; execute no project code."""
import base64
import hashlib
import importlib.util
import json
import os
import sys
import time
import traceback
from pathlib import Path

TASK = Path(__file__).resolve().parent
CONFIG_PATH = TASK / "archive-config.json"
CONFIG = json.loads(CONFIG_PATH.read_bytes())
ORIGINAL = Path("/data/heptakernel-284970-build/waitid-admission-fba42e-96")
EXPECTED_TASK = ORIGINAL.with_name(ORIGINAL.name + "-archive01")

def identity(path):
    path = Path(path)
    size = path.stat().st_size
    sha256 = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(size).encode() + b"\0")
    count = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            count += len(chunk)
            sha256.update(chunk)
            git.update(chunk)
    assert count == size
    return dict(path=str(path), bytes=count, sha256=sha256.hexdigest(),
                git_blob_sha1=git.hexdigest())

def save(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    with Path(path).open("xb") as stream:
        stream.write(raw)
    return identity(path)

def page_archive(result):
    archive = Path(result["archive_path"])
    before = identity(archive)
    assert before == result["archive_identity"]
    directory = TASK / "transfer"
    directory.mkdir(mode=0o700)
    pages = []
    raw_hash = hashlib.sha256()
    total = 0
    with archive.open("rb") as stream:
        while raw := stream.read(48000):
            index = len(pages)
            text = base64.b64encode(raw)
            path = directory / ("originals.tar.xz.%05d.b64" % index)
            with path.open("xb") as output:
                output.write(text)
            readback = path.read_bytes()
            assert base64.b64decode(readback, validate=True) == raw
            pages.append(dict(index=index, offset=total, raw_bytes=len(raw),
                              raw_sha256=hashlib.sha256(raw).hexdigest(),
                              file=identity(path)))
            raw_hash.update(raw)
            total += len(raw)
    assert total == before["bytes"] and raw_hash.hexdigest() == before["sha256"]
    assert identity(archive) == before
    manifest = dict(
        schema="heptakernel.completed-task-original-archive-transfer.v1",
        status="PASS", archive=before, page_raw_bytes=48000, page_count=len(pages),
        pages=pages, raw_join_sha256=raw_hash.hexdigest(),
        all_page_bytes_read_back_and_base64_decoded=True,
        source_archive_unchanged=True, new_project_executions=0)
    return save(directory / "manifest.json", manifest)

started = time.monotonic()
report = dict(
    schema="heptakernel.completed-waitid-admission-original-archive-execution.v1",
    status="FAILED", original_job=CONFIG["original_job"],
    original_directory=CONFIG["original_directory"],
    source_commit=CONFIG["source_commit"], source_tree=CONFIG["source_tree"],
    base_source_commit=CONFIG["base_source_commit"],
    project_verifier_executions=0, new_native_executions=0,
    new_guest_executions=0, new_linux_executions=0,
    original_jobs_restarted=False, runtime_qualified_changed=False,
    full_linux_acceptance="HOLD", source_reports_reencoded=False)
try:
    assert TASK == EXPECTED_TASK and str(TASK) == CONFIG["task"]
    assert not TASK.is_symlink() and not ORIGINAL.is_symlink()
    assert str(ORIGINAL) == CONFIG["original_directory"]
    assert CONFIG["original_job"] == "1a287706f59-774e-437a"
    assert CONFIG["engine"]["selections"] == [
        dict(name="original-waitid-scalar-task", path=str(ORIGINAL), recursive=True)]
    assert all(Path(path).is_relative_to(ORIGINAL)
               for path in CONFIG["engine"]["expected_files"])
    assert not TASK.is_relative_to(ORIGINAL) and not ORIGINAL.is_relative_to(TASK)
    assert sys.executable == "/usr/bin/python3.12" and not sys.flags.optimize
    python = identity(Path(sys.executable).resolve())
    assert python["sha256"] == CONFIG["python_sha256"]
    engine_path = TASK / "archive_engine.py"
    engine_id = identity(engine_path)
    assert engine_id["sha256"] == CONFIG["engine_sha256"]
    assert engine_id["git_blob_sha1"] == CONFIG["engine_blob"]
    own_inputs = {path.name: identity(path) for path in (
        CONFIG_PATH, Path(__file__).resolve(), engine_path, TASK / "archive-launcher.py")}
    specification = importlib.util.spec_from_file_location(
        "completed_task_original_evidence_archive_engine", engine_path)
    engine = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(engine)
    result = engine.run(CONFIG["engine"], TASK)
    assert result["status"] == "PASS"
    assert result["final_original_paths_types_metadata_and_bytes_unchanged"] is True
    assert result["every_archive_member_reopened_and_verified"] is True
    assert result["every_raw_volume_reopened_and_verified"] is True
    transfer = page_archive(result)
    assert all(identity(TASK / name) == row for name, row in own_inputs.items())
    report.update(status="PASS", engine=engine_id, python=python,
                  archive=result, transfer_manifest=transfer,
                  archiver_inputs=own_inputs, archiver_inputs_unchanged=True,
                  selected_originals_read_only=True,
                  original_runtime_source_and_other_jobs_not_written=True)
except BaseException as error:
    report.update(error_type=type(error).__name__, error=str(error),
                  traceback=traceback.format_exc())
    traceback.print_exc()
    raise
finally:
    report["duration_seconds"] = time.monotonic() - started
    save(TASK / "archive-execution-report.json", report)
    print(json.dumps({key: report[key] for key in
                      ("status", "error", "duration_seconds", "transfer_manifest")
                      if key in report}, sort_keys=True), flush=True)

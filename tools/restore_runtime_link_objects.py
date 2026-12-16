#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore exactly ninety original HIA objects as nonexecutable evidence.

The fixed original build report determines the ordered object set. No object,
compiler, assembler, linker, library, prelink, provider or guest is executed.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import zipfile


SOURCE = "255dbe3992576596bbbf57732f1fc01cb13714db"
RUN, JOB, ARTIFACT = 49768412257, 153320641648, 17003328898
ARCHIVE_BYTES = 1092055190
ARCHIVE_SHA = "d77680877407856bbf4115d3fda20751deb4f50b7529771b537c179444eafe36"
SELECTION_SHA = "bc19edf8e170920ac5af961d9df29c7b2a0d4424b89e66fa4af996859c1d8ddd"
BUILD_SHA = "437890afc70866b9ee660ef33b750562e561dbdd47f952d586b982715207edbd"
WORKFLOW_BLOB = "2157b40f2c22487f40c2cc595445ac5a197ddf95"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    digest, count = hashlib.sha256(), 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            count += len(block)
            digest.update(block)
    return {"bytes": count, "sha256": digest.hexdigest()}


def safe_name(name):
    path = PurePosixPath(name)
    need(name and not path.is_absolute() and ".." not in path.parts
         and "\\" not in name and "\x00" not in name and str(path) == name.rstrip("/"),
         "unsafe archive member")
    return path


def write_raw(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(path.read_bytes() == raw, "retained bytes differ")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "run", "jobs", "artifact", "source-workflow", "selection", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    need(not args.output.exists(), "output must be new")
    input_paths = {"api-run.json": args.run, "api-jobs.json": args.jobs,
                   "api-artifact.json": args.artifact, "source-workflow.yml": args.source_workflow,
                   "selection.json": args.selection}
    inputs = {name: path.read_bytes() for name, path in input_paths.items()}
    need(sha(inputs["selection.json"]) == SELECTION_SHA, "fixed selection differs")
    selection = json.loads(inputs["selection.json"])
    need((selection["source_commit"], selection["run_id"], selection["job_id"],
          selection["artifact_id"], selection["archive_bytes"], selection["archive_sha256"])
         == (SOURCE, RUN, JOB, ARTIFACT, ARCHIVE_BYTES, ARCHIVE_SHA), "selection lineage")
    run = json.loads(inputs["api-run.json"])
    need((run["id"], run["head_sha"], run["event"], run["run_attempt"], run["status"], run["conclusion"])
         == (RUN, SOURCE, "push", 1, "completed", "success"), "original run differs")
    jobs = json.loads(inputs["api-jobs.json"])["jobs"]
    jobs = [job for job in jobs if job["id"] == JOB]
    need(len(jobs) == 1, "original job missing or duplicated")
    job = jobs[0]
    need(job["run_id"] == RUN and job["status"] == "completed" and job["conclusion"] == "success"
         and len(job["steps"]) == 34 and all(step["status"] == "completed"
         and step["conclusion"] == "success" for step in job["steps"]), "original job differs")
    artifact = json.loads(inputs["api-artifact.json"])
    need((artifact["id"], artifact["name"], artifact["size_in_bytes"], artifact["digest"], artifact["expired"])
         == (ARTIFACT, "native-ext2-vfs-syscall-" + SOURCE, ARCHIVE_BYTES, "sha256:" + ARCHIVE_SHA, False),
         "original artifact differs")
    need(artifact["workflow_run"]["id"] == RUN and artifact["workflow_run"]["head_sha"] == SOURCE,
         "artifact source differs")
    workflow = inputs["source-workflow.yml"]
    need(hashlib.sha1(b"blob " + str(len(workflow)).encode() + b"\0" + workflow).hexdigest()
         == WORKFLOW_BLOB, "original workflow differs")
    archive_id = identity(args.archive)
    need(archive_id == {"bytes": ARCHIVE_BYTES, "sha256": ARCHIVE_SHA}, "whole original ZIP differs")
    rows = selection["members"]
    need(len(rows) == selection["member_count"] == 90 and len({row["path"] for row in rows}) == 90
         and sum(row["bytes"] for row in rows) == selection["total_bytes"] == 2352080,
         "ordered object inventory differs")
    for index, row in enumerate(rows):
        safe_name(row["path"])
        need(row["index"] == index and row["path"].endswith(".o"), "object ordering")
    source_report = selection["source_build_report"]
    need(source_report == {"path": "disk-init-runtime/current/report.json", "bytes": 30745892,
                           "sha256": BUILD_SHA}, "source build report identity")
    retained = []
    with zipfile.ZipFile(args.archive) as archive:
        infos = archive.infolist()
        need(len(infos) == len({i.filename for i in infos}), "duplicate ZIP member")
        by_name = {info.filename: info for info in infos}
        for name in [source_report["path"]] + [row["path"] for row in rows]:
            safe_name(name)
            info = by_name[name]
            mode = info.external_attr >> 16
            need(not info.is_dir() and not stat.S_ISLNK(mode)
                 and stat.S_IFMT(mode) in (0, stat.S_IFREG) and not info.flag_bits & 1,
                 "nonregular or encrypted retained member")
        raw = archive.read(source_report["path"])
        need(len(raw) == source_report["bytes"] and sha(raw) == BUILD_SHA, "original report bytes differ")
        build = json.loads(raw)
        native = build["native"]
        need(build["status"] == "BUILT" and build["native_linked_object_count"] == 90
             and native["linked_object_count"] == 90, "original object count")
        prefix = selection["source_absolute_prefix"]
        need(prefix == "/__w/HeptaKernel/HeptaKernel/build/", "source path prefix")
        need(native["object_paths"] == [prefix + row["path"] for row in rows]
             and native["object_sha256"] == [row["sha256"] for row in rows], "full original object binding")
        args.output.mkdir(parents=True)
        for row in rows:
            raw = archive.read(row["path"])
            need(len(raw) == row["bytes"] and sha(raw) == row["sha256"], "original object differs")
            need(raw[:6] == b"\x7fELF\x02\x01", "original object ELF identification")
            destination = args.output / "retained" / safe_name(row["path"])
            write_raw(destination, raw)
            retained.append({**row, "mode": "0600", "full_byte_readback": True})
    for name, raw in inputs.items():
        need(input_paths[name].read_bytes() == raw, "input changed during restoration")
        write_raw(args.output / name, raw)
    need(identity(args.archive) == archive_id, "archive changed during restoration")
    for row in rows:
        need(identity(args.output / "retained" / row["path"])
             == {key: row[key] for key in ("bytes", "sha256")}, "final object readback differs")
    result = {"schema": "heptakernel.original-runtime-object-restoration.v1", "status": "PASS",
              "source_commit": SOURCE, "source_run": RUN, "source_job": JOB, "source_artifact": ARTIFACT,
              "original_archive": archive_id, "source_build_report": source_report,
              "source_build_report_was_read_in_full": True, "source_build_report_retained_in_this_export": False,
              "ordered_object_set_bound_to_original_report": True, "retained_objects": retained,
              "object_count": 90, "object_bytes": 2352080, "selection_sha256": SELECTION_SHA,
              "files_executed": 0, "compiler_calls": 0, "linker_calls": 0, "library_loads": 0,
              "native_prelink_calls": 0, "subject_entries": 0, "guest_runs": 0,
              "runtime_activation": False, "new_provider_qualification": False,
              "full_linux_acceptance": "HOLD"}
    write_raw(args.output / "readback.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps({key: result[key] for key in ("status", "object_count", "object_bytes",
          "files_executed", "source_commit", "new_provider_qualification")}, sort_keys=True))


if __name__ == "__main__":
    main()

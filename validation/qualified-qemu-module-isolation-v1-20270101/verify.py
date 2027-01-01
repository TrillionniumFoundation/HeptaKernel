#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the complete module-isolation observation archive without execution."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

ROOT = Path(__file__).resolve().parent
def require(condition, detail):
    if not condition:
        raise ValueError(detail)

manifest = json.loads((ROOT / "manifest.json").read_bytes())
archive = ROOT / "evidence.tar.xz"
raw = archive.read_bytes()
require(len(raw) == manifest["archive"]["bytes"], "archive byte count")
require(hashlib.sha256(raw).hexdigest() == manifest["archive"]["sha256"], "archive identity")
observed = {}
with tarfile.open(archive, "r:xz") as stream:
    for member in stream:
        name = PurePosixPath(member.name)
        require(str(name) == member.name and not name.is_absolute() and ".." not in name.parts, "archive path")
        require(member.isfile() and not member.issparse(), "non-regular archive member")
        require(member.name not in observed and member.name in manifest["files"], "archive member set")
        row = manifest["files"][member.name]
        data = stream.extractfile(member).read()
        require(len(data) == member.size == row["bytes"] and member.mode == row["mode"], "member size or mode")
        require(hashlib.sha256(data).hexdigest() == row["sha256"], "member digest")
        observed[member.name] = data
require(set(observed) == set(manifest["files"]), "complete archive inventory")
require(sum(map(len, observed.values())) == manifest["payload_bytes"], "complete payload size")
report = json.loads(observed["final/report.json"])
preparation = json.loads(observed["final/inputs/report.json"])
require(report["status"] == "PASS" and report["guest_boots_passed"] == 8, "final guest result")
require(report["negative_startup_controls"] == 2, "negative startup controls")
require(report["new_hia_compiler_invocations"] == report["new_hia_subject_calls"] == 0, "scope")
require(report["runtime_files_preserved"] == 171 and report["host_modules_preserved"], "runtime preservation")
require(preparation["runtime"]["manifest"]["sha256"] == "05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24", "original manifest pin")
require(preparation["runtime"]["original_launcher"]["sha256"] == "ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6", "original wrapper pin")
require(preparation["runtime"]["binary"]["sha256"] == "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067", "original emulator pin")
for name, identity in (("original-runtime/manifest.json", preparation["runtime"]["manifest"]),
                       ("original-runtime/run-qemu", preparation["runtime"]["original_launcher"])):
    require(hashlib.sha256(observed[name]).hexdigest() == identity["sha256"], "original runtime source")
for side in ("namespace_dependencies", "python_dependencies"):
    for row in preparation[side]["files"]:
        name = "launcher-dependencies/" + row["path"].lstrip("/")
        require(name in observed and hashlib.sha256(observed[name]).hexdigest() == row["sha256"], "launcher dependency")
expected = {("pc", 35), ("pc", 45), ("q35", 35), ("q35", 45)}
cohorts = {"isolated": set(), "foreign-masked-command": set(), "foreign-original": set()}
for launch in report["launches"]:
    kind = launch["kind"]
    require(kind in cohorts, "unknown launch cohort")
    for field in ("stdout", "stderr"):
        original = Path(launch[field]["path"])
        relative = original.relative_to(Path(report["output"])).as_posix()
        name = "final/" + relative
        require(name in observed, "missing original process stream")
        require(hashlib.sha256(observed[name]).hexdigest() == launch[field]["sha256"], "process stream identity")
    stdout = observed["final/" + Path(launch["stdout"]["path"]).name]
    stderr = observed["final/" + Path(launch["stderr"]["path"]).name]
    item = (launch["machine"], launch["expected_exit"])
    require(item not in cohorts[kind], "duplicate launch")
    cohorts[kind].add(item)
    if kind == "foreign-original":
        require(launch["returncode"] != launch["expected_exit"], "foreign original unexpectedly passed")
        require(b"Only modules from the same build" in stderr, "original mismatch not reproduced")
    else:
        require(launch["returncode"] == launch["expected_exit"] and not stdout and not stderr, "guest return or streams")
        image = Path(launch["image"]["path"]).relative_to(Path(report["output"])).as_posix()
        require(hashlib.sha256(observed["final/" + image]).hexdigest() == launch["image"]["sha256"], "guest image")
require(cohorts["isolated"] == cohorts["foreign-masked-command"] == expected, "complete PC/Q35 exit matrix")
require(cohorts["foreign-original"] == {("pc", 45), ("q35", 45)}, "complete negative matrix")
controls = report["readback_controls"]
require({row["name"] for row in controls} == {"wrong-module-destination", "missing-upgrade-mounts",
                                           "missing-dependency-bindings"}, "readback-control inventory")
require(len(controls) == 3 and all(row["refused"] for row in controls), "readback controls")
print(json.dumps(dict(status="PASS", files_verified=len(observed), payload_bytes=manifest["payload_bytes"],
                      direct_launcher_guests=4, foreign_masked_command_guests=4,
                      foreign_original_refusals=2, readback_controls=3, new_guest_executions=0,
                      new_compiler_invocations=0, new_library_loads=0), sort_keys=True))

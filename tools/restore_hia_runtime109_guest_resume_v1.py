#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the exact failed runtime109 artifact without rebuilding its images.

Only the two consumer files outside the recorded 971-file build closure change.
Both archived source trees, reports, ELF images and historical clocks retain
their original bytes and paths. Inspection and transport do not qualify a guest.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Retained runtime109 restoration requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_runtime105_checkpoint_v1 as strict
from restore_hia_runtime105_failed_diagnostic_v1 import write_member

SCHEMA = "heptakernel.retained-runtime109-guest-restoration.v1"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
RUN_ID, ARTIFACT_ID = 53261834093, 18457110826
SOURCE_COMMIT = "33eb1772c7de1a311ec491fef1376dbc0664f26c"
FIX_COMMIT = "b000d39d7083b8dc66ea7090698d76012a31237c"
NAME = "umask-runtime109-53261834093-1"
ORIGINAL109 = Path("/__w/_temp") / NAME
ORIGINAL105 = Path("/__w/_temp/production-kernel-entry-v3-52919358826-1")
SOURCE105 = Path("/__w/HeptaKernel/HeptaKernel")
SOURCE109 = Path("/__w/_temp/umask-runtime109-source-53261834093-1")
ORIGINAL_ROOTS = (ORIGINAL109, ORIGINAL105, SOURCE105, SOURCE109)
BUILD_REL = "runtime109-campaign/build/report.json"
NESTED_NAME = "production-kernel-entry-v3-52919358826-1"
NESTED_MEMBER = "evidence/restoration/archive-members/" + NESTED_NAME + ".tar.xz"
ZIP_PIN = (232954794, "e9503f1e5024ebd02e6d0b775513064be7b0ea95d00ba316de3fb9734adbb232")
ARCHIVE_PIN = (229426212, "a5f5feb1fd5508dc57bf7247f0a3c6cb2c21fd901510a566410d90cf0cc4e36d")
INDEX_PIN = (3528206, "62d23fb336a0b985869ecacfd830bd00ec65b8287b2e2a3d4df72b0fe1ed0a61")
NESTED_ARCHIVE_PIN = (71779236, "61899e1cc6fe9975d259bc9ca329f48493b867d0e2c57c9b0a4d3118077b9970")
NESTED_INDEX_PIN = (16739092, "0b87448737761311dd00f2c63220005460f5737d465ed34981b602cd87859605")
BUILD109_PIN = (11427865, "50ac8150dc9700deb4ee0b49ad4a3b716e31161a458aa8105cc66bd9c92570a4")
BUILD105_PIN = (6907194, "f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47")
ARCHIVER_PIN = (2842, "15804a332281161c531e8d9f8fd9f286445b9456680f68c51e0766b35f4a0092")
RUNNER = "tools/run_disk_init_umask_runtime109_v1.py"
RUNNER_PIN = (79654, "f2a4955ff5ed3465c063e7638e183599af24d4b98b7dee60cf72566d22b7319e")
PROVIDER105 = "tools/disk_init_user_entry_runtime_provider_v1.py"
PROVIDER109 = "tools/disk_init_umask_runtime109_provider_v1.py"
HELPER = "tools/disk_init_original_runtime_provider_v1.py"
PROVIDER105_PIN = (6674, "013ae621e9e20b685fff220f4e5f16a1e1ad7548a27cb55a9f0e0192bb6408cc")
FIX_PINS = {
    PROVIDER109: (19567, "27a6f217eb5ada5ae4e1214757a9a250aefb2fd83332e1e4ea1e3e36739d99fc"),
    HELPER: (12665, "439d42369eed84c362b996efc0db0c88ab7e96d7d3f76c4447a502277d1814f7"),
}
FIX_TEST = "tests/test_disk_init_original_runtime_provider_v1.py"
FIX_TEST_PIN = (20116, "14b97048a70da63f5693be9af71103d3a39128ab20e6bfd91985e52c51c98645")
PROOF_SOURCE_COUNTS = {"fault_stack_proof": 14, "syscall_stack_proof": 212,
                       "callback_stack_proof": 215}
PROOF_SUPPLEMENT_PINS = {
    "docs/native-disk-init-fault-stack.md": (11965, "900a324d19076a4cfcc560d8ff3932bbe7fb7c2913b5122f1ad9a7dd48e59ee5"),
    "docs/native-disk-init-syscall-exit-stack.md": (10538, "10d188430ab51759cdf076a3d72a5c54971bde84c744b698ccf6bcc54cb2c81f"),
}
CONTROL_FILES = (
    "tools/restore_hia_runtime109_guest_resume_v1.py",
    "tools/run_hia_runtime109_guest_resume_v1.py",
    "tests/test_hia_runtime109_guest_resume_v1.py",
    ".github/workflows/hia-runtime109-retained-guest-resume-v1.yml",
    "tools/restore_hia_runtime105_checkpoint_v1.py",
    "tools/restore_hia_runtime105_failed_diagnostic_v1.py",
    "tools/run_disk_init_uname_runtime107_ci_v1.py",
    PROVIDER109, HELPER, FIX_TEST,
)
OUTER_SELECTED = (
    "context.json", BUILD_REL, "runtime109-campaign/report.json",
    "runtime109-campaign/stages/build109.stdout",
    "runtime109-campaign/stages/build109-readback.stdout",
    "runtime109-campaign/stages/guest109.stderr",
    "evidence/source-admission.json", "evidence/completion.json",
    "archive-evidence.py", NESTED_MEMBER, NESTED_MEMBER + ".index.json",
)

def identity(path):
    return strict.regular(Path(path))

def bare(row):
    return {k: row[k] for k in ("path", "bytes", "sha256")}

def content(row):
    return row["bytes"], row["sha256"]

def require_pin(row, expected):
    assert content(row) == expected, ("pinned bytes differ", row.get("path"), expected)
    return row

def indexed(row):
    return {key: row[key] for key in ("kind", "mode", "bytes", "sha256") if key in row}

def metadata(run_path, artifact_path):
    run, ri = strict.read_json(run_path)
    artifact, ai = strict.read_json(artifact_path)
    assert type(run["id"]) is int and run["id"] == RUN_ID and run["run_attempt"] == 1
    assert run["status"] == "completed" and run["conclusion"] == "failure"
    assert run["head_sha"] == SOURCE_COMMIT and run["head_branch"] == "main"
    assert run["path"] == ".github/workflows/hia-umask-runtime109-v1.yml"
    assert run["event"] == "push"
    assert run["repository"]["full_name"] == run["head_repository"]["full_name"] == REPOSITORY
    assert type(artifact["id"]) is int and artifact["id"] == ARTIFACT_ID
    assert artifact["name"] == NAME and artifact["size_in_bytes"] == ZIP_PIN[0]
    assert artifact["expired"] is False and artifact["digest"] == "sha256:" + ZIP_PIN[1]
    assert artifact["workflow_run"]["id"] == RUN_ID
    assert artifact["workflow_run"]["head_sha"] == SOURCE_COMMIT
    assert artifact["workflow_run"]["head_branch"] == "main"
    return dict(run=ri, artifact=ai)

def validate_rows(rows):
    assert type(rows) is dict and 0 < len(rows) <= strict.MAX_MEMBERS
    total = 0
    for name, row in rows.items():
        path = strict.safe(name)
        assert type(row) is dict and row["kind"] in ("file", "directory")
        assert type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
        if row["kind"] == "file":
            assert set(row) == {"kind", "mode", "bytes", "sha256"}
            assert type(row["bytes"]) is int and 0 <= row["bytes"] <= strict.MAX_PAYLOAD_BYTES
            assert type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"])
            total += row["bytes"]
        else:
            assert set(row) == {"kind", "mode"}
        for parent in path.parents:
            if str(parent) != ".":
                assert rows[str(parent)]["kind"] == "directory"
    assert total <= strict.MAX_PAYLOAD_BYTES
    return total

def validate_index(value, *, nested=False):
    name, pin = (NESTED_NAME, NESTED_ARCHIVE_PIN) if nested else (NAME, ARCHIVE_PIN)
    count, total = (34448, 1159426413) if nested else (16589, 1080415210)
    assert value["schema"] == "heptakernel.production-entry-ci-archive.v3"
    assert value["status"] == "ARCHIVE_READBACK_PASS" and value["archive_phase"] == "final"
    assert value["archive"] == name + ".tar.xz"
    assert content(value) == pin
    assert type(value["root_mode"]) is int and value["root_mode"] == 0o700
    assert type(value["members"]) is int and value["members"] == count
    rows = value["files"]
    assert len(rows) == count and validate_rows(rows) == total
    if nested:
        require_pin(rows["entry/runtime105/report.json"], BUILD105_PIN)
    else:
        require_pin(rows[BUILD_REL], BUILD109_PIN)
        require_pin(rows[NESTED_MEMBER], NESTED_ARCHIVE_PIN)
        require_pin(rows[NESTED_MEMBER + ".index.json"], NESTED_INDEX_PIN)
        require_pin(rows["archive-evidence.py"], ARCHIVER_PIN)
        require_pin(rows["ci-sources/" + RUNNER], RUNNER_PIN)
        require_pin(rows["ci-sources/" + PROVIDER105], PROVIDER105_PIN)
        assert "runtime109-campaign/guest/report.json" not in rows
    return rows

def unpack_zip(packed, directory):
    before = require_pin(identity(packed), ZIP_PIN)
    assert not os.path.lexists(directory)
    directory.mkdir(mode=0o700)
    pins = {NAME + ".tar.xz": ARCHIVE_PIN, NAME + ".tar.xz.index.json": INDEX_PIN}
    with zipfile.ZipFile(packed) as archive:
        members = archive.infolist()
        assert len(members) == 2 and {m.filename for m in members} == set(pins)
        for member in members:
            assert not member.is_dir() and not member.flag_bits & 1
            assert (member.external_attr >> 16) & 0o170000 in (0, stat.S_IFREG)
            assert member.file_size == pins[member.filename][0]
            target = directory / member.filename
            count = 0
            with archive.open(member) as source, target.open("xb") as sink:
                while block := source.read(strict.CHUNK):
                    count += len(block)
                    assert count <= member.file_size
                    sink.write(block)
            assert count == member.file_size
            require_pin(identity(target), pins[member.filename])
    assert identity(packed) == before
    return before

def verify_archive(archive, rows, selected, directory):
    """Hash every payload and validate the entire XZ/tar stream before publishing."""
    assert not os.path.lexists(directory)
    directory.mkdir(mode=0o700)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    seen = set()
    def consume(name, row, stream):
        if row["kind"] == "directory":
            return
        if name in selected:
            write_member(fd, name, row, stream)
            seen.add(name)
        else:
            digest, count = hashlib.sha256(), 0
            while block := stream.read(strict.CHUNK):
                count += len(block)
                digest.update(block)
            assert (count, digest.hexdigest()) == content(row)
    try:
        result = strict.visit_archive(archive, rows, consume)
    finally:
        os.close(fd)
    assert seen == set(selected)
    return result

def materialize_archive(archive, rows, destination):
    assert not os.path.lexists(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    assert destination.parent == destination.parent.resolve(strict=True)
    destination.mkdir(mode=0o700)
    fd = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        result = strict.visit_archive(archive, rows,
            lambda name, row, stream: write_member(fd, name, row, stream))
    finally:
        os.close(fd)
    for name in sorted((n for n, r in rows.items() if r["kind"] == "directory"),
                       key=lambda n: len(strict.safe(n).parts), reverse=True):
        (destination / name).chmod(rows[name]["mode"])
    strict.tree_snapshot(destination, rows)
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    return result

def original_relative(name, root):
    assert type(name) is str
    prefix = str(root) + "/"
    assert name.startswith(prefix), ("source escaped its recorded root", name)
    relative = name[len(prefix):]
    strict.safe(relative)
    assert str(root / relative) == name
    return relative

def add_directories(tree):
    for name in list(tree):
        for parent in strict.safe(name).parents:
            if str(parent) != ".":
                entry = tree.setdefault(str(parent), dict(row=dict(kind="directory", mode=0o755)))
                assert entry["row"]["kind"] == "directory"
    return tree

def file_plan(row, origin):
    assert row["kind"] == "file"
    return dict(row=indexed(row), origin=str(origin))

def proof_sources(report):
    """Read the nested proof dependencies that the top-level build list omits."""
    records = {}
    for name, count in PROOF_SOURCE_COUNTS.items():
        rows = report["proofs"][name]["source_inputs"]
        assert type(rows) is dict and len(rows) == count
        for key, row in sorted(rows.items()):
            assert type(row) is dict and set(row) == {"path", "bytes", "sha256"}
            relative = original_relative(row["path"], SOURCE109)
            assert key == (relative if name == "fault_stack_proof" else row["path"])
            assert type(row["bytes"]) is int and 0 <= row["bytes"] <= strict.MAX_PAYLOAD_BYTES
            assert type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"])
            previous = records.setdefault(relative, dict(identity=row, proofs=[]))
            assert previous["identity"] == row, ("conflicting original proof dependency", relative)
            previous["proofs"].append(name)
    for name, pin in PROOF_SUPPLEMENT_PINS.items():
        require_pin(records[name]["identity"], pin)
    return records

def source_plan(report, original, context, outer, nested):
    """Construct paths from immutable receipts, never from the current checkout."""
    assert len(report["source_inputs"]) == 971 and len(original["source_inputs"]) == 617
    catalog = context["source_inputs"]
    assert len(catalog) == context["source_files"] == 7913
    candidate = {}
    for name, row in outer.items():
        if name.startswith("ci-sources/"):
            relative = name[len("ci-sources/"):]
            strict.safe(relative)
            candidate[relative] = (file_plan(row, ORIGINAL109 / name)
                if row["kind"] == "file" else dict(row=indexed(row)))
    assert {name for name, entry in candidate.items() if entry["row"]["kind"] == "file"} == set(catalog)
    for name, row in catalog.items():
        assert original_relative(row["path"], SOURCE109) == name
        archived = candidate[name]["row"]
        assert {key: row[key] for key in ("bytes", "sha256", "mode")} == {
            key: archived[key] for key in ("bytes", "sha256", "mode")}
        assert row["git_mode"] in ("100644", "100755")
        assert bool(row["mode"] & 0o100) == (row["git_mode"] == "100755")
        assert re.fullmatch("[0-9a-f]{40}", row["git_blob_sha1"])
    original_tree, build_sources, counts, fallback = {}, {}, [0, 0], []
    for number, (path, row) in enumerate(sorted(report["source_inputs"].items())):
        assert type(row) is dict and set(row) == {"path", "bytes", "sha256"}
        assert row["path"] == path
        frozen_member = "runtime109-campaign/build/inputs/" + str(number) + ".source"
        assert content(outer[frozen_member]) == content(row)
        assert outer[frozen_member]["kind"] == "file"
        if path.startswith(str(SOURCE105) + "/"):
            relative = original_relative(path, SOURCE105)
            assert original["source_inputs"][relative] == row
            member = "entry/runtime105/inputs/" + relative
            archived = nested[member]
            assert archived["kind"] == "file" and content(archived) == content(row)
            original_tree[relative] = file_plan(archived, ORIGINAL105 / member)
            source_mode = dict(archive="runtime105", member=member, mode=archived["mode"])
            counts[0] += 1
        else:
            relative = original_relative(path, SOURCE109)
            if relative in candidate:
                archived = candidate[relative]["row"]
                assert archived["kind"] == "file" and content(archived) == content(row)
                source_mode = dict(archive="runtime109", member="ci-sources/" + relative,
                                   mode=archived["mode"])
            else:
                # The original Git custody scope omitted docs. Preserve the
                # numbered source snapshot's recorded mode; no checkout mode
                # was recorded for this one document.
                assert relative == "docs/native-fs-umask-owner-v1.md" and number == 650
                archived = outer[frozen_member]
                candidate[relative] = file_plan(archived, ORIGINAL109 / frozen_member)
                source_mode = dict(archive="runtime109", member=frozen_member,
                    mode=archived["mode"], mode_provenance="numbered-build-source-snapshot")
                fallback.append(relative)
            counts[1] += 1
        build_sources[path] = dict(identity=row, mode_source=source_mode, frozen_member=frozen_member)
    assert counts == [617, 354] and fallback == ["docs/native-fs-umask-owner-v1.md"]
    assert set(original_tree) == set(original["source_inputs"])
    dependencies, supplements = proof_sources(report), {}
    for name, dependency in sorted(dependencies.items()):
        row = dependency["identity"]
        if name not in candidate:
            assert name in PROOF_SUPPLEMENT_PINS, ("unarchived proof dependency", name)
            member = "entry/runtime105/inputs/" + name
            archived = nested[member]
            require_pin(archived, PROOF_SUPPLEMENT_PINS[name])
            assert archived["kind"] == "file" and archived["mode"] == 0o644
            assert original["source_inputs"][name] == dict(row, path=str(SOURCE105 / name))
            candidate[name] = file_plan(archived, ORIGINAL105 / member)
            supplements[name] = dict(identity=row, archive="runtime105", member=member,
                mode=archived["mode"], mode_provenance="identical-original105-build-input",
                proof_dependencies=dependency["proofs"])
        assert candidate[name]["row"]["kind"] == "file"
        assert content(candidate[name]["row"]) == content(row), ("proof input bytes differ", name)
    assert set(supplements) == set(PROOF_SUPPLEMENT_PINS)
    protected = set(build_sources) | {row["identity"]["path"] for row in dependencies.values()}
    assert str(SOURCE105 / PROVIDER105) not in protected
    provider105 = outer["ci-sources/" + PROVIDER105]
    require_pin(provider105, PROVIDER105_PIN)
    original_tree[PROVIDER105] = file_plan(provider105, ORIGINAL109 / "ci-sources" / PROVIDER105)
    assert HELPER not in candidate
    preserved = candidate[PROVIDER109]
    assert str(SOURCE109 / PROVIDER109) not in protected
    for name, pin in FIX_PINS.items():
        assert str(SOURCE109 / name) not in protected, ("consumer overlaps build closure", name)
        candidate[name] = file_plan(dict(kind="file", mode=0o644, bytes=pin[0], sha256=pin[1]), ROOT / name)
    add_directories(original_tree)
    add_directories(candidate)
    return dict(build_sources=build_sources, source105=original_tree, source109=candidate,
        proof_sources=dependencies, proof_source_counts=PROOF_SOURCE_COUNTS,
        proof_dependency_supplements=supplements,
        original_provider109=preserved, provider105_admission=file_plan(provider105,
            ORIGINAL109 / "ci-sources" / PROVIDER105),
        provider_fix_commit=FIX_COMMIT, build_source_counts=counts,
        original_build_inputs_replaced=False)

def validate_reports(report, original, context, campaign, outer, nested):
    assert report["schema"] == "heptakernel.disk-init-umask-runtime109-build.v1"
    assert report["status"] == "BUILT" and report["native_linked_object_count"] == 109
    assert report["output"] == str(ORIGINAL109 / "runtime109-campaign/build")
    assert report["hia_compiler_invocations"] == report["new_native_calls"] == report["guest_executions"] == 0
    assert all(report[name] is False for name in (
        "runtime_qualified", "guest_qualified", "default_runtime_adopted",
        "default_runtime_integrated", "unified_mixed_profile_gate_claimed"))
    assert report["full_linux_acceptance"] == "HOLD"
    assert original["schema"] == "heptakernel.disk-init-user-entry-runtime-build.v1"
    assert original["status"] == "BUILT" and original["native_linked_object_count"] == 105
    assert original["output"] == str(ORIGINAL105 / "entry/runtime105")
    assert original["hia_compiler_invocations"] == original["new_native_calls"] == original["guest_executions"] == 0
    assert original["runtime_qualified"] is False and original["default_runtime_installed"] is False
    assert original["full_linux_acceptance"] == "HOLD"
    assert report["inputs"]["baseline"] == dict(path=str(ORIGINAL105 / "entry/runtime105/report.json"),
        bytes=BUILD105_PIN[0], sha256=BUILD105_PIN[1])
    assert context["schema"] == "heptakernel.umask-runtime109-ci-context.v1"
    assert context["status"] == "SOURCES_FROZEN" and context["source_commit"] == SOURCE_COMMIT
    assert context["github"] == dict(GITHUB_EVENT_NAME="push", GITHUB_RUN_ATTEMPT="1", GITHUB_RUN_ID=str(RUN_ID))
    assert context["source_bytes"] == 214331294
    assert context["archiver_sha256"] == ARCHIVER_PIN[1]
    assert campaign["schema"] == "heptakernel.disk-init-umask-runtime109-ci.v1"
    assert campaign["status"] == "FAIL" and campaign["source_commit"] == SOURCE_COMMIT
    assert campaign["output"] == str(ORIGINAL109 / "runtime109-campaign")
    labels = [row["label"] for row in campaign["commands"]]
    assert labels == ["compositor-help", "guest-source-check", "qualified-qemu-restore",
        "initializer-build", "initializer-native", "route-build", "frame-build", "frame-native",
        "build109", "build109-readback", "guest109"]
    for row in campaign["commands"][:-1]:
        assert row["status"] == "PASS" and row["exit_code"] == 0
    assert campaign["commands"][-1]["status"] == "FAIL" and campaign["commands"][-1]["exit_code"] == 1
    for value, root, index in ((report, ORIGINAL109, outer), (original, ORIGINAL105, nested)):
        for name in ("linked", "image"):
            row = value["executable"][name]
            member = original_relative(row["path"], root)
            assert content(index[member]) == content(row) and index[member]["kind"] == "file"
    return source_plan(report, original, context, outer, nested)

def tool_closure(report, original):
    tools = {}
    for value in (report, original):
        for name, row in value["tools"].items():
            actual = identity(Path(row["path"]))
            assert bare(actual) == row, ("original tool identity differs", name)
            if row["path"] in tools:
                assert tools[row["path"]] == actual
            tools[row["path"]] = actual
    assert report["tools"]["python"] == bare(identity(Path(sys.executable).resolve()))
    assert report["tools"]["python"] == dict(path="/usr/bin/python3.13", bytes=6832784,
        sha256="889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9")
    return tools

def freeze_control(output):
    snapshot = output / "consumer-sources"
    snapshot.mkdir(mode=0o700)
    records = {}
    for name in CONTROL_FILES:
        source = ROOT / name
        row = identity(source)
        if name in FIX_PINS:
            require_pin(row, FIX_PINS[name])
        if name == FIX_TEST:
            require_pin(row, FIX_TEST_PIN)
        target = snapshot / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as stream, target.open("xb") as sink:
            while block := stream.read(strict.CHUNK):
                sink.write(block)
            sink.flush()
            os.fchmod(sink.fileno(), row["mode"])
        assert content(identity(target)) == content(row)
        assert identity(source) == row
        records[name] = dict(source=row, snapshot=identity(target))
    return records

def check_control(records, output):
    assert set(records) == set(CONTROL_FILES)
    for name, row in records.items():
        assert row["source"]["path"] == str(ROOT / name)
        assert row["snapshot"]["path"] == str(output / "consumer-sources" / name)
        assert identity(ROOT / name) == row["source"]
        assert identity(output / "consumer-sources" / name) == row["snapshot"]
        assert content(row["source"]) == content(row["snapshot"])
        if name in FIX_PINS:
            require_pin(row["source"], FIX_PINS[name])
        if name == FIX_TEST:
            require_pin(row["source"], FIX_TEST_PIN)

def materialize_sources(tree, destination):
    assert not os.path.lexists(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    assert destination.parent == destination.parent.resolve(strict=True)
    destination.mkdir(mode=0o700)
    fd = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name, entry in sorted(tree.items()):
            row = entry["row"]
            if row["kind"] == "file":
                origin = Path(entry["origin"])
                before = identity(origin)
                assert content(before) == content(row)
                with origin.open("rb") as stream:
                    write_member(fd, name, row, stream)
                assert identity(origin) == before
            else:
                write_member(fd, name, row, None)
    finally:
        os.close(fd)
    for name in sorted((n for n, e in tree.items() if e["row"]["kind"] == "directory"),
                       key=lambda n: len(strict.safe(n).parts), reverse=True):
        (destination / name).chmod(tree[name]["row"]["mode"])
    strict.tree_snapshot(destination, {name: entry["row"] for name, entry in tree.items()})

def check_sources(plan):
    for root, key in ((SOURCE105, "source105"), (SOURCE109, "source109")):
        strict.tree_snapshot(root, {name: entry["row"] for name, entry in plan[key].items()})
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
    for path, row in plan["build_sources"].items():
        actual = identity(Path(path))
        assert bare(actual) == row["identity"] and actual["mode"] == row["mode_source"]["mode"]
    for name, row in plan["proof_sources"].items():
        assert bare(identity(SOURCE109 / name)) == row["identity"]
    for name, pin in FIX_PINS.items():
        require_pin(identity(SOURCE109 / name), pin)
    require_pin(identity(SOURCE109 / RUNNER), RUNNER_PIN)

def prepared_inputs(packed, run_path, artifact_path, output):
    metadata_identities = metadata(run_path, artifact_path)
    packed_identity = unpack_zip(packed, output / "archive-members")
    archive = output / "archive-members" / (NAME + ".tar.xz")
    index_path = archive.with_name(archive.name + ".index.json")
    index, index_identity = strict.read_json(index_path)
    require_pin(index_identity, INDEX_PIN)
    outer = validate_index(index)
    payload = verify_archive(archive, outer, OUTER_SELECTED, output / "preflight109")
    nested_archive = output / "preflight109" / NESTED_MEMBER
    nested_index_path = output / "preflight109" / (NESTED_MEMBER + ".index.json")
    require_pin(identity(nested_archive), NESTED_ARCHIVE_PIN)
    nested_index, nested_identity = strict.read_json(nested_index_path)
    require_pin(nested_identity, NESTED_INDEX_PIN)
    nested = validate_index(nested_index, nested=True)
    nested_payload = verify_archive(nested_archive, nested,
        ("entry/runtime105/report.json",), output / "preflight105")
    report, ri = strict.read_json(output / "preflight109" / BUILD_REL)
    original, oi = strict.read_json(output / "preflight105/entry/runtime105/report.json")
    require_pin(ri, BUILD109_PIN)
    require_pin(oi, BUILD105_PIN)
    context, _ = strict.read_json(output / "preflight109/context.json")
    campaign, _ = strict.read_json(output / "preflight109/runtime109-campaign/report.json")
    plan = validate_reports(report, original, context, campaign, outer, nested)
    failure = (output / "preflight109/runtime109-campaign/stages/guest109.stderr").read_text()
    assert "disk_init_memory_build_support.py" in failure and "resource_layout.source_paths()" in failure
    assert "AssertionError" in failure
    assert (output / "preflight109/runtime109-campaign/stages/build109.stdout").read_bytes() == (
        output / "preflight109/runtime109-campaign/stages/build109-readback.stdout").read_bytes()
    assert identity(packed) == packed_identity
    assert metadata(run_path, artifact_path) == metadata_identities
    return dict(metadata=metadata_identities, packed_zip=packed_identity, archive=identity(archive),
        index=index_identity, nested_archive=identity(nested_archive), nested_index=nested_identity,
        payload=payload, nested_payload=nested_payload, outer=outer, nested=nested,
        report=report, original=original, plan=plan)

def disjoint_output(output):
    assert output.is_absolute() and not os.path.lexists(output)
    assert output.parent == output.parent.resolve(strict=True)
    for root in (*ORIGINAL_ROOTS, ROOT):
        assert not output.is_relative_to(root) and not root.is_relative_to(output)
    return output

def originals_absent():
    for root in ORIGINAL_ROOTS:
        assert not os.path.lexists(root), ("refuse to overwrite original destination", str(root))
        ancestor = root.parent
        while not ancestor.exists():
            ancestor = ancestor.parent
        assert ancestor == ancestor.resolve(strict=True)

def restore(packed, run_path, artifact_path, output, *, inspect_only=False):
    packed, run_path, artifact_path, output = map(Path, (packed, run_path, artifact_path, output))
    for path in (packed, run_path, artifact_path):
        identity(path)
        for root in ORIGINAL_ROOTS:
            assert not path.is_relative_to(root)
    disjoint_output(output)
    if not inspect_only:
        originals_absent()
    output.mkdir(mode=0o700)
    control = freeze_control(output)
    values = prepared_inputs(packed, run_path, artifact_path, output)
    strict.save(output / "source-plan.json", values["plan"])
    receipt = dict(schema=SCHEMA, status="INPUTS_INSPECTED", output=str(output),
        source_run_id=RUN_ID, source_artifact_id=ARTIFACT_ID, source_commit=SOURCE_COMMIT,
        source_run_conclusion="failure", provider_fix_commit=FIX_COMMIT,
        original_roots=list(map(str, ORIGINAL_ROOTS)),
        build_source_files=971, original105_build_source_files=617, original109_build_source_files=354,
        proof_source_files=len(values["plan"]["proof_sources"]),
        additional_original_proof_files=len(values["plan"]["proof_dependency_supplements"]),
        consumer_sources=control, source_plan=identity(output / "source-plan.json"),
        original_build_status="BUILT", retained_build_readback_status="PASS",
        source_roots_installed=False, original_tool_identities_checked=False,
        original_reports_rewritten=False, original_build_sources_replaced=False,
        original_runner_and_observers_replaced=False, historical_clocks_rewritten=False,
        successful_checkpoint_selected=False, new_hia_compiler_invocations=0,
        new_native_subject_calls=0, new_guest_executions=0,
        runtime_qualified=False, default_runtime_installed=False, full_linux_acceptance="HOLD",
        **{key: values[key] for key in ("metadata", "packed_zip", "archive", "index",
            "nested_archive", "nested_index", "payload", "nested_payload")})
    if not inspect_only:
        tools = tool_closure(values["report"], values["original"])
        originals_absent()
        assert materialize_archive(Path(values["archive"]["path"]), values["outer"], ORIGINAL109) == values["payload"]
        assert materialize_archive(ORIGINAL109 / NESTED_MEMBER, values["nested"], ORIGINAL105) == values["nested_payload"]
        old = ORIGINAL109 / "ci-sources" / PROVIDER109
        before = identity(old)
        preserved = output / "superseded-provider109.py"
        with old.open("rb") as source, preserved.open("xb") as sink:
            sink.write(source.read())
            sink.flush()
            os.fchmod(sink.fileno(), before["mode"])
        assert content(identity(preserved)) == content(before) and identity(old) == before
        receipt["superseded_provider109"] = dict(original_install_path=str(SOURCE109 / PROVIDER109),
            archived=before, preserved=identity(preserved), outside_original_build_sources=True)
        materialize_sources(values["plan"]["source105"], SOURCE105)
        materialize_sources(values["plan"]["source109"], SOURCE109)
        check_sources(values["plan"])
        strict.tree_snapshot(ORIGINAL109, values["outer"])
        strict.tree_snapshot(ORIGINAL105, values["nested"])
        assert tool_closure(values["report"], values["original"]) == tools
        receipt.update(status="RETAINED_INPUTS_RESTORED", source_roots_installed=True,
            original_tool_identities_checked=True, exact_original_tools=tools)
    check_control(control, output)
    assert identity(packed) == values["packed_zip"]
    assert metadata(run_path, artifact_path) == values["metadata"]
    strict.save(output / "report.json", receipt)
    return receipt

def verify_restoration(path):
    receipt, receipt_identity = strict.read_json(path)
    assert receipt["schema"] == SCHEMA and receipt["status"] == "RETAINED_INPUTS_RESTORED"
    output = Path(receipt["output"])
    assert Path(path) == output / "report.json" and output == output.resolve(strict=True)
    assert receipt["source_run_id"] == RUN_ID and receipt["source_artifact_id"] == ARTIFACT_ID
    assert receipt["source_commit"] == SOURCE_COMMIT and receipt["provider_fix_commit"] == FIX_COMMIT
    assert receipt["original_roots"] == list(map(str, ORIGINAL_ROOTS))
    assert receipt["source_run_conclusion"] == "failure"
    assert receipt["build_source_files"] == 971
    assert receipt["original105_build_source_files"] == 617 and receipt["original109_build_source_files"] == 354
    assert receipt["original_build_status"] == "BUILT" and receipt["retained_build_readback_status"] == "PASS"
    assert receipt["source_roots_installed"] is True and receipt["original_tool_identities_checked"] is True
    for field in ("original_reports_rewritten", "original_build_sources_replaced",
                  "original_runner_and_observers_replaced", "historical_clocks_rewritten",
                  "successful_checkpoint_selected", "runtime_qualified", "default_runtime_installed"):
        assert receipt[field] is False
    assert receipt["new_hia_compiler_invocations"] == receipt["new_native_subject_calls"] == receipt["new_guest_executions"] == 0
    assert receipt["full_linux_acceptance"] == "HOLD"
    check_control(receipt["consumer_sources"], output)
    for key, pin in (("packed_zip", ZIP_PIN), ("archive", ARCHIVE_PIN), ("index", INDEX_PIN),
                     ("nested_archive", NESTED_ARCHIVE_PIN), ("nested_index", NESTED_INDEX_PIN)):
        assert identity(Path(receipt[key]["path"])) == receipt[key]
        require_pin(receipt[key], pin)
    assert receipt["archive"]["path"] == str(output / "archive-members" / (NAME + ".tar.xz"))
    assert receipt["index"]["path"] == receipt["archive"]["path"] + ".index.json"
    assert receipt["nested_archive"]["path"] == str(output / "preflight109" / NESTED_MEMBER)
    assert receipt["nested_index"]["path"] == receipt["nested_archive"]["path"] + ".index.json"
    assert metadata(Path(receipt["metadata"]["run"]["path"]), Path(receipt["metadata"]["artifact"]["path"])) == receipt["metadata"]
    index, _ = strict.read_json(Path(receipt["index"]["path"]))
    nested_index, _ = strict.read_json(Path(receipt["nested_index"]["path"]))
    outer, nested = validate_index(index), validate_index(nested_index, nested=True)
    assert receipt["payload"] == dict(members=16589, bytes=1080415210)
    assert receipt["nested_payload"] == dict(members=34448, bytes=1159426413)
    strict.tree_snapshot(ORIGINAL109, outer)
    strict.tree_snapshot(ORIGINAL105, nested)
    assert all(stat.S_IMODE(root.stat().st_mode) == 0o700 for root in (ORIGINAL109, ORIGINAL105))
    report, ri = strict.read_json(ORIGINAL109 / BUILD_REL)
    original, oi = strict.read_json(ORIGINAL105 / "entry/runtime105/report.json")
    require_pin(ri, BUILD109_PIN)
    require_pin(oi, BUILD105_PIN)
    context, _ = strict.read_json(ORIGINAL109 / "context.json")
    campaign, _ = strict.read_json(ORIGINAL109 / "runtime109-campaign/report.json")
    plan = validate_reports(report, original, context, campaign, outer, nested)
    saved_plan, plan_identity = strict.read_json(output / "source-plan.json")
    assert saved_plan == plan and plan_identity == receipt["source_plan"]
    assert receipt["proof_source_files"] == len(plan["proof_sources"])
    assert receipt["additional_original_proof_files"] == len(plan["proof_dependency_supplements"]) == 2
    check_sources(plan)
    old = receipt["superseded_provider109"]
    assert old["original_install_path"] == str(SOURCE109 / PROVIDER109)
    assert old["outside_original_build_sources"] is True
    assert old["archived"] == identity(ORIGINAL109 / "ci-sources" / PROVIDER109)
    assert old["preserved"] == identity(output / "superseded-provider109.py")
    assert content(old["archived"]) == content(old["preserved"])
    assert tool_closure(report, original) == receipt["exact_original_tools"]
    assert identity(path) == receipt_identity
    return receipt

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("zip", "run", "artifact", "output", "verify-only"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--inspect-only", action="store_true")
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    if args.verify_only:
        assert not any((args.zip, args.run, args.artifact, args.output, args.inspect_only))
        report = verify_restoration(args.verify_only)
    else:
        assert all((args.zip, args.run, args.artifact, args.output))
        report = restore(args.zip, args.run, args.artifact, args.output, inspect_only=args.inspect_only)
    print(json.dumps({key: report[key] for key in ("schema", "status", "output",
        "build_source_files", "source_roots_installed", "new_hia_compiler_invocations",
        "new_native_subject_calls", "new_guest_executions", "full_linux_acceptance")}, sort_keys=True))

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Create-only passive publication219 packaging; no project imports or execution."""
from __future__ import annotations
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile

ROOT = Path("/workspace/scratch/284970d60e09")
SOURCE = ROOT / "task-group-rusage-adjusted207"
REVIEW = ROOT / "group207-root-review"
OUT = ROOT / "publication219"
PREFIX = "validation/task-group-rusage-adjusted-20261217/source207"
PIN_REVIEW = "9969979116904f251db8d2553d1151a0e2260588568c6ad9ad7f8772ad4b1262"
PIN_ARCHIVE = "34ded07b77646f67100822f6f8aaa96cfeccf7f4f1a39352759f8147df0662c2"
PIN_FREEZE = "975d07b4a8954d10272e889febb7ce56046312585c43ca4c6d970cf8c1fe4b27"
PIN_PACKET = "d81607f615243b55d9c7de0a05e4f2d99dd5d13c5a6ddbeb5a8053d2d0356fd6"

def deny_execution(event, args):
    if event == "subprocess.Popen" or event.startswith("ctypes."):
        raise RuntimeError("Project/process/native execution forbidden: " + event)
    if event in {"os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.exec"}:
        raise RuntimeError("Process execution forbidden: " + event)
sys.addaudithook(deny_execution)

def need(value, message):
    if not value:
        raise RuntimeError(message)

def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }

def file_identity(path):
    need(path.is_file() and not path.is_symlink(), "Nonregular file: " + str(path))
    return {**identity(path.read_bytes()), "mode": stat.S_IMODE(path.stat().st_mode)}

def matches(raw, expected, label):
    actual = identity(raw)
    for key in ("bytes", "sha256", "git_blob"):
        need(actual[key] == expected[key], label + ": " + key)
    return actual

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")

def write_new(path, raw, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    need(path.read_bytes() == raw, "Readback bytes differ: " + str(path))
    need(stat.S_IMODE(path.stat().st_mode) == mode, "Readback mode differs: " + str(path))
    return file_identity(path)

def read_json(path):
    return json.loads(path.read_bytes())

def snapshot(base):
    return {str(path.relative_to(base)): file_identity(path)
            for path in sorted(base.rglob("*")) if path.is_file()}

def safe_relative(value):
    p = PurePosixPath(value)
    need(not p.is_absolute() and ".." not in p.parts and str(p) == value, "Unsafe archive/payload path")
    return value

def validate_original_archive(raw, inventory):
    rows = inventory["members"]
    expected = {safe_relative(row["path"]): row for row in rows}
    need(len(expected) == len(rows), "Duplicate manifest paths")
    actual_rows = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as tf:
        members = tf.getmembers()
        need(len(members) == len(expected), "Archive count differs")
        need(len({member.name for member in members}) == len(members), "Duplicate archive paths")
        need({member.name for member in members} == set(expected), "Archive exact path set differs")
        for member in members:
            safe_relative(member.name)
            need(member.isfile() and not member.issym() and not member.islnk(), "Nonregular archive member")
            body = tf.extractfile(member).read()
            row = expected[member.name]
            matches(body, row, member.name)
            need(member.mode == row["mode"], "Archive mode differs")
            current = SOURCE / member.name
            need(current.read_bytes() == body, "Archive/current bytes differ: " + member.name)
            need(stat.S_IMODE(current.stat().st_mode) == member.mode, "Archive/current mode differs")
            actual_rows.append({"path": member.name, **identity(body), "mode": member.mode})
    need(len(actual_rows) == 68, "Bound source archive count changed")
    need(sum(row["bytes"] for row in actual_rows) == 1122932, "Bound source archive raw bytes changed")
    return actual_rows

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
         "Run with Python -I -S -B")
    need((OUT / "files").exists() is False, "Create-only output already exists")
    before = snapshot(SOURCE)
    root_before = snapshot(REVIEW)
    freeze = read_json(SOURCE / "source-freeze01.json")
    packet = read_json(SOURCE / "source-packet.json")
    handoff = read_json(SOURCE / "handoff.json")
    review = read_json(REVIEW / "review-summary.json")
    for path, pin in (
        (SOURCE / "source-freeze01.json", PIN_FREEZE),
        (SOURCE / "source-packet.json", PIN_PACKET),
        (SOURCE / "source-evidence.tar.xz", PIN_ARCHIVE),
        (REVIEW / "review-summary.json", PIN_REVIEW),
    ):
        need(identity(path.read_bytes())["sha256"] == pin, "Pinned original changed: " + str(path))
    need(review["status"] == "SOURCE_REVIEW_PASS_COMPILATION_AND_NATIVE_PENDING", "Review grade changed")
    need(review["blocker_count"] == 0 and review["blocking_findings"] == [], "Review blockers")
    need(review["full_linux_acceptance"] == "HOLD", "Full Linux status changed")
    need(freeze["source_files"] == handoff["source_files"] == review["source_files"], "Five-source bindings differ")
    need(len(freeze["source_files"]) == 5, "Five-source count differs")
    need(len(packet["source_files"]) == 5, "Packet count differs")
    packet_by_path = {row["path"]: row for row in packet["source_files"]}
    need(set(packet_by_path) == {row["path"] for row in freeze["source_files"]}, "Packet paths differ")
    for row in freeze["source_files"]:
        raw = (SOURCE / "source" / row["path"]).read_bytes()
        matches(raw, row, row["path"])
        matches(raw, packet_by_path[row["path"]], "packet " + row["path"])
        need(raw == packet_by_path[row["path"]]["text"].encode("utf-8"), "Full packet text differs")
        need(stat.S_IMODE((SOURCE / "source" / row["path"]).stat().st_mode) == row["mode"] == 0o644,
             "Source mode changed")
    for key, path in (
        ("source_freeze", SOURCE / "source-freeze01.json"),
        ("packet", SOURCE / "source-packet.json"),
        ("handoff", SOURCE / "handoff.json"),
        ("archive", SOURCE / "source-evidence.tar.xz"),
        ("independent_original_source_review", SOURCE / "independent-source-review.json"),
    ):
        matches(path.read_bytes(), review[key], "root review binding " + key)
    for key, path in (
        ("original_model_report", SOURCE / "model-attempt01/report.json"),
        ("source_check", SOURCE / "contract-revision2/source-check-attempt01/report.json"),
        ("source_review", SOURCE / "independent-source-review.json"),
    ):
        matches(path.read_bytes(), handoff[key], "handoff binding " + key)
    inventory = read_json(SOURCE / "archive-manifest.json")
    matches((SOURCE / "source-evidence.tar.xz").read_bytes(), inventory["archive"], "Source archive")
    source_archive_rows = validate_original_archive((SOURCE / "source-evidence.tar.xz").read_bytes(), inventory)
    model = read_json(SOURCE / "model-attempt01/report.json")
    checks = read_json(SOURCE / "contract-revision2/source-check-attempt01/report.json")
    model_expected = {"case_count": 122, "successes": 25, "refusals": 97,
                      "mixed_history_calls": 96, "mixed_history_refusals": 20, "permutations": 24}
    for key, value in model_expected.items():
        need(model[key] == value, "Original model fact differs: " + key)
    need(checks["checks_total"] == checks["checks_passed"] == 250, "Original source check count differs")
    need(len(checks["CLI_commands"]) == 7, "Original source CLI count differs")
    need(model["native_entries"] == checks["native_entries"] == 0, "Source-only original grade differs")

    supplemental_paths = [path for path in sorted(REVIEW.rglob("*")) if path.is_file()]
    supplemental_paths += [ROOT / name for name in (
        "group207-freeze.exit", "group207-freeze.stdout", "group207-freeze.stderr",
        "group207-freeze-tool-originals.json")]
    need(len(supplemental_paths) == 10, "External originals count differs")
    supplemental_before = {str(p.relative_to(ROOT)): file_identity(p) for p in supplemental_paths}
    root_exit = read_json(REVIEW / "review-exit.json")
    root_tool = read_json(REVIEW / "tool-original.json")
    need(root_exit["exit_code"] == root_tool["exit_code"] == 0, "Root original exit differs")
    need(root_exit["stderr_bytes"] == 0 and (REVIEW / "review.stderr").read_bytes() == b"",
         "Root original stderr differs")
    need((ROOT / "group207-freeze.exit").read_bytes() == b"0\n", "Original freeze exit differs")
    need((ROOT / "group207-freeze.stderr").read_bytes() == b"", "Original freeze stderr differs")
    freeze_tool = read_json(ROOT / "group207-freeze-tool-originals.json")
    need(freeze_tool["events"][-1]["exit_code"] == 0, "Original freeze terminal differs")
    supplemental_io = io.BytesIO()
    with tarfile.open(fileobj=supplemental_io, mode="w:xz", format=tarfile.PAX_FORMAT, preset=6) as tf:
        for path in supplemental_paths:
            raw = path.read_bytes()
            info = tarfile.TarInfo(str(path.relative_to(ROOT)))
            info.size = len(raw)
            info.mode = stat.S_IMODE(path.stat().st_mode)
            info.mtime = 0
            info.uid = info.gid = 0
            tf.addfile(info, io.BytesIO(raw))
    supplemental_raw = supplemental_io.getvalue()
    with tarfile.open(fileobj=io.BytesIO(supplemental_raw), mode="r:xz") as tf:
        members = tf.getmembers()
        need(len(members) == len(supplemental_paths), "Supplemental archive count")
        need({m.name for m in members} == set(supplemental_before), "Supplemental exact names")
        for member in members:
            need(member.isfile(), "Nonregular supplemental member")
            body = tf.extractfile(member).read()
            matches(body, supplemental_before[member.name], "Supplemental " + member.name)
            need(member.mode == supplemental_before[member.name]["mode"], "Supplemental mode")
            need(body == (ROOT / member.name).read_bytes(), "Supplemental current bytes")

    rows = []
    (OUT / "files").mkdir()
    def add(repo_path, raw, origin, role):
        safe_relative(repo_path)
        target = OUT / "files" / repo_path
        observed = write_new(target, raw)
        rows.append({"path": repo_path, "mode": "100644", "type": "blob",
                     **identity(raw), "local_path": str(target), "origin": origin, "role": role})
        return observed
    def add_source(repo_path):
        src = SOURCE / "source" / repo_path
        add(repo_path, src.read_bytes(), str(src), "frozen207_production_source")
    def add_original(name, src, role):
        add(PREFIX + "/" + name, src.read_bytes(), str(src), role)
    for row in freeze["source_files"]:
        add_source(row["path"])

    original_model = {
        "classification": "RETAINED_ORIGINAL_PURE_DATA_MODEL_NO_RERUN",
        "cases": model["case_count"], "successes": model["successes"], "refusals": model["refusals"],
        "history_calls": model["mixed_history_calls"], "history_refusals": model["mixed_history_refusals"],
        "permutations": model["permutations"], "report": handoff["original_model_report"],
        "malformed_lengths_are_model_data_only_not_native_pointer_fixtures": True,
    }
    release = {
        "schema": "heptakernel.group-rusage207.source-publication219-release.v1",
        "status": "SOURCE_REVIEW_PASS_COMPILATION_AND_NATIVE_PENDING",
        "full_linux_acceptance": "HOLD",
        "scope": "Ordinary fully owned, stable, disjoint descriptor64/leaves160N/work480 buffers; supplied coherent collection only.",
        "composition": ["group198 numeric snapshot", "CPU156 adjustment once", "resource145 raw88 snapshot"],
        "public_bytes": 168, "private_bytes": 312, "work_bytes": 480,
        "ordinary_completion_contract": "All three full-u64 provider statuses must be zero before public rusage144 and previous24 are written; nonzero keeps all public168 bytes.",
        "raw88_reprocessed_as_sample96": False,
        "real_group_membership_or_lifecycle_established": False,
        "fault_atomicity_or_concurrent_publication_established": False,
        "five_sources": freeze["source_files"],
        "source_freeze": identity((SOURCE / "source-freeze01.json").read_bytes()),
        "source_packet": identity((SOURCE / "source-packet.json").read_bytes()),
        "original_handoff": identity((SOURCE / "handoff.json").read_bytes()),
        "original_source_archive": {**identity((SOURCE / "source-evidence.tar.xz").read_bytes()),
                                    "members": len(source_archive_rows), "uncompressed_bytes": 1122932},
        "original_model": original_model,
        "original_source_checks": {"checks_passed": 250, "checks_total": 250, "CLI_calls": 7,
                                   "report": handoff["source_check"], "rerun_in_publication219": False},
        "original_independent_source_review": handoff["source_review"],
        "new_root_review": {"identity": identity((REVIEW / "review-summary.json").read_bytes()),
                            "status": review["status"], "blocking_findings": [],
                            "scope": review["review_scope"]},
        "historical_originals_modified": False,
        "historical_handoff_pending_root_review": "Retained verbatim; the separate later root review closes this source-review item only.",
        "planned_graph_only": review["planned_graph_only"],
        "measured_native_graph": None,
        "new_four_object_native_qualification": "PENDING",
        "native218_result_included": False,
        "remaining": review["remaining"],
        "publication219_activity": {"project_imports": 0, "project_CLI_calls": 0, "model_runs": 0,
                                    "HIA_or_C_compiler_invocations": 0, "subject_loads": 0,
                                    "subject_calls": 0, "Git_mutations": 0},
        "root_Makefile_modified": False,
        "compiler_policy_modified": False,
    }
    readme = """# Group adjusted resource snapshot: source207 publication219

This candidate publishes five frozen sources and their original source evidence. The ordinary composition reduces a supplied coherent leaf collection through group198, applies CPU156 adjustment once, and formats the resulting raw88 through resource145. Its three roots are descriptor64, leaves160N, and work480.

The completed source contract publishes rusage144 and previous24 only after all three full-u64 statuses are zero. A normal provider refusal preserves public168; private312 may change. I/O has already been reduced per leaf, so raw88 is not normalized a second time.

## What the evidence establishes

The original pure-data model retained 122 cases (25 success, 97 refusal), 96 history calls including 20 refusals, and 24 permutations. The original source/CLI report retained 250 checks and seven CLI calls. These are original source observations; publication219 does not rerun them.

The independent source review and the later root source review are retained separately. The root review has no blocking findings and preserves its explicit scope: root authored the original HIA/author/oracle, while the independent peer reviewed those originals; root independently reviewed the completed ABI and documentation and checked their correspondence.

The exact original source archive contains 68 regular files and 1,122,932 uncompressed bytes. All member bytes and modes are checked against its manifest and the still-frozen originals. The newer root review, its script/stdout/stderr/exit/tool receipt, and the external source-freeze tool originals are in a separate supplemental archive. Nothing is added inside the frozen207 source root.

## Qualification still pending

The four-object graph remains a source expectation: nine ABI records, six exports, three external rel32 sites, and 3,008 metadata bytes. No measured complete-graph stack bound or new native218 result is included here. Compiler/link/ABI admission and ordinary owned-buffer host/saved qualification remain pending.

Full Linux acceptance is HOLD. A trusted accounting producer, actual membership/lifecycle integration, dead-thread/reap ownership, and syscall integration remain outside this supplied-collection numeric contract. Model-only malformed lengths do not establish native pointer safety, fault rollback, or concurrent atomic publication.

The original handoff's earlier pending-review field and all source/model/check histories remain verbatim. The separate release and new root review describe the later source-review result without backfilling historical reports. Root Makefile, shared dependencies, compiler policy, and stopped paths are unchanged.

## Publication state

This is a create-only candidate. No tree, commit, ref, or CI request is made by preparation. Before publication, the publisher must obtain the exclusive owner lease, read the fresh owner tree, require every target path to be absent, verify complete remote blob bytes and the full resulting tree, and perform the guarded non-force update. Main and integration are outside this publication.
"""
    add(PREFIX + "/README.md", readme.encode("utf-8"), "publication219 explanatory source-only README", "release_document")
    add(PREFIX + "/release.json", json_bytes(release), "publication219 source-only release", "release_record")
    for name, src, role in (
        ("source-freeze01.original.json", SOURCE / "source-freeze01.json", "frozen_source_binding"),
        ("source-packet.original.json", SOURCE / "source-packet.json", "full_frozen_source_text"),
        ("source-handoff.original.json", SOURCE / "handoff.json", "historical_handoff_unchanged"),
        ("source-evidence.original.tar.xz", SOURCE / "source-evidence.tar.xz", "complete_original_source_evidence"),
        ("source-evidence-manifest.original.json", SOURCE / "archive-manifest.json", "original_archive_inventory"),
        ("independent-source-review.original.json", SOURCE / "independent-source-review.json", "independent_source_peer"),
        ("root-source-review.original.json", REVIEW / "review-summary.json", "later_root_source_review"),
    ):
        add_original(name, src, role)
    supplemental_index = {
        "schema": "heptakernel.group207.external-review-and-freeze-originals.v1",
        "archive": identity(supplemental_raw),
        "members": [{"path": name, **value} for name, value in sorted(supplemental_before.items())],
        "member_count": len(supplemental_before),
        "uncompressed_bytes": sum(v["bytes"] for v in supplemental_before.values()),
        "all_original_bytes_modes_full_readback_equal": True,
        "source207_root_modified": False,
    }
    add(PREFIX + "/root-review-and-freeze-originals.tar.xz", supplemental_raw,
        "Exact external root review and source finalizer originals; see separate index", "external_originals_archive")
    add(PREFIX + "/root-review-and-freeze-index.json", json_bytes(supplemental_index),
        "publication219 passive archive inventory", "external_originals_inventory")
    need(snapshot(SOURCE) == before, "Frozen207 source tree changed during preparation")
    need(snapshot(REVIEW) == root_before, "Root review originals changed during preparation")
    need({str(p.relative_to(ROOT)): file_identity(p) for p in supplemental_paths} == supplemental_before,
         "External originals changed during preparation")
    passive = {
        "schema": "heptakernel.publication219.passive-preparation.v1",
        "status": "PASS_SOURCE_AND_ARCHIVE_BYTES_MODES_ONLY_NO_PROJECT_EXECUTION",
        "pinned_root_review": identity((REVIEW / "review-summary.json").read_bytes()),
        "five_sources": freeze["source_files"],
        "source_packet_all_five_full_text_equal": True,
        "source_archive": {"identity": identity((SOURCE / "source-evidence.tar.xz").read_bytes()),
                           "members": len(source_archive_rows), "uncompressed_bytes": 1122932,
                           "all_current_bytes_modes_equal": True},
        "supplemental_archive": supplemental_index,
        "source_tree_files_before_after": len(before),
        "source_tree_all_bytes_modes_unchanged": True,
        "root_review_originals_all_bytes_modes_unchanged": True,
        "original_source_observations": {"model": original_model, "static_checks": 250, "CLI_calls": 7},
        "all_observation_classification": "RETAINED_ORIGINAL_SOURCE_ONLY; no model, CLI, compiler or native reruns",
        "activity": {"project_imports": 0, "model_runs": 0, "project_CLI_calls": 0,
                     "compiler_invocations": 0, "subject_loads": 0, "subject_calls": 0,
                     "Git_mutations": 0, "CI_requests": 0},
        "publisher_fresh_path_absence_check": "PENDING_EXCLUSIVE_OWNER_LEASE",
        "full_linux_acceptance": "HOLD",
    }
    add(PREFIX + "/passive-preparation-report.json", json_bytes(passive),
        "publication219 actual standard-library passive preparation", "passive_readback_report")
    add(PREFIX + "/prepare-publication.py", Path(__file__).read_bytes(),
        str(Path(__file__)), "passive_packaging_source")
    rows.sort(key=lambda row: row["path"])
    need(len(rows) == len({row["path"] for row in rows}), "Duplicate payload target")
    for row in rows:
        current = Path(row["local_path"])
        matches(current.read_bytes(), row, "Final complete payload " + row["path"])
        need(stat.S_IMODE(current.stat().st_mode) == 0o644, "Payload final mode")
    manifest = {
        "schema": "heptakernel.publication219.create-only-payload.v1",
        "status": "FROZEN_CANDIDATE_FOR_ROOT_REVIEW_NO_REF_LEASE",
        "branch": "codex/hia-task-wait-observe-284970-candidate97",
        "parent_commit": None, "parent_tree": None, "owner_ref_lease": False,
        "publication_mode": "CREATE_ONLY_ALL_TARGET_PATHS_MUST_BE_ABSENT_AT_FRESH_OWNER_TREE",
        "source_only_grade": release["status"], "full_linux_acceptance": "HOLD",
        "production_file_count": 5, "validation_prefix": PREFIX,
        "payload_file_count": len(rows), "payload_bytes": sum(row["bytes"] for row in rows),
        "files": rows,
        "Git_mutations": 0, "native_entries": 0, "model_reruns": 0,
        "remote_full_bytes_tree_and_fresh_lease_checks": "PENDING_PUBLICATION",
        "root_Makefile_modified": False, "original207_files_modified": False,
    }
    write_new(OUT / "payload-manifest.json", json_bytes(manifest))
    write_new(OUT / "README.md", readme.encode("utf-8"))
    write_new(OUT / "release.json", json_bytes(release))
    receipt = {
        "schema": "heptakernel.publication219.preparation-receipt.v1",
        "status": "PASS_CREATE_ONLY_CANDIDATE_NO_GIT_OR_PROJECT_EXECUTION",
        "manifest": identity((OUT / "payload-manifest.json").read_bytes()),
        "payload_files": len(rows), "production_files": 5,
        "validation_files": len(rows) - 5,
        "payload_bytes": sum(row["bytes"] for row in rows),
        "source_archive_members": 68, "supplemental_archive_members": 10,
        "all_payload_bytes_and_modes_read_back": True,
        "original207_and_rootreview_bytes_modes_unchanged": True,
        "owner_ref_lease": False, "Git_mutations": 0,
    }
    write_new(OUT / "preparation-receipt.json", json_bytes(receipt))
    print(json.dumps(receipt, sort_keys=True))

if __name__ == "__main__":
    main()

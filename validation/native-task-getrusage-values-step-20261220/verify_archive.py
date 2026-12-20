#!/usr/bin/env python3
"""Check complete retained evidence without loading native code or compiling."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import tarfile

HERE = Path(__file__).resolve().parent
LOCAL_COMMIT = "dd272ea2f4b7672d8ba1620d7d85b66fbee77132"
PUBLISHED_COMMIT = "c70f75c6e3fdbd4ab734086ff89b016d9cefc088"
TREE = "a2170cb5e3c34e37757e09577c637d260d6150e9"
XZ_SHA = "5da70fd7531ccb7c8d45f68e2a0c0dff5fcc37581e368e3075412601932e733b"
TAR_SHA = "6a1438b0b68269e38e4b53fe6aab8b5560fba01d047ed06a1845dbc6af4b664b"
BUILD = "/tmp/heptakernel-8a1b-getrusage-build/"
OPERATIONS = {"production": 211, "snapshot-high": 12}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def matches(raw, identity):
    assert len(raw) == identity["bytes"] and sha(raw) == identity["sha256"]


def verify():
    if not __debug__:
        raise RuntimeError("The evidence verifier requires assertions enabled")
    packed = (HERE / "complete-evidence.tar.xz").read_bytes()
    assert len(packed) == 568624 and sha(packed) == XZ_SHA
    raw_tar = lzma.decompress(packed)
    assert len(raw_tar) == 14499840 and sha(raw_tar) == TAR_SHA
    files, modes = {}, {}
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as bundle:
        for member in bundle:
            path = PurePosixPath(member.name)
            assert member.isfile() and not path.is_absolute()
            assert str(path) == member.name and ".." not in path.parts
            assert member.name not in files
            raw = bundle.extractfile(member).read()
            assert len(raw) == member.size
            files[member.name], modes[member.name] = raw, member.mode
    read = lambda name: json.loads(files[name])
    manifest = read("archive-manifest.json")
    assert manifest["schema"] == "heptakernel.getrusage-complete-archive.v1"
    assert len(files) == 350 and len(manifest["files"]) == 349
    assert set(files) == set(manifest["files"]) | {"archive-manifest.json"}
    for name, identity in manifest["files"].items():
        matches(files[name], identity)
        assert modes[name] == identity["mode"]
    for outside, inside in {
        "archive-manifest.json": "archive-manifest.json",
        "terminal-report.json": "build/qualification-r1/terminal-report.json",
        "counters.json": "build/host-r1/counters.json",
        "saved.stdout": "build/qualification-r1/saved.stdout",
        "cross-review.json": "review/cross-review.json",
    }.items():
        assert (HERE / outside).read_bytes() == files[inside]
    terminal = read("build/qualification-r1/terminal-report.json")
    assert terminal["status"] == "PASS" and terminal["actual_subject_entries"] == 223
    assert terminal["production_entries"] == 211 and terminal["controlled_entries"] == 12
    assert terminal["source_commit"] == LOCAL_COMMIT and terminal["source_tree"] == TREE
    assert terminal["source_files"] == 88 and terminal["producer_files"] == 8
    assert terminal["source_unchanged"] is terminal["producers_unchanged"] is True
    assert terminal["additional_saved_entries"] == 0
    assert [step["name"] for step in terminal["steps"]] == ["host", "saved"]
    for step, budget in zip(terminal["steps"], [1800, 300]):
        assert step["exit_code"] == 0 and step["timed_out"] is False
        assert step["budget_seconds"] == budget and step["elapsed_seconds"] < budget
        assert step == read("build/qualification-r1/" + step["name"] + ".result.json")
        assert files["build/qualification-r1/" + step["name"] + ".stderr"] == b""
    publication = read("review/publication.json")
    assert publication["published_source_commit"] == PUBLISHED_COMMIT
    assert publication["executed_local_commit"] == LOCAL_COMMIT and publication["tree"] == TREE
    assert publication["same_complete_tree"] is True
    summary = json.loads((HERE / "summary.json").read_bytes())
    assert summary["terminal"] == terminal and summary["publication"] == publication
    assert summary["archive_members"] == len(files) and summary["additional_native_entries"] == 0
    source = read("build/qualification-r1/sources-before.json")
    assert len(source) == 88 and source == read("build/qualification-r1/sources-after.json")
    for path, identity in source.items():
        raw = files["build/host-r1/inputs/" + path]
        matches(raw, identity)
        assert hashlib.sha1(("blob " + str(len(raw))).encode() + b"\0" + raw).hexdigest() == identity["git_blob"]
    producers = read("build/qualification-r1/producers-before.json")
    assert len(producers) == 8 and producers == read("build/qualification-r1/producers-after.json")
    for path, identity in producers.items():
        matches(files["producers/" + path], identity)
    cross = read("review/cross-review.json")
    assert cross["status"] == "REVIEWED_NO_BLOCKING_FINDING" and cross["read_only"] is True
    assert cross["local_commit"] == LOCAL_COMMIT and cross["tree"] == TREE
    assert cross["new_native_subject_entries"] == cross["compiler_executions"] == 0
    for path, identity in cross["files"].items():
        matches(files["build/host-r1/inputs/" + path], identity)
    host = read("build/host-r1/report.json")
    counters = read("build/host-r1/counters.json")
    assert host["status"] == "PASS" and host["subject_entry_calls"] == 223
    assert host["host_runtime_qualified"] is host["native_library_loaded"] is True
    assert host["all_roots_retained_to_final_readback"] is True
    assert host["full_linux_acceptance"] == "HOLD"
    assert host["actual_getrusage_calls"] == host["actual_wait4_calls"] == host["guest_executions"] == host["real_scheduler_samples"] == 0
    assert all(host[key] is False for key in ["current_task_authority_authenticated", "default_syscalls_qualified", "fault_rollback_qualified", "user_memory_copyout"])
    assert counters["status"] == "PASS" and counters["phase"] == "DONE"
    assert all(counters[key] == 223 for key in ["planned_entries", "attempts", "returns", "raw_records", "verified"])
    assert counters["attempts_by_operation"] == counters["verified_by_operation"] == OPERATIONS
    assert counters["entry_source_checks"] == 446
    assert host["verification"]["status"] == "PASS" and host["verification"]["four_phase_journal_equal"] is True
    assert host["totals"] == cross["model_totals"]
    for operation, identity in host["native_reports"].items():
        assert identity["path"].startswith(BUILD)
        name = "build/" + identity["path"][len(BUILD):]
        matches(files[name], identity)
        assert files[name] == files["build/host-r1/native-report-" + operation + ".original.json"]
        native = read(name)
        assert native["status"] == "COMPILED" and native["subject_entry_calls"] == 0
        assert (native["object_count"], native["export_count"], native["record_count"], native["external_relocations"], native["metadata_bytes"]) == (2, 4, 5, 1, 1664)
        assert native["compiled_source_sha256"]["caller"] == source["src/task_getrusage_values_step.hepta"]["sha256"]
        if operation == "production":
            assert native["control"] is None
            assert native["compiled_source_sha256"]["rusage"] == source["src/task_rusage_values.hepta"]["sha256"]
        else:
            assert native["control"] == "snapshot-high"
            assert native["compiled_source_sha256"]["rusage"] == "da86f28799ca89f5a3e5f7b73b83d9163e3574863dfcb15a072d30562fc71ae6"
        assert native["stack"]["fixed_stack_bytes"] == 65536
        assert native["stack"]["minimum_capacity_multiple"] == 3 and native["stack"]["additional_reserve_bytes"] == 4096
        assert native["stack"]["required_stack_bytes"] <= 65536
        if operation == "production":
            assert native["stack"]["required_stack_bytes"] == 23296
        assert set(native["source_inputs"]) == set(source)
        for path, item in native["source_inputs"].items():
            matches(files["build/host-r1/inputs/" + path], item)
        for item in native["all_artifacts"].values():
            assert item["path"].startswith(BUILD)
            matches(files["build/" + item["path"][len(BUILD):]], item)
    for item in host["all_artifacts"].values():
        assert item["path"].startswith(BUILD)
        matches(files["build/" + item["path"][len(BUILD):]], item)
    campaign = read("build/host-r1/campaign.json")
    observations = [json.loads(line) for line in files["build/host-r1/observations.jsonl"].splitlines()]
    journal = [json.loads(line) for line in files["build/host-r1/journal.jsonl"].splitlines()]
    allocations, final = read("build/host-r1/allocations.json"), read("build/host-r1/final-roots.json")
    assert len(campaign["calls"]) == len(observations) == 223 and len(journal) == 892
    assert len(allocations) == len(campaign["roots"]) == len(final) == 416
    intervals = sorted((x["allocation_address"], x["allocation_address"] + x["allocation_bytes"]) for x in allocations.values())
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    retained, successes, refusals, high = {}, 0, 0, 0
    for index, (planned, actual) in enumerate(zip(campaign["calls"], observations)):
        assert planned["index"] == actual["index"] == index
        for key in ["name", "operation", "lengths", "which"]:
            assert actual[key] == planned[key]
        assert actual["return_code"] == planned["expected_return"]
        binding = host["loaded"][actual["operation"]]
        assert actual["function_address"] == binding["function_address"]
        assert actual["loaded_text_sha256_before"] == binding["text_sha256"]
        assert actual["source_check_before"]["source_count"] == 88
        events = journal[index * 4:index * 4 + 4]
        assert [x["phase"] for x in events] == ["ATTEMPT", "RETURN", "RAW", "VERIFIED"]
        assert all(x["entry"] == index and x["operation"] == actual["operation"] for x in events)
        assert events[-1]["counters"]["verified"] == index + 1
        assert events[-1]["counters"]["entry_source_checks"] == 2 * (index + 1)
        assert set(actual["roots"]) == set(planned["roots"])
        for root_id, observed in actual["roots"].items():
            allocation = allocations[root_id]
            assert observed["allocation"] == allocation
            assert allocation["address"] == allocation["allocation_address"] + 64
            assert allocation["allocation_bytes"] == allocation["bytes"] + 128
            before, after = bytes.fromhex(observed["before_hex"]), bytes.fromhex(observed["after_hex"])
            assert len(before) == len(after) == allocation["allocation_bytes"]
            assert before[:64] == after[:64] and before[-64:] == after[-64:]
            assert before[64:-64].hex() == planned["before"][root_id]
            assert after[64:-64].hex() == planned["after"][root_id]
            if root_id in retained:
                assert retained[root_id] == before
            else:
                assert before[64:-64].hex() == campaign["roots"][root_id]["initial_hex"]
            if root_id.endswith(":values"):
                assert before == after
            elif actual["return_code"]:
                assert before[64:64 + min(144, allocation["bytes"])] == after[64:64 + min(144, allocation["bytes"])]
            retained[root_id] = after
        if actual["operation"] == "production":
            successes += actual["return_code"] == 0
            refusals += actual["return_code"] != 0
        else:
            high += actual["return_code"] == 1 << 32
    assert (successes, refusals, high) == (150, 61, 9)
    assert set(retained) == set(final)
    assert all(retained[name].hex() == value for name, value in final.items())
    saved = json.loads(files["build/qualification-r1/saved.stdout"].splitlines()[-1])
    assert saved["status"] == "PASS" and saved["mode"] == "saved-readback"
    assert saved["new_subject_entry_calls"] == 0 and saved["subject_entry_calls"] == 223
    assert saved["by_operation"] == OPERATIONS
    return dict(schema="heptakernel.getrusage-values-archive-review.v1", status="PASS",
                published_source_commit=PUBLISHED_COMMIT, executed_local_commit=LOCAL_COMMIT,
                source_tree=TREE, archive_sha256=XZ_SHA, verified_archive_files=350,
                verified_source_files=88, verified_producer_files=8, retained_subject_entries=223,
                production_entries=211, controlled_entries=12, journal_records=892,
                guarded_allocations=416, additional_subject_entries=0,
                additional_compiler_executions=0, additional_guest_executions=0,
                default_syscalls_qualified=False, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = verify()
    if args.report:
        with args.report.open("x") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    print(json.dumps(result, sort_keys=True))

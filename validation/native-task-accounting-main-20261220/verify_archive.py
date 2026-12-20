#!/usr/bin/env python3
"""Verify complete retained evidence; execute no compiler, subject, or guest."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import tarfile

HERE = Path(__file__).resolve().parent
COMMIT = "0bf8c766df5974bebd556a43f0a16ec6574433c7"
TREE = "2f4930a13347b409b4408f81cd345734ded8742c"
XZ_SHA = "80ae9c14a3ef4207ea635028113cd3b092ece1acb879f0112faab3ba92976b42"
GZIP_SHA = "57e8e82929217bb7317f8b6b571b19384a35683f2e38f78401a18462931e35c3"
TAR_SHA = "233cd1634e7320125fed4fb5c24947f09b655eab47ca47b0ca10ca847a27d23f"
COUNTS = {"cputime-values": 323, "rusage-adjusted-snapshot": 209, "rusage-values": 142}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def matches(raw, expected):
    assert len(raw) == expected["bytes"] and sha(raw) == expected["sha256"]


def members(bundle, prefix):
    files, seen, directories = {}, set(), 0
    for item in bundle:
        path = PurePosixPath(item.name)
        assert not path.is_absolute() and ".." not in path.parts
        assert item.name not in seen and str(path) == item.name
        seen.add(item.name)
        assert item.isdir() or item.isfile()
        if item.isdir():
            assert item.name == prefix.rstrip("/") or item.name.startswith(prefix)
            directories += 1
        else:
            assert item.name.startswith(prefix)
            raw = bundle.extractfile(item).read()
            assert len(raw) == item.size
            files[item.name[len(prefix):]] = raw
    manifest = json.loads(files["archive-manifest.json"])
    assert manifest["complete_output_file_inventory"] is True
    assert set(files) == set(manifest["members"]) | {"archive-manifest.json"}
    for name, expected in manifest["members"].items():
        matches(files[name], expected)
    return files, directories


def verify():
    packed = (HERE / "accounting-main-native-complete.tar.xz").read_bytes()
    assert len(packed) == 1068440 and sha(packed) == XZ_SHA
    raw_tar = lzma.decompress(packed)
    assert len(raw_tar) == 37427200 and sha(raw_tar) == TAR_SHA
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as bundle:
        files, directories = members(bundle, "accounting-main-native-r2/")
    assert len(files) == 1271 and directories == 124
    read = lambda name: json.loads(files[name])
    manifest = read("archive-manifest.json")
    assert manifest["source_commit"] == COMMIT and manifest["source_tree"] == TREE
    for name in ("archive-manifest.json", "terminal-report.json"):
        assert files[name] == (HERE / name).read_bytes()
    for path in (HERE / "records").rglob("*"):
        if path.is_file():
            assert path.read_bytes() == files[path.relative_to(HERE / "records").as_posix()]
    terminal = read("terminal-report.json")
    assert terminal["status"] == "PASS" and terminal["failure"] is None
    assert terminal["source_commit"] == COMMIT and terminal["expected_tree"] == TREE
    assert terminal["successful_complete_subject_entries"] == 674
    assert terminal["default_syscalls_qualified"] is False and terminal["full_linux_acceptance"] == "HOLD"
    assert terminal["guest_executions"] == terminal["real_scheduler_samples"] == 0
    assert terminal["new_producer_bootstraps"] == 0 and len(terminal["commands"]) == 21
    for command in terminal["commands"]:
        assert command["returncode"] == 0 and command["timed_out"] is False
        assert command["source_commit"] == COMMIT
    closure = read("source-closure.json")
    assert closure["source_commit"] == COMMIT and closure["tree"] == TREE
    assert closure["source_count"] == len(closure["files"]) == 97
    for name, expected in closure["files"].items():
        raw = files["source-inputs/" + name]
        matches(raw, expected["identity"])
        assert hashlib.sha1(("blob " + str(len(raw))).encode() + b"\0" + raw).hexdigest() == expected["git_blob"]
    assert files["integration-source-before.json"] == files["integration-source-after.json"]
    source = read("integration-source-after.json")
    assert source["status"] == "PASS" and source["exact_checkout_bound"] is True
    assert source["observed_head"] == COMMIT and source["complete_source_closure"] == 97
    before, after = read("producer-validation-before.json"), read("producer-validation-after.json")
    assert after["unchanged"] is True and before["qualification"] == after["qualification"]
    assert before["files"] == after["files"] and len(before["files"]) == 8
    prefix = "/home/qq/heptakernel-runtime98-951e7f116f9f/.toolchain/"
    for path, expected in before["files"].items():
        assert path.startswith(prefix)
        matches(files["producer-copies/" + path[len(prefix):]], expected)
    for component, count in COUNTS.items():
        host, native = read(component + "-host/report.json"), read(component + "-native/report.json")
        counters = read(component + "-host/counters.json")
        assert host["status"] == "PASS" and host["subject_entry_calls"] == count
        assert host["host_runtime_qualified"] is True and host["native_library_loaded"] is True
        assert host["verification"]["status"] == "PASS" and host["verification"]["entries"] == count
        assert host["verification"]["four_phase_journal_equal"] is True
        assert counters["phase"] == "DONE" and counters["status"] == "PASS"
        assert all(counters[key] == count for key in ("planned_entries", "attempts", "returns", "raw_records", "verified"))
        assert host["last_persisted_prefix"]["counts"] == counters
        assert host["actual_getrusage_calls"] == host["actual_wait4_calls"] == 0
        assert host["real_task_accounting_sampled"] is False and host["syscall_complete"] is False
        assert native["status"] == "COMPILED" and native["stack"]["fixed_stack_bytes"] == 65536
        assert native["stack"]["minimum_capacity_multiple"] == 3
        assert native["stack"]["additional_reserve_bytes"] == 4096
        assert native["stack"]["required_stack_bytes"] <= 65536
        saved = read(component + "-saved-command.json")
        assert saved["returncode"] == 0 and saved["timed_out"] is False
        assert saved["args"][:3] == ["make", "-j1", "verify-task-" + component + "-saved"]
        assert saved["timeout_seconds"] == 1800 and files[component + "-saved.stderr"] == b""
        stdout = files[component + "-saved.stdout"].decode()
        assert "--verify-only" in stdout
        result = json.loads(stdout.splitlines()[-1])
        assert result["status"] == "PASS" and result["subject_entry_calls"] == count
        assert terminal["components"][component]["complete_original_saved_verification"] is True
    failure_raw = files["original-checkout-failure-r1.tar.gz"]
    assert sha(failure_raw) == "47bf19f7bf5b062e6528227d0bd287fa62a2dcd8cd6a0dfa29e0b91985aeb3fd"
    with tarfile.open(fileobj=io.BytesIO(failure_raw), mode="r:gz") as bundle:
        failure_files, _ = members(bundle, "accounting-main-native-r1/")
    assert len(failure_files) == 22
    failure = json.loads(failure_files["terminal-report.json"])
    assert failure["status"] == "FAIL" and failure["successful_complete_subject_entries"] == 0
    assert failure["commands"][-1]["label"] == "checkout" and failure["commands"][-1]["returncode"] == 128
    original = json.loads((HERE / "original-archive-receipt.json").read_bytes())
    assert original["archive"]["sha256"] == GZIP_SHA and original["verified_members"] == 1271
    recompressed = json.loads((HERE / "xz-receipt.json").read_bytes())
    assert recompressed["original"]["sha256"] == GZIP_SHA and recompressed["recompressed"]["sha256"] == XZ_SHA
    assert recompressed["decompressed_tar"]["sha256"] == TAR_SHA
    assert recompressed["original_archive_unchanged"] is True and recompressed["additional_subject_entries"] == 0
    status = json.loads((HERE / "process-status.json").read_bytes())
    assert status["job_id"] == "1a2926a97e8-774e-bbb8" and status["exit_code"] == 0
    assert status["state"] == "succeeded" and status["timed_out"] is False
    assert all(status[key] is True for key in ("output_complete", "output_durable", "terminal_publication_confirmed"))
    return dict(schema="heptakernel.accounting-main-native-preservation-check.v1", status="PASS",
                source_commit=COMMIT, source_tree=TREE, archive_sha256=XZ_SHA,
                verified_files=1271, verified_directories=124, verified_source_inputs=97,
                verified_producer_inputs=8, retained_subject_entries=COUNTS, retained_total_entries=674,
                saved_verifications=3, command_exit_zero_count=21, original_failed_checkout_files=22,
                additional_subject_entries=0, additional_compiler_executions=0, additional_guest_executions=0,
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

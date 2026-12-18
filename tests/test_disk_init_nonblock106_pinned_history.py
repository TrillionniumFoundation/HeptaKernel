#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck saved complete106 NONBLOCK guest observations and replay their exact Linux inputs.

This runs four pinned Linux reference boots against the unchanged observer
ELFs and input bytes from an already completed four-boot HeptaKernel campaign.
The original guest reports, disks, memory dumps and sources are read only.
"""
from __future__ import annotations
import argparse, json, sys, tempfile, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Exact history qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_nonblock106_pinned_history_reference as pinned
import test_disk_init_nonblock106_runtime as guest
sha, identity, save = pinned.sha, pinned.identity, pinned.save
SCHEMA = "heptakernel.disk-init-nonblock106-pinned-histories.v1"


def verify_original_artifacts(report):
    output = Path(report["output"]).resolve()
    item = report["artifact_manifest"]
    path = Path(item["path"]).resolve()
    assert path == output / "artifact-manifest.json"
    raw = path.read_bytes()
    assert sha(raw) == item["sha256"] and item["all_artifacts_reread"] is True
    records = json.loads(raw)
    assert len(records) == item["files"]
    actual_names = set()
    total = 0
    for current in sorted(output.rglob("*")):
        assert not current.is_symlink(), str(current)
        if not current.is_file() or current.name in ("report.json", "artifact-manifest.json"):
            continue
        name = current.relative_to(output).as_posix()
        data = current.read_bytes()
        assert records[name] == dict(bytes=len(data), sha256=sha(data)), name
        actual_names.add(name)
        total += len(data)
    assert actual_names == set(records)
    return dict(status="VERIFIED", manifest=identity(path), files=len(records),
                complete_artifact_bytes_reread=total, original_files_modified=False)


def checked_guest(path):
    path = Path(path).resolve()
    report = json.loads(path.read_bytes())
    assert report["schema"] == guest.SCHEMA and report["status"] == "PASS"
    assert report["nonblock_guest_qualified"] is True
    assert report["native_linked_object_count"] == 106
    assert report["original_nonblock105_histories_preserved"] is True
    assert report["runtime_qualified"] is False and report["full_linux_acceptance"] == "HOLD"
    assert report["guest_boots"] == 4 and report["actual_syscalls"] == 158
    assert report["completed_returns"] == 154 and report["real_terminal_syscalls"] == 4
    assert report["new_pinned_reference_boots"] == 0
    cases = report["results"]
    assert len(cases) == 4
    assert {(item["case"]["board"], item["case"]["variant"]) for item in cases} == {
        ("pc", "a"), ("pc", "b"), ("q35", "a"), ("q35", "b")}
    assert all(item["status"] == "PASS" and item["disk_unchanged"] is True for item in cases)
    assert all(item["runtime_image"] == report["runtime_image"] for item in cases)
    assert report["guest_memory_or_register_injection"] is False
    built = guest.verify_inputs(report)
    guest.require_candidate(built)
    artifacts = verify_original_artifacts(report)
    return report, built, artifacts


def bind_original_history(case):
    linux = case["linux"]
    path = Path(linux["output"]).resolve() / "report.json"
    saved = json.loads(path.read_bytes())
    assert saved == linux
    pinned.history.verify_saved(saved)
    rows = json.loads(Path(saved["plan"]["path"]).read_bytes())
    program = case["program"]
    assert rows == program["plan"]
    assert len(rows) == {"a": 38, "b": 41}[case["case"]["variant"]]
    packed = b"".join(pinned.history.encoded_row(row) for row in rows)
    assert Path(program["syscall_plan"]["path"]).read_bytes() == packed
    linked = guest.support.elf(Path(program["linked"]["path"]).read_bytes())
    code = linked["sections"][".text"]["data"]
    symbols = linked["symbols"]
    assert linked["sections"][".text"]["address"] == linked["entry"] == symbols["_start"]["value"] == program["entry"]
    first = symbols["user_plan"]["value"] - program["entry"]
    last = symbols["user_plan_end"]["value"] - program["entry"]
    assert 0 <= first < last <= len(code) and last - first == len(packed)
    assert code[first:last] == packed
    assert len(code) == program["code_bytes"] and sha(code) == program["code_sha256"]
    image = Path(program["path"]).read_bytes()
    entry = program["entry_offset"]
    assert image[entry:entry + len(code)] == code
    payloads = []
    for name, record in zip(("/vfs/alpha.bin", "/vfs/beta.bin"), saved["files"], strict=True):
        original = case["fixture"]["files"][name]
        data = Path(original["payload_path"]).read_bytes()
        assert len(data) == original["size"] and sha(data) == original["sha256"]
        assert data == Path(record["initial"]["path"]).read_bytes()
        payloads.append(data)
    assert Path(saved["inputs"]["path"]).read_bytes() == pinned.history.encode(rows, payloads)
    assert saved["actual_process_returncode"] == case["observations"]["actual_exit_status"] == rows[-1]["rdi"]
    return path, saved


def replay_saved_guest(output, case, built, original_output):
    """Re-evaluate the original immutable QMP bytes in a separate directory."""
    output = Path(output)
    output.mkdir()
    original = Path(original_output) / case["case"]["name"]
    logs = {}
    for name in ("debug.log", "hardware.log"):
        source, destination = original / name, output / name
        raw = source.read_bytes()
        destination.write_bytes(raw)
        assert destination.read_bytes() == raw
        logs[name] = dict(original=identity(source), replay=identity(destination))
    observed = guest.observe(output, built, case["fixture"], case["machine"], case["linux"])
    assert json.loads(json.dumps(observed)) == case["observations"]
    return dict(status="MATCH", output=str(output), logs=logs,
                observations=identity(output / "observations.json"),
                buffer_comparisons=identity(output / "full-buffer-comparisons.json"),
                semantic_witnesses=identity(output / "semantic-witnesses.json"),
                original_qmp_dumps_reread=True, original_guest_executions_added=0)


def extra_source_paths():
    runtime_root = Path(guest.runtime.__file__).resolve().parents[1]
    assert Path(guest.__file__).resolve() == ROOT / "tests/test_disk_init_nonblock106_runtime.py"
    assert Path(pinned.__file__).resolve() == ROOT / "tests/linux_nonblock106_pinned_history_reference.py"
    assert pinned.history is guest.linux_reference
    assert Path(pinned.original.__file__).resolve() == runtime_root / "tests/linux_nonblock_pinned_history_reference.py"
    assert Path(pinned.pinned.__file__).resolve() == runtime_root / "tests/linux_owned_fionread_reference.py"
    assert pinned.SOURCE.resolve() == runtime_root / "tests/linux_reference/nonblock_history_supervisor.c"
    return {Path(__file__).resolve(), Path(pinned.__file__).resolve(), pinned.SOURCE.resolve(),
            Path(guest.__file__).resolve(), Path(pinned.history.__file__).resolve(),
            Path(pinned.original.__file__).resolve(), Path(pinned.pinned.__file__).resolve()}


def verify_saved(report):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["same_history_pinned_linux_qualified"] is True
    assert report["native_linked_object_count"] == 106
    assert report["original_nonblock105_histories_preserved"] is True
    assert report["new_heptakernel_guest_executions"] == report["new_host_history_executions"] == 0
    assert report["pinned_linux_boots"] == 4 and report["pinned_history_syscalls"] == 158
    assert report["completed_pinned_returns"] == 154 and report["exact_non_mmap_returns"] == 150
    assert report["runtime_qualified"] is False and report["full_linux_acceptance"] == "HOLD"
    assert identity(report["original_guest_report"]["path"]) == report["original_guest_report"]
    original, built, artifacts = checked_guest(report["original_guest_report"]["path"])
    assert original["runtime_report"] == report["original_runtime_report"]
    assert original["runtime_image"] == report["original_runtime_image"]
    assert report["source_roots"] == original["source_roots"]
    assert artifacts == report["original_artifacts_readback"]
    original_output = Path(original["output"]).resolve()
    assert not Path(report["output"]).resolve().is_relative_to(original_output)
    assert set(report["extra_source_inputs"]) == {str(p) for p in extra_source_paths()}
    for path, item in report["extra_source_inputs"].items():
        assert identity(path) == {key:item[key] for key in ("path", "bytes", "sha256")}
        assert identity(item["snapshot"]["path"]) == item["snapshot"]
        assert item["snapshot"]["sha256"] == item["sha256"]
        assert item["snapshot"]["bytes"] == item["bytes"]
    assert set(report["tools"]) == {"python", "qemu", "qemu_binary"}
    for item in report["tools"].values():
        assert identity(item["path"]) == item
    assert report["tools"]["qemu_binary"]["sha256"] == pinned.QEMU_SHA256
    assert len(report["cases"]) == len(original["results"]) == 4
    normalized, buffer_bytes, exact_returns = 0, 0, 0
    for record, case in zip(report["cases"], original["results"], strict=True):
        assert record["case"] == case["case"]
        host_path, host = bind_original_history(case)
        assert identity(host_path) == record["original_host_history_report"]
        assert host["init"] == record["unchanged_observer"]
        assert host["inputs"] == record["unchanged_inputs"]
        replay = record["saved_guest_replay"]
        name = case["case"]["name"]
        assert name == case["case"]["board"] + "-" + case["case"]["variant"]
        expected_output = Path(report["output"]).resolve() / ("saved-" + name)
        assert Path(replay["output"]).resolve() == expected_output
        assert replay["status"] == "MATCH" and replay["original_guest_executions_added"] == 0
        assert replay["original_qmp_dumps_reread"] is True
        assert set(replay["logs"]) == {"debug.log", "hardware.log"}
        for log_name, item in replay["logs"].items():
            assert Path(item["original"]["path"]).resolve() == original_output / name / log_name
            assert Path(item["replay"]["path"]).resolve() == expected_output / log_name
            assert identity(item["original"]["path"]) == item["original"]
            assert identity(item["replay"]["path"]) == item["replay"]
            assert item["original"]["sha256"] == item["replay"]["sha256"]
            assert item["original"]["bytes"] == item["replay"]["bytes"]
        derived = dict(observations="observations.json",
                       buffer_comparisons="full-buffer-comparisons.json",
                       semantic_witnesses="semantic-witnesses.json")
        for key, filename in derived.items():
            assert Path(replay[key]["path"]).resolve() == expected_output / filename
            assert identity(replay[key]["path"]) == replay[key]
        assert json.loads(Path(replay["observations"]["path"]).read_bytes()) == case["observations"]
        # Recompute from the original immutable QMP bytes on every saved read.
        # Scratch files stay outside both original and saved artifact trees.
        temporary_parent = Path(tempfile.gettempdir()).resolve()
        assert not temporary_parent.is_relative_to(original_output)
        assert not temporary_parent.is_relative_to(Path(report["output"]).resolve())
        with tempfile.TemporaryDirectory(prefix="heptakernel-nonblock-readback-") as scratch:
            recomputed = replay_saved_guest(Path(scratch) / name, case, built, original_output)
            for key in derived:
                assert Path(recomputed[key]["path"]).read_bytes() == Path(replay[key]["path"]).read_bytes()
        assert identity(record["pinned_report"]["path"]) == record["pinned_report"]
        reference = json.loads(Path(record["pinned_report"]["path"]).read_bytes())
        verified = pinned.verify_saved(reference)
        assert verified == record["pinned_saved_readback"]
        assert reference["board"] == case["case"]["board"]
        assert reference["host_history_report"] == record["original_host_history_report"]
        assert reference["observer"] == host["init"] and reference["inputs"] == host["inputs"]
        assert reference["selected_reference"] == original["linux_reference"]
        assert reference["tools"]["qemu"] == report["tools"]["qemu"]
        assert reference["tools"]["qemu_binary"] == report["tools"]["qemu_binary"]
        assert reference["comparison"]["actual_exit_status"] == case["observations"]["actual_exit_status"]
        assert reference["comparison"]["normalized_return_indices"] == [0]
        normalized += 1
        buffer_bytes += verified["complete_buffer_bytes"]
        exact_returns += verified["exact_return_values"]
    assert (normalized, buffer_bytes, exact_returns) == (4, 158 * 4096, 150)
    assert report["complete_reference_buffer_bytes"] == buffer_bytes
    assert report["normalized_mmap_returns"] == normalized
    assert report["metadata_rejections"] == 64 and report["raw_corruption_rejections"] == 40
    assert report["started_monotonic_ns"] < report["finished_monotonic_ns"]
    return dict(status="VERIFIED", original_heptakernel_boots_rechecked=4,
                pinned_linux_boots=4, matched_target_history_syscalls=158,
                exact_non_mmap_returns=150, independently_checked_mmap_returns=4,
                complete_reference_buffer_bytes=buffer_bytes, actual_child_exits=4,
                full_original_guest_artifact_set_reread=True,
                new_executions_during_readback=0, runtime_qualified=False)


def run(output, guest_report, qemu, qemu_binary):
    output = Path(output).resolve()
    guest_report = Path(guest_report).resolve()
    original, built, artifacts = checked_guest(guest_report)
    original_output = Path(original["output"]).resolve()
    assert not output.is_relative_to(original_output), "output must be outside original guest artifacts"
    assert not output.exists() and not output.is_symlink()
    qemu, qemu_binary = Path(qemu).resolve(), Path(qemu_binary).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  same_history_pinned_linux_qualified=False, cases=[],
                  native_linked_object_count=106, original_nonblock105_histories_preserved=True,
                  new_heptakernel_guest_executions=0, new_host_history_executions=0,
                  pinned_linux_boots=0, runtime_qualified=False, full_linux_acceptance="HOLD",
                  started_monotonic_ns=time.monotonic_ns())
    def checkpoint():
        save(output / "report.json", report)
    checkpoint()
    try:
        sources = {}
        for index, path in enumerate(sorted(extra_source_paths())):
            item = identity(path)
            snapshot = output / "sources" / ("%02d-" % index + path.name)
            snapshot.parent.mkdir(exist_ok=True)
            snapshot.write_bytes(path.read_bytes())
            sources[str(path)] = dict(item, snapshot=identity(snapshot))
        report.update(original_guest_report=identity(guest_report),
            original_runtime_report=original["runtime_report"],
            original_runtime_image=original["runtime_image"], source_roots=original["source_roots"],
            original_artifacts_readback=artifacts, extra_source_inputs=sources,
            tools=dict(python=identity(sys.executable), qemu=identity(qemu),
                       qemu_binary=identity(qemu_binary)))
        assert report["tools"]["qemu_binary"]["sha256"] == pinned.QEMU_SHA256
        checkpoint()
        for case in original["results"]:
            name = case["case"]["name"]
            assert name == case["case"]["board"] + "-" + case["case"]["variant"]
            host_path, host = bind_original_history(case)
            replay = replay_saved_guest(output / ("saved-" + name), case, built, original["output"])
            pinned_output = output / ("pinned-" + name)
            observed = pinned.run(pinned_output, host_path, qemu, qemu_binary, case["case"]["board"])
            verified = pinned.verify_saved(observed)
            report["cases"].append(dict(case=case["case"],
                original_host_history_report=identity(host_path),
                unchanged_observer=host["init"], unchanged_inputs=host["inputs"],
                saved_guest_replay=replay, pinned_report=identity(pinned_output / "report.json"),
                pinned_saved_readback=verified))
            report["pinned_linux_boots"] = len(report["cases"])
            checkpoint()
        assert identity(guest_report) == report["original_guest_report"]
        assert verify_original_artifacts(original) == artifacts
        report.update(status="PASS", same_history_pinned_linux_qualified=True,
            pinned_history_syscalls=158, completed_pinned_returns=154, exact_non_mmap_returns=150,
            complete_reference_buffer_bytes=158 * 4096, normalized_mmap_returns=4,
            raw_corruption_rejections=40, metadata_rejections=64,
            finished_monotonic_ns=time.monotonic_ns())
        checkpoint()
        report["complete_saved_readback"] = verify_saved(report)
    except BaseException as error:
        report.update(status="FAIL", same_history_pinned_linux_qualified=False, error=repr(error))
        raise
    finally:
        checkpoint()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "guest-report", "qemu", "qemu-binary"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = run(args.output, args.guest_report, args.qemu, args.qemu_binary)
    print(json.dumps({key:report[key] for key in (
        "schema", "status", "same_history_pinned_linux_qualified", "pinned_linux_boots",
        "pinned_history_syscalls", "exact_non_mmap_returns", "complete_saved_readback")}, sort_keys=True))


if __name__ == "__main__":
    main()

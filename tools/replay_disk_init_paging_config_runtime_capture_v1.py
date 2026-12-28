#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Requalify one preserved production103 capture after its postflight lost a dependency.

The original campaign remains FAIL.  This reader has its own schema and never
runs a guest, compiler, native object, retained workload main, or fixture builder.
The two full build checks may launch the hash-bound objdump data decoder and
the two frozen, execution-denying component replay readers.  All 24 real captures are independently re-observed.
"""
from __future__ import annotations
import argparse
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

if sys.flags.optimize:
    raise SystemExit("Assertions are required; disable Python optimization")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import run_disk_init_paging_config_runtime_v1 as retained

SCHEMA = "heptakernel.disk-init-paging-config-runtime-capture-recovery.v1"
CAPTURE_SHA = "1ac3d5c0237f106ae36711a2f6ce79f8dae95d623f7f67647a1e9dd760ba6b19"
CONTROLLER_SHA = "8bde7b1c8de7adfd81610d9142987f93aa41696ad22b2c805248d07394923cad"
STDERR_SHA = "7826ab5f598ad1a04cf410153f683a8700dad1d9a9dfebc72e8db4a2abb05da0"
CONTROLLER_SOURCE_SHA = "10a53d9fa090a066ed1dd43d90460778208afd65b41beec98c29cbe08343fab0"
BUILD_SHA = "29dfa6174e96b5ff11a6f0fc3352485473eab54407a5a147389d2e272442f075"
MISSING_DEPENDENCY = "/home/qq/.heptakernel-active-6caa/cold-main-r6/toolchains-reused/views/candidate/candidate-self.hepta"
SOURCE_PINS = {
    "tools/run_disk_init_paging_config_runtime_v1.py": "d899de165a2839456f81bdd76a1a0e3d1486b993d593debf18c9f936231b91ea",
    "tools/disk_init_paging_config_runtime_provider_v1.py": "af529ddca6d3d7e82d68775f80c7f020ea76b6fa1edced714ca5c73551c9dc3f",
    "tests/disk_init_paging_config_runtime_observer_v1.py": "beb71d1e52831d23f16cf249929a40800180823d8fc27d16131535df719a6e5e",
    "tests/test_disk_init_paging_config_runtime_data_v1.py": "78b41996488f66047801ceb380e0ab7ba862576856e9db2eee333e6d474e412c",
}
COMPONENT_READERS = {
    "tests/test_disk_init_anon_config_v1.py": "56b6505677201a401c132c0e5f208dc4d0e3b4f218e6101296525ee2302b2a0c",
    "tests/test_disk_init_paging_config_v1.py": "930c9fe21e5b51fde283ded21e9f36c8eb0c2aa020119d04d6ba3ffcc995093b",
}
identity = retained.identity
save = retained.save
loads = retained.json_loads
canonical = retained.canonical_json


def source_binding():
    rows = {}
    for name, wanted in {**SOURCE_PINS, **COMPONENT_READERS}.items():
        rows[name] = identity(ROOT / name)
        assert rows[name]["sha256"] == wanted, ("frozen reader drift", name)
    return dict(schema=SCHEMA + ".source-binding", source=identity(__file__),
                retained_sources=rows, retained_binding=retained.source_binding(),
                original_runner_modified=False, original_provider_modified=False,
                original_validator_globals_modified=False)


def capture_inventory(directory):
    """Include every regular input file, including the original FAIL report."""
    directory = Path(directory).resolve()
    assert directory.is_dir() and not directory.is_symlink()
    rows = {}
    for path in sorted(directory.rglob("*")):
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) or stat.S_ISDIR(mode), ("special capture file", str(path))
        if stat.S_ISREG(mode):
            row = identity(path)
            row["mode"] = stat.S_IMODE(mode)
            rows[path.relative_to(directory).as_posix()] = row
    return rows


def validate_metadata(capture, control, view):
    """Check the failed-final-readback state without changing either document."""
    assert capture["schema"] == retained.SCHEMA and capture["status"] == "FAIL"
    assert capture["error"] == "FileNotFoundError(2, 'No such file or directory')"
    assert capture["runtime_qualified"] is False
    assert capture["complete_production_matrix_qualified"] is False
    assert capture["development_filtered"] is False
    assert capture["selected_suites"] == list(retained.MODULES)
    assert capture["provider"] == retained.provider.PROVIDER
    assert capture["provider_schema"] == retained.provider.SCHEMA
    assert type(capture["native_linked_object_count"]) is int and capture["native_linked_object_count"] == 103
    for key in ("original_main_functions_executed", "original_validator_functions_replaced",
                "original_module_globals_modified", "guest_memory_or_registers_modified",
                "live_guest_mutation", "old_guest_credit_transferred", "old_runtime_report_schema_claimed"):
        assert capture[key] is False, key
    assert capture["newly_executed_hia_compilers"] == capture["privileged_host_executions"] == 0
    assert type(capture["new_guest_executions"]) is int and capture["new_guest_executions"] == 24
    for key in ("new_provider_preflight_and_final_readback", "semantic_replay", "artifact_manifest", "counts"):
        assert key not in capture, ("failure occurred after another stage", key)
    assert capture["build_report"] == view["source_report"]
    assert capture["runtime_image"] == view["executable"]["image"]
    assert capture["build_report"]["sha256"] == BUILD_SHA
    assert view["image_frozen_monotonic_ns"] < capture["all_inputs_frozen_monotonic_ns"]
    assert len(capture["results"]) == 24
    expected = {(suite, case["name"]) for suite in retained.MODULES for case in retained.cases(suite)}
    keys = []
    for entry in capture["results"]:
        assert entry["suite"] in retained.MODULES
        assert entry["case"] in retained.cases(entry["suite"])
        keys.append((entry["suite"], entry["case"]["name"]))
        assert entry["qemu"] == capture["tools"]["qemu"]
        assert entry["configuration_observation"]["status"] == "PASS"
        assert entry["paging_configuration_observation"]["status"] == "PASS"
    assert len(keys) == len(set(keys)) == 24 and set(keys) == expected
    assert control["schema"] == "heptakernel.production-paging-config-runtime-controller.v1"
    assert control["status"] == "FAIL" and control["returncode"] == 1
    assert control["error"] == "AssertionError('production campaign failed')"
    assert control["requested_cases"] == 24 and control["maximum_simultaneous_guest_processes"] == 1
    assert control.get("timed_out", False) is False
    assert control["source"]["sha256"] == CONTROLLER_SOURCE_SHA
    assert control["runner"] == identity(retained.__file__)
    assert control["build_report"] == capture["build_report"] and control["image"] == capture["runtime_image"]
    assert control["qemu"] == capture["tools"]["qemu"]
    assert control["qemu_binary"] == capture["tools"]["qemu_binary"]
    assert control["qemu_binary"]["sha256"] == retained.QEMU_SHA256
    assert control["started_monotonic_ns"] < capture["all_inputs_frozen_monotonic_ns"] < control["finished_monotonic_ns"]
    expected_argv = [control["command"][0], "-I", "-S", "-B", str(Path(retained.__file__).resolve()),
                     "--build-report", capture["build_report"]["path"],
                     "--qemu", control["qemu"]["path"], "--qemu-binary", control["qemu_binary"]["path"],
                     "--output", capture["output"], "--suite", "all"]
    assert control["command"] == expected_argv
    assert Path(control["command"][0]).resolve() == Path(capture["tools"]["python"]["path"]).resolve()
    assert control["stderr"]["sha256"] == STDERR_SHA
    assert control["stdout"]["bytes"] == 0


def install_execution_guard(build, captured_tools):
    """Allow pinned disassembly and --replay readers; reject subject execution."""
    decoder = captured_tools["objdump"]
    assert identity(decoder["path"]) == decoder
    old102 = loads(Path(build["baseline_report"]["path"]).read_bytes())
    allowed = {
        str((ROOT / "tests/test_disk_init_anon_config_v1.py").resolve()): old102["component_report"],
        str((ROOT / "tests/test_disk_init_paging_config_v1.py").resolve()): build["component_report"],
    }
    events = []
    historical = {}
    audit_state = {"collect": True, "hashing": False, "pending_spawn": None}
    task_root = ROOT.parents[1]
    def deny(event, args):
        if event == "open" and audit_state["collect"] and not audit_state["hashing"]:
            filename, mode, flags = args
            writes = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
            if isinstance(filename, (str, bytes, os.PathLike)) and not (flags & writes):
                path = Path(os.path.abspath(os.fsdecode(filename)))
                if path.is_relative_to("/home/qq") and not path.is_relative_to(task_root):
                    key = str(path)
                    if key not in historical and path.is_file():
                        audit_state["hashing"] = True
                        try:
                            historical[key] = dict(file=identity(path), resolved_path=str(path.resolve()))
                        finally:
                            audit_state["hashing"] = False
        if event == "subprocess.Popen":
            executable, argv, cwd, environment = args
            argv = [os.fspath(value) for value in argv]
            assert environment is None, "verification subprocess environment must be inherited"
            audit_state["pending_spawn"] = None
            if Path(executable).resolve() == Path(decoder["path"]).resolve():
                assert identity(Path(executable).resolve()) == decoder
                assert len(argv) == 13 and Path(argv[0]).resolve() == Path(decoder["path"]).resolve()
                assert argv[1:11] == ["-D", "-z", "-w", "-b", "binary", "-m",
                    "i386:x86-64", "-M", "intel", "--insn-width=16"]
                assert argv[11].startswith("--adjust-vma=")
                address = argv[11].removeprefix("--adjust-vma=")
                assert str(int(address)) == address and 0 <= int(address) < 2**64
                text = Path(argv[12]).resolve()
                assert text.is_relative_to(Path(os.environ["TMPDIR"]).resolve())
                assert text.name == "text.bin" and text.is_file() and not text.is_symlink()
                assert cwd is None or Path(cwd).resolve() == ROOT
                events.append(dict(event=event, kind="pinned-object-disassembly", argv=argv,
                                   decoder=decoder, invoked_executable=os.fspath(executable),
                                   resolved_executable=str(Path(executable).resolve()), input_text=identity(text),
                                   subject_execution=False))
                audit_state["pending_spawn"] = (os.fspath(executable), tuple(argv), dict(os.environ), events[-1])
                return
            assert len(argv) == 9 and argv[1:4] == ["-I", "-S", "-B"], ("non-replay subprocess", argv)
            assert Path(executable).resolve() == Path(sys.executable).resolve()
            assert Path(argv[0]).resolve() == Path(sys.executable).resolve()
            assert argv[4] in allowed and argv[5] == "--replay" and argv[7] == "--output"
            relative = str(Path(argv[4]).relative_to(ROOT))
            assert identity(argv[4])["sha256"] == COMPONENT_READERS[relative]
            assert argv[6] == allowed[argv[4]]["path"] and identity(argv[6]) == allowed[argv[4]]
            destination = Path(argv[8]).resolve()
            temporary = Path(os.environ["TMPDIR"]).resolve()
            assert destination.is_relative_to(temporary) and destination.name == "replay.json"
            assert Path(cwd).resolve() == ROOT
            events.append(dict(event=event, kind="frozen-component-replay", argv=argv, reader=identity(argv[4]),
                               source_report=allowed[argv[4]], subject_execution=False))
            audit_state["pending_spawn"] = (os.fspath(executable), tuple(argv), dict(os.environ), events[-1])
        elif event == "os.posix_spawn":
            pending = audit_state["pending_spawn"]
            assert pending is not None, "direct unvalidated posix_spawn"
            executable, argv, environment = args
            assert os.fspath(executable) == pending[0]
            assert tuple(os.fspath(value) for value in argv) == pending[1]
            inherited = dict(os.environ) if environment is None else dict(environment)
            assert inherited == pending[2], "spawn environment differs from approved inheritance"
            pending[3]["posix_spawn_confirmed"] = True
            audit_state["pending_spawn"] = None
        elif event in ("ctypes.dlopen", "ctypes.dlsym", "os.system", "os.exec",
                       "os.spawn", "os.fork", "os.forkpty"):
            raise AssertionError("Recovery forbids new subject execution: " + event)
    sys.addaudithook(deny)
    return events, historical, audit_state


def refused(name, function):
    try:
        function()
    except (AssertionError, ValueError) as error:
        return dict(name=name, rejected=True, exception_type=type(error).__name__, error=str(error))
    raise AssertionError("Refusal control was accepted: " + name)


def metadata_controls(capture, control, view):
    rows = []
    mutations = [
        ("campaign-pass-label", lambda c: c.__setitem__("status", "PASS")),
        ("wrong-failure", lambda c: c.__setitem__("error", "AssertionError()")),
        ("qualified-original", lambda c: c.__setitem__("complete_production_matrix_qualified", True)),
        ("filtered-capture", lambda c: c.__setitem__("development_filtered", True)),
        ("missing-case", lambda c: c["results"].pop()),
        ("duplicate-case", lambda c: c["results"].__setitem__(1, copy.deepcopy(c["results"][0]))),
        ("wrong-inventory", lambda c: c.__setitem__("native_linked_object_count", 102)),
        ("boolean-inventory", lambda c: c.__setitem__("native_linked_object_count", True)),
        ("wrong-boot-count", lambda c: c.__setitem__("new_guest_executions", 23)),
        ("wrong-image", lambda c: c["runtime_image"].__setitem__("sha256", "0" * 64)),
        ("wrong-build", lambda c: c["build_report"].__setitem__("sha256", "0" * 64)),
        ("wrong-case-machine", lambda c: c["results"][0]["case"].__setitem__("board", "other")),
        ("missing-suite", lambda c: c["selected_suites"].pop()),
        ("late-failure", lambda c: c.__setitem__("new_provider_preflight_and_final_readback", True)),
        ("pretend-semantic-replay", lambda c: c.__setitem__("semantic_replay", {})),
        ("changed-original-globals", lambda c: c.__setitem__("original_module_globals_modified", True)),
    ]
    for name, mutate in mutations:
        candidate = copy.deepcopy(capture); mutate(candidate)
        rows.append(refused(name, lambda: validate_metadata(candidate, control, view)))
    for name, key, value in (
        ("controller-pass", "status", "PASS"), ("controller-success-exit", "returncode", 0),
        ("controller-timeout", "timed_out", True), ("controller-fewer-cases", "requested_cases", 23),
    ):
        candidate = copy.deepcopy(control); candidate[key] = value
        rows.append(refused(name, lambda: validate_metadata(capture, candidate, view)))
    rows.append(refused("duplicate-json-key", lambda: loads('{"x":1,"x":2}')))
    rows.append(refused("nonfinite-json-number", lambda: loads('{"x":NaN}')))
    return rows


def actual_raw_controls(capture, view, output):
    """Mutate copies of real kernel dumps and update their declared SHA honestly."""
    output.mkdir(parents=True, exist_ok=False)
    symbols = view["physical_binding"]["symbols"]
    positive = next(row for row in capture["results"] if row["suite"] == "runtime" and row["case"]["kind"] == "positive")
    cold = next(row for row in capture["results"] if row["suite"] == "runtime" and row["case"]["kind"] == "low-ram")
    originals = {}
    for label, entry in (("positive", positive), ("cold", cold)):
        result = loads(Path(entry["case_report"]["path"]).read_bytes())
        record = result["machine"]["dumps"]["kernel-memory"]
        assert identity(record["file"]["path"]) == record["file"]
        raw = Path(record["file"]["path"]).read_bytes()
        retained.paging_configuration_observation(entry["case"], result, view)
        retained.configuration_observation(entry["case"], result, view)
        originals[label] = (entry, result, record, raw)
    specifications = [
        ("paging-first-word", "positive", "paging", symbols["paging_request"]),
        ("paging-last-word", "positive", "paging", symbols["paging_request"] + 63),
        ("paging-request-base", "positive", "paging", symbols["paging_config_request"]),
        ("paging-request-mode-high", "positive", "paging", symbols["paging_config_request"] + 39),
        ("phase-upper-byte", "positive", "paging", symbols["runtime_state"] + 23),
        ("anon-header-last-byte", "positive", "anon", symbols["anon_context"] + 255),
        ("anon-request-mode-high", "positive", "anon", symbols["anon_config_request"] + 31),
        ("cold-paging-last-byte", "cold", "paging", symbols["paging_request"] + 63),
        ("cold-claim-last-byte", "cold", "paging", symbols["user_memory_work"] + 255),
        ("cold-anon-last-byte", "cold", "anon", symbols["anon_context"] + 255),
        ("actual-pml4-entry", "positive", "full", symbols["pml4"]),
    ]
    rows = []
    for name, label, observer, address in specifications:
        entry, original, record, raw = originals[label]
        candidate = copy.deepcopy(original)
        altered = bytearray(raw); offset = address - record["address"]
        assert 0 <= offset < len(altered)
        altered[offset] ^= 1
        path = output / (name + ".bin"); path.write_bytes(altered)
        candidate["machine"]["dumps"]["kernel-memory"]["file"] = identity(path)
        # The byte count is unchanged; the new declared content hash is correct.
        assert identity(path) == candidate["machine"]["dumps"]["kernel-memory"]["file"]
        def evaluate():
            if observer == "paging":
                retained.paging_configuration_observation(entry["case"], candidate, view)
            elif observer == "anon":
                retained.configuration_observation(entry["case"], candidate, view)
            else:
                target = output / (name + "-observer"); target.mkdir()
                case_root = Path(entry["case_report"]["path"]).parent
                for log in ("debug.log", "hardware.log"):
                    (target / log).write_bytes((case_root / log).read_bytes())
                module = Path(candidate["module"]["path"]) if candidate.get("module") else None
                retained.support.observe(target, view, candidate["fixture"],
                                         candidate["machine"], entry["case"]["kind"], module)
        refusal = refused(name, evaluate)
        saved = output / (name + ".bin.gz")
        saved.write_bytes(gzip.compress(bytes(altered), mtime=0))
        assert gzip.decompress(saved.read_bytes()) == altered
        refusal.update(original_dump=record["file"], mutation_offset=offset,
                       before_byte=raw[offset], after_byte=altered[offset],
                       candidate_dump=identity(path), candidate_gzip=identity(saved),
                       candidate_declared_hash_updated=True, rejection_is_semantic=True,
                       temporary_uncompressed_candidate_removed=True)
        path.unlink()
        rows.append(refusal)
    return dict(status="PASS", actual_dump_positive_cases=2, refusal_count=len(rows),
                refusals=rows, original_guest_files_modified=False,
                new_guest_executions=0, new_native_subject_calls=0)


def recover(args):
    source = source_binding(); original_functions = retained.functions()
    build_path = args.build_report.resolve()
    capture_path = args.capture_report.resolve(); control_path = args.controller_report.resolve()
    for path, wanted in ((build_path, BUILD_SHA), (capture_path, CAPTURE_SHA), (control_path, CONTROLLER_SHA)):
        assert identity(path)["sha256"] == wanted, ("unsupported recovery input", str(path))
    built = loads(build_path.read_bytes())
    capture = loads(capture_path.read_bytes()); control = loads(control_path.read_bytes())
    assert Path(capture["output"]).resolve() == capture_path.parent
    assert control["captured_execution_report"] == identity(capture_path)
    assert control["stderr"]["sha256"] == STDERR_SHA
    assert identity(control["stderr"]["path"]) == control["stderr"]
    error_text = Path(control["stderr"]["path"]).read_text()
    assert error_text.endswith("FileNotFoundError: [Errno 2] No such file or directory: '" + MISSING_DEPENDENCY + "'\n")
    assert 'assert provider.verify(args.build_report)==view' in error_text
    for key in ("source", "runner", "stdout", "qemu", "qemu_binary", "qemu_recovery_report"):
        assert identity(control[key]["path"]) == control[key], key
    assert identity(MISSING_DEPENDENCY)["bytes"] > 0, "restore the real qualification closure first"
    output = args.output.resolve(); assert not output.exists()
    assert not output.is_relative_to(capture_path.parent) and not capture_path.parent.is_relative_to(output)
    output.mkdir(parents=True)
    before = capture_inventory(capture_path.parent)
    control_before = capture_inventory(control_path.parent)
    save(output / "capture-inventory.json", before)
    save(output / "controller-inventory.json", control_before)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), **retained.scope(),
                  source_binding=source, original_capture=identity(capture_path),
                  original_controller=identity(control_path), original_stderr=control["stderr"],
                  original_campaign_status="FAIL", original_campaign_qualified=False,
                  original_failure_preserved=True, recovery_reason="postflight qualification source disappeared",
                  originally_missing_dependency=MISSING_DEPENDENCY,
                  build_report=identity(build_path), runtime_image=capture["runtime_image"],
                  new_guest_executions=0, newly_executed_hia_compilers=0,
                  new_native_subject_calls=0, qualified_observed_guest_boots=0,
                  complete_production_matrix_qualified=False, runtime_qualified=False,
                  source_and_capture_paths_rewritten=False, full_verifications_completed=0)
    events, historical_reads, read_audit = install_execution_guard(built, capture["tools"])
    def persist():
        report["allowed_verification_subprocesses"] = list(events)
        report["frozen_component_replay_subprocesses"] = sum(row["kind"] == "frozen-component-replay" for row in events)
        report["pinned_static_disassembly_subprocesses"] = sum(row["kind"] == "pinned-object-disassembly" for row in events)
        report["historical_qualification_read_audit"] = dict(
            scope="recovery parent opens under /home/qq outside the task root",
            child_process_opens_included=False,
            component_children_are_frozen_execution_denied_replayers=True,
            unique_regular_files=len(historical_reads), files=list(historical_reads.values()))
        save(output / "report.json", report)
    persist()
    try:
        view = retained.provider.verify(build_path)
        report["full_verifications_completed"] = 1
        validate_metadata(capture, control, view)
        assert identity(capture["provider_view"]["path"]) == capture["provider_view"]
        assert canonical(loads(Path(capture["provider_view"]["path"]).read_bytes())) == canonical(view)
        assert (capture_path.parent / "source-runtime-report.json").read_bytes() == build_path.read_bytes()
        retained.check_snapshot(capture)
        save(output / "provider-view.json", view)
        (output / "source-runtime-report.json").write_bytes(build_path.read_bytes())
        sources = {str(path.relative_to(ROOT)): identity(path) for path in retained.source_paths()}
        for name, row in sources.items():
            target = output / "inputs" / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert (len(raw), retained.sha(raw)) == (row["bytes"], row["sha256"])
            target.write_bytes(raw)
        report.update(source_inputs=sources, tools=capture["tools"], results=capture["results"],
                      provider_view=identity(output / "provider-view.json"))
        persist()
        assert canonical(retained.provider.verify(build_path)) == canonical(view)
        report["full_verifications_completed"] = 2
        read_audit["collect"] = False
        for row in historical_reads.values():
            assert identity(row["file"]["path"]) == row["file"], "historical qualification input changed"
        report["historical_read_inputs_unchanged_after_full_verifications"] = True
        assert retained.functions() == original_functions
        assert source_binding() == source
        retained.deny_subject_execution()
        replayed = [retained.replay_case(row, view, output / "semantic-replay" / row["suite"] / row["case"]["name"])
                    for row in capture["results"]]
        counts = retained.totals(replayed, complete=True)
        assert counts["boots"] == 24
        assert counts["successful_configuration_observations"] == 16 and counts["early_zero_header_refusals"] == 8
        assert counts["successful_paging_configuration_observations"] == 22 and counts["early_zero_paging_header_refusals"] == 2
        save(output / "semantic-replay.json", dict(status="PASS", results=replayed, counts=counts,
             new_guest_executions=0, new_native_subject_calls=0, new_compiler_invocations=0))
        if args.controls:
            metadata = metadata_controls(capture, control, view)
            raw_controls = actual_raw_controls(capture, view, output / "actual-raw-controls")
            save(output / "refusal-controls.json", dict(status="PASS", metadata_refusal_count=len(metadata),
                 metadata_refusals=metadata, actual_raw_controls=raw_controls,
                 new_guest_executions=0, new_native_subject_calls=0, new_compiler_invocations=0))
            report["refusal_controls"] = identity(output / "refusal-controls.json")
        assert capture_inventory(capture_path.parent) == before
        assert capture_inventory(control_path.parent) == control_before
        retained.check_snapshot(capture)
        assert source_binding() == source and retained.functions() == original_functions
        assert identity(capture_path)["sha256"] == CAPTURE_SHA and identity(control_path)["sha256"] == CONTROLLER_SHA
        report.update(status="PASS", runtime_qualified=True, complete_production_matrix_qualified=True,
                      qualification_basis="independent recovery replay, not success of the original campaign",
                      qualified_observed_guest_boots=24, counts=counts,
                      semantic_replay=identity(output / "semantic-replay.json"),
                      all_raw_case_oracles_recomputed=True, all_original_capture_bytes_unchanged=True,
                      all_original_controller_bytes_unchanged=True, original_functions_unchanged=True,
                      capture_inventory=identity(output / "capture-inventory.json"),
                      controller_inventory=identity(output / "controller-inventory.json"),
                      artifact_manifest=retained.freeze_artifacts(output))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        persist()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path, required=True)
    parser.add_argument("--capture-report", type=Path, required=True)
    parser.add_argument("--controller-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    temporary = Path(os.environ["TMPDIR"]).resolve()
    assert temporary.is_dir() and stat.S_IMODE(temporary.stat().st_mode) == 0o700
    result = recover(args)
    print(json.dumps({key: result[key] for key in ("schema", "status", "original_campaign_status",
          "qualified_observed_guest_boots", "new_guest_executions", "full_verifications_completed", "counts")},
          sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

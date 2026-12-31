#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the original failed runtime105 images and replay composition and stacks.

This diagnostic preserves the historical FAIL report. It restores the exact
617-file source snapshot at its original path, overlays only the selected
runtime105 reader, then calls the original composition and stack readers.
The entry has no compiler, relinker, subject execution or guest operation.
"""
from __future__ import annotations
import argparse
import ctypes  # Standard interpreter handle; no generated subject is loaded.
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Static replay requires Python assertions")

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-user-entry-image-static-replay.v1"
BUILDER = "tools/build_disk_init_user_entry_runtime_v1.py"
SOURCE_ROOT = Path("/__w/HeptaKernel/HeptaKernel")
FAILED_REPORT = Path("/__w/_temp/production-kernel-entry-v3-52903257961-1/entry/runtime105/report.json")
FAILED_SHA256 = "81edea85e80ff53891f0f9cd479b68cef2007784b3d78eb13b84f99aa3da8573"


def identity(path):
    path = Path(path).resolve(strict=True)
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode), ("nonregular input", str(path))
    raw = path.read_bytes()
    after = path.lstat()
    assert all(getattr(before, key) == getattr(after, key) for key in (
        "st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"))
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def checked(row):
    assert type(row) is dict and set(row) == {"path", "bytes", "sha256"}
    assert identity(row["path"]) == row
    return Path(row["path"])


def read(path):
    return json.loads(Path(path).read_bytes())


def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def same_bytes(actual, expected):
    return (actual["bytes"], actual["sha256"]) == (expected["bytes"], expected["sha256"])


def observe_readonly_tools(expected, output):
    """The guard is always active; profiling covers only a checked subprocess."""
    records, blocked, streams = [], [], []
    tools = {name: dict(expected[name]) for name in ("nm", "objdump")}
    for row in tools.values():
        checked(row)
    paths = {row["path"]: name for name, row in tools.items()}
    run_code = subprocess.run.__code__

    def command(executable, argv):
        resolved = shutil.which(os.fsdecode(executable))
        assert resolved is not None
        path = str(Path(resolved).resolve(strict=True))
        assert path in paths and identity(path) == tools[paths[path]], "unadmitted executable"
        argv = list(map(os.fsdecode, argv))
        assert argv and Path(shutil.which(argv[0]) or argv[0]).resolve() == Path(path)
        if paths[path] == "nm":
            assert len(argv) == 3 and argv[1] in ("-u", "-n", "--defined-only")
            assert Path(argv[2]).is_absolute() and Path(argv[2]).is_file()
        else:
            assert len(argv) == 13 and argv[1:11] == [
                "-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", "--insn-width=16"]
            assert argv[11].startswith("--adjust-vma=") and argv[11][13:].isdigit()
            assert Path(argv[12]).is_absolute() and Path(argv[12]).is_file()
        return path, argv

    def profile(frame, event, result):
        if event != "return" or frame.f_code is not run_code:
            return
        sys.setprofile(None)
        if not isinstance(result, subprocess.CompletedProcess):
            return
        prefix = output / "tool-streams" / ("%02d" % len(streams))
        prefix.parent.mkdir(exist_ok=True)
        row = dict(argv=list(map(str, result.args)), exit=result.returncode)
        for name in ("stdout", "stderr"):
            raw = getattr(result, name)
            assert raw is not None
            if isinstance(raw, str):
                raw = raw.encode("utf-8")
            path = prefix.with_suffix("." + name)
            path.write_bytes(raw)
            row[name] = identity(path)
        streams.append(row)

    def audit(event, args):
        if event in ("ctypes.dlopen", "ctypes.dlsym", "os.system", "os.exec", "os.fork", "os.forkpty") or event.startswith("socket."):
            blocked.append(dict(event=event))
            raise RuntimeError("Operation outside read-only image replay: " + event)
        if event in ("os.posix_spawn", "os.posix_spawnp"):
            try:
                path, argv = command(args[0], args[1])
                assert records and records[-1]["argv"] == argv and "spawn" not in records[-1]
                records[-1]["spawn"] = event
            except BaseException:
                blocked.append(dict(event=event))
                raise
        if event == "subprocess.Popen":
            executable, argv, cwd, environment = args
            try:
                path, argv = command(executable, argv)
            except BaseException:
                blocked.append(dict(event=event, executable=str(executable)))
                raise
            records.append(dict(tool=paths[path], executable=identity(path), argv=argv,
                                cwd=None if cwd is None else str(cwd), input=identity(argv[-1])))
            sys.setprofile(profile)
    sys.addaudithook(audit)
    return records, blocked, streams


def prepare_sources(failed_path, failed, builder_path, builder_identity, output):
    assert not ROOT.is_relative_to(SOURCE_ROOT), "Place the diagnostic outside the original source root"
    assert len(failed["source_inputs"]) == 617
    source_created = not os.path.lexists(SOURCE_ROOT)
    if not source_created:
        assert SOURCE_ROOT.is_dir() and SOURCE_ROOT == SOURCE_ROOT.resolve(strict=True)
        source_created = not any(SOURCE_ROOT.iterdir())
    if source_created:
        SOURCE_ROOT.parent.mkdir(parents=True, exist_ok=True)
        assert SOURCE_ROOT.parent == SOURCE_ROOT.parent.resolve(strict=True)
        if not SOURCE_ROOT.exists():
            SOURCE_ROOT.mkdir(mode=0o700)
    else:
        files = {p.relative_to(SOURCE_ROOT).as_posix() for p in SOURCE_ROOT.rglob("*") if p.is_file()}
        assert files == set(failed["source_inputs"]), "Existing original source root has different members"
    archived_inputs = {}
    for name, row in sorted(failed["source_inputs"].items()):
        relative = PurePosixPath(name)
        assert str(relative) == name and not relative.is_absolute() and ".." not in relative.parts
        original = failed_path.parent / "inputs" / name
        observed = identity(original)
        assert same_bytes(observed, row), name
        target = SOURCE_ROOT / name
        assert Path(row["path"]) == target
        if source_created:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(original.read_bytes())
            target.chmod(stat.S_IMODE(original.stat().st_mode))
        else:
            assert target == target.resolve(strict=True)
            expected = builder_identity if name == BUILDER else row
            assert same_bytes(identity(target), expected), name
        archived_inputs[name] = observed
    assert BUILDER in failed["source_inputs"]
    original_builder = SOURCE_ROOT / BUILDER
    (output / "original-runtime105-builder.py").write_bytes((failed_path.parent / "inputs" / BUILDER).read_bytes())
    (output / "selected-runtime105-builder.py").write_bytes(builder_path.read_bytes())
    if source_created:
        original_builder.write_bytes(builder_path.read_bytes())
    assert same_bytes(identity(original_builder), builder_identity)
    save(output / "original-source-inputs.json", failed["source_inputs"])
    save(output / "source-overlay.json", dict(original=failed["source_inputs"][BUILDER],
         selected=builder_identity, changed_source_paths=[BUILDER], complete_original_source_files=617,
         original_source_root=str(SOURCE_ROOT), original_source_root_created=source_created))
    return original_builder, archived_inputs, source_created


def replay(failed_path, builder_path, output):
    failed_path, builder_path, output = map(lambda p: Path(p).resolve(), (failed_path, builder_path, output))
    assert failed_path == FAILED_REPORT
    assert not os.path.lexists(output) and not output.is_relative_to(failed_path.parent)
    assert not failed_path.is_relative_to(output) and not output.is_relative_to(ROOT)
    failed_identity, builder_identity = identity(failed_path), identity(builder_path)
    assert failed_identity["sha256"] == FAILED_SHA256
    failed = read(failed_path)
    assert failed["schema"] == "heptakernel.disk-init-user-entry-runtime-build.v1"
    assert failed["status"] == "FAIL" and failed["error"] == "AssertionError()"
    assert "executable" not in failed and "proofs" not in failed
    assert failed["native_linked_object_count"] == 105 and failed["output"] == str(failed_path.parent)
    assert failed["hia_compiler_invocations"] == failed["new_native_calls"] == failed["guest_executions"] == 0
    assert failed["runtime_qualified"] is failed["default_runtime_installed"] is False
    assert failed["full_linux_acceptance"] == "HOLD"
    assert identity(sys.executable) == failed["tools"]["python"]
    baseline = read(checked(failed["baseline_report"]))
    component = read(checked(failed["component_report"]))
    graph = read(checked(failed["component_native_report"]))
    assert baseline["status"] == "BUILT" and baseline["native_linked_object_count"] == 104
    assert component["status"] == "PASS" and graph["status"] == "COMPILED" and graph["variant"] == "production"
    assert component["build_report"] == failed["component_native_report"]
    replay_inputs = {}
    for key in ("baseline_replay_evidence", "component_replay_evidence"):
        replay_inputs[key] = dict(failed[key])
        receipt = read(checked(failed[key]))
        assert receipt["exit"] == 0 and not receipt["stderr"].strip()
        assert receipt["python"] == failed["tools"]["python"]
    linked, image = failed_path.parent / "guest.elf", failed_path.parent / "guest32.elf"
    input_images = dict(linked=identity(linked), image=identity(image))
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="REPLAYING_STATIC", original_failed_report=failed_identity,
                  diagnostic_reader=identity(__file__), selected_builder=builder_identity,
                  original_failed_status="FAIL", original_reports_rewritten=False, input_images=input_images,
                  original_successful_subreaders=replay_inputs, output=str(output), hia_compiler_invocations=0,
                  new_native_subject_calls=0, new_guest_executions=0, runtime_qualified=False,
                  default_runtime_installed=False, full_linux_acceptance="HOLD", phases=[])
    records, blocked, streams = [], [], []
    started = time.monotonic_ns()
    try:
        save(output / "report.json", result)
        original_builder, archived_inputs, source_created = prepare_sources(
            failed_path, failed, builder_path, builder_identity, output)
        result.update(source_overlay_count=1, source_snapshot=str(SOURCE_ROOT),
                      original_source_root_created=source_created)
        records, blocked, streams = observe_readonly_tools(failed["tools"], output)
        sys.path[:0] = [str(SOURCE_ROOT / "tools"), str(SOURCE_ROOT / "tests")]
        spec = importlib.util.spec_from_file_location("runtime105_static_candidate", original_builder)
        candidate = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = candidate
        spec.loader.exec_module(candidate)
        assert candidate.ROOT == SOURCE_ROOT
        phase = dict(name="composition_binding", status="RUNNING")
        result["phases"].append(phase)
        save(output / "report.json", result)
        phase_start = time.monotonic_ns()
        binding = candidate.composition_binding(baseline, graph, linked, image)
        assert binding["total_native_object_count"] == 105
        assert [row["bits"] for row in binding["images"]] == [64, 32]
        assert all(len(row["native"]) == 105 for row in binding["images"])
        save(output / "composition-binding.json", binding)
        phase.update(status="PASS", elapsed_ns=time.monotonic_ns() - phase_start)
        print("COMPOSITION_BINDING_PASS", flush=True)
        phase = dict(name="four_stack_proofs_and_transport", status="RUNNING")
        result["phases"].append(phase)
        save(output / "report.json", result)
        phase_start = time.monotonic_ns()
        proofs = candidate.proofs(dict(input_images, executable_binding=binding))
        save(output / "proofs.json", proofs)
        phase.update(status="PASS", elapsed_ns=time.monotonic_ns() - phase_start)
        keys = ("boot_stack_proof", "fault_stack_proof", "syscall_exit_stack_proof", "callback_finish_stack_proof")
        result["stack_proofs"] = {name: {k: v for k, v in proofs[name].items() if k in (
            "status", "native_regions", "candidate_only", "configured_stack_bytes", "required_stack_bytes",
            "maximum_depth_bytes", "maximum_stack_bytes", "worst_case_stack_bytes", "analysis_stack_bytes")}
            for name in keys}
        assert all(proofs[name]["native_regions"] == 105 for name in keys)
        assert proofs["assembly_calls_bound"] == 29
        result["assembly_calls_bound"] = 29
        assert identity(failed_path) == failed_identity and read(failed_path)["status"] == "FAIL"
        assert identity(builder_path) == builder_identity and identity(__file__) == result["diagnostic_reader"]
        assert all(identity(failed_path.parent / "inputs" / name) == row for name, row in archived_inputs.items())
        assert dict(linked=identity(linked), image=identity(image)) == input_images
        for name, row in failed["source_inputs"].items():
            expected = builder_identity if name == BUILDER else row
            assert same_bytes(identity(SOURCE_ROOT / name), expected), name
        for name in ("python", "nm", "objdump"):
            checked(failed["tools"][name])
        imported = {}
        for module in tuple(sys.modules.values()):
            path = getattr(module, "__file__", None)
            if path and Path(path).resolve().is_relative_to(SOURCE_ROOT):
                path = Path(path).resolve()
                name = path.relative_to(SOURCE_ROOT).as_posix()
                assert name in failed["source_inputs"]
                imported[name] = identity(path)
                expected = builder_identity if name == BUILDER else failed["source_inputs"][name]
                assert same_bytes(imported[name], expected)
        save(output / "executed-source-inputs.json", imported)
        assert not blocked and len(records) == len(streams)
        assert all(row["exit"] == 0 and Path(row["stderr"]["path"]).read_bytes() == b"" for row in streams)
        result.update(status="STATIC_REPLAY_PASS", complete_original_source_files=617,
                      imported_local_source_files=len(imported), original_images_and_reports_unchanged=True,
                      complete_elf64_and_elf32_composition_replayed=True, four_stack_proofs_replayed=True)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        (output / "traceback.txt").write_text(traceback.format_exc())
        raise
    finally:
        sys.setprofile(None)
        result.update(elapsed_ns=time.monotonic_ns() - started, tool_invocations=records,
                      tool_streams=streams, blocked_operations=blocked)
        save(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--failed-report", type=Path, required=True)
    parser.add_argument("--builder", type=Path, default=ROOT / BUILDER)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "use python3 -I -S -B"
    result = replay(args.failed_report, args.builder, args.output)
    print(json.dumps({k: result[k] for k in (
        "schema", "status", "output", "stack_proofs", "assembly_calls_bound",
        "hia_compiler_invocations", "new_native_subject_calls", "new_guest_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()

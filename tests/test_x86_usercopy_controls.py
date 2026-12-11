#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe three benign result/register controls in the isolated user-copy guest.

Every run must complete normally through the native recovery path. A changed
prefix result, RBX restore, or R10/R11 restore is the only permitted difference
from the same-board qualified production observation. Timeouts, faults in the
observer and unrelated state changes never count as detected controls. No
admission condition is modified and no binary is patched.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import test_x86_usercopy as guest
import build_usercopy_compiler_control as builder
from tools import bootstrap_hia_usercopy as bootstrap

CONTROLS = ("wrong-prefix", "swapped-restore-gprs", "swapped-volatile-restore")
BOARDS = ("pc", "q35")
CASE_NAME = "from-cross-missing"
BUILDER = ROOT / "tests/build_usercopy_compiler_control.py"


def identities(paths):
    return {str(path.relative_to(ROOT)): guest.sha(path.read_bytes())
            for path in sorted(paths)}


def tool_identity(path):
    path = Path(path).resolve()
    if not path.is_file():
        raise RuntimeError("Missing campaign tool: " + str(path))
    return {"path": str(path), "sha256": guest.sha(path.read_bytes())}


def build_control(name, root, compiler_dir, directory, qualified, source_identity):
    command = [sys.executable, "-B", str(BUILDER), "--root", str(root),
               "--compiler-dir", str(compiler_dir), "--output", str(directory),
               "--control", name]
    result = subprocess.run(command, capture_output=True, timeout=240)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "builder.stdout.log").write_bytes(result.stdout)
    (directory / "builder.stderr.log").write_bytes(result.stderr)
    if result.returncode:
        raise AssertionError(("Control construction failed", name, result.returncode))
    receipt = json.loads((directory / "report.json").read_text())
    expected = {
        "schema": "heptakernel.usercopy-compiler-source-control.v1",
        "status": "PASS", "control": name, "description": builder.CONTROLS[name],
        "source_identity": source_identity, "qualified_producer": qualified,
        "producer_sha256": guest.sha((compiler_dir / "compiler-rebuilt-2").read_bytes()),
        "empty_path_identical_compiles": 2, "subject_or_compiler_binary_patched": False,
        "admission_guards_modified": False, "builder_sha256": guest.sha(BUILDER.read_bytes()),
    }
    for key, value in expected.items():
        if receipt.get(key) != value:
            raise AssertionError(("Control receipt differs", name, key))
    paths = {
        "compiler_sha256": directory / "compiler-control",
        "compiler_source_sha256": directory / "control-compiler.hepta",
        "executable_source_sha256": directory / "control-compiler-executable.hepta",
        "lowering_source_sha256": directory / "control-lowering.core.txt",
    }
    for key, path in paths.items():
        if receipt[key] != guest.sha(path.read_bytes()):
            raise AssertionError(("Control artifact differs", name, key))
    original = bootstrap.load_overlay().LOWERING
    mutation = builder.CONTROLS[name]
    if original.count(mutation["old"]) != 1:
        raise AssertionError("Control source anchor is not unique")
    expected_lowering = original.replace(mutation["old"], mutation["new"], 1)
    if (directory / "control-lowering.core.txt").read_text() != expected_lowering:
        raise AssertionError("Control lowering differs from its declared result/register change")
    return receipt


def expected_changes(name, baseline, case):
    """Expected changes follow the raw result/register ABI and the CPU's
    original interrupted values, independently of the compiled restore bytes."""
    fault = baseline["events"][0]["registers"]
    if name == "wrong-prefix":
        return {"metadata": {3: case["defines"]["UC_COUNT"]},
                "registers": {14: case["defines"]["UC_COUNT"]}}
    if name == "swapped-restore-gprs":
        return {"registers": {13: fault["rax"]}}
    if name == "swapped-volatile-restore":
        return {"registers": {4: fault["r10"], 5: fault["r11"]}}
    raise AssertionError("Unexpected control")


def verify_control(name, actual, baseline, case, binding, shape):
    assert actual["process"]["exit"] == 33 and not actual["process"]["timeout"]
    assert guest.words(actual["data"]["metadata"])[:2] == (0, 0), "control failed to return normally"
    assert not any(actual["data"]["terminal"]), "control entered fatal observer"
    assert len(actual["events"]) == len(baseline["events"]) == 1
    for key in ("vector", "software", "cpl", "cs", "error", "rip", "cr2", "cr3", "rflags", "registers"):
        assert actual["events"][0][key] == baseline["events"][0][key], ("original fault frame changed", key)
    changed = expected_changes(name, baseline, case)
    mismatches = []
    for field, reference in baseline["data"].items():
        observed = actual["data"][field]
        assert len(observed) == len(reference), ("output length changed", field)
        allowed = changed.get(field, {})
        for offset in range(0, len(reference), 8):
            actual_word = int.from_bytes(observed[offset:offset+8], "little")
            reference_word = int.from_bytes(reference[offset:offset+8], "little")
            index = offset // 8
            # Every complete output byte is compared; only specified ABI
            # words have a different, independently computed expectation.
            if index in allowed:
                assert allowed[index] != reference_word, ("control has no observable effect", name, field, index)
                assert actual_word == allowed[index], ("unexpected controlled value", field, index, actual_word)
                mismatches.append(dict(field=field, word=index, expected=reference_word, observed=actual_word))
            else:
                assert actual_word == reference_word, ("unrelated state changed", field, index)
    try:
        guest.verify(actual, case, binding, shape)
    except AssertionError as error:
        failure = error.args
        if name == "wrong-prefix":
            assert failure == (), ("wrong observer rejection", name, failure)
        else:
            register = "rbx" if name == "swapped-restore-gprs" else "r11"
            assert len(failure) == 1 and isinstance(failure[0], tuple)
            assert failure[0][:2] == ("interrupted register restoration", register), failure
    else:
        raise AssertionError("Production observer accepted a known result/register mismatch")
    return dict(detected=True, normal_native_completion=True, admission_guards_modified=False,
                precise_mismatches=mismatches, production_observer_rejection=repr(failure),
                all_other_output_bytes_equal=True, original_hardware_fault_frame_equal=True,
                full_user_and_kernel_pages_equal=True, stack_flags_gs_and_resident_guards_equal=True)


def observation(actual):
    return {**{key: value for key, value in actual.items() if key != "data"},
            "observed_sha256": {key: guest.sha(value) for key, value in actual["data"].items()}}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--compiler-dir", required=True, type=Path)
    parser.add_argument("--qemu", required=True, type=Path)
    parser.add_argument("--qemu-binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root, compiler_dir, output = args.root.resolve(), args.compiler_dir.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-usercopy-controls.v1", status="FAIL",
                  full_linux_acceptance="HOLD", baselines=[], cases=[], controls={},
                  admission_guards_modified=False, general_usercopy_qualified=False)

    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    artifact_identities = {}

    def remember(path, expected=None):
        path = Path(path)
        observed = guest.sha(path.read_bytes())
        if expected is not None:
            assert observed == expected, ("retained artifact differs", str(path))
        artifact_identities[path] = observed

    def remember_subject(subject):
        remember(subject["object"], subject["object_sha256"])
        remember(subject["raw_object"], subject["raw_object_sha256"])

    def remember_guest(directory, binding):
        remember(binding["image"], binding["image_sha256"])
        remember(binding["elf"], binding["elf_sha256"])
        remember(directory / "observer.o", binding["observer_sha256"])
        remember(directory / "build.json")

    def remember_observation(directory, board, actual):
        remember(directory / (board + ".frames"), actual["frames_sha256"])
        remember(directory / (board + ".trace"), actual["trace_sha256"])
        for suffix in (".stdout", ".stderr", ".process.json"):
            remember(directory / (board + suffix))

    try:
        if set(builder.CONTROLS) != set(CONTROLS):
            raise AssertionError("Only the three declared result/register controls are accepted")
        assert all(builder.CONTROLS[name]["case"] == CASE_NAME for name in CONTROLS)
        qualified = bootstrap.validate_compiler(compiler_dir)
        identity = bootstrap.source_identity(root, qualified["commit"])
        report.update(compiler=qualified, upstream_source=identity, case_name=CASE_NAME)
        qemu = Path(shutil.which(str(args.qemu)) or args.qemu).resolve()
        binary = Path(shutil.which(str(args.qemu_binary)) or args.qemu_binary).resolve()
        compiler = compiler_dir / "compiler-rebuilt-2"
        report["tools"] = {name: tool_identity(path) for name, path in (
            ("python", Path(sys.executable)), ("compiler", compiler),
            ("qemu_launcher", qemu), ("qemu_binary", binary),
            *((name, Path(shutil.which(name))) for name in ("cc", "as", "ld", "objcopy", "objdump", "nm")))}
        report["qemu_version"] = guest.run(qemu, "--version").decode().strip()
        paths = guest.source_inputs() | set(bootstrap.input_paths()) | {Path(__file__).resolve(), BUILDER}
        frozen = identities(paths)
        report["source_inputs"] = frozen
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        save()
        case = guest.cases()[CASE_NAME]
        assert case == {"defines": {"UC_DIRECTION": 0, "UC_OFFSET": 4079,
                                   "UC_COUNT": 64, "UC_SECOND_PTE": 0},
                        "result": 17, "prefix": 17, "error": 0}
        production = guest.compile_object(compiler, guest.SOURCE.read_bytes(),
                                          output / "production-object", alias="native_usercopy")
        reference_shape = guest.native_shape(production)
        reference_binding = guest.build(output / "production-guest", case, production)
        remember_subject(production)
        remember_guest(output / "production-guest", reference_binding)
        baselines = {}
        for board in BOARDS:
            actual = guest.observe(qemu, output / "production-guest", board, reference_binding)
            guest.verify(actual, case, reference_binding, reference_shape)
            remember_observation(output / "production-guest", board, actual)
            baselines[board] = actual
            report["baselines"].append(dict(board=board, status="PASS", binding=reference_binding,
                                             shape=reference_shape, **observation(actual)))
            save()
            print(json.dumps(dict(baseline=board, status="PASS")), flush=True)
        for name in CONTROLS:
            directory = output / ("control-" + name)
            receipt = build_control(name, root, compiler_dir, directory, qualified, identity)
            controlled_compiler = directory / "compiler-control"
            report["controls"][name] = receipt
            subject = guest.compile_object(controlled_compiler, guest.SOURCE.read_bytes(),
                                            output / (name + "-object"), alias="native_usercopy")
            remember_subject(subject)
            for filename, field in (
                ("compiler-control", "compiler_sha256"),
                ("control-compiler.hepta", "compiler_source_sha256"),
                ("control-compiler-executable.hepta", "executable_source_sha256"),
                ("control-lowering.core.txt", "lowering_source_sha256"),
            ):
                remember(directory / filename, receipt[field])
            remember(directory / "report.json")
            assert subject["native_text_sha256"] != production["native_text_sha256"]
            shape = guest.native_shape(subject)
            for key, value in reference_shape.items():
                if key != "disassembly_sha256":
                    assert shape[key] == value, ("control changed copy/handler geometry", name, key)
            binding = guest.build(output / (name + "-guest"), case, subject)
            assert binding["symbols"] == reference_binding["symbols"], "guest layout changed"
            remember_guest(output / (name + "-guest"), binding)
            for board in BOARDS:
                row = dict(control=name, board=board, status="FAIL", binding=binding, shape=shape)
                report["cases"].append(row)
                save()
                try:
                    actual = guest.observe(qemu, output / (name + "-guest"), board, binding)
                    detection = verify_control(name, actual, baselines[board], case, binding, shape)
                    remember_observation(output / (name + "-guest"), board, actual)
                    row.update(status="PASS", detection=detection, **observation(actual))
                except Exception as error:
                    row["error"] = repr(error)
                    save()
                    raise
                save()
                print(json.dumps(dict(control=name, board=board, status="PASS")), flush=True)
        assert len(report["baselines"]) == 2 and len(report["cases"]) == 6
        assert all(row["status"] == "PASS" for row in report["cases"])
        assert identities(paths) == frozen, "campaign source changed"
        assert bootstrap.validate_compiler(compiler_dir) == qualified, "qualified compiler changed"
        assert bootstrap.source_identity(root, qualified["commit"]) == identity
        for tool in report["tools"].values():
            assert guest.sha(Path(tool["path"]).read_bytes()) == tool["sha256"], "campaign tool changed"
        for path, expected in artifact_identities.items():
            assert guest.sha(path.read_bytes()) == expected, ("campaign artifact changed", str(path))
        report["retained_artifacts"] = {str(path.relative_to(output)): artifact_identities[path]
                                         for path in sorted(artifact_identities)}
        report.update(status="PASS", baseline_executions=2, control_executions=6,
                      detected_distinct_controls=3, all_controls_completed_normally=True,
                      all_source_and_tool_inputs_reread=True,
                      production_semantics_unchanged=True)
    except Exception as error:
        report["error"] = repr(error)
    finally:
        save()
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

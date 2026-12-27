#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add strict scope and QEMU-pair checks to unchanged saved baseline34.

The pinned original producer verifies its original report in a separate
interpreter. New checks qualify those retained observations and earn no
additional native, compiler or guest execution credit.
"""
from __future__ import annotations
import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_callback_complete_v1_matrix_support as policy

SCHEMA = "heptakernel.callback-complete-v1-baseline34-qualification.v1"
SUBJECT_SCHEMA = "heptakernel.callback-complete-v1-baseline34.v1"
DRIVER = "tests/test_guest_disk_init_callback_complete_v1_matrix.py"
DRIVER_SHA = "76271f0ac765534f2b0e00263e8decfee4ce6836d8c43f6d1414d70cefd185ed"
PINNED_ROLES = {
    "selection_adapter": "286f9ad49f05371fab1d9808f249f100d438ea08632c836e9fb655844e801507",
    "retained_selection_helpers": "bf04d1d44e5daf10fdbf53e1173cb378585ef38b459033a8ee3c93bd71feaf8c",
    "matrix_observer": "9b616d7e891eebdc2e24b4dfaffe637603373d43cfe8b568608dd32d529ca830",
    "qmp_reader": "d28c12d788689e8fe177719414164d6784cd982b7ba63579ed08112957cd76c6",
}
IMAGE_SHA = "93bf531eb45e6a06b6b760f1df9757c037ce89bf0417a9e97276905b9b9cb128"
require, identity, read_receipt = policy.require, policy.identity, policy.read_receipt


def write(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")


def subject(path):
    receipt = identity(path)
    report = policy.strict_json(read_receipt(receipt))
    require(report["schema"] == SUBJECT_SCHEMA and report["status"] == "PASS" and
        (report["boots"], report["actual_syscalls"], report["completed_returns"]) == (34, 1074, 1068) and
        report["full_baseline34_matrix_qualified"] is True and report["runtime_image"]["sha256"] == IMAGE_SHA,
        "Expected the completed callback103 baseline34 subject")
    matches = [row for row in report["source_inputs"].values() if row["path"].endswith("/" + DRIVER)]
    require(len(matches) == 1 and matches[0]["sha256"] == DRIVER_SHA, "Original producer is not pinned")
    driver, roles = matches[0], report["selection"]["source_roles"]
    for name, digest in PINNED_ROLES.items():
        require(roles[name]["sha256"] == digest, "Original source role changed: " + name)
        read_receipt(roles[name])
    require(Path(driver["path"]).parents[1] == Path(roles["selection_adapter"]["path"]).parents[1],
            "Original producer and adapter roots differ")
    for row in report["source_inputs"].values():
        read_receipt(row)
    read_receipt(driver)
    built = policy.strict_json(read_receipt(report["runtime_report"]))
    require(built["executable"]["image"] == report["runtime_image"], "Subject image identity differs")
    return report, receipt, driver, built


def catalog(report):
    path = ROOT / policy.MATRIX
    row, old = identity(path), report["selection"]["source_roles"]["matrix_observer"]
    require((row["bytes"], row["sha256"]) == (old["bytes"], old["sha256"]), "Original case catalog changed")
    return policy.retained.load_module("_callback_matrix_qualification_catalog", path)


def qualification_sources(report, driver, matrix):
    paths = {Path(__file__).resolve(), Path(policy.__file__).resolve(), Path(policy.retained.__file__).resolve(),
        Path(matrix.__file__).resolve(), Path(matrix.candidate.__file__).resolve(), Path(driver["path"]),
        ROOT / DRIVER}
    paths.update(Path(report["selection"]["source_roles"][name]["path"]) for name in PINNED_ROLES)
    return {str(path): identity(path) for path in sorted(paths)}


def original_reader(receipt, driver, directory):
    directory.mkdir(parents=True, exist_ok=False)
    argv = [sys.executable, "-I", "-B", driver["path"], "--verify-report", receipt["path"]]
    cwd, started = str(Path(driver["path"]).parents[1]), time.monotonic_ns()
    with (directory / "stdout").open("xb") as out, (directory / "stderr").open("xb") as err:
        completed = subprocess.run(argv, cwd=cwd, env=dict(os.environ, TMPDIR=str(directory),
            PYTHONDONTWRITEBYTECODE="1"), stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            close_fds=True, pass_fds=(), timeout=900)
    command = dict(command=argv, cwd=cwd, temporary_directory=str(directory), timeout_seconds=900,
        returncode=completed.returncode, started_monotonic_ns=started, finished_monotonic_ns=time.monotonic_ns(),
        python=identity(sys.executable), stdin="DEVNULL", inherited_descriptors=[],
        bytecode_writes_disabled=True, stdout=identity(directory / "stdout"), stderr=identity(directory / "stderr"))
    write(directory / "command.json", command)
    require(completed.returncode == 0 and read_receipt(command["stderr"]) == b"", "Frozen original reader failed")
    result = policy.strict_json(read_receipt(command["stdout"]))
    require(result["status"] == "PASS" and result["saved_cases"] == 34 and
        result["new_guest_executions"] == result["new_native_host_calls"] == result["new_compiler_executions"] == 0 and
        result["full_saved_observations_rechecked"] is result["candidate_and_baseline_roles_rechecked"] is True,
        "Original reader changed scope")
    require(identity(receipt["path"]) == receipt, "Subject changed during original readback")
    return result, command


def constraints(report, built, matrix):
    require(len(policy.scope(report, built, matrix)) == 34, "Strong scope omitted a case")
    policy.commands(report)
    return policy.qemu_pair(report["tools"])


def controls(report, built, matrix, directory, *, create):
    if create:
        directory.mkdir(exist_ok=False)
    rows = []

    def reject(name, check, mutation):
        try:
            check()
        except ValueError as error:
            reason = str(error)
        else:
            raise AssertionError("Changed qualification data was accepted: " + name)
        rows.append(dict(name=name, status="REJECT", reason=reason, mutation=mutation,
                         new_guest_executions=0, new_native_calls=0))

    for name, expected in (("original_guest_observers_unchanged", True),
                           ("ordinary_process_timer_bodies_reused", True),
                           ("internal_import_calls_directly_traced", False)):
        for label, value in (("wrong-value", not expected), ("wrong-type", int(expected))):
            changed = copy.deepcopy(report)
            changed[name] = value
            reject(name + "-" + label, lambda changed=changed: policy.scope(changed, built, matrix),
                   dict(field=name, value=value, expected=expected))
    for name, replacement in (("launcher", "python"), ("binary", "objdump")):
        changed = copy.deepcopy(report["tools"])
        changed["qemu" if name == "launcher" else "qemu_binary"] = copy.deepcopy(report["tools"][replacement])
        reject("different-valid-" + name + "-receipt", lambda changed=changed: policy.qemu_pair(changed),
               dict(changed_tools=changed, ordinary_file_receipts_valid=True))
    for name, key, relative in (("launcher", "qemu", "launcher/run-qemu"),
                                ("binary", "qemu_binary", "binary/usr/bin/qemu-system-x86_64")):
        copied = directory / relative
        original = read_receipt(report["tools"][key])
        if create:
            copied.parent.mkdir(parents=True, exist_ok=True)
            copied.write_bytes(original)
        require(copied.read_bytes() == original, "Relocated control bytes differ")
        changed = copy.deepcopy(report["tools"])
        changed[key] = identity(copied)
        reject("pinned-" + name + "-from-another-runtime", lambda changed=changed: policy.qemu_pair(changed),
               dict(changed_tools=changed, original_pinned_bytes_preserved=True))
    require(len(rows) == 10, "Qualification control inventory differs")
    return rows


def artifacts(output):
    return {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"}


def verify(report_path):
    verified_receipt = identity(report_path)
    saved = policy.strict_json(read_receipt(verified_receipt))
    require(saved["schema"] == SCHEMA and saved["status"] == "PASS" and
        saved["subject_actual_boots"] == 34 and saved["subject_actual_syscalls"] == 1074 and
        saved["subject_completed_returns"] == 1068 and saved["new_guest_executions"] ==
        saved["new_native_calls"] == saved["new_hia_compiler_executions"] == 0 and
        saved["historical_report_rewritten"] is saved["historical_sources_rewritten"] is False and
        saved["new_producer_source_claimed_as_original_execution_source"] is False and
        saved["full_linux_acceptance"] == "HOLD", "Qualification scope changed")
    for name in ("subject_actual_boots", "subject_actual_syscalls", "subject_completed_returns",
                 "new_guest_executions", "new_native_calls", "new_hia_compiler_executions", "refused_controls"):
        require(type(saved[name]) is int, "Qualification counter type differs: " + name)
    report, receipt, driver, built = subject(saved["original_report"]["path"])
    require(receipt == saved["original_report"] and driver == saved["original_driver"], "Original subject changed")
    require(saved["original_producer_source_roles"] == report["selection"]["source_roles"] and
        saved["future_producer_source"] == identity(ROOT / DRIVER), "Original and future source roles differ")
    matrix = catalog(report)
    sources = qualification_sources(report, driver, matrix)
    require(sources == saved["qualification_sources"] and set(sources) == set(saved["input_snapshots"]),
            "Qualification source roles changed")
    for path, row in sources.items():
        require(read_receipt(row) == read_receipt(saved["input_snapshots"][path]), "Source snapshot differs")
    require(constraints(report, built, matrix) == saved["qualified_qemu_pair"], "Strong scope or QEMU pair differs")
    output = Path(saved["output"])
    require(artifacts(output) == saved["artifact_files"], "Qualification artifact inventory differs")
    require(controls(report, built, matrix, output / "controls", create=False) == saved["controls"] and
            saved["refused_controls"] == 10, "Qualification refusals differ")
    command = saved["original_reader_command"]
    require(command["command"] == [sys.executable, "-I", "-B", driver["path"], "--verify-report", receipt["path"]] and
        command["cwd"] == str(Path(driver["path"]).parents[1]) and
        command["temporary_directory"] == str(output / "original-reader") and command["timeout_seconds"] == 900 and
        command["returncode"] == 0 and command["python"] == identity(sys.executable) and
        command["stdin"] == "DEVNULL" and command["inherited_descriptors"] == [] and
        command["bytecode_writes_disabled"] is True and
        command["stdout"]["path"] == str(output / "original-reader/stdout") and
        command["stderr"]["path"] == str(output / "original-reader/stderr") and
        type(command["started_monotonic_ns"]) is int and type(command["finished_monotonic_ns"]) is int and
        command["started_monotonic_ns"] < command["finished_monotonic_ns"], "Original reader command differs")
    require(policy.strict_json((output / "original-reader/command.json").read_bytes()) == command and
        policy.strict_json(read_receipt(command["stdout"])) == saved["original_reader_result"] and
        read_receipt(command["stderr"]) == b"", "Original reader logs differ")
    with tempfile.TemporaryDirectory(prefix="callback34-qualification-readback-", dir=output.parent) as temporary:
        result, _ = original_reader(receipt, driver, Path(temporary) / "original-reader")
    require(result == saved["original_reader_result"] == report["saved_replay"], "Fresh original readback differs")
    require(identity(receipt["path"]) == receipt and qualification_sources(report, driver, matrix) == sources and
        artifacts(output) == saved["artifact_files"],
            "Readback changed the subject or qualification evidence")
    read_receipt(verified_receipt)
    return dict(status="PASS", subject_actual_boots=34, subject_actual_syscalls=1074,
        subject_completed_returns=1068, refused_controls=10, new_guest_executions=0, new_native_calls=0,
        fresh_original_full_reader_replayed=True, strong_scope_and_qemu_pair_replayed=True)


def produce(report_path, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    saved = dict(schema=SCHEMA, status="FAIL", output=str(output), new_guest_executions=0,
        new_native_calls=0, new_hia_compiler_executions=0, historical_report_rewritten=False,
        historical_sources_rewritten=False, new_producer_source_claimed_as_original_execution_source=False,
        full_linux_acceptance="HOLD")
    try:
        report, receipt, driver, built = subject(report_path)
        matrix = catalog(report)
        sources = qualification_sources(report, driver, matrix)
        inputs = output / "inputs"
        inputs.mkdir()
        snapshots = {}
        for index, (name, row) in enumerate(sources.items()):
            snapshot = inputs / ("%03d.py" % index)
            snapshot.write_bytes(read_receipt(row))
            snapshots[name] = identity(snapshot)
        saved.update(original_report=receipt, original_driver=driver,
            original_producer_source_roles=report["selection"]["source_roles"],
            future_producer_source=identity(ROOT / DRIVER), qualification_sources=sources,
            input_snapshots=snapshots)
        write(output / "report.json", saved)
        result, command = original_reader(receipt, driver, output / "original-reader")
        require(result == report["saved_replay"], "Original independent readback differs from saved result")
        saved.update(original_reader_result=result, original_reader_command=command,
            qualified_qemu_pair=constraints(report, built, matrix),
            controls=controls(report, built, matrix, output / "controls", create=True))
        require(identity(receipt["path"]) == receipt and
                qualification_sources(report, driver, matrix) == sources,
                "Qualification changed original report or source bytes")
        saved.update(status="PASS", subject_actual_boots=34, subject_actual_syscalls=1074,
            subject_completed_returns=1068, refused_controls=10, artifact_files=artifacts(output))
    except BaseException as error:
        saved.update(status="FAIL", error=repr(error))
        raise
    finally:
        write(output / "report.json", saved)
    return saved


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--matrix-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-report", type=Path)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(args.matrix_report is None and args.output is None, "Readback arguments conflict")
        result = verify(args.verify_report)
    else:
        require(args.matrix_report is not None and args.output is not None, "Missing qualification argument")
        saved = produce(args.matrix_report, args.output)
        result = {key: saved[key] for key in ("status", "subject_actual_boots", "subject_actual_syscalls",
            "subject_completed_returns", "refused_controls", "new_guest_executions", "new_native_calls",
            "new_hia_compiler_executions")}
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

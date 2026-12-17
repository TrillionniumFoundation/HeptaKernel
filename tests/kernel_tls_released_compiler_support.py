#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify a released kernel-TLS producer in its original source context.

A portable producer keeps release-project/ beside producer/report.json. The
original validator runs with every assertion enabled, including its complete
source, tool and artifact inventories. No qualification record is rewritten.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Released kernel-TLS validation requires assertions")
ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "tools/bootstrap_hia_kernel_tls.py"
PROFILE = ROOT / "compatibility/hia-kernel-tls-profile.json"
VALIDATOR_SHA256 = "a1ae74301c949d363525fb17edb511d68c38e65b6ca0ad61f082cd58179cab4e"
PROFILE_SHA256 = "51bd233c2a48d0679e1df942334f869167516cff826f827a7753a187bbd1cfd8"
COMPILER_SHA256 = "ced6970f6a1b21a1191015a9df66bce0d00f576bb4e91464e59b535fac0e3dea"
COMPILER_BYTES = 928263


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def source_paths():
    return {Path(__file__).resolve(), VALIDATOR, PROFILE}


def project_inputs(report, project, producer):
    result = {}
    for key, row in report["source_inputs"].items():
        if not key.startswith("project/"):
            continue
        relative = PurePosixPath(key.split("/", 1)[1])
        assert relative.parts and not relative.is_absolute() and ".." not in relative.parts
        path = project.joinpath(*relative.parts)
        saved = producer / "inputs" / key
        assert path.resolve().is_relative_to(project)
        assert saved.resolve().is_relative_to(producer)
        original = identity(path)
        assert original == row["original"]
        assert identity(saved) == row["saved"]
        assert path.read_bytes() == saved.read_bytes()
        result[key] = original
    assert "project/tools/bootstrap_hia_kernel_tls.py" in result
    assert "project/compatibility/hia-kernel-tls-profile.json" in result
    return result


def verify_report(report_path):
    report_path = Path(report_path).resolve()
    assert report_path.name == "report.json"
    producer = report_path.parent
    candidate = producer.parent / "release-project"
    bundled = candidate.exists()
    if bundled:
        assert producer.name == "producer" and candidate.is_dir() and not candidate.is_symlink()
        project = candidate.resolve()
        assert project.parent == producer.parent
    else:
        project = ROOT
    validator = project / "tools/bootstrap_hia_kernel_tls.py"
    profile = project / "compatibility/hia-kernel-tls-profile.json"
    assert identity(VALIDATOR)["sha256"] == VALIDATOR_SHA256
    assert identity(PROFILE)["sha256"] == PROFILE_SHA256
    assert validator.read_bytes() == VALIDATOR.read_bytes()
    assert profile.read_bytes() == PROFILE.read_bytes()
    original_bytes = report_path.read_bytes()
    original_report = json.loads(original_bytes)
    compiler = producer / "compiler-3"
    before = dict(validator=identity(validator), profile=identity(profile),
                  report=identity(report_path), compiler=identity(compiler))
    assert before["compiler"]["bytes"] == COMPILER_BYTES
    assert before["compiler"]["sha256"] == COMPILER_SHA256
    assert original_report["compiler"] == before["compiler"]
    inputs_before = project_inputs(original_report, project, producer)
    script = (
        "import sys,json;from pathlib import Path\n"
        "project=Path(sys.argv[1]).resolve();report=Path(sys.argv[2]).resolve()\n"
        "assert not sys.flags.optimize and __debug__\n"
        "sys.path[:0]=[str(project/'tools'),str(project/'tests')]\n"
        "import bootstrap_hia_kernel_tls as validator\n"
        "assert Path(validator.__file__).resolve()==project/'tools/bootstrap_hia_kernel_tls.py'\n"
        "assert validator.ROOT.resolve()==project\n"
        "result=validator.verify(report)\n"
        "print(json.dumps(result,sort_keys=True))\n")
    command = [sys.executable, "-I", "-S", "-B", "-c", script, str(project), str(report_path)]
    run = subprocess.run(command, capture_output=True, timeout=180)
    assert run.returncode == 0 and not run.stderr, (
        run.returncode, run.stderr.decode(errors="replace"))
    qualification = json.loads(run.stdout)
    assert qualification == original_report
    assert qualification["schema"] == "heptakernel.kernel-tls-qualification.v1"
    assert qualification["status"] == "PASS" and qualification["runtime_qualified"] is False
    assert qualification["compiler"] == before["compiler"]
    assert report_path.read_bytes() == original_bytes
    assert dict(validator=identity(validator), profile=identity(profile),
                report=identity(report_path), compiler=identity(compiler)) == before
    assert project_inputs(qualification, project, producer) == inputs_before
    context = dict(
        schema="heptakernel.released-kernel-tls-source-context.v1",
        mode="isolated-release-project" if bundled else "current-source-exact",
        release_project=str(project), producer_directory=str(producer),
        original_validator=before["validator"], released_profile=before["profile"],
        qualification_report=before["report"], compiler=before["compiler"],
        complete_project_inputs=inputs_before,
        original_validation_assertions_executed=True,
        original_source_inventory_and_tools_verified=True,
        original_recursive_producer_artifact_inventory_verified=True,
        qualification_report_modified=False, validator_or_profile_modified=False,
        current_runtime_source_used_as_release_source=not bundled,
        native_subject_executions=0, privileged_subject_executions=0)
    return dict(qualification=qualification, source_context=context)
